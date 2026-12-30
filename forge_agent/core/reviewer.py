"""v0.56 Automated Code Review Gate: Independent Read-Only ReviewerSubagent.

Inspects a workspace `git diff` or a `worker_handoff` patch inside an isolated read-only context
window (zero file-mutation or shell-execution tools) and produces a structured, persisted
`ReviewReport` with severity-classified findings and deterministic verdict normalization.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import re
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.cache_metrics import rate
from forge_agent.core.context import ContextManager
from forge_agent.core.llm import (
    LLMClient,
    estimate_llm_cost_usd,
    repair_tool_arguments_json,
)
from forge_agent.core.hooks import HookAction, SecurityPolicyHook, matches_denied_secret_path
from forge_agent.core.model_limits import ensure_model_limits
from forge_agent.core.redaction import format_redaction_notice, redact_secrets, redact_text
from forge_agent.sandbox.base import (
    SAFE_GIT_DIFF_FLAGS,
    SAFE_GIT_GLOBAL_FLAGS,
    SandboxBackend,
    resolve_safe_path,
)
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry

_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low"})
_VALID_CATEGORIES = frozenset({"bug", "security", "edge_case", "scope", "test_gap", "style"})
_VALID_VERDICTS = frozenset({"approve", "request_changes", "comment"})
_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)

_REVIEWER_SYSTEM_PROMPT = (
    "You are ForgeAgent's independent, read-only Code Reviewer.\n"
    "Your job is to audit a unified diff carefully for correctness bugs, security vulnerabilities, "
    "missing edge-case handling, broken invariants, scope creep, and missing tests.\n"
    "Rules:\n"
    "1. You have read-only inspection tools (`read_file`, `grep_search`, `glob_files`, `code_symbols`, "
    "`git_inspect`, `repo_map`). Inspect surrounding code if needed to verify callers, types, or tests.\n"
    "2. Be strictly factual and grounded in the actual diff/code. Do NOT invent hypothetical issues "
    "that are already handled in the code. Only mark severity `critical` or `high` for real, concrete bugs, "
    "security flaws, data loss, crashes, or broken test/spec requirements.\n"
    "3. When done, output ONLY a single valid JSON object (no extra prose outside JSON) with this exact schema:\n"
    '{\n'
    '  "verdict": "approve" | "request_changes" | "comment",\n'
    '  "summary": "1-3 concise sentences summarizing the diff quality and key risk/confirmation",\n'
    '  "findings": [\n'
    '    {\n'
    '      "severity": "critical" | "high" | "medium" | "low",\n'
    '      "category": "bug" | "security" | "edge_case" | "scope" | "test_gap" | "style",\n'
    '      "file": "relative/path.py",\n'
    '      "line": 42,\n'
    '      "message": "Concrete explanation of the defect",\n'
    '      "suggestion": "Specific actionable fix"\n'
    '    }\n'
    '  ]\n'
    '}\n'
    "If the diff is correct and has no `critical` or `high` blocking issues, return `\"verdict\": \"approve\"` "
    "(you may still include optional non-blocking `low`/`medium` notes in `findings`, or `[]` if clean). "
    "Use `\"request_changes\"` when at least one `critical` or `high` issue blocks merge. "
    "Use `\"comment\"` only when the diff is empty or cannot be judged."
)


@dataclass(slots=True)
class ReviewFinding:
    severity: str
    category: str
    file: str
    line: int | None
    message: str
    suggestion: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "suggestion": self.suggestion,
        }


@dataclass(slots=True)
class ReviewReport:
    review_id: str
    verdict: str
    summary: str
    findings: list[ReviewFinding] = field(default_factory=list)
    diff_hash: str = ""
    handoff_id: str = ""
    files_reviewed: list[str] = field(default_factory=list)
    model: str = ""
    steps: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    estimated_cost_usd: float = 0.0
    latency_ms: int = 0
    raw_output: str = ""
    structured_valid: bool = True
    incomplete_reason: str = ""

    @property
    def blocking_count(self) -> int:
        return sum(1 for f in self.findings if f.severity in {"critical", "high"})

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.review_id,
            "review_id": self.review_id,
            "verdict": self.verdict,
            "blocking_count": self.blocking_count,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "diff_hash": self.diff_hash,
            "handoff_id": self.handoff_id,
            "files_reviewed": list(self.files_reviewed),
            "model": self.model,
            "steps": self.steps,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "cached_tokens": self.cached_tokens,
            "total_tokens": self.total_tokens,
            "estimated_cost_usd": self.estimated_cost_usd,
            "latency_ms": self.latency_ms,
            "structured_valid": self.structured_valid,
            "incomplete_reason": self.incomplete_reason,
        }

    def render_markdown(self) -> str:
        badge = {
            "approve": "APPROVE",
            "request_changes": "REQUEST_CHANGES",
            "comment": "COMMENT",
        }.get(self.verdict, self.verdict.upper())
        lines = [
            f"[Code Review {self.review_id} | verdict={badge} | blocking={self.blocking_count} | "
            f"findings={len(self.findings)} | diff_hash={self.diff_hash or 'none'}]",
            f"Summary: {self.summary}",
        ]
        if self.findings:
            lines.append("Findings:")
            for idx, f in enumerate(self.findings, start=1):
                loc = f"{f.file}:{f.line}" if f.line else f.file
                sug = f" -> Fix: {f.suggestion}" if f.suggestion else ""
                lines.append(f"  {idx}. [{f.severity.upper()}][{f.category}] {loc}: {f.message}{sug}")
        return "\n".join(lines)


def compute_diff_hash(diff_text: str) -> str:
    norm = (diff_text or "").replace("\r\n", "\n").strip()
    if not norm:
        return ""
    return hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()[:16]


_UNTRACKED_SKIP_SUFFIXES: tuple[str, ...] = (
    ".db",
    ".sqlite",
    ".pyc",
    ".pyo",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
)


def _normalize_rel_path(path: str) -> str:
    norm = (path or "").strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if norm not in {"", "."}:
        norm = norm.rstrip("/")
    return norm


def _unquote_git_path(tok: str) -> str:
    s = (tok or "").strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        inner = (
            inner.replace('\\"', '"')
            .replace("\\t", "\t")
            .replace("\\n", "\n")
            .replace("\\\\", "\\")
        )
        return inner
    return s


def _strip_ab_prefix(path: str, prefix: str) -> str:
    s = _unquote_git_path(path)
    if s.startswith(prefix):
        s = s[len(prefix) :]
    return _normalize_rel_path(s)


def _parse_diff_git_header(line: str) -> tuple[str, str]:
    if not line.startswith("diff --git "):
        return "", ""
    rest = line[len("diff --git ") :].strip()
    if not rest:
        return "", ""
    if rest.startswith('"'):
        i = 1
        n = len(rest)
        while i < n:
            if rest[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if rest[i] == '"':
                i += 1
                break
            i += 1
        a_raw = rest[:i]
        b_raw = rest[i:].strip()
        return _strip_ab_prefix(a_raw, "a/"), _strip_ab_prefix(b_raw, "b/")
    if ' "b/' in rest:
        a_raw, b_raw = rest.split(' "b/', 1)
        return _strip_ab_prefix(a_raw, "a/"), _strip_ab_prefix('"b/' + b_raw, "b/")
    if " b/" in rest:
        a_raw, b_raw = rest.split(" b/", 1)
        return _strip_ab_prefix(a_raw, "a/"), _strip_ab_prefix("b/" + b_raw, "b/")
    parts = rest.split(None, 1)
    a_p = _strip_ab_prefix(parts[0], "a/") if parts else ""
    b_p = _strip_ab_prefix(parts[1], "b/") if len(parts) > 1 else ""
    return a_p, b_p


def _is_denied_diff_path(rel_path: str, *, workspace_root: Path | None = None) -> bool:
    norm = _normalize_rel_path(rel_path)
    if not norm or norm == "/dev/null":
        return False
    low = norm.lower()
    if low == ".forge" or low.startswith(".forge/") or "/.forge/" in low:
        return True
    resolved_fp: Path | None = None
    if workspace_root is not None:
        try:
            resolved_fp = resolve_safe_path(workspace_root, norm)
        except (PermissionError, OSError):
            resolved_fp = None
    return matches_denied_secret_path(norm, resolved_path=resolved_fp)


def strip_denied_files_from_diff(
    diff_text: str,
    *,
    workspace_root: Path | None = None,
) -> str:
    """Split unified diff on `diff --git` boundaries and replace sensitive file hunks with omission markers."""
    if not diff_text:
        return diff_text
    sections = re.split(r"(?m)(?=^diff --git )", diff_text)
    cleaned: list[str] = []
    for sec in sections:
        if not sec:
            continue
        if not sec.startswith("diff --git "):
            cleaned.append(sec)
            continue
        lines = sec.splitlines()
        a_path, b_path = _parse_diff_git_header(lines[0])
        cand_paths: list[str] = [p for p in (a_path, b_path) if p]
        for hdr in lines[1:10]:
            if hdr.startswith("@@ "):
                break
            if hdr.startswith("--- "):
                raw = hdr[4:].strip().split("\t", 1)[0].strip()
                if raw != "/dev/null":
                    cand_paths.append(_strip_ab_prefix(raw, "a/"))
            elif hdr.startswith("+++ "):
                raw = hdr[4:].strip().split("\t", 1)[0].strip()
                if raw != "/dev/null":
                    cand_paths.append(_strip_ab_prefix(raw, "b/"))
            elif hdr.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
                cand_paths.append(_normalize_rel_path(_unquote_git_path(hdr.split(" ", 2)[2])))
        denied_target = ""
        for cand in cand_paths:
            if _is_denied_diff_path(cand, workspace_root=workspace_root):
                denied_target = cand
                break
        if denied_target:
            display_path = b_path if (b_path and b_path != "/dev/null") else (a_path or denied_target)
            cleaned.append(f"[omitted sensitive file: {display_path}]\n")
        else:
            cleaned.append(sec)
    return "".join(cleaned)


def _normalize_focus_paths(ws: Path, focus_paths: list[str] | None) -> list[str]:
    if not focus_paths:
        return []
    root = ws.resolve()
    out: list[str] = []
    for raw in focus_paths:
        norm = _normalize_rel_path(str(raw or ""))
        if not norm:
            continue
        resolved = resolve_safe_path(root, norm)
        rel = resolved.relative_to(root).as_posix()
        rel_clean = "." if rel in {"", "."} else _normalize_rel_path(rel)
        if rel_clean and rel_clean not in out:
            out.append(rel_clean)
    return out


def _path_matches_focus(rel_path: str, norm_focus: list[str]) -> bool:
    if not norm_focus:
        return True
    norm = _normalize_rel_path(rel_path)
    if not norm:
        return False
    low = norm.lower()
    is_win = sys.platform == "win32"
    for f in norm_focus:
        if f == ".":
            return True
        if norm == f or norm.startswith(f + "/"):
            return True
        if is_win:
            fl = f.lower()
            if low == fl or low.startswith(fl + "/"):
                return True
    return False


def _collect_safe_untracked_diffs(
    ws: Path,
    untracked_z: str,
    *,
    norm_focus: list[str] | None = None,
    max_files: int = 12,
) -> tuple[list[str], list[str]]:
    """Convert NUL-delimited `git ls-files --others -z` output into safe unified diffs.

    Filters `.forge/`, denied secret paths, symlinks, >32KB files, non-focus paths, and binary files
    BEFORE applying `max_files` so ignored or internal files never starve real source files.
    """
    root = ws.resolve()
    focus = list(norm_focus or [])
    chunks: list[str] = []
    files: list[str] = []
    included = 0
    for raw_entry in untracked_z.split("\0"):
        if included >= max_files:
            break
        if not raw_entry:
            continue
        rel = _normalize_rel_path(raw_entry)
        if not rel:
            continue
        if focus and not _path_matches_focus(rel, focus):
            continue
        low = rel.lower()
        if low == ".forge" or low.startswith(".forge/") or "/.forge/" in low:
            continue
        if low.endswith(_UNTRACKED_SKIP_SUFFIXES):
            continue
        try:
            fp = resolve_safe_path(root, rel)
        except (PermissionError, OSError):
            continue
        cur = root
        has_symlink = False
        for part in Path(rel).parts:
            cur = cur / part
            if cur.is_symlink():
                has_symlink = True
                break
        if has_symlink or fp.is_symlink():
            continue
        if matches_denied_secret_path(rel, resolved_path=fp):
            continue
        try:
            if not fp.is_file() or fp.stat().st_size > 32_000:
                continue
            raw_bytes = fp.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_bytes[:8192]:
            continue
        body = raw_bytes.decode("utf-8", errors="replace")
        body_lines = body.splitlines()
        added_lines = "\n".join(f"+{ln}" for ln in body_lines)
        chunks.append(
            f"diff --git a/{rel} b/{rel}\nnew file\n--- /dev/null\n+++ b/{rel}\n"
            f"@@ -0,0 +1,{len(body_lines)} @@\n{added_lines}\n"
        )
        if rel not in files:
            files.append(rel)
        included += 1
    return chunks, files


def _extract_changed_files_from_diff(diff_text: str) -> list[str]:
    paths: list[str] = []
    for line in (diff_text or "").splitlines():
        if line.startswith("+++ "):
            raw = line[4:].strip().split("\t", 1)[0].strip()
            if raw == "/dev/null":
                continue
            p = _strip_ab_prefix(raw, "b/")
            if p and p != "/dev/null" and p not in paths:
                paths.append(p)
        elif line.startswith("diff --git "):
            a_p, b_p = _parse_diff_git_header(line)
            p = b_p or a_p
            if p and p != "/dev/null" and p not in paths:
                paths.append(p)
    return paths


def collect_workspace_git_diff(
    workspace_root: Path,
    *,
    max_chars: int = 80_000,
    focus_paths: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Collect uncommitted git diff (staged + unstaged + untracked text snippets) for review."""
    ws = Path(workspace_root).resolve()
    norm_focus = _normalize_focus_paths(ws, focus_paths)
    chunks: list[str] = []
    changed_files: list[str] = []

    def _run_git(args: list[str]) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                [
                    "git",
                    *SAFE_GIT_GLOBAL_FLAGS,
                    "-c",
                    "core.quotepath=false",
                    *args,
                ],
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            return proc.returncode, proc.stdout or ""
        except (OSError, subprocess.SubprocessError):
            return 1, ""

    pathspec = ["--", *norm_focus] if norm_focus else ["--"]

    # Prefer `git diff HEAD` (covers both staged and unstaged against HEAD); fallback to unstaged + cached on unborn HEAD
    rc_head, diff_head = _run_git(["diff", *SAFE_GIT_DIFF_FLAGS, "--no-color", "HEAD", *pathspec])
    if rc_head == 0:
        if diff_head.strip():
            chunks.append(strip_denied_files_from_diff(diff_head, workspace_root=ws))
    else:
        _, cached = _run_git(["diff", *SAFE_GIT_DIFF_FLAGS, "--no-color", "--cached", *pathspec])
        _, unstaged = _run_git(["diff", *SAFE_GIT_DIFF_FLAGS, "--no-color", *pathspec])
        if cached.strip():
            chunks.append(strip_denied_files_from_diff(cached, workspace_root=ws))
        if unstaged.strip():
            chunks.append(strip_denied_files_from_diff(unstaged, workspace_root=ws))

    rc_u, untracked_raw = _run_git(["ls-files", "--others", "--exclude-standard", "-z"])
    if rc_u == 0 and untracked_raw:
        u_chunks, u_files = _collect_safe_untracked_diffs(
            ws, untracked_raw, norm_focus=norm_focus, max_files=12
        )
        chunks.extend(u_chunks)
        for p in u_files:
            if p not in changed_files:
                changed_files.append(p)

    full_diff = "\n".join(chunks).strip()
    for p in _extract_changed_files_from_diff(full_diff):
        if p not in changed_files:
            changed_files.append(p)
    if len(full_diff) > max_chars:
        full_diff = (
            full_diff[:max_chars]
            + f"\n... [diff truncated at {max_chars} chars; use read_file to inspect remaining files] ..."
        )
    return redact_text(full_diff), changed_files


def _parse_review_json(raw_text: str) -> dict[str, Any] | None:
    text = (raw_text or "").strip()
    if not text:
        return None
    candidates: list[str] = []
    m = _FENCE_RE.search(text)
    if m:
        candidates.append(m.group(1).strip())
    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidates.append(text[first_brace : last_brace + 1])
    candidates.append(text)
    for cand in candidates:
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, dict) and ("verdict" in parsed or "findings" in parsed or "summary" in parsed):
                return parsed
        except json.JSONDecodeError:
            repaired, ok = repair_tool_arguments_json(cand)
            if ok and isinstance(repaired, dict) and ("verdict" in repaired or "findings" in repaired or "summary" in repaired):
                return repaired
    return None


def _normalize_review_payload(
    parsed: dict[str, Any] | None,
    raw_text: str,
) -> tuple[str, str, list[ReviewFinding]]:
    if parsed is None:
        clean = (raw_text or "").strip()
        low = clean.lower()
        verdict = "request_changes" if any(k in low for k in ("request_changes", "critical", "vulnerability", "bug:")) else "comment"
        summary = clean[:400] if clean else "Reviewer produced no structured output."
        return verdict, summary, []

    findings: list[ReviewFinding] = []
    raw_findings = parsed.get("findings")
    if isinstance(raw_findings, list):
        for item in raw_findings[:30]:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or "medium").strip().lower()
            if sev not in _VALID_SEVERITIES:
                sev = "high" if sev in {"blocker", "error", "severe"} else "medium"
            cat = str(item.get("category") or "bug").strip().lower()
            if cat not in _VALID_CATEGORIES:
                cat = "bug"
            fpath = str(item.get("file") or item.get("path") or "(diff)").strip() or "(diff)"
            line_raw = item.get("line")
            line_no: int | None = None
            if isinstance(line_raw, int) and not isinstance(line_raw, bool) and line_raw > 0:
                line_no = line_raw
            elif isinstance(line_raw, str) and line_raw.strip().isdigit():
                lv = int(line_raw.strip())
                line_no = lv if lv > 0 else None
            msg = str(item.get("message") or item.get("description") or "").strip()
            if not msg:
                continue
            sug = str(item.get("suggestion") or item.get("fix") or "").strip()
            findings.append(
                ReviewFinding(
                    severity=sev,
                    category=cat,
                    file=fpath,
                    line=line_no,
                    message=msg[:500],
                    suggestion=sug[:400],
                )
            )

    blocking = sum(1 for f in findings if f.severity in {"critical", "high"})
    raw_verdict = str(parsed.get("verdict") or "").strip().lower().replace("-", "_").replace(" ", "_")
    if raw_verdict in {"approved", "lgtm", "pass", "ok"}:
        verdict = "approve"
    elif raw_verdict in {"reject", "changes_requested", "fail", "block"}:
        verdict = "request_changes"
    elif raw_verdict in _VALID_VERDICTS:
        verdict = raw_verdict
    else:
        verdict = "request_changes" if blocking > 0 else "approve"

    # Deterministic safety invariant: critical/high findings MUST block approval!
    if blocking > 0 and verdict == "approve":
        verdict = "request_changes"

    summary = str(parsed.get("summary") or "").strip()
    if not summary:
        summary = (
            f"Found {len(findings)} issue(s) ({blocking} blocking)."
            if findings
            else "Changes look clean with no blocking issues found."
        )
    return verdict, summary[:600], findings


class ReviewerSubagent:
    """Isolated read-only code review subagent for diffs and worker handoffs."""

    def __init__(
        self,
        llm: LLMClient,
        sandbox: SandboxBackend,
        *,
        max_steps: int = 6,
        tool_output_max_chars: int = 24_000,
        store: SessionStore | None = None,
        permission_store: Any = None,
        permission_mode: str | None = None,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
        allow_container_secrets: bool = False,
        lsp_manager: Any = None,
    ) -> None:
        self.llm = llm
        self.sandbox = sandbox
        self.max_steps = max(2, min(12, int(max_steps)))
        self.tool_output_max_chars = tool_output_max_chars
        self.store = store
        merged_deny_dirs: list[Path] = [Path(p) for p in (deny_data_dirs or ())]
        if self.store is not None and getattr(self.store, "db_path", None) is not None:
            db_parent = Path(self.store.db_path).parent
            if db_parent not in merged_deny_dirs:
                merged_deny_dirs.append(db_parent)
        self.deny_data_dirs = tuple(merged_deny_dirs)
        self.allow_container_secrets = bool(allow_container_secrets)
        self.lsp_manager = lsp_manager
        self.tools = self._build_readonly_tools()
        ws = Path(sandbox.workspace_root).resolve()
        self._policy = SecurityPolicyHook(
            require_approval_for_edits=False,
            read_only_tools=set(self.tools.read_only_names()),
            plan_only=True,
            permission_store=permission_store,
            permission_mode=permission_mode,
            deny_data_dirs=tuple(merged_deny_dirs),
            is_windows=bool(sandbox.mode == "local" and sys.platform == "win32"),
            allow_container_secrets=allow_container_secrets,
            workspace_root=ws,
        )

    @staticmethod
    def _build_readonly_tools() -> ToolRegistry:
        full = build_default_registry()
        reg = ToolRegistry()
        for name in ("read_file", "grep_search", "glob_files", "code_symbols", "git_inspect", "repo_map"):
            tool = full.get(name)
            if tool is not None:
                reg.register(tool)
        return reg

    async def review(
        self,
        *,
        diff_text: str = "",
        focus_paths: list[str] | None = None,
        instructions: str = "",
        handoff_id: str = "",
        session_id: str = "",
        run_id: str = "",
        parent_ctx: ToolContext | None = None,
    ) -> ReviewReport:
        t0 = time.perf_counter()
        review_id = f"rev_{uuid.uuid4().hex[:10]}"
        ws = Path(self.sandbox.workspace_root).resolve()

        effective_diff = (diff_text or "").strip()
        files_reviewed: list[str] = []
        for p in (focus_paths or []):
            norm_p = _normalize_rel_path(str(p or ""))
            if norm_p and norm_p not in files_reviewed:
                files_reviewed.append(norm_p)
        if not effective_diff and not handoff_id:
            effective_diff, auto_files = await asyncio.to_thread(
                collect_workspace_git_diff, ws, focus_paths=files_reviewed or None
            )
            for p in auto_files:
                norm_p = _normalize_rel_path(p)
                if norm_p and norm_p not in files_reviewed:
                    files_reviewed.append(norm_p)
        elif effective_diff:
            effective_diff = redact_text(
                strip_denied_files_from_diff(effective_diff, workspace_root=ws)
            )
            for p in _extract_changed_files_from_diff(effective_diff):
                norm_p = _normalize_rel_path(p)
                if norm_p and norm_p not in files_reviewed:
                    files_reviewed.append(norm_p)

        diff_hash = compute_diff_hash(effective_diff)
        raw_clients = getattr(self.llm, "clients", None)
        first_client = (
            raw_clients[0]
            if isinstance(raw_clients, (list, tuple)) and raw_clients
            else self.llm
        )
        model_name = str(getattr(first_client, "model", "") or getattr(self.llm, "model", "") or "")
        base_url = str(
            getattr(first_client, "raw_base_url", "")
            or getattr(first_client, "base_url", "")
            or getattr(self.llm, "raw_base_url", "")
            or getattr(self.llm, "base_url", "")
            or ""
        )
        api_key = str(
            getattr(first_client, "_api_key", "")
            or getattr(self.llm, "_api_key", "")
            or getattr(self.llm, "api_key", "")
            or ""
        )

        if not effective_diff:
            report = ReviewReport(
                review_id=review_id,
                verdict="comment",
                summary="No uncommitted changes or patch diff found to review.",
                findings=[],
                diff_hash="",
                handoff_id=handoff_id,
                files_reviewed=files_reviewed,
                model=model_name,
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )
            self._persist(report, session_id=session_id, run_id=run_id)
            return report

        if model_name and base_url:
            try:
                await ensure_model_limits(model_name, base_url=base_url, api_key=api_key, timeout=3.0)
            except Exception:
                pass

        prompt_parts = [
            "Please perform a thorough, factual code review of the unified diff below.",
            f"Changed files: {', '.join(files_reviewed) if files_reviewed else '(see diff)'}",
        ]
        if instructions.strip():
            prompt_parts.append(f"Task / review criteria: {instructions.strip()}")
        prompt_parts.append(f"\n```diff\n{effective_diff[:60_000]}\n```")
        prompt_parts.append(
            "Inspect surrounding files with read_file if needed to verify correctness, then return ONLY the JSON review object."
        )

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": _REVIEWER_SYSTEM_PROMPT},
            {"role": "user", "content": "\n".join(prompt_parts)},
        ]
        tool_schemas = self.tools.to_openai_schemas()
        complete_sig = inspect.signature(self.llm.complete)
        ctx_mgr = ContextManager(tool_output_max_chars=self.tool_output_max_chars)
        child_ctx = ToolContext(
            workspace_root=ws,
            sandbox=self.sandbox,
            session_id=session_id or review_id,
            run_id=run_id or review_id,
            deny_data_dirs=self.deny_data_dirs,
            allow_container_secrets=self.allow_container_secrets,
            lsp_manager=(
                self.lsp_manager
                if self.lsp_manager is not None
                else getattr(parent_ctx, "lsp_manager", None)
            ),
        )

        total_prompt = 0
        total_completion = 0
        total_cached = 0
        total_cost = 0.0
        steps_taken = 0
        final_text = ""
        final_finish_reason = ""
        incomplete_reason = ""

        for step in range(1, self.max_steps + 1):
            steps_taken = step
            # Keep tools=tool_schemas even on the final allowed step (providers reject tools=[] with
            # tool_calls in history), while explicitly instructing the model to emit ONLY final JSON.
            if step == self.max_steps and step > 1:
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Final step reached. Make no further tool calls and emit ONLY the single "
                            "valid JSON review object now."
                        ),
                    }
                )
            call_kwargs: dict[str, Any] = {"messages": messages, "tools": tool_schemas}
            if "prompt_cache_key" in complete_sig.parameters:
                call_kwargs["prompt_cache_key"] = f"forge:rev:{review_id}"
            resp = await self.llm.complete(**call_kwargs)
            served_model = resp.model or model_name
            served_ep = getattr(resp, "endpoint", "") or base_url
            total_prompt += resp.prompt_tokens
            total_completion += resp.completion_tokens
            total_cached += resp.cached_tokens
            step_cost = estimate_llm_cost_usd(
                served_model,
                resp.prompt_tokens,
                resp.completion_tokens,
                resp.cached_tokens,
                base_url=served_ep,
            )
            total_cost += step_cost
            usage_rec = {
                "subagent_id": review_id,
                "purpose": "code_review",
                "model": served_model,
                "prompt_tokens": resp.prompt_tokens,
                "completion_tokens": resp.completion_tokens,
                "cached_tokens": resp.cached_tokens,
                "cache_reported": resp.has_cache_usage,
                "cache_hit_rate": rate(resp.cached_tokens, resp.prompt_tokens) if resp.has_cache_usage else None,
                "cost_usd": step_cost,
                "latency_ms": resp.latency_ms,
            }
            if parent_ctx is not None and parent_ctx.record_usage is not None:
                parent_ctx.record_usage(usage_rec)
            elif self.store is not None and session_id:
                try:
                    self.store.add_trace(
                        session_id=session_id,
                        run_id=run_id or review_id,
                        step=step,
                        kind="llm",
                        name=served_model,
                        status="ok",
                        latency_ms=resp.latency_ms,
                        prompt_tokens=resp.prompt_tokens,
                        completion_tokens=resp.completion_tokens,
                        metadata=usage_rec,
                    )
                except Exception:
                    pass

            if not resp.tool_calls:
                final_text = (resp.content or "").strip()
                final_finish_reason = str(getattr(resp, "finish_reason", "") or "").strip().lower()
                break

            if step == self.max_steps:
                final_text = (resp.content or "").strip()
                final_finish_reason = str(getattr(resp, "finish_reason", "") or "").strip().lower()
                incomplete_reason = "max_steps_without_final_json"
                break

            assistant_msg: dict[str, Any] = {
                "role": "assistant",
                "content": resp.content or "",
                "tool_calls": [tc.to_openai_dict() for tc in resp.tool_calls],
            }
            if getattr(resp, "reasoning_content", ""):
                assistant_msg["reasoning_content"] = resp.reasoning_content
            messages.append(assistant_msg)
            for tc in resp.tool_calls:
                tool = self.tools.get(tc.name)
                raw_args = tc.arguments if isinstance(tc.arguments, dict) else {}
                if "_parse_error" in raw_args:
                    out = f"Error: malformed tool arguments JSON for {tc.name}: {str(raw_args.get('_parse_error'))[:200]}"
                elif tool is None:
                    out = f"Error: read-only reviewer does not have tool '{tc.name}'."
                else:
                    try:
                        decision = self._policy.evaluate(tc.name, raw_args)
                        if decision.action != HookAction.ALLOW:
                            out = f"Denied by security policy: {decision.reason}"
                        else:
                            res = await tool.handler(raw_args, child_ctx)
                            clean_text, red_count = redact_secrets(str(res.output or ""))
                            if red_count:
                                clean_text += format_redaction_notice(red_count)
                            out, _ = ctx_mgr.truncate_or_spill(clean_text, ws, tc.id)
                    except Exception as exc:
                        out = f"Error running {tc.name}: {exc}"
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.name,
                        "content": out,
                    }
                )

        if incomplete_reason == "max_steps_without_final_json":
            parsed = None
            structured_valid = False
        else:
            if final_finish_reason in {"length", "max_tokens", "content_filter"}:
                incomplete_reason = final_finish_reason
            elif not final_text:
                incomplete_reason = "empty_review_output"
            parsed = _parse_review_json(final_text)
            if parsed is None:
                structured_valid = False
                incomplete_reason = incomplete_reason or "unstructured_review_output"
            else:
                structured_valid = final_finish_reason not in {"length", "max_tokens", "content_filter"}

        verdict, summary, findings = _normalize_review_payload(parsed, final_text)
        summary = redact_text(summary)
        redacted_findings = [
            ReviewFinding(
                severity=f.severity,
                category=f.category,
                file=redact_text(f.file),
                line=f.line,
                message=redact_text(f.message),
                suggestion=redact_text(f.suggestion),
            )
            for f in findings
        ]
        report = ReviewReport(
            review_id=review_id,
            verdict=verdict,
            summary=summary,
            findings=redacted_findings,
            diff_hash=diff_hash,
            handoff_id=handoff_id,
            files_reviewed=files_reviewed,
            model=model_name,
            steps=steps_taken,
            prompt_tokens=total_prompt,
            completion_tokens=total_completion,
            cached_tokens=total_cached,
            estimated_cost_usd=round(total_cost, 6),
            latency_ms=int((time.perf_counter() - t0) * 1000),
            raw_output=redact_text(final_text)[:4000],
            structured_valid=structured_valid,
            incomplete_reason=incomplete_reason,
        )
        self._persist(report, session_id=session_id, run_id=run_id)
        return report

    def _persist(self, report: ReviewReport, *, session_id: str = "", run_id: str = "") -> None:
        if self.store is None or not session_id:
            return
        try:
            self.store.create_code_review(
                review_id=report.review_id,
                session_id=session_id,
                run_id=run_id,
                handoff_id=report.handoff_id,
                diff_hash=report.diff_hash,
                verdict=report.verdict,
                blocking_count=report.blocking_count,
                summary=report.summary,
                findings=[f.to_dict() for f in report.findings],
                files_reviewed=report.files_reviewed,
                model=report.model,
                total_tokens=report.total_tokens,
                cost_usd=report.estimated_cost_usd,
                latency_ms=report.latency_ms,
            )
        except Exception:
            pass


def build_reviewer_subagent_tool(
    *,
    llm: LLMClient,
    sandbox: SandboxBackend,
    max_steps: int = 6,
    tool_output_max_chars: int = 24_000,
    store: SessionStore | None = None,
    permission_store: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    allow_container_secrets: bool = False,
    lsp_manager: Any = None,
) -> Tool:
    """Expose `review_diff` as a read-only automated code review gate tool."""
    reviewer = ReviewerSubagent(
        llm=llm,
        sandbox=sandbox,
        max_steps=max_steps,
        tool_output_max_chars=tool_output_max_chars,
        store=store,
        permission_store=permission_store,
        deny_data_dirs=deny_data_dirs,
        allow_container_secrets=allow_container_secrets,
        lsp_manager=lsp_manager,
    )

    async def _review_diff(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        handoff_id = str(args.get("handoff_id") or "").strip()
        instructions = str(args.get("instructions") or "").strip()
        raw_focus = args.get("focus_paths") or []
        focus_paths = [str(p) for p in raw_focus] if isinstance(raw_focus, list) else []
        diff_text = str(args.get("diff_text") or "")

        if handoff_id and not diff_text:
            if store is None:
                return ToolExecutionResult("Error: handoff store unavailable in this session.", is_error=True)
            hoff = store.get_worker_handoff(handoff_id)
            if hoff is None:
                return ToolExecutionResult(f"Error: handoff '{handoff_id}' not found.", is_error=True)
            if ctx.session_id and str(hoff.get("session_id") or "") != str(ctx.session_id):
                return ToolExecutionResult("Error: handoff does not belong to the current session.", is_error=True)
            diff_text = str(hoff.get("patch_text") or "")
            if not focus_paths:
                focus_paths = list(hoff.get("changed_paths") or [])
            if not instructions and hoff.get("task_prompt"):
                instructions = f"Worker task: {hoff['task_prompt']}"
        if getattr(ctx, "lsp_manager", None) is not None:
            reviewer.lsp_manager = ctx.lsp_manager

        report = await reviewer.review(
            diff_text=diff_text,
            focus_paths=focus_paths,
            instructions=instructions,
            handoff_id=handoff_id,
            session_id=ctx.session_id,
            run_id=ctx.run_id,
            parent_ctx=ctx,
        )
        return ToolExecutionResult(
            output=report.render_markdown(),
            is_error=False,
            metadata=report.to_dict(),
        )

    return Tool(
        name="review_diff",
        description=(
            "Run an independent read-only Code Reviewer subagent against uncommitted git changes or a specific "
            "worker handoff_id. Returns structured verdict (`approve` / `request_changes` / `comment`) and severity findings."
        ),
        parameters={
            "type": "object",
            "properties": {
                "handoff_id": {
                    "type": "string",
                    "description": "Optional worker handoff ID to review instead of the main workspace git diff.",
                },
                "focus_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of files to focus review context on.",
                },
                "instructions": {
                    "type": "string",
                    "description": "Optional requirements or security/invariant criteria to check.",
                },
            },
            "required": [],
        },
        handler=_review_diff,
        read_only=True,
    )
