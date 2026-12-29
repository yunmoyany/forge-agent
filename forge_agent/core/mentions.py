"""Cursor / Claude Code / Cline-inspired `@` context provider resolver.

Supports:
- `@path/to/file.ext` and `@file.py:10-40` (workspace file excerpts, secret-path safe)
- `@git` (current branch, `git status --short`, recent 8 commits)
- `@diff` (current uncommitted working-tree diff)
- `@problems` (instant Python AST static diagnostics across the workspace)
- `@map` (fresh AST Repository Map skeleton)

All resolved excerpts are appended to the prompt tail so the frozen system prefix stays 100% KV-cacheable.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from forge_agent.core.diagnostics import analyze_python_ast
from forge_agent.core.hooks import SecurityPolicyHook, matches_denied_secret_path
from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.redaction import redact_text
from forge_agent.core.repomap import build_repo_map
from forge_agent.sandbox.base import SAFE_GIT_DIFF_FLAGS, SAFE_GIT_GLOBAL_FLAGS, resolve_safe_path

# Matches `@path/to/file.ext` or `@file.py:10-40` preceded by start-of-string or whitespace/punctuation
_MENTION_RE = re.compile(
    r"(?:^|(?<=[\s(\[\"'，。；：]))@([A-Za-z0-9_./\\-]*\.[A-Za-z0-9_+-]+)(?::(\d+)(?:-(\d+))?)?"
)
# Matches special context providers `@git`, `@diff`, `@problems`, `@map`
_SPECIAL_MENTION_RE = re.compile(
    r"(?:^|(?<=[\s(\[\"'，。；：]))@(git|diff|problems|map)(?=$|[\s)\]\"'，。；：,.!?])",
    re.IGNORECASE,
)


_MAX_WHOLE_FILE_BYTES = 256_000
_MAX_RANGED_FILE_BYTES = 20 * 1024 * 1024
_DEFAULT_LINE_WINDOW = 400
_DIFF_PROVIDER_MAX_CHARS = 12_000
_DEFAULT_PROVIDER_MAX_CHARS = 4000
_PROBLEMS_PY_SCAN_LIMIT = 300


def _is_binary_file(path: Path) -> bool:
    with path.open("rb") as fh:
        return b"\x00" in fh.read(8192)


@dataclass(slots=True)
class ResolvedMention:
    raw: str
    rel_path: str
    start_line: int
    end_line: int
    total_lines: int
    content: str
    truncated: bool = False
    total_lines_exact: bool = True


@dataclass(slots=True)
class MentionResolutionResult:
    mentions: list[ResolvedMention] = field(default_factory=list)
    providers: list[tuple[str, str]] = field(default_factory=list)  # (provider_name, rendered_body)
    skipped: list[str] = field(default_factory=list)

    def format_context_block(self) -> str:
        parts: list[str] = []
        if self.mentions:
            file_parts = ["[Referenced Workspace Files via @mention]"]
            for m in self.mentions:
                trunc_note = " [truncated]" if m.truncated else ""
                total_suffix = "" if m.total_lines_exact else "+"
                file_parts.append(
                    f"--- {m.rel_path} (lines {m.start_line}-{m.end_line} of {m.total_lines}{total_suffix}){trunc_note} ---\n"
                    f"{m.content}"
                )
            parts.append("\n\n".join(file_parts))
        for pname, body in self.providers:
            if body.strip():
                parts.append(f"[Attached Context Provider: @{pname}]\n{body.strip()}")
        if self.skipped:
            parts.append("[Skipped @mentions: " + "; ".join(self.skipped) + "]")
        return "\n\n".join(parts)


def _run_git_text(ws: Path, args: list[str], timeout: float = 4.0) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["git", *SAFE_GIT_GLOBAL_FLAGS, *args],
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode == 0, (proc.stdout or "").strip()
    except (OSError, subprocess.TimeoutExpired):
        return False, ""


def _resolve_special_provider(name: str, ws: Path, max_chars: int | None = None) -> str:
    effective_max = (
        max_chars
        if max_chars is not None
        else (_DIFF_PROVIDER_MAX_CHARS if name == "diff" else _DEFAULT_PROVIDER_MAX_CHARS)
    )
    if name == "git":
        ok_b, branch = _run_git_text(ws, ["rev-parse", "--abbrev-ref", "HEAD"])
        if not ok_b:
            return "(Workspace is not a Git repository.)"
        _, status = _run_git_text(ws, ["status", "--short"])
        _, log = _run_git_text(ws, ["log", "-n", "8", "--oneline"])
        text = redact_text(
            f"Branch: {branch}\n"
            f"Status:\n{status or '(clean working tree)'}\n\n"
            f"Recent commits:\n{log or '(no commits)'}"
        )
        return text[:effective_max] + ("\n... [truncated]" if len(text) > effective_max else "")

    if name == "diff":
        ok_b, _ = _run_git_text(ws, ["rev-parse", "--is-inside-work-tree"])
        if not ok_b:
            return "(Workspace is not a Git repository.)"
        _, diff_out = _run_git_text(ws, ["diff", *SAFE_GIT_DIFF_FLAGS, "HEAD"])
        if not diff_out:
            _, diff_out = _run_git_text(ws, ["diff", *SAFE_GIT_DIFF_FLAGS])
        if not diff_out:
            return "(No uncommitted diff.)"
        diff_out = redact_text(diff_out)
        return diff_out[:effective_max] + ("\n... [truncated]" if len(diff_out) > effective_max else "")

    if name == "problems":
        lines: list[str] = []
        py_scanned = 0
        for rel, fp in iter_workspace_files(ws):
            if fp.suffix.lower() != ".py":
                continue
            py_scanned += 1
            if py_scanned > _PROBLEMS_PY_SCAN_LIMIT:
                break
            try:
                src = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for item in analyze_python_ast(rel, src):
                lines.append(f"- {item.format_line()}")
                if len(lines) >= 25:
                    break
            if len(lines) >= 25:
                break
        if not lines:
            return "(No static Python AST problems detected.)"
        return "\n".join(lines)[:effective_max]

    if name == "map":
        rm = build_repo_map(ws, max_files=24, max_chars=effective_max)
        return rm.text or "(No source symbols discovered.)"

    return ""


def resolve_at_mentions(
    user_input: str,
    workspace_root: Path,
    *,
    max_files: int = 8,
    max_chars_per_file: int = 12_000,
    max_total_chars: int = 32_000,
) -> MentionResolutionResult:
    """Safely extract and read `@file`, `@file:start-end`, and `@git/@diff/@problems/@map` references."""
    result = MentionResolutionResult()
    if not user_input or "@" not in user_input or not workspace_root.exists():
        return result

    ws = workspace_root.resolve()
    seen_keys: set[tuple[str, int | None, int | None]] = set()
    used_chars = 0

    for match in _MENTION_RE.finditer(user_input):
        raw_path = match.group(1).replace("\\", "/").strip()
        start_raw = int(match.group(2)) if match.group(2) else None
        end_raw = int(match.group(3)) if match.group(3) else (start_raw if start_raw is not None else None)
        dedup_key = (raw_path, start_raw, end_raw)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        # Security invariant: NEVER expand secret files (.env, .pem, .key, id_rsa) — check raw AND resolved target
        norm_raw = raw_path.rstrip(". ")
        if matches_denied_secret_path(raw_path) or matches_denied_secret_path(norm_raw):
            result.skipped.append(f"{raw_path} (blocked secret path)")
            continue

        try:
            target = resolve_safe_path(ws, raw_path)
        except PermissionError:
            result.skipped.append(f"{raw_path} (outside workspace)")
            continue

        resolved_posix = target.resolve().as_posix()
        rel_resolved = target.resolve().relative_to(ws).as_posix()
        if matches_denied_secret_path(resolved_posix) or matches_denied_secret_path(rel_resolved):
            result.skipped.append(f"{raw_path} (blocked secret symlink target)")
            continue

        if not target.exists() or not target.is_file():
            continue

        if len(result.mentions) >= max_files:
            result.skipped.append(f"{raw_path} (max_files limit {max_files} reached)")
            continue
        if used_chars >= max_total_chars:
            result.skipped.append(f"{raw_path} (context budget {max_total_chars} chars reached)")
            continue

        has_explicit_range = start_raw is not None
        try:
            st = target.stat()
            if _is_binary_file(target):
                result.skipped.append(f"{raw_path} (binary file)")
                continue
            if st.st_size > _MAX_WHOLE_FILE_BYTES:
                if not has_explicit_range:
                    result.skipped.append(f"{raw_path} (file too large; use @{raw_path}:start-end)")
                    continue
                if st.st_size > _MAX_RANGED_FILE_BYTES:
                    result.skipped.append(f"{raw_path} (file too large: >20 MB)")
                    continue
                # Stream only up to requested end_line for large files with explicit line ranges
                s_line = max(1, start_raw)
                req_end = max(s_line, end_raw if end_raw is not None else s_line)
                remaining_budget = max(400, min(max_chars_per_file, max_total_chars - used_chars))
                selected_numbered: list[str] = []
                selected_chars = 0
                line_count = 0
                actual_end = 0
                reached_eof = True
                with target.open("r", encoding="utf-8", errors="replace") as fh:
                    for idx, raw_ln in enumerate(fh, start=1):
                        line_count = idx
                        if idx < s_line:
                            continue
                        if idx > req_end:
                            reached_eof = False
                            break
                        formatted = f"{idx:>4} | {raw_ln.rstrip(chr(13) + chr(10))}"
                        selected_numbered.append(formatted)
                        actual_end = idx
                        selected_chars += len(formatted) + 1
                        if selected_chars > remaining_budget + 1024:
                            if fh.readline():
                                reached_eof = False
                            break
                rel_norm = target.relative_to(ws).as_posix()
                if line_count == 0:
                    result.mentions.append(
                        ResolvedMention(
                            raw=match.group(0),
                            rel_path=rel_norm,
                            start_line=1,
                            end_line=0,
                            total_lines=0,
                            content="(empty file)",
                        )
                    )
                    continue
                if not selected_numbered:
                    numbered = f"(requested start line {s_line} exceeds file length of {line_count} lines)"
                    e_line = line_count
                    truncated = False
                else:
                    numbered = redact_text("\n".join(selected_numbered))
                    e_line = actual_end
                    truncated = len(numbered) > remaining_budget or not reached_eof or e_line < line_count
                    if len(numbered) > remaining_budget:
                        numbered = numbered[:remaining_budget] + "\n... [truncated]"
                result.mentions.append(
                    ResolvedMention(
                        raw=match.group(0),
                        rel_path=rel_norm,
                        start_line=s_line,
                        end_line=e_line,
                        total_lines=line_count,
                        content=numbered,
                        truncated=truncated,
                        total_lines_exact=reached_eof,
                    )
                )
                used_chars += len(numbered)
                continue

            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        total_lines = len(lines)
        if total_lines == 0:
            rel_norm = target.relative_to(ws).as_posix()
            result.mentions.append(
                ResolvedMention(
                    raw=match.group(0),
                    rel_path=rel_norm,
                    start_line=1,
                    end_line=0,
                    total_lines=0,
                    content="(empty file)",
                )
            )
            continue

        s_line = max(1, start_raw if start_raw is not None else 1)
        e_line = min(
            total_lines,
            max(s_line, end_raw if end_raw is not None else min(total_lines, s_line + _DEFAULT_LINE_WINDOW - 1)),
        )
        selected = lines[s_line - 1 : e_line]
        numbered = redact_text("\n".join(f"{idx:>4} | {ln}" for idx, ln in enumerate(selected, start=s_line)))

        remaining_budget = max(400, min(max_chars_per_file, max_total_chars - used_chars))
        truncated = len(numbered) > remaining_budget or e_line < total_lines
        if len(numbered) > remaining_budget:
            numbered = numbered[:remaining_budget] + "\n... [truncated]"

        rel_norm = target.relative_to(ws).as_posix()
        result.mentions.append(
            ResolvedMention(
                raw=match.group(0),
                rel_path=rel_norm,
                start_line=s_line,
                end_line=e_line,
                total_lines=total_lines,
                content=numbered,
                truncated=truncated,
            )
        )
        used_chars += len(numbered)

    # Resolve special dynamic context providers (@git, @diff, @problems, @map)
    seen_providers: set[str] = set()
    for sp_match in _SPECIAL_MENTION_RE.finditer(user_input):
        pname = sp_match.group(1).lower()
        if pname in seen_providers:
            continue
        seen_providers.add(pname)
        if used_chars >= max_total_chars:
            result.skipped.append(f"@{pname} (context budget {max_total_chars} chars reached)")
            continue
        provider_cap = _DIFF_PROVIDER_MAX_CHARS if pname == "diff" else _DEFAULT_PROVIDER_MAX_CHARS
        budget = max(800, min(provider_cap, max_total_chars - used_chars))
        body = _resolve_special_provider(pname, ws, max_chars=budget)
        if body:
            result.providers.append((pname, body))
            used_chars += len(body)

    return result
