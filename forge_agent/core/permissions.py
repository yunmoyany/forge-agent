"""Claude Code / Cline-inspired granular wildcard permission rule persistence.

Stores user-approved ALLOW / DENY patterns in `.forge/permissions.json` so users
can click "始终允许此类" (Always Allow) on HITL approval cards or manage custom
command/tool patterns in Settings without losing catastrophic-command guardrails.

Rule syntax (`fnmatch` glob matching):
- `run_bash:pytest *`      -> matches `run_bash` commands starting with `pytest `
- `run_bash:npm test*`     -> matches `run_bash` commands starting with `npm test`
- `edit_file:src/*`        -> matches `edit_file` targeting paths under `src/`
- `edit_file:*`            -> matches any `edit_file` target path
- `mcp__github__*`         -> matches any MCP tool whose name matches the glob
"""

from __future__ import annotations

import fnmatch
import json
import os
import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_FILE_PATH_TOOLS = {"read_file", "write_file", "edit_file", "multi_edit"}
_INTERPRETER_BINARIES = {
    "python", "python3", "py", "node", "sh", "bash", "zsh", "dash",
    "pwsh", "powershell", "cmd", "cmd.exe", "ruby", "perl", "php",
}
_INLINE_EXEC_FLAGS = frozenset({"-c", "-e", "--eval", "-command", "-encodedcommand", "-enc"})


def _normalize_bash_cmd_for_match(cmd: str) -> str:
    """Normalize leading Windows `.exe/.cmd/.bat` binary extension on the command verb."""
    cleaned = cmd.strip()
    if not cleaned:
        return ""
    parts = cleaned.split(None, 1)
    head = parts[0]
    low_head = head.lower()
    for ext in (".exe", ".cmd", ".bat"):
        if low_head.endswith(ext) and len(head) > len(ext):
            head = head[: -len(ext)]
            break
    return f"{head} {parts[1]}" if len(parts) > 1 else head


def _normalize_rel_path(raw: str) -> str:
    """Normalize a workspace-relative path so `./config/a.yml` and `src/../config/a.yml` cannot bypass rules."""
    cleaned = raw.replace("\\", "/").strip()
    if not cleaned:
        return ""
    norm = posixpath.normpath(cleaned)
    while norm.startswith("./"):
        norm = norm[2:]
    return "" if norm == "." else norm


def _extract_patch_paths(patch_text: str) -> list[str]:
    paths: list[str] = []
    for line in str(patch_text or "").splitlines():
        cand = ""
        if line.startswith(("--- ", "+++ ")):
            cand = line[4:].strip().split("\t", 1)[0].strip()
        elif line.startswith(
            ("*** Update File:", "*** Add File:", "*** Delete File:", "*** Move to:")
        ):
            cand = line.split(":", 1)[1].strip()
        if not cand or cand in {"/dev/null", "dev/null"}:
            continue
        if cand.startswith(("a/", "b/")):
            cand = cand[2:]
        norm = _normalize_rel_path(cand)
        if norm and norm not in paths:
            paths.append(norm)
    return paths


@dataclass(slots=True)
class PermissionRules:
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, list[str]]:
        return {"allow": list(self.allow), "deny": list(self.deny)}


def canonical_target_for_tool(tool_name: str, arguments: dict[str, Any]) -> str:
    """Return the normalized target string matched against the `<pattern>` side of `tool:pattern`."""
    if tool_name == "run_bash":
        return str(arguments.get("command", "")).strip()
    if tool_name in _FILE_PATH_TOOLS:
        return _normalize_rel_path(str(arguments.get("path", "")))
    if tool_name == "web_fetch":
        raw_url = str(arguments.get("url", "")).strip()
        try:
            import httpx

            parsed = httpx.URL(raw_url)
            host = (parsed.host or "").lower().rstrip(".")
            path = parsed.path or "/"
            return f"{host}{path}" if host else raw_url
        except Exception:
            try:
                parsed_u = urlparse(raw_url)
                host = (parsed_u.hostname or "").lower().rstrip(".")
                path = parsed_u.path or "/"
                return f"{host}{path}" if host else raw_url
            except ValueError:
                return raw_url
    return "*"


def derive_permission_rule(tool_name: str, arguments: dict[str, Any]) -> str:
    """Derive a sensible, safe wildcard rule when the user clicks 'Always Allow' on an approval card."""
    if tool_name == "web_fetch":
        raw_url = str(arguments.get("url", "")).strip()
        host = ""
        try:
            import httpx

            host = (httpx.URL(raw_url).host or "").lower().rstrip(".")
        except Exception:
            try:
                host = (urlparse(raw_url).hostname or "").lower().rstrip(".")
            except ValueError:
                host = ""
        return f"web_fetch:{host}*" if host else "web_fetch:*"
    if tool_name == "run_bash":
        cmd = str(arguments.get("command", "")).strip()
        if not cmd:
            return "run_bash:*"
        tokens = cmd.split()
        first_name = Path(tokens[0]).name.lower()
        first_stem = Path(tokens[0]).stem.lower()
        is_interp = first_name in _INTERPRETER_BINARIES or first_stem in _INTERPRETER_BINARIES
        # Never generalize inline code execution (`python.exe -c ...`, `node -e ...`, `pwsh -Command ...`)
        # into an over-broad wildcard rule that would silently allow arbitrary future inline scripts.
        if is_interp and len(tokens) >= 2 and tokens[1].lower() in _INLINE_EXEC_FLAGS:
            return f"run_bash:{cmd}"
        # Preserve up to first 2-3 tokens for common multi-word runners (e.g., `python -m pytest`, `npm run test`)
        if len(tokens) >= 3 and tokens[1] in {"-m", "run", "exec"}:
            prefix = " ".join(tokens[:3])
        elif len(tokens) >= 2 and (
            first_stem in {"git", "npm", "pnpm", "yarn", "uv", "cargo", "go", "docker", "pip", "pytest"}
            or is_interp
        ):
            # Never collapse interpreters (`python scripts/check.py`) to `python*`, which would allow `python -c ...`
            prefix = " ".join(tokens[:2])
        else:
            prefix = tokens[0]
        return f"run_bash:{prefix}*"

    if tool_name in {"write_file", "edit_file", "multi_edit"}:
        rel = _normalize_rel_path(str(arguments.get("path", "")))
        if "/" in rel:
            top_dir = rel.split("/", 1)[0]
            return f"{tool_name}:{top_dir}/*"
        if rel:
            return f"{tool_name}:{rel}"
        return f"{tool_name}:*"

    return f"{tool_name}:*"


def _match_path_pattern(target: str, pat: str) -> bool:
    norm_pat = _normalize_rel_path(pat) if pat != "*" else "*"
    if os.name == "nt":
        return fnmatch.fnmatchcase(target.lower(), norm_pat.lower())
    return fnmatch.fnmatchcase(target, norm_pat)


def rule_matches(
    rule: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    mode: str = "allow",
) -> bool:
    """Return True if a permission rule (`tool:glob` or `tool_glob`) matches the tool invocation."""
    clean = rule.strip()
    if not clean:
        return False
    if ":" in clean:
        rule_tool, rule_pat = clean.split(":", 1)
        if not fnmatch.fnmatchcase(tool_name, rule_tool.strip()):
            return False
        pat = rule_pat.strip()
        # Support multi-file `apply_patch`: DENY matches if ANY target matches; ALLOW requires ALL targets to match.
        if tool_name == "apply_patch":
            if pat == "*":
                return True
            patch_paths = _extract_patch_paths(str(arguments.get("patch", "")))
            if not patch_paths:
                return False
            if mode == "deny":
                return any(_match_path_pattern(p, pat) for p in patch_paths)
            return all(_match_path_pattern(p, pat) for p in patch_paths)
        target = canonical_target_for_tool(tool_name, arguments)
        if tool_name in _FILE_PATH_TOOLS:
            return _match_path_pattern(target, pat)
        # Enforce strict hostname boundary for web_fetch rules so `web_fetch:docs.python.org*`
        # never matches lookalike domains like `docs.python.org.evil.com/pwn` or trailing-dot FQDNs.
        if tool_name == "web_fetch" and pat != "*":
            t_host, _, t_path = target.partition("/")
            t_host = t_host.rstrip(".")
            if "/" in pat:
                p_host, _, p_path = pat.partition("/")
                p_host = p_host.lower().rstrip(".")
                return fnmatch.fnmatchcase(t_host, p_host) and fnmatch.fnmatchcase(t_path, p_path)
            if pat.endswith("*") and "*" not in pat[:-1] and "?" not in pat[:-1]:
                return t_host == pat[:-1].lower().rstrip(".")
            return fnmatch.fnmatchcase(t_host, pat.lower().rstrip("."))
        # Match shell commands with word-boundary enforcement for trailing `*`, `.exe` normalization,
        # and case-insensitive matching on Windows so `DEL foo` never bypasses `run_bash:del *`.
        if tool_name == "run_bash":
            norm_target = _normalize_bash_cmd_for_match(target)
            norm_pat = _normalize_bash_cmd_for_match(pat)
            cmp_target = norm_target.lower() if os.name == "nt" else norm_target
            cmp_pat = norm_pat.lower() if os.name == "nt" else norm_pat
            if (
                cmp_pat.endswith("*")
                and len(cmp_pat) > 1
                and "*" not in cmp_pat[:-1]
                and "?" not in cmp_pat[:-1]
                and "[" not in cmp_pat[:-1]
            ):
                base = cmp_pat[:-1]
                if base.endswith((" ", "\t", "/", "\\", ".", "=", ":")):
                    return cmp_target.startswith(base)
                return cmp_target == base or cmp_target.startswith(base + " ")
            return fnmatch.fnmatchcase(cmp_target, cmp_pat)
        # Match both exact prefix without trailing args (e.g. `pytest*` matches `pytest` and `pytest -q`)
        return fnmatch.fnmatchcase(target, pat)
    return fnmatch.fnmatchcase(tool_name, clean)


class PermissionRuleStore:
    """Persistent JSON store for user-defined tool/command ALLOW and DENY rules."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def load(self) -> PermissionRules:
        if not self.path.exists():
            return PermissionRules()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return PermissionRules()
        allow = [str(x).strip() for x in (raw.get("allow") or []) if str(x).strip()]
        deny = [str(x).strip() for x in (raw.get("deny") or []) if str(x).strip()]
        return PermissionRules(allow=allow, deny=deny)

    def save(self, rules: PermissionRules) -> PermissionRules:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Deduplicate preserving order
        clean = PermissionRules(
            allow=list(dict.fromkeys(r.strip() for r in rules.allow if r.strip())),
            deny=list(dict.fromkeys(r.strip() for r in rules.deny if r.strip())),
        )
        self.path.write_text(json.dumps(clean.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        return clean

    def add_rule(self, kind: str, rule: str) -> PermissionRules:
        clean_rule = rule.strip()
        if not clean_rule:
            raise ValueError("Permission rule cannot be empty.")
        if kind not in {"allow", "deny"}:
            raise ValueError("kind must be 'allow' or 'deny'.")
        rules = self.load()
        target_list = rules.allow if kind == "allow" else rules.deny
        opposite_list = rules.deny if kind == "allow" else rules.allow
        if clean_rule in opposite_list:
            opposite_list.remove(clean_rule)
        if clean_rule not in target_list:
            target_list.append(clean_rule)
        return self.save(rules)

    def remove_rule(self, kind: str, rule: str) -> PermissionRules:
        clean_rule = rule.strip()
        rules = self.load()
        if kind == "allow":
            rules.allow = [r for r in rules.allow if r != clean_rule]
        elif kind == "deny":
            rules.deny = [r for r in rules.deny if r != clean_rule]
        else:
            rules.allow = [r for r in rules.allow if r != clean_rule]
            rules.deny = [r for r in rules.deny if r != clean_rule]
        return self.save(rules)

    def evaluate(self, tool_name: str, arguments: dict[str, Any]) -> tuple[str | None, str]:
        """Return ('deny'|'allow'|None, matched_rule). DENY always overrides ALLOW."""
        rules = self.load()
        for r in rules.deny:
            if rule_matches(r, tool_name, arguments, mode="deny"):
                return "deny", r
        for r in rules.allow:
            if rule_matches(r, tool_name, arguments, mode="allow"):
                return "allow", r
        return None, ""
