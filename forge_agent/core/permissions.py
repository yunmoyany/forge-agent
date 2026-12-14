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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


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
    if tool_name in {"read_file", "write_file", "edit_file", "multi_edit"}:
        return str(arguments.get("path", "")).replace("\\", "/").strip()
    if tool_name == "web_fetch":
        parsed = urlparse(str(arguments.get("url", "")).strip())
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        return f"{host}{path}" if host else str(arguments.get("url", "")).strip()
    return "*"


def derive_permission_rule(tool_name: str, arguments: dict[str, Any]) -> str:
    """Derive a sensible, safe wildcard rule when the user clicks 'Always Allow' on an approval card."""
    if tool_name == "web_fetch":
        parsed = urlparse(str(arguments.get("url", "")).strip())
        host = (parsed.hostname or "").lower()
        return f"web_fetch:{host}*" if host else "web_fetch:*"
    if tool_name == "run_bash":
        cmd = str(arguments.get("command", "")).strip()
        if not cmd:
            return "run_bash:*"
        tokens = cmd.split()
        # Preserve up to first 2-3 tokens for common multi-word runners (e.g., `python -m pytest`, `npm run test`)
        if len(tokens) >= 3 and tokens[1] in {"-m", "run", "exec"}:
            prefix = " ".join(tokens[:3])
        elif len(tokens) >= 2 and tokens[0] in {"git", "npm", "pnpm", "yarn", "uv", "cargo", "go", "docker", "pip", "pytest"}:
            prefix = " ".join(tokens[:2])
        else:
            prefix = tokens[0]
        return f"run_bash:{prefix}*"

    if tool_name in {"write_file", "edit_file", "multi_edit"}:
        rel = str(arguments.get("path", "")).replace("\\", "/").strip()
        if "/" in rel:
            top_dir = rel.split("/", 1)[0]
            return f"{tool_name}:{top_dir}/*"
        return f"{tool_name}:*"

    return f"{tool_name}:*"


def rule_matches(rule: str, tool_name: str, arguments: dict[str, Any]) -> bool:
    """Return True if a permission rule (`tool:glob` or `tool_glob`) matches the tool invocation."""
    clean = rule.strip()
    if not clean:
        return False
    if ":" in clean:
        rule_tool, rule_pat = clean.split(":", 1)
        if not fnmatch.fnmatchcase(tool_name, rule_tool.strip()):
            return False
        target = canonical_target_for_tool(tool_name, arguments)
        pat = rule_pat.strip()
        # Enforce strict hostname boundary for web_fetch rules so `web_fetch:docs.python.org*`
        # never matches lookalike domains like `docs.python.org.evil.com/pwn`.
        if tool_name == "web_fetch" and pat != "*":
            t_host, _, t_path = target.partition("/")
            if "/" in pat:
                p_host, _, p_path = pat.partition("/")
                return fnmatch.fnmatchcase(t_host, p_host) and fnmatch.fnmatchcase(t_path, p_path)
            if pat.endswith("*") and "*" not in pat[:-1] and "?" not in pat[:-1]:
                return t_host == pat[:-1]
            return fnmatch.fnmatchcase(t_host, pat)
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
            if rule_matches(r, tool_name, arguments):
                return "deny", r
        for r in rules.allow:
            if rule_matches(r, tool_name, arguments):
                return "allow", r
        return None, ""
