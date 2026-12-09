"""PreToolUse / PostToolUse Hook engine and built-in security policy classifier."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.tools.web_fetch import validate_public_url


@dataclass(slots=True)
class ParsedShellCommand:
    clauses: list[str]
    has_redirection: bool
    has_substitution: bool


def parse_shell_command(cmd: str) -> ParsedShellCommand:
    """Quote-aware shell splitter separating unquoted `&&`, `||`, `;`, `|`, newlines,
    while detecting unquoted output redirection (`>`, `>>`) and command substitution (`$(...)`, backticks)."""
    clauses: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escape = False
    has_redir = False
    has_subst = False
    n = len(cmd)
    i = 0

    def _flush() -> None:
        seg = "".join(buf).strip()
        if seg:
            clauses.append(seg)
        buf.clear()

    while i < n:
        ch = cmd[i]
        if escape:
            buf.append(ch)
            escape = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escape = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single:
            if ch == "`" or (ch == "$" and i + 1 < n and cmd[i + 1] == "("):
                has_subst = True
        if not in_single and not in_double:
            if ch in (";", "\n"):
                _flush()
                i += 1
                continue
            if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
                _flush()
                i += 2
                continue
            if ch == "|":
                _flush()
                i += 2 if (i + 1 < n and cmd[i + 1] == "|") else 1
                continue
            if ch == ">":
                has_redir = True
        buf.append(ch)
        i += 1
    _flush()
    return ParsedShellCommand(
        clauses=clauses or ([cmd.strip()] if cmd.strip() else []),
        has_redirection=has_redir,
        has_substitution=has_subst,
    )


class HookAction(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(slots=True)
class HookDecision:
    action: HookAction
    reason: str
    risk_level: str = "low"  # low | medium | high


class PreToolHook(Protocol):
    def evaluate(self, tool_name: str, arguments: dict[str, Any]) -> HookDecision: ...


class SecurityPolicyHook:
    """Classifies tool calls into ALLOW, REQUIRE_APPROVAL (HITL), or DENY."""

    # Catastrophic shell commands that are always rejected outright
    DENY_COMMAND_PATTERNS = [
        re.compile(r"\brm\s+(-[rf]+\s+)?/(?:\s|$)", re.IGNORECASE),
        re.compile(r"\bmkfs\b|\bdd\s+if=|\bshutdown\b|\breboot\b", re.IGNORECASE),
        re.compile(r":\(\)\s*\{\s*:\|:\s*&\s*\};:", re.IGNORECASE),
        re.compile(r"\bRemove-Item\b.*\b-Recurse\b.*\bC:\\", re.IGNORECASE),
        re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE),
    ]

    # Sensitive secret file patterns blocked from reading/writing
    DENY_PATH_PATTERNS = [
        re.compile(r"(^|[\\/])\.env(\.|$)", re.IGNORECASE),
        re.compile(r"(^|[\\/])id_rsa(\.|$)|\.pem$|\.key$", re.IGNORECASE),
    ]

    # Safe read-only / verification commands that do not require human interruption
    SAFE_BASH_PREFIXES = (
        "pytest",
        "python -m pytest",
        "python3 -m pytest",
        "python -m unittest",
        "git status",
        "git diff",
        "git log",
        "ls",
        "dir",
        "pwd",
        "cat ",
        "head ",
        "tail ",
    )

    def __init__(
        self,
        require_approval_for_edits: bool = True,
        read_only_tools: set[str] | None = None,
        plan_only: bool = False,
        permission_store: PermissionRuleStore | None = None,
    ) -> None:
        self.require_approval_for_edits = require_approval_for_edits
        self.read_only_tools: set[str] = set(read_only_tools or set())
        self.plan_only = plan_only
        self.permission_store = permission_store

    def _check_user_permission_rules(self, tool_name: str, arguments: dict[str, Any]) -> HookDecision | None:
        if self.permission_store is None:
            return None
        verdict, matched = self.permission_store.evaluate(tool_name, arguments)
        if verdict == "deny":
            return HookDecision(
                action=HookAction.DENY,
                reason=f"Blocked by user deny rule '{matched}'.",
                risk_level="high",
            )
        if verdict == "allow":
            return HookDecision(
                action=HookAction.ALLOW,
                reason=f"Auto-allowed by saved permission rule '{matched}'.",
                risk_level="low",
            )
        return None

    def evaluate(self, tool_name: str, arguments: dict[str, Any]) -> HookDecision:
        # 1. Check secret file access across file tools
        if tool_name in {"read_file", "write_file", "edit_file", "multi_edit"}:
            path = str(arguments.get("path", ""))
            for pat in self.DENY_PATH_PATTERNS:
                if pat.search(path):
                    return HookDecision(
                        action=HookAction.DENY,
                        reason=f"Blocked access to sensitive secret path '{path}'.",
                        risk_level="high",
                    )

        # 2. Read-only inspection, progressive skill loading, isolated explorer subagent,
        #    and any explicitly registered read-only tools (after passing secret-path checks above).
        if (
            tool_name in {
                "read_file", "grep_search", "glob_files", "repo_map",
                "todo_write", "load_skill", "delegate_explore",
                "process_output", "process_kill",
            }
            or (not tool_name.startswith("mcp__") and tool_name in self.read_only_tools)
        ):
            user_rule = self._check_user_permission_rules(tool_name, arguments)
            if user_rule is not None and user_rule.action == HookAction.DENY:
                return user_rule
            return HookDecision(
                action=HookAction.ALLOW,
                reason="Read-only inspection or context-isolated helper tool.",
                risk_level="low",
            )

        # 2b. External MCP tools: allow if explicitly annotated readOnlyHint=true, else check user rules / require approval
        if tool_name.startswith("mcp__"):
            user_rule = self._check_user_permission_rules(tool_name, arguments)
            if user_rule is not None:
                return user_rule
            if tool_name in self.read_only_tools:
                return HookDecision(
                    action=HookAction.ALLOW,
                    reason=f"Read-only MCP tool '{tool_name}' auto-allowed by readOnlyHint.",
                    risk_level="low",
                )
            return HookDecision(
                action=HookAction.REQUIRE_APPROVAL,
                reason=f"External MCP tool '{tool_name}' may have side effects and requires human approval.",
                risk_level="medium",
            )

        # 3. File mutation tools require HITL approval when enabled (or DENY in Plan-Only Mode)
        if tool_name in {"write_file", "edit_file", "multi_edit"}:
            if self.plan_only:
                return HookDecision(
                    action=HookAction.DENY,
                    reason=f"Plan Mode is active (read-only): mutation tool '{tool_name}' is disabled.",
                    risk_level="medium",
                )
            user_rule = self._check_user_permission_rules(tool_name, arguments)
            if user_rule is not None:
                return user_rule
            if self.require_approval_for_edits:
                return HookDecision(
                    action=HookAction.REQUIRE_APPROVAL,
                    reason=f"File mutation tool '{tool_name}' on '{arguments.get('path', '')}' requires approval.",
                    risk_level="medium",
                )
            return HookDecision(
                action=HookAction.ALLOW,
                reason="File edits auto-approved by runtime configuration.",
                risk_level="medium",
            )

        # 3b. External web_fetch: SSRF-blocked outright on private/metadata IPs, else domain allowlist / approval
        if tool_name == "web_fetch":
            url = str(arguments.get("url", "")).strip()
            ok_url, url_reason = validate_public_url(url, resolve_dns=False)
            if not ok_url:
                return HookDecision(
                    action=HookAction.DENY,
                    reason=url_reason,
                    risk_level="high",
                )
            user_rule = self._check_user_permission_rules(tool_name, arguments)
            if user_rule is not None:
                return user_rule
            return HookDecision(
                action=HookAction.REQUIRE_APPROVAL,
                reason=f"External network fetch to '{url}' requires approval (or save domain allow rule).",
                risk_level="medium",
            )

        # 4. Shell execution classification (quote-aware clause-by-clause security verification)
        if tool_name == "run_bash":
            cmd = str(arguments.get("command", "")).strip()
            for pat in self.DENY_COMMAND_PATTERNS:
                if pat.search(cmd):
                    return HookDecision(
                        action=HookAction.DENY,
                        reason=f"Blocked destructive shell command matching policy: '{cmd}'.",
                        risk_level="high",
                    )

            # Block shell commands that reference sensitive secret files (e.g. `cat .env`, `open('.env')`, `cp id_rsa`)
            cmd_tokens = [tok for tok in re.split(r"[\s;|&<>\"'=(),]+", cmd) if tok]
            for tok in cmd_tokens:
                for pat in self.DENY_PATH_PATTERNS:
                    if pat.search(tok):
                        return HookDecision(
                            action=HookAction.DENY,
                            reason=f"Blocked shell command referencing sensitive secret file: '{cmd}'.",
                            risk_level="high",
                        )

            parsed = parse_shell_command(cmd)
            clauses = parsed.clauses

            def _is_safe_clause(c: str) -> bool:
                return any(
                    c == prefix or c.startswith(prefix + " ") or (prefix.endswith(" ") and c.startswith(prefix))
                    for prefix in self.SAFE_BASH_PREFIXES
                )

            # Evaluate user DENY rules against both full command and every individual clause first
            full_user_rule = self._check_user_permission_rules(tool_name, arguments)
            if full_user_rule is not None and full_user_rule.action == HookAction.DENY:
                return full_user_rule
            for clause in clauses:
                c_rule = self._check_user_permission_rules(tool_name, {"command": clause})
                if c_rule is not None and c_rule.action == HookAction.DENY:
                    return c_rule

            # Command substitution ($(...) / backticks) or output redirection (>) can never take safe auto-allow
            all_clauses_safe = (
                bool(clauses)
                and not parsed.has_redirection
                and not parsed.has_substitution
                and all(_is_safe_clause(c) for c in clauses)
            )
            if all_clauses_safe:
                return HookDecision(
                    action=HookAction.ALLOW,
                    reason="Read-only inspection or test command auto-allowed.",
                    risk_level="low",
                )

            if self.plan_only:
                return HookDecision(
                    action=HookAction.DENY,
                    reason=f"Plan Mode is active (read-only): mutating shell command '{cmd}' is disabled.",
                    risk_level="high",
                )

            # Allow via saved permission rules ONLY if every clause is safe OR explicitly matched by an allow rule
            # (never allow command substitution or unverified chained sub-commands to piggyback on a prefix rule!)
            if not parsed.has_substitution and not parsed.has_redirection and clauses:
                all_clauses_permitted = True
                matched_reason = ""
                for clause in clauses:
                    if _is_safe_clause(clause):
                        continue
                    c_rule = self._check_user_permission_rules(tool_name, {"command": clause})
                    if c_rule is not None and c_rule.action == HookAction.ALLOW:
                        matched_reason = c_rule.reason
                    else:
                        all_clauses_permitted = False
                        break
                if all_clauses_permitted and matched_reason:
                    return HookDecision(
                        action=HookAction.ALLOW,
                        reason=matched_reason,
                        risk_level="low",
                    )

            return HookDecision(
                action=HookAction.REQUIRE_APPROVAL,
                reason=f"Shell command '{cmd}' may have side effects and requires human approval.",
                risk_level="high",
            )

        user_rule = self._check_user_permission_rules(tool_name, arguments)
        if user_rule is not None:
            return user_rule

        return HookDecision(
            action=HookAction.REQUIRE_APPROVAL,
            reason=f"Unclassified tool '{tool_name}' requires human approval.",
            risk_level="medium",
        )


class HookEngine:
    """Runs registered PreToolUse hooks with strictest-wins aggregation (DENY > APPROVAL > ALLOW)."""

    def __init__(self, hooks: list[PreToolHook] | None = None) -> None:
        self._hooks: list[PreToolHook] = hooks if hooks is not None else [SecurityPolicyHook()]

    def evaluate_pre_tool(self, tool_name: str, arguments: dict[str, Any]) -> HookDecision:
        pending_approval: HookDecision | None = None
        last_allow = HookDecision(action=HookAction.ALLOW, reason="Allowed.", risk_level="low")
        for hook in self._hooks:
            decision = hook.evaluate(tool_name, arguments)
            if decision.action == HookAction.DENY:
                return decision
            if decision.action == HookAction.REQUIRE_APPROVAL and pending_approval is None:
                pending_approval = decision
            else:
                last_allow = decision
        return pending_approval or last_allow
