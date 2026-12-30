"""PreToolUse / PostToolUse Hook engine and built-in security policy classifier."""

from __future__ import annotations

import re
import shlex
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Protocol
from urllib.parse import urlsplit

from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.tools.web_fetch import validate_public_url

_WIN_ENV_VAR_RE = re.compile(r"%[^%\r\n]+%|![^!\r\n]+!")
_SHELL_GLOB_RE = re.compile(r"[*?\[\]{}]")

_MCP_POLICY_RANK: dict[str, int] = {
    "default": 1,
    "read_only": 2,
    "require_approval": 3,
    "deny": 4,
}

_BROWSER_INSPECT_ACTIONS = frozenset(
    {"open", "click", "fill", "snapshot", "console", "network", "screenshot", "close"}
)

_GIT_SHORT_VALUE_FLAGS = frozenset({"-G", "-S", "-L", "-n", "-C", "-O", "-X"})
_GIT_LONG_VALUE_FLAGS = frozenset(
    {
        "--max-count",
        "--skip",
        "--grep",
        "--author",
        "--committer",
        "--since",
        "--until",
        "--after",
        "--before",
        "--format",
        "--pretty",
        "--word-diff-regex",
        "--output",
        "--exec",
        "--diff-filter",
        "--color",
        "--abbrev",
        "--unified",
        "--inter-hunk-context",
        "--find-renames",
        "--find-copies",
    }
)


def _strictest_mcp_policy(a: str, b: str) -> str:
    return a if _MCP_POLICY_RANK.get(a, 1) >= _MCP_POLICY_RANK.get(b, 1) else b


def _resolve_candidate_path(cand: str, workspace_root: Path | None = None) -> Path:
    p = Path(cand).expanduser()
    if not p.is_absolute() and workspace_root is not None:
        p = workspace_root / p
    return p.resolve()


def normalize_secret_check_path(raw: str) -> str:
    """Normalize path segments to defeat Windows NTFS ADS (`::$DATA`), trailing-dot dirs (`.forge./`),
    and trailing spaces before screening against `DENY_PATH_PATTERNS`.
    """
    s = (raw or "").strip().replace("\\", "/")
    if not s:
        return ""
    parts = s.split("/")
    cleaned: list[str] = []
    for idx, seg in enumerate(parts):
        if idx == 0 and len(seg) == 2 and seg[0].isalpha() and seg[1] == ":":
            cleaned.append(seg)
            continue
        # Strip Windows NTFS Alternate Data Streams (e.g. `.env::$DATA` -> `.env`, `key.pem:stream` -> `key.pem`)
        if ":" in seg:
            seg = seg.split(":", 1)[0]
        # Preserve `.` and `..` traversal markers, strip Windows trailing dots/spaces on normal names
        if seg not in {".", ".."}:
            seg = seg.rstrip(". ")
        cleaned.append(seg)
    return "/".join(cleaned)


_DATA_DIR_SENSITIVE_FILENAMES = frozenset(
    {
        ".secret.key",
        "llm_config.json",
        "mcp_servers.json",
        "forge.db",
        "forge.db-wal",
        "forge.db-shm",
        "hooks.json",
        "permissions.json",
        "modes.json",
        "plugins.json",
    }
)


def _is_protected_data_path(r_obj: Path, deny_dirs: tuple[Path, ...]) -> bool:
    """Return True for sensitive control files or anything under ``<data_dir>/plugins/``."""
    try:
        fname = normalize_secret_check_path(r_obj.name).lower()
    except Exception:
        fname = ""
    sensitive_name = fname in _DATA_DIR_SENSITIVE_FILENAMES or fname.startswith(".env")
    for ddir in deny_dirs or ():
        try:
            d_res = ddir.resolve()
            rel = r_obj.resolve().relative_to(d_res)
        except (OSError, ValueError, RuntimeError):
            continue
        if sensitive_name:
            return True
        rel_parts = [normalize_secret_check_path(part).lower() for part in rel.parts]
        if rel_parts and rel_parts[0] == "plugins":
            return True
    return False


def _path_resolves_in_dirs(
    raw_path: str,
    deny_dirs: tuple[Path, ...],
    *,
    workspace_root: Path | None = None,
) -> bool:
    """Return True if `raw_path` (raw or normalized) resolves inside any directory in `deny_dirs`."""
    if not raw_path or not deny_dirs:
        return False
    stripped = raw_path.strip()
    if not stripped:
        return False
    cands = [stripped]
    norm = normalize_secret_check_path(stripped)
    if norm and norm != stripped:
        cands.append(norm)
    resolved_dirs: list[Path] = []
    for ddir in deny_dirs:
        try:
            resolved_dirs.append(ddir.resolve())
        except (OSError, ValueError, RuntimeError):
            continue
    if not resolved_dirs:
        return False
    for cand in cands:
        try:
            r_obj = _resolve_candidate_path(cand, workspace_root)
        except (OSError, ValueError, RuntimeError):
            continue
        for d_res in resolved_dirs:
            try:
                r_obj.relative_to(d_res)
                return True
            except (OSError, ValueError):
                continue
    return False


def matches_denied_secret_path(
    raw_path: str,
    *,
    resolved_path: Path | None = None,
    extra_deny_dirs: tuple[Path, ...] = (),
    workspace_root: Path | None = None,
) -> bool:
    """Canonical defense-in-depth check against `DENY_PATH_PATTERNS` and Desktop `data_dir` control files."""
    cands: list[str] = []
    if raw_path:
        stripped = raw_path.strip()
        if stripped:
            cands.append(stripped)
            norm = normalize_secret_check_path(stripped)
            if norm and norm != stripped:
                cands.append(norm)
    if resolved_path is not None:
        try:
            r_posix = resolved_path.resolve().as_posix()
        except OSError:
            r_posix = str(resolved_path).replace("\\", "/")
        cands.append(r_posix)
        r_norm = normalize_secret_check_path(r_posix)
        if r_norm and r_norm != r_posix:
            cands.append(r_norm)
        if extra_deny_dirs:
            try:
                r_obj = resolved_path.resolve()
                if _is_protected_data_path(r_obj, extra_deny_dirs):
                    return True
            except OSError:
                pass
    elif extra_deny_dirs and cands:
        resolved_dirs: list[Path] = []
        for ddir in extra_deny_dirs:
            try:
                resolved_dirs.append(ddir.resolve())
            except (OSError, ValueError, RuntimeError):
                continue
        if resolved_dirs:
            for cand in cands:
                try:
                    r_obj = _resolve_candidate_path(cand, workspace_root)
                except (OSError, ValueError, RuntimeError):
                    continue
                if _is_protected_data_path(r_obj, tuple(resolved_dirs)):
                    return True
    for cand in cands:
        for pat in SecurityPolicyHook.DENY_PATH_PATTERNS:
            if pat.search(cand):
                return True
    return False


@dataclass(slots=True)
class ParsedShellCommand:
    clauses: list[str]
    has_redirection: bool
    has_substitution: bool


def parse_shell_command(cmd: str, *, is_windows: bool | None = None) -> ParsedShellCommand:
    """Quote-aware shell splitter separating unquoted `&&`, `||`, `;`, `|`, newlines,
    while detecting unquoted output redirection (`>`, `>>`) and command substitution (`$(...)`, backticks).

    On Windows (`cmd.exe`), single quotes `'` and backslashes `\\` do NOT quote or escape shell
    metacharacters (`&`, `|`, `>`, `<`), while `^` and `%VAR%` can obfuscate or expand commands.
    """
    win = (sys.platform == "win32") if is_windows is None else bool(is_windows)
    clauses: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escape = False
    has_redir = False
    has_subst = bool(win and _WIN_ENV_VAR_RE.search(cmd))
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
        if not win and ch == "\\" and not in_single:
            buf.append(ch)
            escape = True
            i += 1
            continue
        if not win and ch == "'" and not in_double:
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
            if ch == "`" or (not win and ch == "$"):
                # Catch $(...), $'...' ANSI-C quoting, ${var} expansion, and $var on POSIX
                has_subst = True
            elif win and ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                has_subst = True
            if win and not in_double and ch == "^":
                # cmd.exe caret escape can smuggle `&`, `|`, `>`, or split secret filenames
                has_subst = True
        if not in_single and not in_double:
            if ch in (";", "\n", "\r"):
                _flush()
                i += 1
                continue
            if ch == "&":
                if i + 1 < n and cmd[i + 1] == "&":
                    _flush()
                    i += 2
                    continue
                # Split unquoted single `&` (Windows cmd.exe command separator / POSIX backgrounding)
                # unless it is part of fd redirection like `2>&1` or `<&0`.
                prev_ch = cmd[i - 1] if i > 0 else ""
                if prev_ch not in (">", "<"):
                    _flush()
                    i += 1
                    continue
            if ch == "|":
                _flush()
                i += 2 if (i + 1 < n and cmd[i + 1] == "|") else 1
                continue
            if ch in (">", "<"):
                has_redir = True
        buf.append(ch)
        i += 1
    _flush()
    if in_single or in_double or escape:
        # Unbalanced quotes / trailing escape fail closed (prevents cross-dialect quote smuggling)
        has_subst = True
    return ParsedShellCommand(
        clauses=clauses or ([cmd.strip()] if cmd.strip() else []),
        has_redirection=has_redir,
        has_substitution=has_subst,
    )


def _extract_shell_secret_candidates(cmd: str) -> list[str]:
    """Extract raw, de-quoted/de-escaped, ADS-stripped, and trailing-dot-stripped tokens for secret-file screening.

    Catches obfuscations like `cat .e''nv`, `cat .e""nv`, `cat .e\\nv`, `cat .e^nv`,
    Windows NTFS ADS `cat .env::$DATA`, and trailing-dot dirs like `cat .forge./.secret.key.`.
    """
    candidates: list[str] = []

    def _add(tok: str) -> None:
        if not tok:
            return
        candidates.append(tok)
        norm = normalize_secret_check_path(tok)
        if norm and norm != tok:
            candidates.append(norm)

    # 1. Word-level split preserving intra-word quotes so `.e''nv` collapses to `.env`
    for word in re.split(r"[\s;|&<>(),=]+", cmd):
        if not word:
            continue
        _add(word)
        unquoted = re.sub(r"[\"'^]", "", word)
        if unquoted:
            _add(unquoted)
        # Also collapse POSIX backslash escapes inside a word (e.g. `.e\nv` -> `.env`)
        # without mangling Windows directory separators like `.forge\.secret.key`
        if "\\" in unquoted:
            bs_collapsed = re.sub(r"\\([A-Za-z0-9._-])", r"\1", unquoted)
            _add(bs_collapsed)
    # 2. Classic separator split (for quoted arguments like open('.env'))
    for tok in re.split(r"[\s;|&<>\"'=(),]+", cmd):
        _add(tok)
    return candidates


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
        # Destructive rm against root / root-glob / home: `rm -rf /; ...`, `rm -rf /*`,
        # `rm -rf ~`, `rm -rf ~/`, `rm -rf $HOME`, `rm -r -f /`, quoted targets, etc.
        # Safe targets such as `rm -rf /tmp/foo` or `rm -rf ~/project` are NOT matched.
        re.compile(
            r"\brm\b"
            r"(?:\s+(?:-[A-Za-z-]+|--))*"
            r"\s+(?:[^\s;|&()]+\s+)*"
            r"[\"']?"
            r"(?:/\*|/|~/?|\$(?:HOME|\{HOME\}))"
            r"(?=[\s;&|)'\"`<>]|$)",
            re.IGNORECASE,
        ),
        re.compile(r"\bmkfs\b|\bdd\s+if=|\bshutdown\b|\breboot\b", re.IGNORECASE),
        re.compile(r":\(\)\s*\{\s*:\|:\s*&\s*\};:", re.IGNORECASE),
        re.compile(r"\bRemove-Item\b.*\b-Recurse\b.*\bC:\\", re.IGNORECASE),
        re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE),
        # Downloader/network binary wrapped in `command` / `env` (incl. env flags and VAR=val).
        re.compile(
            r"\b(?:command(?:\s+(?:-p|--))*|env(?:\s+(?:-[A-Za-z-]+|[A-Za-z_][A-Za-z0-9_]*=\S*))*)\s+"
            r"(?:curl|wget|nc|ncat|netcat)\b",
            re.IGNORECASE,
        ),
        # Shell interpreter invoked with `-c`-style flag whose command string contains a downloader.
        re.compile(
            r"\b(?:bash|sh|zsh|dash|ksh)\b\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*c[A-Za-z]*\b"
            r"(?=[\s\S]*\b(?:curl|wget|nc|ncat|netcat)\b)",
            re.IGNORECASE,
        ),
        # Downloader chained via `;`, `&&`, `||` or newline into a shell interpreter (incl. `/bin/sh`).
        re.compile(
            r"\b(?:curl|wget)\b[\s\S]*?(?:;|&&|\|\||\r?\n)\s*"
            r"(?:(?:sudo|env)\s+)?(?:[^\s;|&]*[\\/])?"
            r"(?:sh|bash|zsh|dash|ksh|pwsh|powershell)\b",
            re.IGNORECASE,
        ),
    ]

    # Sensitive secret & control file patterns blocked from reading/writing
    DENY_PATH_PATTERNS = [
        re.compile(r"(^|[\\/])\.env(\.|$)", re.IGNORECASE),
        re.compile(r"(^|[\\/])id_(?:rsa|ed25519|ecdsa|dsa)(\.|$)|\.pem$|\.key$", re.IGNORECASE),
        re.compile(
            r"(^|[\\/])\.forge[\\/](?:\.secret\.key|llm_config\.json|mcp_servers\.json|"
            r"hooks\.json|permissions\.json|modes\.json|forge\.db(?:-(?:wal|shm))?|"
            r"plugins\.json|plugins(?:[\\/].*)?)$",
            re.IGNORECASE,
        ),
        re.compile(r"(^|[\\/])\.(?:npmrc|netrc|pypirc)$", re.IGNORECASE),
        re.compile(r"(^|[\\/])\.aws[\\/]credentials(?:\.|$)", re.IGNORECASE),
        re.compile(r"(^|[\\/])\.docker[\\/]config\.json(?:\.|$)", re.IGNORECASE),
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

    # Routine local dev/build commands auto-allowed in `auto` permission mode
    AUTO_DEV_BASH_PREFIXES = SAFE_BASH_PREFIXES + (
        "python",
        "python3",
        "uv ",
        "pip ",
        "npm ",
        "npx ",
        "pnpm ",
        "yarn ",
        "node ",
        "cargo ",
        "go ",
        "ruff",
        "black ",
        "mypy",
        "flake8",
        "eslint",
        "tsc",
        "git add",
        "git commit",
        "git branch",
        "git checkout",
        "mkdir ",
        "echo ",
    )

    # High-risk shell patterns that still prompt for approval in `auto` mode
    AUTO_HIGH_RISK_PATTERNS = (
        re.compile(r"\bgit\s+push\b", re.IGNORECASE),
        re.compile(r"\bgit\s+reset\s+--hard\b", re.IGNORECASE),
        re.compile(r"\b(?:rm|rmdir|del|erase|Remove-Item)\b", re.IGNORECASE),
        re.compile(r"\b(?:sudo|chmod|chown|docker|kubectl|terraform)\b", re.IGNORECASE),
        re.compile(r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b", re.IGNORECASE),
        re.compile(
            r"^\s*(?:python(?:3(?:\.\d+)?)?|py|node|ruby|perl|php|bash|sh|zsh|pwsh|powershell)(?:\.exe)?"
            r"\s+(?:.*\s)?(?:-c|-e|--eval|-Command|-EncodedCommand|-enc)\b",
            re.IGNORECASE,
        ),
    )

    # Git flags that turn read-only git inspection into arbitrary file writes or external program execution
    _UNSAFE_GIT_READONLY_RE = re.compile(
        r"(?:^|\s)(?:--output(?:=|\s|$)|--ext-diff\b|--textconv\b|--exec(?:=|\s|$))",
        re.IGNORECASE,
    )

    def __init__(
        self,
        require_approval_for_edits: bool = True,
        read_only_tools: set[str] | None = None,
        plan_only: bool = False,
        permission_store: PermissionRuleStore | None = None,
        permission_mode: str | None = None,
        denied_tools: set[str] | tuple[str, ...] | None = None,
        allowed_tools: set[str] | tuple[str, ...] | None = None,
        is_windows: bool | None = None,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
        allow_container_secrets: bool = False,
        mcp_server_policies: dict[str, str] | None = None,
        mcp_tool_policies: dict[str, str] | None = None,
        mcp_policy_resolver: Callable[[str, dict[str, Any]], str] | None = None,
        workspace_root: Path | None = None,
    ) -> None:
        self.require_approval_for_edits = require_approval_for_edits
        self.read_only_tools: set[str] = set(read_only_tools or set())
        self.plan_only = plan_only
        self.permission_store = permission_store
        self.denied_tools: set[str] = set(denied_tools or ())
        self.allowed_tools: set[str] = set(allowed_tools or ())
        self.is_windows: bool | None = is_windows
        self.deny_data_dirs: tuple[Path, ...] = tuple(Path(p) for p in (deny_data_dirs or ()))
        self.allow_container_secrets: bool = bool(allow_container_secrets)
        self.workspace_root: Path | None = Path(workspace_root) if workspace_root is not None else None
        self.mcp_policy_resolver = mcp_policy_resolver
        self.mcp_server_policies: dict[str, str] = {}
        self._mcp_norm_server_policies: dict[str, str] = {}
        self.mcp_tool_policies: dict[str, str] = {}

        def _clean_pol(val: Any) -> str:
            clean_v = str(val or "default").strip().lower()
            return clean_v if clean_v in _MCP_POLICY_RANK else "default"

        for k, v in (mcp_server_policies or {}).items():
            raw_k = str(k or "").strip()
            if not raw_k:
                continue
            clean_v = _clean_pol(v)
            # Keep `mcp_server_policies` strictly for server names; isolate any qualified
            # `mcp__<srv>__<tool>` keys (e.g. from `MCPManager.server_policies()`) into `mcp_tool_policies`.
            if raw_k.startswith("mcp__") and "__" in raw_k[5:]:
                prev_t = self.mcp_tool_policies.get(raw_k)
                self.mcp_tool_policies[raw_k] = (
                    _strictest_mcp_policy(prev_t, clean_v) if prev_t is not None else clean_v
                )
                continue
            prev_raw = self.mcp_server_policies.get(raw_k)
            self.mcp_server_policies[raw_k] = (
                _strictest_mcp_policy(prev_raw, clean_v) if prev_raw is not None else clean_v
            )
            safe_k = "".join(c if c.isalnum() or c == "_" else "_" for c in raw_k).lower()
            if safe_k:
                prev_norm = self._mcp_norm_server_policies.get(safe_k)
                self._mcp_norm_server_policies[safe_k] = (
                    _strictest_mcp_policy(prev_norm, clean_v) if prev_norm is not None else clean_v
                )

        for k, v in (mcp_tool_policies or {}).items():
            raw_k = str(k or "").strip()
            if not raw_k:
                continue
            clean_v = _clean_pol(v)
            prev_t = self.mcp_tool_policies.get(raw_k)
            self.mcp_tool_policies[raw_k] = (
                _strictest_mcp_policy(prev_t, clean_v) if prev_t is not None else clean_v
            )

        if permission_mode in {"strict", "default", "auto", "turbo"}:
            self.permission_mode = permission_mode
        else:
            self.permission_mode = "default" if require_approval_for_edits else "turbo"

    def _resolve_mcp_policy(self, tool_name: str, arguments: dict[str, Any] | None = None) -> str:
        """Resolve per-server MCP policy (`default | read_only | require_approval | deny`)."""
        args = arguments if isinstance(arguments, dict) else {}
        # 1. Live resolver (e.g. MCPManager.resolve_policy_for_tool) handles mid-run PATCH /policy
        #    updates and omitted-server URI resolution for `mcp_read_resource`.
        if self.mcp_policy_resolver is not None:
            resolved = str(self.mcp_policy_resolver(tool_name, args) or "default").strip().lower()
            return resolved if resolved in _MCP_POLICY_RANK else "require_approval"

        # 2. Qualified `mcp__*` tool: check exact `mcp_tool_policies`, then longest prefix
        #    `mcp__{safe_srv}__` against normalized server policies (handles `__` in server names).
        if tool_name.startswith("mcp__"):
            if tool_name in self.mcp_tool_policies:
                return self.mcp_tool_policies[tool_name]
            low_tool = tool_name.lower()
            best_len = -1
            best_pol: str | None = None
            for safe_srv, pol in self._mcp_norm_server_policies.items():
                prefix = f"mcp__{safe_srv}__"
                if low_tool.startswith(prefix):
                    if len(prefix) > best_len:
                        best_len = len(prefix)
                        best_pol = pol
                    elif len(prefix) == best_len and best_pol is not None:
                        best_pol = _strictest_mcp_policy(best_pol, pol)
            return best_pol if best_pol is not None else "default"

        # 3. `mcp_read_resource`: check `arguments["server"]` strictly against server policies;
        #    if omitted while any server has `deny` or `require_approval`, fail closed.
        if tool_name == "mcp_read_resource":
            srv = str(args.get("server") or "").strip()
            if srv:
                if srv in self.mcp_server_policies:
                    return self.mcp_server_policies[srv]
                safe_srv = "".join(c if c.isalnum() or c == "_" else "_" for c in srv).lower()
                if safe_srv in self._mcp_norm_server_policies:
                    return self._mcp_norm_server_policies[safe_srv]
                return "default"
            if any(p in {"deny", "require_approval"} for p in self.mcp_server_policies.values()):
                return "require_approval"
            return "default"

        return "default"

    def _is_denied_secret_path(self, raw_path: str) -> bool:
        if not raw_path:
            return False
        if self.allow_container_secrets:
            return _path_resolves_in_dirs(
                raw_path, self.deny_data_dirs, workspace_root=self.workspace_root
            )
        return matches_denied_secret_path(
            raw_path,
            extra_deny_dirs=self.deny_data_dirs,
            workspace_root=self.workspace_root,
        )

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

    def _evaluate_browser_inspect(self, arguments: dict[str, Any] | None) -> HookDecision:
        """Dedicated policy classifier for `browser_inspect` (local-only SSRF-hardened browser)."""
        args: dict[str, Any] = arguments if isinstance(arguments, dict) else {}
        raw_action = str(args.get("action") or "").strip()
        action = raw_action.lower()
        if action not in _BROWSER_INSPECT_ACTIONS:
            return HookDecision(
                action=HookAction.DENY,
                reason=(
                    f"browser_inspect requires a valid action in "
                    f"{sorted(_BROWSER_INSPECT_ACTIONS)}; got '{raw_action}'."
                ),
                risk_level="high",
            )

        # SSRF hard gate: validate any provided URL BEFORE user rules so a saved allow rule
        # can never whitelist a non-local / credentialed / non-HTTP target.
        url = str(args.get("url") or "").strip()
        if url:
            try:
                # Reject raw C0 control chars / DEL (including tab/newline smuggling) and
                # explicit port 0 before origin parsing.
                raw_url = str(args.get("url") or "")
                if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_url):
                    raise ValueError("control characters are not allowed in URL")
                if urlsplit(url).port == 0:
                    raise ValueError("explicit port 0 is not allowed")
                # Lazy import: web_check imports SecurityPolicyHook at module import time.
                from forge_agent.core.web_check import _origin

                _origin(url)
            except (ValueError, TypeError):
                return HookDecision(
                    action=HookAction.DENY,
                    reason=(
                        "SSRF blocked: browser_inspect only allows http(s)://localhost / "
                        "127.0.0.1 / [::1] without credentials."
                    ),
                    risk_level="high",
                )
        elif action == "open":
            return HookDecision(
                action=HookAction.DENY,
                reason=(
                    "browser_inspect 'open' requires a local http(s)://localhost / 127.0.0.1 / "
                    "[::1] URL (fail closed)."
                ),
                risk_level="high",
            )

        user_rule = self._check_user_permission_rules("browser_inspect", args)
        if user_rule is not None and user_rule.action == HookAction.DENY:
            return user_rule

        if action in {"click", "fill"}:
            if self.plan_only:
                return HookDecision(
                    action=HookAction.DENY,
                    reason=(
                        f"Plan Mode is active (read-only): browser_inspect '{action}' "
                        "browser interaction disabled."
                    ),
                    risk_level="medium",
                )
            if user_rule is not None:
                return user_rule
            if self.permission_mode in {"auto", "turbo"}:
                return HookDecision(
                    action=HookAction.ALLOW,
                    reason=(
                        f"browser_inspect '{action}' auto-approved in "
                        f"'{self.permission_mode}' permission mode."
                    ),
                    risk_level="medium",
                )
            return HookDecision(
                action=HookAction.REQUIRE_APPROVAL,
                reason=(
                    f"browser_inspect '{action}' interacts with a local page and requires approval."
                ),
                risk_level="medium",
            )

        # open / snapshot / console / network / screenshot / close: local-only read-only inspection
        # or lifecycle cleanup. Allowed in Plan Mode as well (unless a user deny rule applies).
        if user_rule is not None:
            return user_rule
        return HookDecision(
            action=HookAction.ALLOW,
            reason="Local-only read-only browser inspection (SSRF-hardened).",
            risk_level="low",
        )

    def evaluate(self, tool_name: str, arguments: dict[str, Any]) -> HookDecision:
        # 0. Mode-level explicit tool allow/deny restrictions
        if tool_name in self.denied_tools:
            return HookDecision(
                action=HookAction.DENY,
                reason=f"Tool '{tool_name}' is disabled in the active agent mode.",
                risk_level="medium",
            )
        if self.allowed_tools and tool_name not in self.allowed_tools:
            return HookDecision(
                action=HookAction.DENY,
                reason=f"Tool '{tool_name}' is not in the active mode's allowed tools list.",
                risk_level="medium",
            )

        # 0b. Local-only browser inspection: explicit classification BEFORE generic read-only /
        #     mutation branches so click/fill can never be auto-allowed by read_only_tools.
        if tool_name == "browser_inspect":
            return self._evaluate_browser_inspect(arguments)

        # 1. Check secret file access across file & inspection tools (including multi-file apply_patch & git_inspect refs)
        if tool_name in {
            "read_file", "write_file", "edit_file", "multi_edit",
            "grep_search", "lsp_diagnostics", "code_symbols", "codebase_search", "git_inspect",
        }:
            raw_path = str(arguments.get("path", "")).strip()
            if raw_path and self._is_denied_secret_path(raw_path):
                return HookDecision(
                    action=HookAction.DENY,
                    reason=f"Blocked access to sensitive secret path '{raw_path}'.",
                    risk_level="high",
                )
            if tool_name == "git_inspect":
                raw_ref = str(arguments.get("ref", "")).strip()
                if ":" in raw_ref:
                    ref_parts = [p.strip() for p in raw_ref.split(":") if p.strip()]
                    ref_parts.append(raw_ref.rsplit(":", 1)[1].strip())
                    for ref_target in ref_parts:
                        if self._is_denied_secret_path(ref_target):
                            return HookDecision(
                                action=HookAction.DENY,
                                reason=f"Blocked git_inspect ref targeting sensitive secret path '{raw_ref}'.",
                                risk_level="high",
                            )
            if tool_name == "grep_search":
                raw_glob = str(arguments.get("glob", "") or "").strip()
                if raw_glob:
                    glob_check = raw_glob.lstrip("!*").rstrip(". *")
                    if (
                        self._is_denied_secret_path(raw_glob)
                        or self._is_denied_secret_path(glob_check)
                        or (
                            not self.allow_container_secrets
                            and ".forge" in normalize_secret_check_path(raw_glob).lower()
                        )
                    ):
                        return HookDecision(
                            action=HookAction.DENY,
                            reason=f"Blocked grep_search glob targeting sensitive secret pattern '{raw_glob}'.",
                            risk_level="high",
                        )
        if tool_name == "apply_patch":
            patch_txt = str(arguments.get("patch", ""))
            for line in patch_txt.splitlines():
                cand = ""
                if line.startswith(("--- ", "+++ ")):
                    cand = line[4:].strip().split("\t", 1)[0].strip()
                    if cand.startswith(("a/", "b/")):
                        cand = cand[2:]
                elif line.startswith(("*** Update File:", "*** Add File:", "*** Delete File:", "*** Move to:")):
                    cand = line.split(":", 1)[1].strip()
                    if cand.startswith(("a/", "b/")):
                        cand = cand[2:]
                if cand and self._is_denied_secret_path(cand):
                    return HookDecision(
                        action=HookAction.DENY,
                        reason=f"Blocked apply_patch targeting sensitive secret path '{cand}'.",
                        risk_level="high",
                    )

        # 2. Read-only inspection, progressive skill loading, isolated explorer subagent,
        #    and any explicitly registered read-only tools (excluding `web_fetch`, which has its own
        #    SSRF + domain allowlist + HITL approval gate in section 3b).
        if (
            tool_name in {
                "read_file", "grep_search", "glob_files", "repo_map",
                "lsp_diagnostics", "code_symbols", "codebase_search", "git_inspect", "mcp_read_resource",
                "todo_write", "load_skill", "delegate_explore", "review_diff",
                "process_output", "process_list", "memory_recall",
            }
            or (
                tool_name != "web_fetch"
                and not tool_name.startswith("mcp__")
                and tool_name in self.read_only_tools
            )
        ):
            user_rule = self._check_user_permission_rules(tool_name, arguments)
            if user_rule is not None and user_rule.action == HookAction.DENY:
                return user_rule
            if tool_name == "mcp_read_resource":
                res_pol = self._resolve_mcp_policy(tool_name, arguments)
                if res_pol == "deny":
                    return HookDecision(
                        action=HookAction.DENY,
                        reason=f"MCP resource access denied by server policy ('deny').",
                        risk_level="high",
                    )
                if res_pol == "require_approval":
                    if self.plan_only:
                        return HookDecision(
                            action=HookAction.DENY,
                            reason="Plan Mode is active (read-only): approval-gated MCP resource access is disabled.",
                            risk_level="high",
                        )
                    if user_rule is not None:
                        return user_rule
                    return HookDecision(
                        action=HookAction.REQUIRE_APPROVAL,
                        reason="MCP resource read requires approval under server policy ('require_approval').",
                        risk_level="medium",
                    )
            return HookDecision(
                action=HookAction.ALLOW,
                reason="Read-only inspection or context-isolated helper tool.",
                risk_level="low",
            )

        # 2b. External MCP tools: enforce per-server policy (`deny` / `read_only` / `require_approval` / `default`)
        if tool_name.startswith("mcp__"):
            user_rule = self._check_user_permission_rules(tool_name, arguments)
            if user_rule is not None and user_rule.action == HookAction.DENY:
                return user_rule
            server_policy = self._resolve_mcp_policy(tool_name, arguments)
            if server_policy == "deny":
                return HookDecision(
                    action=HookAction.DENY,
                    reason=f"External MCP tool '{tool_name}' is blocked by server policy ('deny').",
                    risk_level="high",
                )
            if server_policy == "read_only" and tool_name not in self.read_only_tools:
                return HookDecision(
                    action=HookAction.DENY,
                    reason=f"External MCP tool '{tool_name}' is blocked by server policy ('read_only').",
                    risk_level="high",
                )
            if server_policy == "require_approval":
                if self.plan_only:
                    return HookDecision(
                        action=HookAction.DENY,
                        reason=f"Plan Mode is active (read-only): restricted MCP tool '{tool_name}' is disabled.",
                        risk_level="high",
                    )
                if user_rule is not None:
                    return user_rule
                return HookDecision(
                    action=HookAction.REQUIRE_APPROVAL,
                    reason=f"External MCP tool '{tool_name}' requires approval under server policy ('require_approval').",
                    risk_level="medium",
                )
            if tool_name in self.read_only_tools:
                return HookDecision(
                    action=HookAction.ALLOW,
                    reason=f"Read-only MCP tool '{tool_name}' auto-allowed by readOnlyHint.",
                    risk_level="low",
                )
            if self.plan_only:
                return HookDecision(
                    action=HookAction.DENY,
                    reason=f"Plan Mode is active (read-only): non-read-only MCP tool '{tool_name}' is disabled.",
                    risk_level="high",
                )
            if user_rule is not None:
                return user_rule
            if self.permission_mode == "turbo":
                return HookDecision(
                    action=HookAction.ALLOW,
                    reason=f"External MCP tool '{tool_name}' auto-allowed in Turbo mode.",
                    risk_level="medium",
                )
            return HookDecision(
                action=HookAction.REQUIRE_APPROVAL,
                reason=f"External MCP tool '{tool_name}' may have side effects and requires human approval.",
                risk_level="medium",
            )

        # 3. File mutation tools, process termination, memory sedimentation & writable Worker Subagent
        # require HITL approval in strict/default mode, auto-allow in auto/turbo, and DENY in Plan-Only Mode
        if tool_name in {
            "write_file",
            "edit_file",
            "multi_edit",
            "apply_patch",
            "delegate_task",
            "delegate_workers_parallel",
            "memory_write",
            "process_kill",
        }:
            if self.plan_only:
                return HookDecision(
                    action=HookAction.DENY,
                    reason=f"Plan Mode is active (read-only): mutation tool '{tool_name}' is disabled.",
                    risk_level="medium",
                )
            user_rule = self._check_user_permission_rules(tool_name, arguments)
            if user_rule is not None:
                return user_rule
            if self.permission_mode in {"auto", "turbo"}:
                return HookDecision(
                    action=HookAction.ALLOW,
                    reason=f"Tool '{tool_name}' auto-approved in '{self.permission_mode}' permission mode.",
                    risk_level="medium",
                )
            target_hint = arguments.get("path") or arguments.get("process_id") or str(arguments.get("task", ""))[:48]
            return HookDecision(
                action=HookAction.REQUIRE_APPROVAL,
                reason=f"Tool '{tool_name}' on '{target_hint}' requires approval.",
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
            if self.permission_mode == "turbo":
                return HookDecision(
                    action=HookAction.ALLOW,
                    reason=f"Public web_fetch to '{url}' auto-allowed in Turbo mode.",
                    risk_level="medium",
                )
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

            # Block shell commands that reference sensitive secret files (including quote/dot/escape/ADS obfuscations)
            for tok in _extract_shell_secret_candidates(cmd):
                if self._is_denied_secret_path(tok):
                    return HookDecision(
                        action=HookAction.DENY,
                        reason=f"Blocked shell command referencing sensitive secret file: '{cmd}'.",
                        risk_level="high",
                    )

            parsed = parse_shell_command(cmd, is_windows=self.is_windows)
            clauses = parsed.clauses

            def _has_unsafe_reader_target(c: str) -> bool:
                low_c = c.lower()
                if low_c.startswith(("cat ", "head ", "tail ", "type ")):
                    rest = c.split(None, 1)[1] if " " in c else ""
                    if _SHELL_GLOB_RE.search(rest) or ".forge" in low_c:
                        return True
                return False

            win_mode = (sys.platform == "win32") if self.is_windows is None else bool(self.is_windows)

            def _parse_safe_git_tokens(c: str) -> list[str] | None:
                """Safely de-quote a `git ` clause; return None (fail closed) on malformed quotes,
                flag obfuscation (`'`, `"`, `\\`, `^`), or unsafe write/exec flags anywhere in the clause."""
                stripped = c.strip()
                if self._UNSAFE_GIT_READONLY_RE.search(stripped):
                    return None
                try:
                    raw_toks = shlex.split(stripped, posix=False)
                    shlex_toks = shlex.split(stripped, posix=not win_mode)
                except ValueError:
                    return None
                if len(raw_toks) < 2 or len(raw_toks) != len(shlex_toks):
                    return None

                dequoted: list[str] = []
                for idx, (raw_tok, sh_tok) in enumerate(zip(raw_toks, shlex_toks)):
                    dq = (
                        sh_tok.replace('"', "").replace("'", "").replace("^", "")
                        if win_mode
                        else sh_tok.replace("^", "")
                    )
                    # Reject quote / backslash / caret obfuscation on `git`, subcommand, or any flag
                    if idx < 2 and any(ch in raw_tok for ch in "'\"\\^"):
                        return None
                    if dq.startswith("-") or raw_tok.lstrip("'\"\\^").startswith("-"):
                        flag_part = raw_tok.split("=", 1)[0]
                        if any(ch in flag_part for ch in "'\"\\^"):
                            return None
                    low_dq = dq.lower()
                    if (
                        low_dq in {"--output", "--ext-diff", "--textconv", "--exec"}
                        or low_dq.startswith(("--output=", "--exec="))
                    ):
                        return None
                    dequoted.append(dq)
                return dequoted

            def _git_clause_lacks_safe_diff_flags(c: str) -> bool:
                """Repo `.git/config` / `.gitattributes` diff.external and textconv execute by default on
                patch-emitting porcelain; require explicit --no-ext-diff --no-textconv as real flags
                before `--` (never consumed as the value of a value-taking flag like `-G`)."""
                if not c.strip().lower().startswith("git "):
                    return False
                arg_all = _parse_safe_git_tokens(c)
                if arg_all is None:
                    return True
                if len(arg_all) < 2 or arg_all[0].lower() not in {"git", "git.exe"}:
                    return False
                subcmd = arg_all[1].lower()
                if subcmd not in {"diff", "show", "log"}:
                    return False

                has_no_ext_diff = False
                has_no_textconv = False
                wants_patch = False
                expect_value = False
                for tok in arg_all[2:]:
                    if tok == "--":
                        break
                    if expect_value:
                        expect_value = False
                        continue
                    low_t = tok.lower()
                    if low_t == "--no-ext-diff":
                        has_no_ext_diff = True
                    elif low_t == "--no-textconv":
                        has_no_textconv = True
                    if subcmd == "log":
                        if (
                            low_t in {"--patch", "--patch-with-raw", "--patch-with-stat", "--cc"}
                            or low_t.startswith(("--patch=", "--unified="))
                            or tok in {"-p", "-u", "-U", "-L", "-c"}
                            or tok.startswith(("-p", "-u", "-U", "-L"))
                        ):
                            wants_patch = True
                    if tok in _GIT_SHORT_VALUE_FLAGS or low_t in _GIT_LONG_VALUE_FLAGS:
                        expect_value = True

                has_safe = has_no_ext_diff and has_no_textconv
                if subcmd in {"diff", "show"}:
                    return not has_safe
                if subcmd == "log" and wants_patch:
                    return not has_safe
                return False

            def _is_safe_clause(c: str) -> bool:
                matched = any(
                    c == prefix or c.startswith(prefix + " ") or (prefix.endswith(" ") and c.startswith(prefix))
                    for prefix in self.SAFE_BASH_PREFIXES
                )
                if not matched:
                    return False
                # Never auto-allow shell file-readers with wildcard globs, brace expansions, or `.forge` targets
                if _has_unsafe_reader_target(c):
                    return False
                # Never auto-allow git inspection flags that write files, invoke external commands, or obfuscate flags
                if c.lower().startswith("git ") and _parse_safe_git_tokens(c) is None:
                    return False
                if _git_clause_lacks_safe_diff_flags(c):
                    return False
                return True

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
            if all_clauses_safe and self.permission_mode != "strict":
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

            # Turbo mode: auto-allow all non-catastrophic, non-secret shell commands without pausing
            if self.permission_mode == "turbo":
                return HookDecision(
                    action=HookAction.ALLOW,
                    reason="Shell command auto-allowed in Turbo permission mode.",
                    risk_level="high",
                )

            # Auto mode: intelligently allow routine local dev/build/test commands while pausing on risky ops
            if (
                self.permission_mode == "auto"
                and clauses
                and not parsed.has_redirection
                and not parsed.has_substitution
                and not any(p.search(cmd) for p in self.AUTO_HIGH_RISK_PATTERNS)
            ):
                def _is_auto_dev_clause(c: str) -> bool:
                    matched = any(
                        c == prefix or c.startswith(prefix + " ") or (prefix.endswith(" ") and c.startswith(prefix))
                        for prefix in self.AUTO_DEV_BASH_PREFIXES
                    )
                    if not matched or _has_unsafe_reader_target(c):
                        return False
                    if c.lower().startswith("git ") and _parse_safe_git_tokens(c) is None:
                        return False
                    if _git_clause_lacks_safe_diff_flags(c):
                        return False
                    if any(p.search(c) for p in self.AUTO_HIGH_RISK_PATTERNS):
                        return False
                    return True

                if all(_is_auto_dev_clause(c) for c in clauses):
                    return HookDecision(
                        action=HookAction.ALLOW,
                        reason="Routine development command auto-allowed in Auto permission mode.",
                        risk_level="medium",
                    )

            # Allow via saved permission rules ONLY if every clause is safe OR explicitly matched by an allow rule
            # (never allow command substitution or unverified chained sub-commands to piggyback on a prefix rule!)
            if not parsed.has_substitution and not parsed.has_redirection and clauses:
                all_clauses_permitted = True
                matched_reason = ""
                for clause in clauses:
                    if _is_safe_clause(clause) and self.permission_mode != "strict":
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
                reason=(
                    f"Strict review mode active: command '{cmd}' requires human approval."
                    if self.permission_mode == "strict"
                    else f"Shell command '{cmd}' may have side effects and requires human approval."
                ),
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
