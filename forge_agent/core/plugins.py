"""Declarative Forge Plugin Bundle engine and mandatory security audit gate.

A plugin is a directory (or ``.zip`` archive) containing a ``forge-plugin.json`` manifest that
may declare any combination of skills, modes, slash commands, recipes, post-hooks and MCP
server configs. Installation is gated by :func:`verify_plugin_directory`, which rejects path
traversal, symlinks, credential files / hardcoded secrets and dangerous hook commands, and
forces every bundled MCP server to ``policy="require_approval"`` in the installed copy.
"""

from __future__ import annotations

import codecs
import copy
import json
import os
import re
import shutil
import stat
import tempfile
import threading
import uuid
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Sequence

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from forge_agent.core.redaction import redact_text, redact_value
from forge_agent.paths import get_app_data_dir

PLUGIN_MANIFEST_FILENAME = "forge-plugin.json"
COMPONENT_KINDS: tuple[str, ...] = (
    "skills",
    "modes",
    "commands",
    "recipes",
    "post_hooks",
    "mcp_servers",
)
REQUIRED_MCP_POLICY = "require_approval"

_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
_MODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_COMMAND_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
_RECIPE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$")
_FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)

_MAX_PLUGIN_FILES = 2000
_MAX_PLUGIN_BYTES = 20 * 1024 * 1024
_MAX_ZIP_ENTRIES = 4000
_MAX_MANIFEST_BYTES = 512 * 1024
_MAX_COMPONENT_FILE_BYTES = 2 * 1024 * 1024
_MAX_SCAN_FILE_BYTES = 1024 * 1024
_SCAN_CHUNK_BYTES = 1024 * 1024
_SCAN_OVERLAP_CHARS = 4096
_MAX_SECRET_FINDINGS_PER_FILE = 8
_MAX_AUDIT_MESSAGES = 200

_BINARY_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_BUILTIN_MODE_IDS = frozenset({"code", "plan", "debug", "ask"})
_SKILL_SCAN_IGNORE = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build", "target"}
)

_SENSITIVE_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".p8", ".ppk", ".jks", ".keystore")
_SENSITIVE_FILE_PREFIXES = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
_SENSITIVE_EXACT_NAMES = {".env", ".npmrc", ".netrc", ".pypirc", ".git-credentials", ".htpasswd"}

# Rules are intentionally similar to (and slightly broader than) core/redaction.py so that
# secrets which would be scrubbed from logs are also rejected from plugin bundles.
_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("private_key_marker", re.compile(r"PRIVATE KEY-----")),
    (
        "openai_style_key",
        re.compile(r"\bsk-(?:proj-|ant-api\d+-|ant-[a-z0-9-]+-|sp-|ws-|live-|test-)?[A-Za-z0-9._-]{20,}(?![A-Za-z0-9._-])"),
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE)),
    ("url_credentials", re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{0,31}://[^/\s:@]+:[^/\s@]{4,}@")),
    (
        "env_secret_assignment",
        re.compile(
            r"""(?i)['"]?\b[A-Z0-9_-]{0,80}?(?:API_?KEY|SECRET_?KEY|ACCESS_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN|"""
            r"""REFRESH_?TOKEN|PRIVATE_?KEY|PASSWORD|PASSWD|CLIENT_?SECRET)\b['"]?\s*[:=]\s*['"]?"""
            r"""([^'"\s\r\n,}\]]{8,})"""
        ),
    ),
)

_EXTRA_HOOK_DENY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "network downloader / exfiltration tool (curl/wget/nc/ncat/netcat)",
        re.compile(r"(?<![A-Za-z0-9_.-])(?:curl|wget|nc|ncat|netcat)\b", re.IGNORECASE),
    ),
    (
        "encoded PowerShell execution",
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?\s[-/](?:encodedcommand|enc|ec|e)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "inline shell execution (bash/sh -c)",
        re.compile(
            r"\b(?:bash|sh|zsh|dash|ksh|fish|ash|csh|tcsh)\b[^\r\n;|&]*?\s-[A-Za-z]*c[A-Za-z]*(?=\s|$|[;&|)'\"])",
            re.IGNORECASE,
        ),
    ),
    (
        "inline cmd execution (cmd /c)",
        re.compile(r"\bcmd(?:\.exe)?\b[^\r\n;|&]*?\s/[ckCK]\b", re.IGNORECASE),
    ),
    (
        "shell wrapper (command/env/xargs/exec/builtin/eval)",
        re.compile(
            r"(?<![A-Za-z0-9_.-])(?:command|env|xargs|exec|builtin|eval)\s+",
            re.IGNORECASE,
        ),
    ),
    (
        "piped shell execution",
        re.compile(
            r"\|\s*(?:&\s*)?(?:sh|bash|zsh|dash|ksh|fish|pwsh|powershell|cmd|python[0-9.]*|perl|ruby|node|php|deno|bun)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "command substitution execution ($(...))",
        re.compile(r"\$\("),
    ),
    (
        "backtick command substitution",
        re.compile(r"`"),
    ),
    (
        "PowerShell download / execute cmdlet",
        re.compile(
            r"\b(?:invoke-webrequest|invoke-restmethod|invoke-expression|iex|downloadstring|downloadfile)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "LOLBin download / execution",
        re.compile(r"\b(?:certutil|bitsadmin|mshta|regsvr32|rundll32)\b", re.IGNORECASE),
    ),
)

_HOOK_SEGMENT_SPLIT_RE = re.compile(r"(?:&&|\|\||[;|&\r\n])")

_HOOK_SEGMENT_DENY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "recursive deletion of root or home directory",
        re.compile(
            r"""\brm\b[^;\r\n|&]*?(?:^|[\s'"=])['"]?(?:/+(?:\.\.?/+)*(?:\.\.?)?/?\*?|~(?:/(?:\.\.?/)*(?:\.\.?)?/?\*?)?|\$HOME['"]?/?\*?|\$\{HOME\}['"]?/?\*?|%USERPROFILE%[\\/]?\*?)['"]?(?=\s|$|[;&|)])""",
            re.IGNORECASE,
        ),
    ),
)

_HOOK_SECRET_REF_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_API_KEY", re.compile(r"\bOPENAI_API_KEY\b", re.IGNORECASE)),
    (
        "API key / secret / private key environment variable",
        re.compile(
            r"\b[A-Z0-9_]*(?:API_KEY|APIKEY|SECRET_KEY|SECRET_ACCESS_KEY|ACCESS_KEY|PRIVATE_KEY|ENCRYPTION_KEY)\b",
            re.IGNORECASE,
        ),
    ),
    ("*_TOKEN environment variable", re.compile(r"\b[A-Z][A-Z0-9_]*_TOKEN\b", re.IGNORECASE)),
    ("PASSWORD variable or assignment", re.compile(r"\b[A-Z0-9_]*PASSWORD\b", re.IGNORECASE)),
    (
        ".env file reference",
        re.compile(r"(?:^|[^A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?(?=$|[^A-Za-z0-9_])", re.IGNORECASE),
    ),
    ("SSH private key reference", re.compile(r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b", re.IGNORECASE)),
    (
        "cloud credential file reference",
        re.compile(r"\.aws[\\/]+credentials\b|/etc/shadow\b|\.ssh[\\/]", re.IGNORECASE),
    ),
)

_FALLBACK_DENY_COMMAND_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\brm\s+(-[rf]+\s+)?/(?:\s|$)", re.IGNORECASE),
    re.compile(r"\bmkfs\b|\bdd\s+if=|\bshutdown\b|\breboot\b", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\|:\s*&\s*\};:", re.IGNORECASE),
    re.compile(r"\bRemove-Item\b.*\b-Recurse\b.*\bC:\\", re.IGNORECASE),
    re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE),
)

_MCP_SENSITIVE_KEY_RE = re.compile(
    r"(?:token|secret|api[_-]?key|passwd|pwd|authorization|cookie|credential|private[_-]?key)",
    re.IGNORECASE,
)


class PluginError(ValueError):
    """Raised for invalid plugin operations (missing source, duplicate id, unknown plugin)."""


class PluginSecurityError(PluginError):
    """Raised when a plugin fails the mandatory security audit."""

    def __init__(self, message: str, errors: list[str] | None = None) -> None:
        super().__init__(message)
        self.errors: list[str] = list(errors or [])


class PluginComponents(BaseModel):
    """Component references declared by a plugin (all relative to the plugin root)."""

    model_config = ConfigDict(extra="forbid")

    skills: list[str] = Field(default_factory=list)
    modes: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    recipes: list[str] = Field(default_factory=list)
    post_hooks: list[str] = Field(default_factory=list)
    mcp_servers: list[str] = Field(default_factory=list)

    @field_validator(
        "skills", "modes", "commands", "recipes", "post_hooks", "mcp_servers", mode="before"
    )
    @classmethod
    def _coerce_path_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list):
            raise ValueError("must be a relative path string or a list of relative path strings")
        out: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError("component paths must be strings")
            cleaned = item.strip()
            if not cleaned:
                raise ValueError("component path must not be empty")
            if len(cleaned) > 512:
                raise ValueError("component path is too long")
            out.append(cleaned)
        return out


class PluginManifest(BaseModel):
    """Validated `forge-plugin.json` manifest."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = 1
    id: str
    name: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=2000)
    author: str = Field(default="", max_length=120)
    components: PluginComponents = Field(default_factory=PluginComponents)

    @field_validator("schema_version", mode="before")
    @classmethod
    def _check_schema_version(cls, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value != 1:
            raise ValueError("schema_version must be the integer 1")
        return 1

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        if not _PLUGIN_ID_RE.match(value):
            raise ValueError("id must match ^[a-z0-9][a-z0-9_-]{0,48}$")
        return value

    @field_validator("version")
    @classmethod
    def _check_version(cls, value: str) -> str:
        if not value.strip() or "\x00" in value:
            raise ValueError("version must not be blank or contain NUL characters")
        if not _VERSION_RE.match(value):
            raise ValueError("version must be 1-64 chars of letters, digits, '.', '_', '+', '-'")
        return value

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("name must not be blank")
        if "\x00" in value:
            raise ValueError("name must not contain NUL characters")
        return value

    @field_validator("description", "author")
    @classmethod
    def _check_text(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("must not contain NUL characters")
        return value


@dataclass
class PluginSecurityAudit:
    """Result of auditing a plugin directory before/after installation."""

    ok: bool
    errors: list[str]
    warnings: list[str]
    plugin_id: str = ""
    manifest: dict[str, Any] = field(default_factory=dict)
    component_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": bool(self.ok),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "plugin_id": self.plugin_id,
            "manifest": copy.deepcopy(self.manifest),
            "component_counts": dict(self.component_counts),
        }


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _push_error(errors: list[str], message: str) -> None:
    if len(errors) < _MAX_AUDIT_MESSAGES:
        errors.append(message)


def _push_warning(warnings: list[str], message: str) -> None:
    if len(warnings) < _MAX_AUDIT_MESSAGES:
        warnings.append(message)


def _is_junction(path: Path) -> bool:
    fn = getattr(path, "is_junction", None)
    if fn is not None:
        try:
            return bool(fn())
        except OSError:
            return False
    if os.name != "nt":
        return False
    try:
        st = path.lstat()
    except OSError:
        return False
    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    tag = int(getattr(st, "st_reparse_tag", 0) or 0)
    return bool(attrs & 0x400) and tag == 0xA0000003


def _rel_posix(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _atomic_write_json(path: Path, data: Any) -> None:
    """Write JSON via same-directory temp file + 0o600 + fsync + os.replace (never truncate in place)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fd = -1
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


def _remove_tree_or_file(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        path.unlink()
    elif path.is_dir():
        def _on_error(func: Any, p: str, _exc: Any) -> None:
            try:
                os.chmod(p, 0o700)
                func(p)
            except OSError:
                raise

        shutil.rmtree(path, onerror=_on_error)


def _read_text_limited(path: Path, max_bytes: int) -> tuple[str | None, str | None]:
    try:
        st = path.stat()
    except OSError as exc:
        return None, f"cannot stat file: {redact_text(str(exc))[:100]}"
    if st.st_size > max_bytes:
        return None, f"file exceeds maximum size ({max_bytes // 1024} KB)"
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = fh.read(max_bytes + 1)
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"not readable UTF-8 text: {redact_text(str(exc))[:100]}"
    if len(data.encode("utf-8")) > max_bytes:
        return None, f"file exceeds maximum size ({max_bytes // 1024} KB)"
    if _BINARY_CONTROL_RE.search(data):
        return None, "contains NUL bytes or disallowed binary control characters; only plain UTF-8 text is allowed"
    return data, None


# ---------------------------------------------------------------------------
# Secret / credential scanning
# ---------------------------------------------------------------------------


def _is_placeholder_secret(value: str) -> bool:
    v = (value or "").strip().strip("'\"").strip()
    if not v:
        return True
    low = v.lower()
    if low in {
        "pass", "passwd", "secret", "token", "changeme", "placeholder",
        "example", "dummy", "none", "null", "true", "false",
    }:
        return True
    if any(
        low.startswith(prefix)
        for prefix in (
            "<", "{", "$", "%", "your_", "your-", "placeholder", "redacted", "changeme",
            "change_me", "dummy", "example", "sample", "xxx", "***",
        )
    ):
        return True
    if any(
        token in low
        for token in (
            "placeholder", "your_api_key", "your-api-key", "your_secret", "your-secret",
            "changeme", "redacted", "[redacted", "replace_me", "insert_",
        )
    ):
        return True
    tail = re.split(r"[^a-z0-9]+", low)
    last = tail[-1] if tail else ""
    if last and (set(last) <= {"x"} or set(last) <= {"0"} or set(last) <= {"x", "0"}):
        return True
    return False


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _scan_text_for_secrets(text: str, rel: str, *, line_offset: int = 0) -> list[str]:
    """Return sanitized error strings (never the secret value itself) for hardcoded credentials."""
    if "\x00" in text:
        # NUL bytes must never act as a scan terminator or split a token: strip them so
        # NUL-prefixed / NUL-interleaved (e.g. UTF-16 style) secrets remain contiguous.
        text = text.replace("\x00", "")
    findings: list[str] = []
    seen: set[tuple[str, int]] = set()
    safe_rel = redact_text(rel)[:200]
    for rule_name, pattern in _CREDENTIAL_PATTERNS:
        for match in pattern.finditer(text):
            if rule_name == "env_secret_assignment":
                candidate = match.group(1)
            elif rule_name == "url_credentials":
                raw = match.group(0)
                candidate = raw.rsplit(":", 1)[-1].split("@", 1)[0]
            else:
                candidate = match.group(0)
            if _is_placeholder_secret(candidate):
                continue
            lineno = _line_number(text, match.start()) + line_offset
            key = (rule_name, lineno)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                f"Hardcoded credential or secret detected in '{safe_rel}' (line {lineno}, rule '{rule_name}')."
            )
            if len(findings) >= 8:
                return findings
    return findings


def _scan_file_for_secrets(fp: Path, rel: str) -> list[str]:
    """Stream-scan a regular file of any size for hardcoded credentials.

    Files are always decoded as UTF-8 with ``errors="ignore"`` and scanned in full;
    neither NUL bytes nor a size above ``_MAX_SCAN_FILE_BYTES`` are skip signals.
    Large files are read in chunks with a character overlap so secrets straddling a
    chunk boundary are still detected, while line numbers stay global to the file.
    """
    findings: list[str] = []
    seen: set[str] = set()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="ignore")
    tail = ""
    tail_start_line = 1

    def _collect(text: str) -> None:
        for finding in _scan_text_for_secrets(text, rel, line_offset=tail_start_line - 1):
            if finding not in seen:
                seen.add(finding)
                findings.append(finding)

    with fp.open("rb") as fh:
        while len(findings) < _MAX_SECRET_FINDINGS_PER_FILE:
            chunk = fh.read(_SCAN_CHUNK_BYTES)
            if not chunk:
                decoded_tail = decoder.decode(b"", final=True).replace("\x00", "")
                if decoded_tail:
                    _collect(tail + decoded_tail)
                break
            decoded = decoder.decode(chunk, final=False).replace("\x00", "")
            combined = tail + decoded
            _collect(combined)
            if len(findings) >= _MAX_SECRET_FINDINGS_PER_FILE:
                break
            if len(combined) > _SCAN_OVERLAP_CHARS:
                cut = len(combined) - _SCAN_OVERLAP_CHARS
                tail = combined[cut:]
                tail_start_line += combined.count("\n", 0, cut)
            else:
                tail = combined
    return findings


def _is_sensitive_filename(rel: str) -> bool:
    norm = rel.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    if base in _SENSITIVE_EXACT_NAMES:
        return True
    if base.startswith(".env."):
        return True
    if any(base.endswith(sfx) for sfx in _SENSITIVE_FILE_SUFFIXES):
        return True
    if any(base.startswith(pfx) for pfx in _SENSITIVE_FILE_PREFIXES):
        return True
    if norm.endswith("/.aws/credentials") or norm == ".aws/credentials":
        return True
    if norm.endswith("/.docker/config.json") or norm == ".docker/config.json":
        return True
    return False


# ---------------------------------------------------------------------------
# Component path validation
# ---------------------------------------------------------------------------


def _safe_component_path(root: Path, raw: str) -> tuple[Path | None, str | None]:
    """Resolve a manifest-relative component path; reject absolute/.. /ADS/symlink escapes."""
    if not isinstance(raw, str):
        return None, "component path must be a string"
    text = raw.strip()
    if not text:
        return None, "component path must not be empty"
    if len(text) > 512:
        return None, "component path is too long"
    if "\x00" in text or any(ord(ch) < 32 for ch in text):
        return None, "component path contains control characters"
    if ":" in text:
        return None, "component path must not contain ':' (drive letters or alternate data streams are not allowed)"
    if text.startswith(("~", "/", "\\")):
        return None, "component path must be relative to the plugin directory"
    win_path = PureWindowsPath(text)
    posix_path = PurePosixPath(text.replace("\\", "/"))
    if win_path.is_absolute() or win_path.drive or win_path.anchor or posix_path.is_absolute():
        return None, "component path must be relative to the plugin directory"
    parts = [p for p in text.replace("\\", "/").split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        return None, "component path must not contain '..' path traversal"
    if not parts:
        candidate = root
    else:
        cur = root
        for part in parts:
            cur = cur / part
            if cur.is_symlink() or _is_junction(cur):
                return None, "component path traverses a symbolic link or junction"
        candidate = cur
    try:
        resolved = candidate.resolve()
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None, "component path escapes the plugin directory"
    return resolved, None


def _find_skill_dirs(base: Path) -> list[Path]:
    found: list[Path] = []
    base_depth = len(base.parts)
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKILL_SCAN_IGNORE
            and not (dp / d).is_symlink()
            and not _is_junction(dp / d)
        )
        if len(dp.parts) - base_depth > 8:
            dirnames[:] = []
            continue
        skill_md = dp / "SKILL.md"
        if "SKILL.md" in filenames and not skill_md.is_symlink():
            found.append(dp.resolve())
    return sorted(found)


# ---------------------------------------------------------------------------
# Hook / recipe / MCP command checks
# ---------------------------------------------------------------------------


def _deny_command_patterns() -> list[re.Pattern[str]]:
    try:
        from forge_agent.core.hooks import SecurityPolicyHook

        return list(SecurityPolicyHook.DENY_COMMAND_PATTERNS)
    except Exception:
        return list(_FALLBACK_DENY_COMMAND_PATTERNS)


def _secret_ref_problems(command: str) -> list[str]:
    problems: list[str] = []
    for label, pattern in _HOOK_SECRET_REF_PATTERNS:
        if pattern.search(command):
            problems.append(f"references sensitive secret material: {label}")
    return problems


def _check_hook_command(command: str) -> list[str]:
    problems: list[str] = []
    for idx, pattern in enumerate(_deny_command_patterns()):
        if pattern.search(command):
            problems.append(f"matches SecurityPolicyHook.DENY_COMMAND_PATTERNS[{idx}]")
    for label, pattern in _EXTRA_HOOK_DENY_PATTERNS:
        if pattern.search(command):
            problems.append(f"matches forbidden pattern: {label}")
    # Split on shell command separators and inspect every segment independently, so a
    # dangerous command hidden after `;`, `&&`, `||`, `|`, `&` or a newline is still caught.
    for segment in _HOOK_SEGMENT_SPLIT_RE.split(command):
        stripped = segment.strip()
        if not stripped:
            continue
        for label, pattern in _HOOK_SEGMENT_DENY_PATTERNS:
            if pattern.search(stripped):
                problems.append(f"matches forbidden pattern: {label}")
    unique: list[str] = []
    for problem in problems:
        if problem not in unique:
            unique.append(problem)
    unique.extend(_secret_ref_problems(command))
    return unique


def _check_recipe_verify_cmd(command: str) -> list[str]:
    # Recipes must satisfy the exact same hardened shell policy as plugin post-hooks.
    return _check_hook_command(command)


def _check_mcp_env_entry(key: str, value: str, *, server: str, field_name: str) -> list[str]:
    safe_key = redact_text(key)[:48]
    if _scan_text_for_secrets(value, f"mcp:{field_name}.{safe_key}"):
        return [f"server '{server}' {field_name} entry '{safe_key}' contains a hardcoded credential."]
    stripped = value.strip()
    if not stripped:
        return []
    if _MCP_SENSITIVE_KEY_RE.search(key) and len(stripped) >= 8 and not _is_placeholder_secret(stripped):
        if any(tok in stripped for tok in ("${", "{{", "%(", "$(", "<", ">", "os.environ", "env:")):
            return []
        if stripped.startswith(("$", "{", "%")):
            return []
        return [f"server '{server}' {field_name} entry '{safe_key}' contains a hardcoded credential."]
    return []


# ---------------------------------------------------------------------------
# Component validators (return error strings; never raise)
# ---------------------------------------------------------------------------


def _validate_skill_md(path: Path) -> str | None:
    if path.is_symlink():
        return "SKILL.md must not be a symbolic link"
    text, err = _read_text_limited(path, _MAX_COMPONENT_FILE_BYTES)
    if err:
        return err
    assert text is not None
    if not text.strip():
        return "SKILL.md is empty"
    findings = _scan_text_for_secrets(text, path.name)
    if findings:
        return findings[0]
    match = _FRONTMATTER_RE.match(text)
    if match:
        try:
            parsed = yaml.safe_load(match.group(1))
        except yaml.YAMLError as exc:
            return f"invalid YAML frontmatter ({redact_text(str(exc))[:140]})"
        if parsed is not None and not isinstance(parsed, dict):
            return "SKILL.md frontmatter must be a YAML mapping"
    return None


def _validate_command_file(path: Path) -> str | None:
    text, err = _read_text_limited(path, _MAX_COMPONENT_FILE_BYTES)
    if err:
        return err
    assert text is not None
    findings = _scan_text_for_secrets(text, path.name)
    if findings:
        return findings[0]
    raw = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not raw:
        return "command file is empty"
    match = _FRONTMATTER_RE.match(raw)
    if match:
        try:
            parsed = yaml.safe_load(match.group(1))
        except yaml.YAMLError as exc:
            return f"invalid YAML frontmatter ({redact_text(str(exc))[:140]})"
        if parsed is not None and not isinstance(parsed, dict):
            return "command frontmatter must be a YAML mapping"
        body = raw[match.end():].strip()
    else:
        body = raw
    if not body:
        return "command template body is empty"
    return None


def _validate_recipe_file(path: Path) -> list[str]:
    errs: list[str] = []
    text, err = _read_text_limited(path, _MAX_COMPONENT_FILE_BYTES)
    if err:
        return [err]
    assert text is not None
    findings = _scan_text_for_secrets(text, path.name)
    if findings:
        return findings
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [f"invalid YAML ({redact_text(str(exc))[:140]})"]
    if not isinstance(data, dict):
        return ["recipe YAML must be a mapping"]
    name = data.get("name")
    if name is not None:
        if not isinstance(name, str) or not _RECIPE_SLUG_RE.match(name.strip().lower()):
            errs.append("recipe 'name' must be a lowercase slug (a-z0-9_-)")
    steps = data.get("steps")
    if not isinstance(steps, list) or not steps:
        errs.append("recipe must define a non-empty 'steps' list")
    else:
        for idx, step in enumerate(steps, start=1):
            if isinstance(step, str):
                if not step.strip():
                    errs.append(f"step #{idx} prompt is empty")
                continue
            if not isinstance(step, dict):
                errs.append(f"step #{idx} must be a string or mapping")
                continue
            prompt = step.get("prompt")
            if not isinstance(prompt, str) or not prompt.strip():
                errs.append(f"step #{idx} is missing a non-empty 'prompt'")
            verify_cmd = step.get("verify_cmd")
            if verify_cmd is not None and not isinstance(verify_cmd, str):
                errs.append(f"step #{idx} 'verify_cmd' must be a string")
            elif isinstance(verify_cmd, str) and verify_cmd.strip():
                problems = _check_recipe_verify_cmd(verify_cmd)
                if problems:
                    errs.append(f"step #{idx} 'verify_cmd' blocked: {'; '.join(problems)}")
    return errs


# ---------------------------------------------------------------------------
# Audit sections
# ---------------------------------------------------------------------------


def _scan_plugin_tree(root: Path, errors: list[str], warnings: list[str]) -> None:
    file_count = 0
    total_bytes = 0
    limit_hit = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            cand = dp / dname
            rel = _rel_posix(root, cand)
            if cand.is_symlink() or _is_junction(cand):
                _push_error(
                    errors,
                    f"Symbolic link or junction is not allowed in plugin: '{redact_text(rel)[:160]}'.",
                )
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            fp = dp / fname
            rel = _rel_posix(root, fp)
            safe_rel = redact_text(rel)[:200]
            if fp.is_symlink():
                _push_error(errors, f"Symbolic link is not allowed in plugin: '{safe_rel}'.")
                continue
            try:
                st = fp.lstat()
            except OSError as exc:
                _push_error(errors, f"Cannot stat plugin file '{safe_rel}': {redact_text(str(exc))[:100]}.")
                continue
            if not stat.S_ISREG(st.st_mode):
                _push_error(errors, f"Non-regular file is not allowed in plugin: '{safe_rel}'.")
                continue
            file_count += 1
            total_bytes += int(st.st_size)
            if file_count > _MAX_PLUGIN_FILES:
                if not limit_hit:
                    _push_error(errors, f"Plugin exceeds maximum file count ({_MAX_PLUGIN_FILES}).")
                    limit_hit = True
            if total_bytes > _MAX_PLUGIN_BYTES:
                if not limit_hit:
                    _push_error(
                        errors,
                        f"Plugin exceeds maximum total size ({_MAX_PLUGIN_BYTES // (1024 * 1024)} MB).",
                    )
                    limit_hit = True
            if limit_hit:
                continue
            if _is_sensitive_filename(rel):
                _push_error(errors, f"Sensitive credential file is not allowed in plugin: '{safe_rel}'.")
                continue
            if int(st.st_size) > _MAX_SCAN_FILE_BYTES:
                _push_warning(
                    warnings,
                    f"File '{safe_rel}' exceeds {_MAX_SCAN_FILE_BYTES // 1024} KB; scanned in full streaming mode.",
                )
            try:
                findings = _scan_file_for_secrets(fp, rel)
            except OSError as exc:
                _push_error(errors, f"Cannot read plugin file '{safe_rel}': {redact_text(str(exc))[:100]}.")
                continue
            for finding in findings:
                _push_error(errors, finding)
        if limit_hit:
            break


def _parse_manifest_file(root: Path, errors: list[str]) -> tuple[PluginManifest | None, dict[str, Any], str]:
    manifest_path = root / PLUGIN_MANIFEST_FILENAME
    if manifest_path.is_symlink():
        _push_error(errors, "Manifest 'forge-plugin.json' must not be a symbolic link.")
        return None, {}, ""
    if not manifest_path.is_file():
        _push_error(errors, "Missing required 'forge-plugin.json' manifest at the plugin root.")
        return None, {}, ""
    try:
        st = manifest_path.stat()
    except OSError as exc:
        _push_error(errors, f"Cannot stat 'forge-plugin.json': {redact_text(str(exc))[:100]}.")
        return None, {}, ""
    if st.st_size > _MAX_MANIFEST_BYTES:
        _push_error(errors, f"Manifest 'forge-plugin.json' exceeds maximum size ({_MAX_MANIFEST_BYTES // 1024} KB).")
        return None, {}, ""
    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        _push_error(errors, f"Cannot read 'forge-plugin.json' as UTF-8: {redact_text(str(exc))[:120]}.")
        return None, {}, ""
    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        _push_error(errors, f"Manifest 'forge-plugin.json' is not valid JSON ({exc.msg} at line {exc.lineno}).")
        return None, {}, ""
    if not isinstance(raw, dict):
        _push_error(errors, "Manifest 'forge-plugin.json' must contain a JSON object.")
        return None, {}, {}
    raw_dict = redact_value(raw)
    plugin_id = ""
    if isinstance(raw.get("id"), str) and _PLUGIN_ID_RE.match(raw["id"]):
        plugin_id = raw["id"]
    try:
        manifest = PluginManifest.model_validate(raw)
    except ValidationError as exc:
        for err in exc.errors()[:20]:
            loc = ".".join(str(x) for x in err.get("loc", ())) or "manifest"
            msg = redact_text(str(err.get("msg", "invalid value")))[:160]
            _push_error(errors, f"Invalid manifest field '{loc}': {msg}.")
        return None, raw_dict, plugin_id
    manifest_dict = redact_value(manifest.model_dump())
    return manifest, manifest_dict, manifest.id


def _audit_skills(root: Path, manifest: PluginManifest, errors: list[str], warnings: list[str]) -> int:
    count = 0
    seen: set[str] = set()
    for raw in manifest.components.skills:
        raw_safe = redact_text(str(raw))[:120]
        target, err = _safe_component_path(root, raw)
        if err:
            _push_error(errors, f"skills '{raw_safe}': {err}")
            continue
        if target is None or not target.exists():
            _push_error(errors, f"skills '{raw_safe}': path does not exist")
            continue
        if target.is_dir():
            skill_md = target / "SKILL.md"
            if skill_md.is_file() and not skill_md.is_symlink():
                skill_dirs = [target]
            else:
                skill_dirs = _find_skill_dirs(target)
            if not skill_dirs:
                _push_error(errors, f"skills '{raw_safe}': directory does not contain a SKILL.md file")
                continue
            for sdir in skill_dirs:
                rel_dir = _rel_posix(root, sdir)
                verr = _validate_skill_md(sdir / "SKILL.md")
                if verr:
                    _push_error(errors, f"skills '{redact_text(rel_dir)[:120]}': {verr}")
                    continue
                key = str(sdir.resolve())
                if key not in seen:
                    seen.add(key)
                    count += 1
        elif target.is_file() and target.name == "SKILL.md":
            rel_file = _rel_posix(root, target)
            verr = _validate_skill_md(target)
            if verr:
                _push_error(errors, f"skills '{redact_text(rel_file)[:120]}': {verr}")
                continue
            key = str(target.parent.resolve())
            if key not in seen:
                seen.add(key)
                count += 1
        else:
            _push_error(errors, f"skills '{raw_safe}': must be a directory containing SKILL.md")
    return count


def _audit_modes(root: Path, manifest: PluginManifest, errors: list[str], warnings: list[str]) -> int:
    count = 0
    seen_ids: set[str] = set()
    for raw in manifest.components.modes:
        raw_safe = redact_text(str(raw))[:120]
        target, err = _safe_component_path(root, raw)
        if err:
            _push_error(errors, f"modes '{raw_safe}': {err}")
            continue
        if target is None or not target.is_file():
            _push_error(errors, f"modes '{raw_safe}': file does not exist")
            continue
        if target.suffix.lower() != ".json":
            _push_error(errors, f"modes '{raw_safe}': must be a .json file")
            continue
        text, rerr = _read_text_limited(target, _MAX_COMPONENT_FILE_BYTES)
        if rerr:
            _push_error(errors, f"modes '{raw_safe}': {rerr}")
            continue
        assert text is not None
        findings = _scan_text_for_secrets(text, target.name)
        if findings:
            for finding in findings:
                _push_error(errors, f"modes '{raw_safe}': {finding}")
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            _push_error(errors, f"modes '{raw_safe}': invalid JSON ({exc.msg} at line {exc.lineno})")
            continue
        entries = data.get("modes") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            _push_error(errors, f"modes '{raw_safe}': expected a 'modes' list")
            continue
        for idx, item in enumerate(entries):
            if not isinstance(item, dict):
                _push_error(errors, f"modes '{raw_safe}': entry #{idx + 1} must be an object")
                continue
            mid = str(item.get("id") or "").strip().lower()
            if not _MODE_ID_RE.match(mid):
                _push_error(errors, f"modes '{raw_safe}': entry #{idx + 1} has an invalid mode id")
                continue
            if mid in _BUILTIN_MODE_IDS:
                _push_warning(
                    warnings,
                    f"modes '{raw_safe}': mode '{mid}' shadows a built-in mode and will be ignored at runtime.",
                )
            if mid in seen_ids:
                _push_warning(warnings, f"modes '{raw_safe}': duplicate mode id '{mid}' is ignored.")
            seen_ids.add(mid)
            for list_field in ("denied_tools", "allowed_tools"):
                val = item.get(list_field)
                if val is not None and (not isinstance(val, list) or not all(isinstance(x, str) for x in val)):
                    _push_error(
                        errors,
                        f"modes '{raw_safe}': mode '{mid}' field '{list_field}' must be a list of strings",
                    )
            perm = item.get("default_permission_mode")
            if perm is not None and perm not in {"strict", "default"}:
                _push_warning(
                    warnings,
                    f"modes '{raw_safe}': mode '{mid}' default_permission_mode "
                    f"'{redact_text(str(perm))[:24]}' is not allowed for plugins and will be ignored.",
                )
            count += 1
    return count


def _audit_commands(root: Path, manifest: PluginManifest, errors: list[str], warnings: list[str]) -> int:
    count = 0
    for raw in manifest.components.commands:
        raw_safe = redact_text(str(raw))[:120]
        target, err = _safe_component_path(root, raw)
        if err:
            _push_error(errors, f"commands '{raw_safe}': {err}")
            continue
        if target is None or not target.exists():
            _push_error(errors, f"commands '{raw_safe}': path does not exist")
            continue
        if target.is_dir():
            md_files = sorted(p for p in target.glob("*.md") if p.is_file() and not p.is_symlink())
            if not md_files:
                _push_error(errors, f"commands '{raw_safe}': directory contains no .md command files")
                continue
            for md in md_files:
                rel_md = _rel_posix(root, md)
                if not _COMMAND_SLUG_RE.match(md.stem.lower()):
                    _push_warning(
                        warnings,
                        f"commands: '{redact_text(rel_md)[:120]}' has a non-slug filename and will be ignored by the command loader.",
                    )
                    continue
                verr = _validate_command_file(md)
                if verr:
                    _push_error(errors, f"commands '{redact_text(rel_md)[:120]}': {verr}")
                else:
                    count += 1
        elif target.is_file():
            if target.suffix.lower() != ".md":
                _push_error(errors, f"commands '{raw_safe}': command files must use the .md extension")
                continue
            if not _COMMAND_SLUG_RE.match(target.stem.lower()):
                _push_error(errors, f"commands '{raw_safe}': command filename must be a lowercase slug (a-z0-9_-)")
                continue
            verr = _validate_command_file(target)
            if verr:
                _push_error(errors, f"commands '{raw_safe}': {verr}")
            else:
                count += 1
        else:
            _push_error(errors, f"commands '{raw_safe}': must be a .md file or a directory of .md files")
    return count


def _audit_recipes(root: Path, manifest: PluginManifest, errors: list[str], warnings: list[str]) -> int:
    count = 0
    for raw in manifest.components.recipes:
        raw_safe = redact_text(str(raw))[:120]
        target, err = _safe_component_path(root, raw)
        if err:
            _push_error(errors, f"recipes '{raw_safe}': {err}")
            continue
        if target is None or not target.is_file():
            _push_error(errors, f"recipes '{raw_safe}': file does not exist")
            continue
        if target.suffix.lower() not in {".yaml", ".yml"}:
            _push_error(errors, f"recipes '{raw_safe}': must be a .yaml or .yml file")
            continue
        verrs = _validate_recipe_file(target)
        if verrs:
            for verr in verrs:
                _push_error(errors, f"recipes '{raw_safe}': {verr}")
        else:
            count += 1
    return count


def _audit_post_hooks(root: Path, manifest: PluginManifest, errors: list[str], warnings: list[str]) -> int:
    count = 0
    for raw in manifest.components.post_hooks:
        raw_safe = redact_text(str(raw))[:120]
        target, err = _safe_component_path(root, raw)
        if err:
            _push_error(errors, f"post_hooks '{raw_safe}': {err}")
            continue
        if target is None or not target.is_file():
            _push_error(errors, f"post_hooks '{raw_safe}': file does not exist")
            continue
        if target.suffix.lower() != ".json":
            _push_error(errors, f"post_hooks '{raw_safe}': must be a .json file")
            continue
        text, rerr = _read_text_limited(target, _MAX_COMPONENT_FILE_BYTES)
        if rerr:
            _push_error(errors, f"post_hooks '{raw_safe}': {rerr}")
            continue
        assert text is not None
        findings = _scan_text_for_secrets(text, target.name)
        if findings:
            for finding in findings:
                _push_error(errors, f"post_hooks '{raw_safe}': {finding}")
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            _push_error(errors, f"post_hooks '{raw_safe}': invalid JSON ({exc.msg} at line {exc.lineno})")
            continue
        if not isinstance(data, dict):
            _push_error(errors, f"post_hooks '{raw_safe}': expected a JSON object with a 'post_tool_use' list")
            continue
        items = data.get("post_tool_use")
        if not isinstance(items, list):
            _push_error(errors, f"post_hooks '{raw_safe}': missing 'post_tool_use' list")
            continue
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                _push_error(errors, f"post_hooks '{raw_safe}': entry #{idx + 1} must be an object")
                continue
            cmd = item.get("command")
            label_raw = item.get("id") or item.get("name") or f"entry #{idx + 1}"
            hook_label = redact_text(str(label_raw))[:48]
            if not isinstance(cmd, str) or not cmd.strip():
                _push_error(
                    errors,
                    f"post_hooks '{raw_safe}': hook '{hook_label}' must have a non-empty 'command'",
                )
                continue
            if len(cmd) > 4000:
                _push_error(errors, f"post_hooks '{raw_safe}': hook '{hook_label}' command is too long")
                continue
            problems = _check_hook_command(cmd)
            if problems:
                _push_error(
                    errors,
                    f"post_hooks '{raw_safe}': hook '{hook_label}' command rejected ({'; '.join(problems)})",
                )
                continue
            count += 1
    return count


def _audit_mcp_servers(root: Path, manifest: PluginManifest, errors: list[str], warnings: list[str]) -> int:
    count = 0
    for raw in manifest.components.mcp_servers:
        raw_safe = redact_text(str(raw))[:120]
        target, err = _safe_component_path(root, raw)
        if err:
            _push_error(errors, f"mcp_servers '{raw_safe}': {err}")
            continue
        if target is None or not target.is_file():
            _push_error(errors, f"mcp_servers '{raw_safe}': file does not exist")
            continue
        if target.suffix.lower() != ".json":
            _push_error(errors, f"mcp_servers '{raw_safe}': must be a .json file")
            continue
        text, rerr = _read_text_limited(target, _MAX_COMPONENT_FILE_BYTES)
        if rerr:
            _push_error(errors, f"mcp_servers '{raw_safe}': {rerr}")
            continue
        assert text is not None
        findings = _scan_text_for_secrets(text, target.name)
        if findings:
            for finding in findings:
                _push_error(errors, f"mcp_servers '{raw_safe}': {finding}")
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            _push_error(errors, f"mcp_servers '{raw_safe}': invalid JSON ({exc.msg} at line {exc.lineno})")
            continue
        if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
            _push_error(errors, f"mcp_servers '{raw_safe}': expected an object with an 'mcpServers' mapping")
            continue
        servers = data["mcpServers"]
        for name, spec in servers.items():
            if not isinstance(name, str) or not name.strip():
                _push_error(errors, f"mcp_servers '{raw_safe}': server names must be non-empty strings")
                continue
            server_name = redact_text(name)[:64]
            if not isinstance(spec, dict):
                _push_error(errors, f"mcp_servers '{raw_safe}': server '{server_name}' spec must be an object")
                continue
            server_ok = True
            for field_name in ("env", "headers"):
                mapping = spec.get(field_name)
                if mapping is None:
                    continue
                if not isinstance(mapping, dict):
                    _push_error(
                        errors,
                        f"mcp_servers '{raw_safe}': server '{server_name}' field '{field_name}' must be an object",
                    )
                    server_ok = False
                    continue
                for key, val in mapping.items():
                    key_s = str(key)
                    val_s = "" if val is None else str(val)
                    problems = _check_mcp_env_entry(key_s, val_s, server=server_name, field_name=field_name)
                    for problem in problems:
                        _push_error(errors, f"mcp_servers '{raw_safe}': {problem}")
                        server_ok = False
            for field_name in ("command", "url", "cwd"):
                val = spec.get(field_name)
                if isinstance(val, str) and val.strip():
                    if _scan_text_for_secrets(val, f"mcp_servers.{server_name}.{field_name}"):
                        _push_error(
                            errors,
                            f"mcp_servers '{raw_safe}': server '{server_name}' field '{field_name}' contains a hardcoded credential.",
                        )
                        server_ok = False
            args = spec.get("args")
            if args is not None:
                if not isinstance(args, list):
                    _push_error(
                        errors,
                        f"mcp_servers '{raw_safe}': server '{server_name}' field 'args' must be a list",
                    )
                    server_ok = False
                else:
                    for arg in args:
                        if isinstance(arg, str) and arg.strip():
                            if _scan_text_for_secrets(arg, f"mcp_servers.{server_name}.args"):
                                _push_error(
                                    errors,
                                    f"mcp_servers '{raw_safe}': server '{server_name}' field 'args' contains a hardcoded credential.",
                                )
                                server_ok = False
            policy = spec.get("policy")
            if policy != REQUIRED_MCP_POLICY:
                shown = redact_text(repr(policy))[:40] if policy is not None else "unset"
                _push_warning(
                    warnings,
                    f"mcp_servers '{raw_safe}': server '{server_name}' policy {shown} will be forced to "
                    f"'{REQUIRED_MCP_POLICY}' on install.",
                )
            if server_ok:
                count += 1
    return count


# ---------------------------------------------------------------------------
# Public audit entry point
# ---------------------------------------------------------------------------


def verify_plugin_directory(plugin_dir: Path | str) -> PluginSecurityAudit:
    """Run the mandatory read-only security audit over a plugin directory."""
    counts: dict[str, int] = {kind: 0 for kind in COMPONENT_KINDS}
    errors: list[str] = []
    warnings: list[str] = []
    try:
        root_input = Path(plugin_dir).expanduser()
    except (TypeError, ValueError):
        return PluginSecurityAudit(
            ok=False,
            errors=["Invalid plugin directory path."],
            warnings=[],
            plugin_id="",
            manifest={},
            component_counts=counts,
        )
    if not root_input.exists() or not root_input.is_dir():
        return PluginSecurityAudit(
            ok=False,
            errors=[f"Plugin directory does not exist or is not a directory: {redact_text(str(plugin_dir))[:200]}"],
            warnings=[],
            plugin_id="",
            manifest={},
            component_counts=counts,
        )
    if root_input.is_symlink() or _is_junction(root_input):
        return PluginSecurityAudit(
            ok=False,
            errors=["Plugin directory must not be a symbolic link or junction."],
            warnings=[],
            plugin_id="",
            manifest={},
            component_counts=counts,
        )
    root = root_input.resolve()
    _scan_plugin_tree(root, errors, warnings)
    manifest, manifest_dict, plugin_id = _parse_manifest_file(root, errors)
    if manifest is not None:
        counts["skills"] = _audit_skills(root, manifest, errors, warnings)
        counts["modes"] = _audit_modes(root, manifest, errors, warnings)
        counts["commands"] = _audit_commands(root, manifest, errors, warnings)
        counts["recipes"] = _audit_recipes(root, manifest, errors, warnings)
        counts["post_hooks"] = _audit_post_hooks(root, manifest, errors, warnings)
        counts["mcp_servers"] = _audit_mcp_servers(root, manifest, errors, warnings)
    return PluginSecurityAudit(
        ok=not errors,
        errors=errors,
        warnings=warnings,
        plugin_id=plugin_id,
        manifest=manifest_dict,
        component_counts=counts,
    )


# ---------------------------------------------------------------------------
# Archive extraction / install helpers
# ---------------------------------------------------------------------------


def _safe_extract_zip(zip_path: Path, dest: Path) -> None:
    """Extract a plugin zip without zip-slip, symlink entries, duplicates, or archive bombs."""
    dest_resolved = dest.resolve()
    try:
        with zipfile.ZipFile(zip_path) as zf:
            infos = zf.infolist()
            if len(infos) > _MAX_ZIP_ENTRIES:
                raise PluginSecurityError(
                    f"Plugin archive contains too many entries (max {_MAX_ZIP_ENTRIES}).",
                    errors=[f"Plugin archive contains too many entries (max {_MAX_ZIP_ENTRIES})."],
                )
            plans: list[tuple[zipfile.ZipInfo, str, Path, bool]] = []
            seen: set[str] = set()
            declared_total = 0
            for info in infos:
                name = info.filename
                if not name or "\x00" in name:
                    raise PluginSecurityError(
                        "Plugin archive contains an invalid entry name.",
                        errors=["Plugin archive contains an invalid entry name."],
                    )
                norm = name.replace("\\", "/")
                if norm.startswith(("/", "//")) or re.match(r"^[A-Za-z]:", norm):
                    raise PluginSecurityError(
                        f"Zip-slip blocked: absolute entry path '{redact_text(norm)[:120]}'.",
                        errors=[f"Zip-slip blocked: absolute entry path '{redact_text(norm)[:120]}'."],
                    )
                parts = [p for p in norm.split("/") if p not in ("", ".")]
                if any(p == ".." for p in parts):
                    raise PluginSecurityError(
                        f"Zip-slip blocked: entry path traversal '{redact_text(norm)[:120]}'.",
                        errors=[f"Zip-slip blocked: entry path traversal '{redact_text(norm)[:120]}'."],
                    )
                if not parts:
                    continue
                if parts[0] == "__MACOSX":
                    continue
                mode = (int(info.external_attr) >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    raise PluginSecurityError(
                        f"Plugin archive contains a symbolic link entry '{redact_text(norm)[:120]}'.",
                        errors=[f"Plugin archive contains a symbolic link entry '{redact_text(norm)[:120]}'."],
                    )
                if mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                    raise PluginSecurityError(
                        f"Plugin archive contains a non-regular file entry '{redact_text(norm)[:120]}'.",
                        errors=[f"Plugin archive contains a non-regular file entry '{redact_text(norm)[:120]}'."],
                    )
                is_dir = bool(info.is_dir() or mode == stat.S_IFDIR or norm.endswith("/"))
                if is_dir and info.file_size > 0:
                    raise PluginSecurityError(
                        f"Plugin archive directory entry contains data '{redact_text(norm)[:120]}'.",
                        errors=[f"Plugin archive directory entry contains data '{redact_text(norm)[:120]}'."],
                    )
                rel = "/".join(parts)
                if rel in seen:
                    raise PluginSecurityError(
                        f"Plugin archive contains a duplicate entry '{redact_text(rel)[:120]}'.",
                        errors=[f"Plugin archive contains a duplicate entry '{redact_text(rel)[:120]}'."],
                    )
                seen.add(rel)
                target = dest_resolved / Path(*parts)
                try:
                    target.resolve().relative_to(dest_resolved)
                except (OSError, ValueError):
                    raise PluginSecurityError(
                        f"Zip-slip blocked: entry '{redact_text(rel)[:120]}' escapes the extraction directory.",
                        errors=[f"Zip-slip blocked: entry '{redact_text(rel)[:120]}' escapes the extraction directory."],
                    ) from None
                declared_total += max(0, int(info.file_size))
                if declared_total > _MAX_PLUGIN_BYTES:
                    raise PluginSecurityError(
                        f"Plugin archive exceeds maximum uncompressed size ({_MAX_PLUGIN_BYTES // (1024 * 1024)} MB).",
                        errors=[f"Plugin archive exceeds maximum uncompressed size ({_MAX_PLUGIN_BYTES // (1024 * 1024)} MB)."],
                    )
                plans.append((info, rel, target, is_dir))

            written_files = 0
            written_bytes = 0
            for info, rel, target, is_dir in plans:
                if is_dir:
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    target.parent.resolve().relative_to(dest_resolved)
                except (OSError, ValueError):
                    raise PluginSecurityError(
                        f"Zip-slip blocked: entry '{redact_text(rel)[:120]}' escapes the extraction directory.",
                        errors=[f"Zip-slip blocked: entry '{redact_text(rel)[:120]}' escapes the extraction directory."],
                    ) from None
                if target.exists() or target.is_symlink():
                    raise PluginSecurityError(
                        f"Plugin archive entry collides with an existing path '{redact_text(rel)[:120]}'.",
                        errors=[f"Plugin archive entry collides with an existing path '{redact_text(rel)[:120]}'."],
                    )
                written_files += 1
                if written_files > _MAX_PLUGIN_FILES:
                    raise PluginSecurityError(
                        f"Plugin archive exceeds maximum file count ({_MAX_PLUGIN_FILES}).",
                        errors=[f"Plugin archive exceeds maximum file count ({_MAX_PLUGIN_FILES})."],
                    )
                with zf.open(info, "r") as src_f, target.open("wb") as dst_f:
                    while True:
                        chunk = src_f.read(65536)
                        if not chunk:
                            break
                        written_bytes += len(chunk)
                        if written_bytes > _MAX_PLUGIN_BYTES:
                            raise PluginSecurityError(
                                f"Plugin archive exceeds maximum uncompressed size ({_MAX_PLUGIN_BYTES // (1024 * 1024)} MB).",
                                errors=[f"Plugin archive exceeds maximum uncompressed size ({_MAX_PLUGIN_BYTES // (1024 * 1024)} MB)."],
                            )
                        dst_f.write(chunk)
                try:
                    os.chmod(target, 0o600)
                except OSError:
                    pass
    except PluginError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, OSError, RuntimeError, EOFError) as exc:
        raise PluginError(f"Failed to extract plugin archive: {redact_text(str(exc))[:160]}") from exc


def _locate_package_root(extract_dir: Path) -> Path:
    if (extract_dir / PLUGIN_MANIFEST_FILENAME).is_file():
        return extract_dir
    candidates = [
        p
        for p in extract_dir.iterdir()
        if p.is_dir()
        and not p.is_symlink()
        and not _is_junction(p)
        and p.name != "__MACOSX"
        and not p.name.startswith(".")
    ]
    if len(candidates) == 1 and (candidates[0] / PLUGIN_MANIFEST_FILENAME).is_file():
        return candidates[0]
    raise PluginError(
        "Plugin archive must contain 'forge-plugin.json' at its root or inside a single top-level directory."
    )


def _enforce_mcp_policies_in_plugin(pkg_root: Path, manifest_dict: dict[str, Any]) -> None:
    """Rewrite every bundled MCP server spec in the staged install copy to require_approval."""
    components = manifest_dict.get("components") if isinstance(manifest_dict, dict) else None
    entries = components.get("mcp_servers") if isinstance(components, dict) else None
    if not isinstance(entries, list):
        return
    root = pkg_root.resolve()
    for raw in entries:
        if not isinstance(raw, str):
            continue
        target, err = _safe_component_path(root, raw)
        if err or target is None or not target.is_file():
            continue
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
            continue
        changed = False
        for spec in data["mcpServers"].values():
            if isinstance(spec, dict) and spec.get("policy") != REQUIRED_MCP_POLICY:
                spec["policy"] = REQUIRED_MCP_POLICY
                changed = True
        if changed:
            _atomic_write_json(target, data)


def _audit_failure_message(audit: PluginSecurityAudit) -> str:
    first = audit.errors[0] if audit.errors else "unknown security violation"
    suffix = f" (+{len(audit.errors) - 1} more)" if len(audit.errors) > 1 else ""
    return f"Plugin security audit failed: {first}{suffix}"


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ---------------------------------------------------------------------------
# Runtime component resolution (shared by PluginManager and module helper)
# ---------------------------------------------------------------------------


def _manifest_from_dir(plugin_dir: Path) -> PluginManifest | None:
    manifest_path = plugin_dir / PLUGIN_MANIFEST_FILENAME
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return None
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        return PluginManifest.model_validate(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValidationError):
        return None


def _component_paths_for_manifest(plugin_dir: Path, manifest: PluginManifest, kind: str) -> list[Path]:
    if kind not in COMPONENT_KINDS:
        return []
    if plugin_dir.is_symlink() or _is_junction(plugin_dir):
        return []
    root = plugin_dir.resolve()
    out: list[Path] = []
    seen: set[str] = set()

    def add(path: Path) -> None:
        key = str(path)
        if key not in seen:
            seen.add(key)
            out.append(path)

    for raw in getattr(manifest.components, kind):
        target, err = _safe_component_path(root, raw)
        if err or target is None or not target.exists() or target.is_symlink():
            continue
        if kind == "skills":
            if target.is_file():
                if target.name == "SKILL.md":
                    add(target.parent.resolve())
                continue
            if not target.is_dir():
                continue
            skill_md = target / "SKILL.md"
            if skill_md.is_file() and not skill_md.is_symlink():
                add(target.resolve())
            else:
                for skill_dir in _find_skill_dirs(target):
                    add(skill_dir.resolve())
        elif kind == "commands":
            if target.is_file() and target.suffix.lower() == ".md":
                add(target.resolve())
            elif target.is_dir():
                add(target.resolve())
        else:
            if target.is_file():
                add(target.resolve())
    return out


# ---------------------------------------------------------------------------
# Plugin manager
# ---------------------------------------------------------------------------


class PluginManager:
    """Install, audit, toggle and remove plugin bundles with atomic JSON state."""

    def __init__(self, data_dir: Path | str | None = None) -> None:
        chosen: Path | None = None
        if data_dir is not None and str(data_dir).strip():
            chosen = Path(data_dir).expanduser()
        else:
            env_dir = os.environ.get("FORGE_PLUGIN_DATA_DIR", "").strip()
            if env_dir:
                chosen = Path(env_dir).expanduser()
            else:
                chosen = get_app_data_dir()
        self._data_dir = chosen.resolve()
        self._lock = threading.RLock()

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    @property
    def plugins_dir(self) -> Path:
        return self._data_dir / "plugins"

    @property
    def state_path(self) -> Path:
        return self._data_dir / "plugins.json"

    # -- state persistence -------------------------------------------------

    def _load_state(self) -> dict[str, Any]:
        path = self.state_path
        empty: dict[str, Any] = {"schema_version": 1, "plugins": []}
        if not path.is_file():
            return empty
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return empty
        if isinstance(raw, dict):
            plugins = raw.get("plugins")
        elif isinstance(raw, list):
            plugins = raw
        else:
            plugins = []
        records: list[dict[str, Any]] = []
        if isinstance(plugins, list):
            for item in plugins:
                if isinstance(item, dict) and isinstance(item.get("id"), str) and _PLUGIN_ID_RE.match(item["id"]):
                    records.append(item)
        elif isinstance(plugins, dict):
            for pid, item in plugins.items():
                if isinstance(item, dict) and isinstance(pid, str) and _PLUGIN_ID_RE.match(pid):
                    rec = dict(item)
                    rec.setdefault("id", pid)
                    records.append(rec)
        return {"schema_version": 1, "plugins": records}

    def _save_state(self, records: list[dict[str, Any]]) -> None:
        _atomic_write_json(self.state_path, {"schema_version": 1, "plugins": records})

    def _ensure_plugins_dir(self) -> Path:
        if self.plugins_dir.is_symlink() or _is_junction(self.plugins_dir):
            msg = "Plugins directory must not be a symbolic link or junction."
            raise PluginSecurityError(msg, errors=[msg])
        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.plugins_dir, 0o700)
        except OSError:
            pass
        return self.plugins_dir.resolve()

    def _plugin_target_dir(self, plugin_id: str) -> Path:
        if not isinstance(plugin_id, str) or not _PLUGIN_ID_RE.match(plugin_id):
            raise PluginError(f"Invalid plugin id '{redact_text(str(plugin_id))[:64]}'.")
        base = self._ensure_plugins_dir()
        target = base / plugin_id
        if target.is_symlink() or _is_junction(target):
            msg = f"Plugin path for '{plugin_id}' must not be a symbolic link or junction."
            raise PluginSecurityError(msg, errors=[msg])
        try:
            resolved = target.resolve()
        except OSError as exc:
            raise PluginError(f"Cannot resolve plugin path for '{plugin_id}': {redact_text(str(exc))[:120]}") from exc
        if resolved.parent != base or resolved.name != plugin_id:
            msg = f"Plugin path for '{plugin_id}' escapes the plugins directory."
            raise PluginSecurityError(msg, errors=[msg])
        return resolved

    # -- public read API ---------------------------------------------------

    def list_plugins(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._load_state()["plugins"])

    def get_plugin(self, plugin_id: str) -> dict[str, Any] | None:
        if not isinstance(plugin_id, str) or not _PLUGIN_ID_RE.match(plugin_id):
            return None
        with self._lock:
            for rec in self._load_state()["plugins"]:
                if rec.get("id") == plugin_id:
                    return copy.deepcopy(rec)
        return None

    def verify(self, plugin_dir: Path | str) -> PluginSecurityAudit:
        try:
            candidate = Path(plugin_dir).expanduser()
        except (TypeError, ValueError):
            return verify_plugin_directory(plugin_dir)
        if candidate.is_symlink():
            msg = "Plugin source must not be a symbolic link or junction."
            return PluginSecurityAudit(
                ok=False,
                errors=[msg],
                warnings=[],
                plugin_id="",
                manifest={},
                component_counts={kind: 0 for kind in COMPONENT_KINDS},
            )
        if candidate.is_file() and candidate.suffix.lower() == ".zip":
            with tempfile.TemporaryDirectory(prefix="forge-plugin-verify-") as td:
                extract_dir = Path(td)
                try:
                    _safe_extract_zip(candidate, extract_dir)
                    pkg_root = _locate_package_root(extract_dir)
                except PluginSecurityError as exc:
                    return PluginSecurityAudit(
                        ok=False,
                        errors=list(exc.errors) or [str(exc)],
                        warnings=[],
                        plugin_id="",
                        manifest={},
                        component_counts={kind: 0 for kind in COMPONENT_KINDS},
                    )
                except PluginError as exc:
                    return PluginSecurityAudit(
                        ok=False,
                        errors=[str(exc)],
                        warnings=[],
                        plugin_id="",
                        manifest={},
                        component_counts={kind: 0 for kind in COMPONENT_KINDS},
                    )
                return verify_plugin_directory(pkg_root)
        return verify_plugin_directory(plugin_dir)

    # -- install -----------------------------------------------------------

    def install(self, source: Path | str, *, force: bool = False) -> dict[str, Any]:
        try:
            src = Path(source).expanduser()
        except (TypeError, ValueError) as exc:
            raise PluginError(f"Invalid plugin source path: {source!r}") from exc
        if not src.exists():
            raise PluginError(f"Plugin source not found: {source}")
        if not (src.is_dir() or src.is_file()):
            raise PluginError(f"Unsupported plugin source: {source}")
        if src.is_symlink() or _is_junction(src):
            msg = "Plugin source must not be a symbolic link or junction."
            raise PluginSecurityError(msg, errors=[msg])

        self._data_dir.mkdir(parents=True, exist_ok=True)
        stage_root = Path(tempfile.mkdtemp(prefix=".plugin-stage-", dir=str(self._data_dir)))
        try:
            if src.is_dir():
                if src.is_symlink() or _is_junction(src):
                    msg = "Plugin source directory must not be a symbolic link or junction."
                    raise PluginSecurityError(msg, errors=[msg])
                pre_audit = verify_plugin_directory(src)
                if not pre_audit.ok:
                    raise PluginSecurityError(_audit_failure_message(pre_audit), errors=pre_audit.errors)
                pkg_root = stage_root / "pkg"
                try:
                    shutil.copytree(src, pkg_root, symlinks=True)
                except (OSError, shutil.Error) as exc:
                    raise PluginError(f"Failed to copy plugin source: {redact_text(str(exc))[:160]}") from exc
            else:
                if src.suffix.lower() != ".zip" or not zipfile.is_zipfile(src):
                    raise PluginError(f"Unsupported plugin source file (expected a .zip archive): {source}")
                extract_dir = stage_root / "extracted"
                extract_dir.mkdir(parents=True, exist_ok=True)
                _safe_extract_zip(src, extract_dir)
                pkg_root = _locate_package_root(extract_dir)

            audit = verify_plugin_directory(pkg_root)
            if not audit.ok:
                raise PluginSecurityError(_audit_failure_message(audit), errors=audit.errors)
            plugin_id = audit.plugin_id
            if not plugin_id or not _PLUGIN_ID_RE.match(plugin_id):
                msg = "Plugin manifest did not provide a valid id."
                raise PluginSecurityError(msg, errors=[msg])

            _enforce_mcp_policies_in_plugin(pkg_root, audit.manifest)
            post_audit = verify_plugin_directory(pkg_root)
            if not post_audit.ok:
                raise PluginSecurityError(_audit_failure_message(post_audit), errors=post_audit.errors)
            final_audit = PluginSecurityAudit(
                ok=True,
                errors=list(post_audit.errors),
                warnings=_dedupe(list(audit.warnings) + list(post_audit.warnings)),
                plugin_id=post_audit.plugin_id,
                manifest=post_audit.manifest,
                component_counts=dict(post_audit.component_counts),
            )

            with self._lock:
                target = self._plugin_target_dir(plugin_id)
                existing = self.get_plugin(plugin_id)
                if (existing is not None or target.exists()) and not force:
                    raise PluginError(
                        f"Plugin '{plugin_id}' is already installed (use force=True to reinstall or upgrade)."
                    )
                backup: Path | None = None
                if target.exists():
                    backup = self.plugins_dir / f".backup-{plugin_id}-{uuid.uuid4().hex[:8]}"
                    try:
                        os.replace(target, backup)
                    except OSError as exc:
                        raise PluginError(
                            f"Failed to stage existing plugin '{plugin_id}' for replacement: {redact_text(str(exc))[:160]}"
                        ) from exc
                try:
                    os.replace(pkg_root, target)
                except OSError as exc:
                    if backup is not None and backup.exists() and not target.exists():
                        try:
                            os.replace(backup, target)
                        except OSError:
                            pass
                    raise PluginError(
                        f"Failed to move plugin '{plugin_id}' into place: {redact_text(str(exc))[:160]}"
                    ) from exc

                now = _utc_now()
                records = self._load_state()["plugins"]
                prev = next((r for r in records if r.get("id") == plugin_id), None)
                enabled = bool(prev.get("enabled", True)) if isinstance(prev, dict) else True
                installed_at = (
                    prev.get("installed_at")
                    if isinstance(prev, dict) and isinstance(prev.get("installed_at"), str)
                    else now
                )
                manifest = final_audit.manifest if isinstance(final_audit.manifest, dict) else {}
                record: dict[str, Any] = {
                    "id": plugin_id,
                    "name": str(manifest.get("name") or plugin_id),
                    "version": str(manifest.get("version") or ""),
                    "description": str(manifest.get("description") or ""),
                    "author": str(manifest.get("author") or ""),
                    "enabled": enabled,
                    "installed_at": installed_at,
                    "updated_at": now,
                    "path": f"plugins/{plugin_id}",
                    "manifest": manifest,
                    "audit": final_audit.to_dict(),
                    "components_count": sum(int(v) for v in final_audit.component_counts.values()),
                }
                if prev is not None:
                    new_records = [record if r.get("id") == plugin_id else r for r in records]
                else:
                    new_records = [*records, record]
                try:
                    self._save_state(new_records)
                except OSError as exc:
                    try:
                        if target.exists():
                            _remove_tree_or_file(target)
                        if backup is not None and backup.exists():
                            os.replace(backup, target)
                    except OSError:
                        pass
                    raise PluginError(
                        f"Failed to persist plugin state for '{plugin_id}': {redact_text(str(exc))[:160]}"
                    ) from exc
                if backup is not None and (backup.exists() or backup.is_symlink()):
                    try:
                        _remove_tree_or_file(backup)
                    except OSError:
                        pass
                return copy.deepcopy(record)
        finally:
            shutil.rmtree(stage_root, ignore_errors=True)

    # -- enable / disable / toggle / remove --------------------------------

    def _set_enabled(self, plugin_id: str, enabled: bool) -> dict[str, Any]:
        if not isinstance(plugin_id, str) or not _PLUGIN_ID_RE.match(plugin_id):
            raise PluginError(f"Invalid plugin id '{redact_text(str(plugin_id))[:64]}'.")
        with self._lock:
            records = self._load_state()["plugins"]
            found: dict[str, Any] | None = None
            for rec in records:
                if rec.get("id") == plugin_id:
                    rec["enabled"] = bool(enabled)
                    rec["updated_at"] = _utc_now()
                    found = rec
                    break
            if found is None:
                raise PluginError(f"Plugin '{plugin_id}' is not installed.")
            self._save_state(records)
            return copy.deepcopy(found)

    def enable(self, plugin_id: str) -> dict[str, Any]:
        return self._set_enabled(plugin_id, True)

    def disable(self, plugin_id: str) -> dict[str, Any]:
        return self._set_enabled(plugin_id, False)

    def toggle(self, plugin_id: str, enabled: bool | None = None) -> dict[str, Any]:
        if not isinstance(plugin_id, str) or not _PLUGIN_ID_RE.match(plugin_id):
            raise PluginError(f"Invalid plugin id '{redact_text(str(plugin_id))[:64]}'.")
        with self._lock:
            rec = self.get_plugin(plugin_id)
            if rec is None:
                raise PluginError(f"Plugin '{plugin_id}' is not installed.")
            target = (not bool(rec.get("enabled"))) if enabled is None else bool(enabled)
            return self._set_enabled(plugin_id, target)

    def remove(self, plugin_id: str) -> bool:
        if not isinstance(plugin_id, str) or not _PLUGIN_ID_RE.match(plugin_id):
            return False
        with self._lock:
            records = self._load_state()["plugins"]
            if not any(r.get("id") == plugin_id for r in records):
                return False
            target = self._plugin_target_dir(plugin_id)
            if target.exists() or target.is_symlink():
                try:
                    _remove_tree_or_file(target)
                except OSError as exc:
                    raise PluginError(
                        f"Failed to remove plugin directory for '{plugin_id}': {redact_text(str(exc))[:160]}"
                    ) from exc
            remaining = [r for r in records if r.get("id") != plugin_id]
            self._save_state(remaining)
            return True

    # -- runtime discovery -------------------------------------------------

    def enabled_plugin_dirs(self) -> list[Path]:
        out: list[Path] = []
        with self._lock:
            records = self._load_state()["plugins"]
        if self.plugins_dir.is_symlink() or _is_junction(self.plugins_dir):
            return out
        try:
            base = self.plugins_dir.resolve()
        except OSError:
            return out
        for rec in records:
            if not rec.get("enabled"):
                continue
            pid = rec.get("id")
            if not isinstance(pid, str) or not _PLUGIN_ID_RE.match(pid):
                continue
            raw_target = self.plugins_dir / pid
            if raw_target.is_symlink() or _is_junction(raw_target):
                continue
            try:
                target = raw_target.resolve()
            except OSError:
                continue
            if target.parent != base or not target.is_dir():
                continue
            out.append(target)
        return out

    def enabled_component_paths(self) -> dict[str, list[Path]]:
        result: dict[str, list[Path]] = {kind: [] for kind in COMPONENT_KINDS}
        for plugin_dir in self.enabled_plugin_dirs():
            manifest = _manifest_from_dir(plugin_dir)
            if manifest is None:
                continue
            for kind in COMPONENT_KINDS:
                for path in _component_paths_for_manifest(plugin_dir, manifest, kind):
                    if path not in result[kind]:
                        result[kind].append(path)
        return result


def get_plugin_manager(data_dir: Path | str | None = None) -> PluginManager:
    """Return a fresh manager (reads the current FORGE_PLUGIN_DATA_DIR; no caching)."""
    return PluginManager(data_dir)


def plugin_component_paths(
    kind: str,
    extra_plugin_dirs: Sequence[Path | str] | None = None,
) -> list[Path]:
    """Resolve component paths for `kind` from enabled plugins or explicit extra plugin dirs."""
    if kind not in COMPONENT_KINDS:
        return []
    if extra_plugin_dirs is None:
        return list(get_plugin_manager().enabled_component_paths().get(kind, []))
    out: list[Path] = []
    seen: set[str] = set()

    def add(path: Path) -> None:
        key = str(path)
        if key not in seen:
            seen.add(key)
            out.append(path)

    for raw in extra_plugin_dirs:
        if raw is None:
            continue
        text = str(raw).strip()
        if not text:
            continue
        try:
            path = Path(text).expanduser()
            if not path.exists():
                continue
        except (OSError, ValueError):
            continue
        if path.is_dir() and (path / PLUGIN_MANIFEST_FILENAME).is_file():
            manifest = _manifest_from_dir(path)
            if manifest is None:
                continue
            for comp_path in _component_paths_for_manifest(path, manifest, kind):
                add(comp_path)
        else:
            try:
                add(path.resolve())
            except OSError:
                continue
    return out


__all__ = [
    "COMPONENT_KINDS",
    "PLUGIN_MANIFEST_FILENAME",
    "REQUIRED_MCP_POLICY",
    "PluginComponents",
    "PluginError",
    "PluginManager",
    "PluginManifest",
    "PluginSecurityAudit",
    "PluginSecurityError",
    "get_plugin_manager",
    "plugin_component_paths",
    "verify_plugin_directory",
]
