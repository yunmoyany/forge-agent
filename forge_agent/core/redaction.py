"""Zero-dependency Secret & Credential Redaction Engine.

Scrubs API keys, cloud credentials, private keys, Bearer tokens, URL passwords, and sensitive
environment assignments before tool outputs enter cloud LLM prompts, SQLite logs, OTel spans,
or exported HTML trajectory replays.
"""

from __future__ import annotations

import re
from typing import Any

# Ordered from most specific/multi-line to general patterns
_SECRET_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:private_key]",
    ),
    (
        # Truncated PEM: a BEGIN marker with no matching END block. Redact
        # everything that follows so partial key material never reaches logs.
        "private_key_truncated",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*$"),
        "[REDACTED:private_key]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        "[REDACTED:github_token]",
    ),
    (
        "aws_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED:aws_key]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "[REDACTED:slack_token]",
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "[REDACTED:google_api_key]",
    ),
    (
        "api_key",
        re.compile(r"\bsk-(?:proj-|ant-api\d+-|sp-|ws-|live-|test-)?[A-Za-z0-9._-]{20,}(?![A-Za-z0-9._-])"),
        "[REDACTED:api_key]",
    ),
    (
        # Header / JSON form such as `X-Api-Key: <secret>` or `"x-api-key": "..."`.
        # The hyphenated header name needs its own pattern (env_secret below only
        # understands underscore-style variable names and word boundaries).
        "api_key_header",
        re.compile(
            r"(\bX-Api-Key\b['\"]?\s*[:=]\s*['\"]?)(?!\[REDACTED:)([^'\"\s\r\n,;}\]]{4,})",
            re.IGNORECASE,
        ),
        r"\1[REDACTED:api_key_header]",
    ),
    (
        "basic_auth",
        re.compile(
            r"(\bAuthorization\b['\"]?\s*[:=]\s*['\"]?Basic\s+)(?!\[REDACTED:)([A-Za-z0-9+/=._~-]{4,})",
            re.IGNORECASE,
        ),
        r"\1[REDACTED:basic_auth]",
    ),
    (
        # Quoted Cookie / Set-Cookie values (JSON or `Cookie: "value"`): keep
        # the surrounding quotes and redact the whole cookie value.
        "cookie_header",
        re.compile(
            r"(\b(?:Set-)?Cookie\b['\"]?\s*:\s*['\"])(?!\[REDACTED:)([^'\"\r\n]+)(['\"])",
            re.IGNORECASE,
        ),
        r"\1[REDACTED:cookie]\3",
    ),
    (
        # Plain HTTP header line: `Cookie: a=b; ...` / `Set-Cookie: a=b; ...`.
        # Never matches `document.cookie = ...` (requires a colon, and the
        # lookbehind rejects a leading dot).
        "cookie_header",
        re.compile(
            r"((?<![\w.-])(?:Set-)?Cookie\b['\"]?\s*:\s*)"
            r"(?!\s*(?:['\"]|\[REDACTED:))([^\r\n]+?)(\r?)$",
            re.IGNORECASE | re.MULTILINE,
        ),
        r"\1[REDACTED:cookie]\3",
    ),
    (
        # URL query parameters carrying credentials, e.g. `?token=...`,
        # `&access_token=...`, `&api_key=...`. Only the parameter value is
        # replaced so the rest of the URL stays usable for diagnostics.
        "url_query_secret",
        re.compile(
            r"([?&](?:amp;)?(?:access[_\-]?token|refresh[_\-]?token|id[_\-]?token|"
            r"auth[_\-]?token|session[_\-]?token|token|api[_\-]?key)=)"
            r"(?!\[REDACTED:)([^&#\s'\"<>]+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED:url_query]",
    ),
    (
        "bearer_token",
        re.compile(r"(\bBearer\s+)(?!\[REDACTED:)[A-Za-z0-9._~+/=-]{16,}(?![A-Za-z0-9._~+/=-])", re.IGNORECASE),
        r"\1[REDACTED:bearer_token]",
    ),
    (
        "url_credentials",
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)(?!\[REDACTED:)([^/\s@]{4,})(@)"),
        r"\1[REDACTED:url_credentials]\3",
    ),
    (
        "env_secret",
        re.compile(
            r"(['\"]?\b[A-Z0-9_-]*(?:API_?KEY|SECRET_?KEY|ACCESS_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN|REFRESH_?TOKEN|PRIVATE_?KEY|PASSWORD|PASSWD|CLIENT_?SECRET)\b['\"]?\s*[:=]\s*['\"]?)(?!\[REDACTED:)([^'\"\s\r\n,}\]]{8,})(['\"]?)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED:env_secret]\3",
    ),
)

_SENSITIVE_DICT_KEY_RE = re.compile(
    r"(?:^|[_-])(?:api_?key|secret|secret_?key|access_?key|auth_?token|access_?token|refresh_?token|"
    r"bearer|private_?key|password|passwd|client_?secret|authorization|cookie|credential|x-api-key)$",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact known secrets and credentials from `text`.

    Returns `(redacted_text, total_replacements)`. Idempotent on already-redacted text.
    """
    if not text:
        return text, 0
    out = text
    total = 0
    for _kind, pattern, repl in _SECRET_RULES:
        out, n = pattern.subn(repl, out)
        total += n
    return out, total


def redact_text(text: str) -> str:
    """Convenience wrapper returning only the redacted string."""
    cleaned, _ = redact_secrets(text)
    return cleaned


def format_redaction_notice(count: int) -> str:
    """Build a concise, cache-friendly suffix explaining in-transit secret masking to the LLM.

    Prevents the model from mistaking `[REDACTED:...]` placeholders in `read_file`/`run_bash`
    output for literal on-disk file content or corrupted test fixtures.
    """
    if count <= 0:
        return ""
    return (
        f"\n[Security Redaction Notice: ForgeAgent masked {count} credential-like pattern(s) "
        "as [REDACTED:...] in this tool output before sending to the LLM. "
        "The underlying file/stdout on disk was NOT modified — do NOT treat [REDACTED:...] "
        "as literal file text, do NOT debug it as a test failure, and anchor edit_file old_text on unredacted lines.]"
    )


def redact_value(value: Any) -> Any:
    """Recursively redact secrets inside strings, dicts, and lists (for trace/OTel metadata)."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _SENSITIVE_DICT_KEY_RE.search(k.strip()) and isinstance(v, str) and v.strip():
                out[k] = "[REDACTED:secret_field]" if not v.startswith("[REDACTED:") else v
            else:
                out[k] = redact_value(v)
        return out
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_value(v) for v in value)
    return value
