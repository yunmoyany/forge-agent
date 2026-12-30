"""Tamper-evident hash-chained audit ledger core.

Every entry is linked to its predecessor with
`SHA-256(prev_hash + canonical_json(payload))`. All detail data is redacted
before hashing so persisted rows never contain plaintext credentials and the
hash chain stays verifiable. Exports (JSONL/CSV) are redacted again and CSV
cells are protected against spreadsheet formula injection.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable

from forge_agent.core.redaction import _SENSITIVE_DICT_KEY_RE, redact_text

AUDIT_GENESIS_HASH = "0" * 64
AUDIT_EVENT_TYPES = (
    "approval_decided",
    "policy_denied",
    "file_mutated",
    "mcp_policy_changed",
    "handoff_adopted",
    "ci_gate_result",
    "run_completed",
    "quota_exceeded",
    "auth_failed",
)

_AUDIT_OUTCOMES = frozenset({"ok", "denied", "rejected", "error"})
_EVENT_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_MAX_DETAIL_DEPTH = 6
_MAX_DETAIL_ITEMS = 200
_MAX_DETAIL_STRING = 2000
_MAX_DETAIL_KEY = 200
_CSV_FORMULA_PREFIXES = frozenset({"=", "+", "-", "@", "\t", "\r"})
_CSV_HEADER = (
    "seq",
    "id",
    "ts",
    "actor",
    "session_id",
    "event_type",
    "resource",
    "outcome",
    "detail",
    "prev_hash",
    "entry_hash",
)


class AuditError(ValueError):
    """Raised for invalid audit events, stores, formats, or verification inputs."""


def canonical_json(obj: Any) -> str:
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    return hashlib.sha256((prev_hash + canonical_json(payload)).encode("utf-8")).hexdigest()


def _is_sensitive_dict_key(raw_key: str) -> bool:
    stripped = raw_key.strip()
    # Split camelCase / PascalCase so keys such as ``userAuthToken``,
    # ``myApiKey``, ``jwtSecret`` and ``userPassphrase`` are inspected as
    # their word components rather than one opaque token.
    camel = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", stripped)
    camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", camel)
    variants = {stripped, stripped.replace("-", "_"), camel, camel.replace("-", "_")}
    for variant in variants:
        if _SENSITIVE_DICT_KEY_RE.search(variant):
            return True
    norm = camel.lower()
    segments = [part for part in re.split(r"[^a-z0-9]+", norm) if part]
    if "jwt" in segments or "passphrase" in segments:
        return True
    for index in range(len(segments) - 1):
        if segments[index] == "pass" and segments[index + 1] == "phrase":
            return True
    compact = re.sub(r"[^a-z0-9]+", "_", norm).strip("_")
    if compact == "token" or compact.endswith("_token"):
        return True
    # Also treat `<sensitive-name>_key` (a sensitive name with a `_key`
    # suffix) as sensitive.
    if compact.endswith("_key"):
        prefix_norm = compact[:-4]
        if prefix_norm == "token" or prefix_norm.endswith("_token"):
            return True
        if _SENSITIVE_DICT_KEY_RE.search(prefix_norm) or "jwt" in prefix_norm.split("_"):
            return True
    return False


def _is_empty_sensitive_value(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return value == ""
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return len(value) == 0
    return False


def _sanitize_value(value: Any, depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        return redact_text(str(value))[:_MAX_DETAIL_STRING]
    if isinstance(value, str):
        return redact_text(value)[:_MAX_DETAIL_STRING]
    if isinstance(value, (dict, list, tuple)):
        if depth >= _MAX_DETAIL_DEPTH:
            return "[TRUNCATED:max_depth]"
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for index, (key, item) in enumerate(value.items()):
                if index >= _MAX_DETAIL_ITEMS:
                    break
                raw_key_str = str(key)
                clean_key = redact_text(raw_key_str)[:_MAX_DETAIL_KEY]
                if _is_sensitive_dict_key(raw_key_str) and not _is_empty_sensitive_value(item):
                    if isinstance(item, str) and item.startswith("[REDACTED:"):
                        cleaned[clean_key] = item[:_MAX_DETAIL_STRING]
                    else:
                        cleaned[clean_key] = "[REDACTED:secret_field]"
                else:
                    cleaned[clean_key] = _sanitize_value(item, depth + 1)
            return cleaned
        items = list(value)[:_MAX_DETAIL_ITEMS]
        return [_sanitize_value(item, depth + 1) for item in items]
    return redact_text(str(value))[:_MAX_DETAIL_STRING]


def _sanitize_detail(detail: Any) -> dict[str, Any]:
    if detail is None:
        detail = {}
    cleaned = _sanitize_value(detail, 0)
    if not isinstance(cleaned, dict):
        cleaned = {"value": cleaned}
    return cleaned


def record_audit_event(
    store: Any,
    *,
    event_type: str,
    actor: str = "local",
    session_id: str = "",
    resource: str = "",
    outcome: str = "ok",
    detail: dict[str, Any] | None = None,
    ts: str | None = None,
    entry_id: str | None = None,
) -> dict[str, Any]:
    if store is None:
        raise AuditError("An audit store is required to record audit events.")
    if not isinstance(event_type, str):
        raise AuditError("event_type must be a string.")
    clean_event_type = event_type.strip()
    if not _EVENT_TYPE_RE.fullmatch(clean_event_type):
        raise AuditError(
            f"Invalid audit event_type '{event_type[:80]}': expected "
            "^[a-z][a-z0-9_]{0,63}$."
        )
    if not isinstance(outcome, str) or outcome not in _AUDIT_OUTCOMES:
        raise AuditError(
            f"Invalid audit outcome '{str(outcome)[:40]}': expected one of "
            "ok, denied, rejected, error."
        )

    raw_actor = "" if actor is None else str(actor).strip()
    clean_actor = redact_text(raw_actor)[:100] or "local"
    clean_session_id = "" if session_id is None else str(session_id)[:100]
    raw_resource = "" if resource is None else str(resource)
    clean_resource = redact_text(raw_resource)[:500]
    clean_ts = (
        str(ts)
        if ts is not None and str(ts).strip()
        else datetime.now(timezone.utc).isoformat()
    )
    clean_entry_id = (
        str(entry_id)
        if entry_id is not None and str(entry_id).strip()
        else f"aud_{uuid.uuid4().hex[:16]}"
    )
    sanitized_detail = _sanitize_detail(detail)
    try:
        detail_json = canonical_json(sanitized_detail)
    except (TypeError, ValueError) as exc:
        raise AuditError(f"Audit detail is not canonical JSON serializable: {exc}") from exc

    append_fn = getattr(store, "append_audit_entry", None)
    if not callable(append_fn):
        raise AuditError("Audit store does not implement append_audit_entry().")

    def _build_row(prev_hash: str) -> dict[str, Any]:
        payload = {
            "id": clean_entry_id,
            "ts": clean_ts,
            "actor": clean_actor,
            "session_id": clean_session_id,
            "event_type": clean_event_type,
            "resource": clean_resource,
            "outcome": outcome,
            "detail_json": detail_json,
            "prev_hash": prev_hash,
        }
        entry_hash = compute_entry_hash(prev_hash, payload)
        return {**payload, "entry_hash": entry_hash}

    return append_fn(_build_row, genesis_hash=AUDIT_GENESIS_HASH)


def _iter_sqlite_audit_rows(store: Any, connect: Any) -> Iterable[Any]:
    """Keyset-paginate the full audit table without the list API's row cap."""
    page_size = 1000
    # Start below any valid SQLite INTEGER so a tampered zero/negative seq is
    # still visited and reported by the strict monotonicity check.
    last_seq = -(2**63)
    row_mapper = getattr(store, "_row_to_audit_entry", None)
    with connect() as conn:
        while True:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                (last_seq, page_size),
            ).fetchall()
            if not rows:
                return
            for raw in rows:
                raw_dict = dict(raw)
                yield row_mapper(raw) if callable(row_mapper) else raw_dict
            next_seq = rows[-1]["seq"]
            try:
                last_seq = int(next_seq)
            except (TypeError, ValueError):
                return


def _iter_audit_entries(store_or_entries: Any) -> Iterable[Any]:
    """Yield every audit row from a store (cursor paginated) or an iterable."""
    connect = getattr(store_or_entries, "_connect", None)
    if callable(connect):
        try:
            yielded = False
            for row in _iter_sqlite_audit_rows(store_or_entries, connect):
                yielded = True
                yield row
            return
        except sqlite3.Error:
            # A lightweight fake store may expose an unrelated ``_connect``;
            # fall through to its public listing API instead.
            if yielded:
                raise
    lister = getattr(store_or_entries, "list_audit_entries", None)
    if callable(lister):
        page_size = 1000
        offset = 0
        previous_signature: Any = None
        while True:
            page = list(lister(ascending=True, limit=page_size, offset=offset) or [])
            if not page:
                return
            for row in page:
                yield row
            if len(page) < page_size:
                return
            signature = tuple(
                (row.get("seq"), row.get("id"), row.get("entry_hash"))
                if isinstance(row, dict)
                else id(row)
                for row in (page[0], page[-1])
            )
            if signature == previous_signature:
                return
            previous_signature = signature
            offset += len(page)
    if store_or_entries is None:
        raise AuditError("verify_audit_chain requires a store or an iterable of entries.")
    try:
        yield from store_or_entries
    except TypeError as exc:
        raise AuditError("verify_audit_chain requires a store or an iterable of entries.") from exc


def _row_seq(row: Any) -> Any:
    if isinstance(row, dict):
        return row.get("seq")
    return None


def verify_audit_chain(
    store_or_entries: Any,
    *,
    genesis_hash: str = AUDIT_GENESIS_HASH,
) -> dict[str, Any]:
    total = 0
    checked = 0
    head_hash = genesis_hash
    expected_prev = genesis_hash
    previous_seq: int | None = None
    failure: dict[str, Any] | None = None

    for row in _iter_audit_entries(store_or_entries):
        total += 1
        if isinstance(row, dict):
            raw_head = row.get("entry_hash", "")
            head_hash = raw_head if isinstance(raw_head, str) else str(raw_head)
        else:
            head_hash = ""
        if failure is not None:
            continue
        if not isinstance(row, dict):
            failure = {
                "tampered_seq": None,
                "first_bad_seq": None,
                "reason": "invalid_entry",
            }
            continue
        seq = row.get("seq")
        seq_num: int | None = None
        if isinstance(seq, bool):
            seq_num = None
        elif isinstance(seq, int):
            seq_num = seq
        elif isinstance(seq, str):
            try:
                seq_num = int(seq.strip())
            except ValueError:
                seq_num = None
        if seq_num is None:
            failure = {
                "tampered_seq": seq,
                "first_bad_seq": seq,
                "reason": "invalid_entry",
            }
            continue
        if previous_seq is not None and seq_num <= previous_seq:
            failure = {
                "tampered_seq": seq,
                "first_bad_seq": seq,
                "reason": "seq_not_increasing",
            }
            continue
        row_prev = row.get("prev_hash", "")
        if row_prev != expected_prev:
            failure = {
                "tampered_seq": seq,
                "first_bad_seq": seq,
                "reason": "prev_hash_mismatch",
            }
            continue
        raw_detail_json = row.get("detail_json", "")
        if not isinstance(raw_detail_json, str):
            failure = {
                "tampered_seq": seq,
                "first_bad_seq": seq,
                "reason": "entry_hash_mismatch",
            }
            continue
        payload = {
            "id": row.get("id", ""),
            "ts": row.get("ts", ""),
            "actor": row.get("actor", ""),
            "session_id": row.get("session_id", ""),
            "event_type": row.get("event_type", ""),
            "resource": row.get("resource", ""),
            "outcome": row.get("outcome", ""),
            "detail_json": raw_detail_json,
            "prev_hash": row_prev,
        }
        try:
            expected_hash = compute_entry_hash(expected_prev, payload)
        except Exception:
            expected_hash = ""
        if row.get("entry_hash") != expected_hash:
            failure = {
                "tampered_seq": seq,
                "first_bad_seq": seq,
                "reason": "entry_hash_mismatch",
            }
            continue
        checked += 1
        previous_seq = seq_num
        expected_prev = row.get("entry_hash", "")

    if total == 0:
        return {
            "valid": True,
            "total": 0,
            "checked": 0,
            "tampered_seq": None,
            "first_bad_seq": None,
            "reason": "",
            "head_hash": genesis_hash,
            "genesis_hash": genesis_hash,
        }
    if failure is not None:
        return {
            "valid": False,
            "total": total,
            "checked": checked,
            **failure,
            "head_hash": head_hash,
            "genesis_hash": genesis_hash,
        }
    return {
        "valid": True,
        "total": total,
        "checked": checked,
        "tampered_seq": None,
        "first_bad_seq": None,
        "reason": "",
        "head_hash": head_hash,
        "genesis_hash": genesis_hash,
    }


def _raw_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _redacted_str(value: Any) -> str:
    return redact_text(_raw_str(value))


def _entry_to_export_dict(row: dict[str, Any]) -> dict[str, Any]:
    detail = row.get("detail")
    if not isinstance(detail, dict):
        raw_detail = row.get("detail_json", "{}")
        try:
            parsed = json.loads(raw_detail) if isinstance(raw_detail, str) and raw_detail else {}
        except (TypeError, ValueError):
            parsed = {}
        detail = parsed if isinstance(parsed, dict) else {}
    clean_detail = _sanitize_detail(detail)
    try:
        seq = int(row.get("seq") or 0)
    except (TypeError, ValueError):
        seq = 0
    return {
        "seq": seq,
        "id": _raw_str(row.get("id")),
        "ts": _raw_str(row.get("ts")),
        "actor": _redacted_str(row.get("actor")),
        "session_id": _redacted_str(row.get("session_id")),
        "event_type": _redacted_str(row.get("event_type")),
        "resource": _redacted_str(row.get("resource")),
        "outcome": _redacted_str(row.get("outcome")),
        "detail": clean_detail,
        "prev_hash": _raw_str(row.get("prev_hash")),
        "entry_hash": _raw_str(row.get("entry_hash")),
    }


def export_audit_jsonl(entries: Iterable[dict[str, Any]]) -> str:
    lines: list[str] = []
    for row in entries:
        if not isinstance(row, dict):
            continue
        export_dict = _entry_to_export_dict(row)
        lines.append(
            json.dumps(
                export_dict,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
        )
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if not text:
        return text

    def _dangerous(line: str) -> bool:
        # Leading TAB/CR are formula-leading prefixes in spreadsheet apps themselves,
        # so check them before lstrip() removes them from the candidate string.
        if line[:1] in ("\t", "\r"):
            return True
        candidate = line.lstrip(" \t\r\n\"'")
        return bool(candidate and candidate[0] in _CSV_FORMULA_PREFIXES)

    if _dangerous(text):
        return "'" + text
    for line in text.splitlines():
        if _dangerous(line):
            return "'" + text
    return text


def export_audit_csv(entries: Iterable[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(_CSV_HEADER)
    for row in entries:
        if not isinstance(row, dict):
            continue
        export_dict = _entry_to_export_dict(row)
        detail_text = canonical_json(export_dict["detail"])
        writer.writerow(
            [
                str(int(export_dict["seq"])),
                _csv_safe(export_dict["id"]),
                _csv_safe(export_dict["ts"]),
                _csv_safe(export_dict["actor"]),
                _csv_safe(export_dict["session_id"]),
                _csv_safe(export_dict["event_type"]),
                _csv_safe(export_dict["resource"]),
                _csv_safe(export_dict["outcome"]),
                _csv_safe(detail_text),
                _csv_safe(export_dict["prev_hash"]),
                _csv_safe(export_dict["entry_hash"]),
            ]
        )
    return buf.getvalue()


def export_audit(entries: Iterable[dict[str, Any]], fmt: str) -> str:
    key = str(fmt or "").strip().lower()
    if key == "jsonl":
        return export_audit_jsonl(entries)
    if key == "csv":
        return export_audit_csv(entries)
    raise AuditError(
        f"Unsupported audit export format '{str(fmt)[:40]}': expected 'jsonl' or 'csv'."
    )
