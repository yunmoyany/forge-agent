#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ForgeAgent v0.68.0 audit hash chain, bearer auth, daily quota, remote client and export security verification.

Standalone, deterministic, fully offline harness for the v0.68.0 enterprise
audit ledger / Bearer auth / tenant daily USD quota / remote daemon client.
It never calls a real LLM, never touches the network (httpx.MockTransport only),
never runs live tests and never writes into the repository: every database,
workspace and CLI working directory lives under a fresh temporary directory that
is removed at the end.

Exit codes:
  0  all checks passed (observations allowed unless --strict-p3 is given)
  1  at least one FAIL, or --strict-p3 with at least one observation
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
TMP_ROOT = Path(tempfile.mkdtemp(prefix="forge-v68-security-"))
DATA_DIR = TMP_ROOT / "data"
WS = TMP_ROOT / "ws"
CLI_CWD = TMP_ROOT / "cli_cwd"
RUN_CWD = TMP_ROOT / "run_cwd"
CLI_DB = DATA_DIR / "cli.db"

VERBOSE = False
RESULTS: list[tuple[str, str, bool, str]] = []
OBSERVATIONS: list[str] = []
SKIPPED: list[tuple[str, str, str]] = []

# Synthetic credentials are assembled at runtime and never written verbatim.
SECRET_SK = "sk-" + "proj-" + "V68synth" + "QwErTyUiOpAsDfGhJkLzXcVbNm"
SECRET_GHP = "ghp_" + "V68SynthB2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7"
SECRET_BEARER = "Bearer " + "eyJvNjgiOiJIUzI1NiJ9" + ".V68SyntheticBearerTokenAbCdEf"
SECRET_AWS = "AKIA" + "V68SYN" + "B2C3D4E5F6"
SECRET_PW = "V68synth" + "Pw" + "Qz7Lm2Xr9Tp4Kd8Nw"
SECRETS = (SECRET_SK, SECRET_GHP, SECRET_BEARER, SECRET_AWS, SECRET_PW)
API_TOKEN = "v68-" + "synth-api-" + "token-" + "7f3a9c2e5b104d68"


def _prepare_environment() -> None:
    for directory in (DATA_DIR, WS / ".forge" / "recipes", CLI_CWD, RUN_CWD):
        directory.mkdir(parents=True, exist_ok=True)
    for key in (
        "OPENAI_API_KEY",
        "FORGE_API_KEY",
        "FORGE_API_TOKEN",
        "FORGE_FALLBACK_API_KEY",
        "DEEPSEEK_API_KEY",
        "FORGE_DB_PATH",
        "FORGE_REMOTE_URL",
        "FORGE_TENANT_DAILY_COST_USD",
        "FORGE_ENABLE_SCHEDULER",
    ):
        os.environ.pop(key, None)
    os.environ["FORGE_DATA_DIR"] = str(DATA_DIR)
    os.environ["FORGE_PLUGIN_DATA_DIR"] = str(DATA_DIR)
    os.environ["NO_COLOR"] = "1"
    os.environ["TERM"] = "dumb"
    os.environ["PYTHONUTF8"] = "1"
    os.chdir(RUN_CWD)
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))


_prepare_environment()

import httpx  # noqa: E402

from forge_agent.config import Settings  # noqa: E402
from forge_agent.core import audit as audit_mod  # noqa: E402
from forge_agent.core.audit import (  # noqa: E402
    AUDIT_GENESIS_HASH,
    AuditError,
    canonical_json,
    compute_entry_hash,
    export_audit,
    export_audit_csv,
    export_audit_jsonl,
    record_audit_event,
    verify_audit_chain,
)
from forge_agent.storage.store import SessionStore  # noqa: E402

(WS / ".forge" / "recipes" / "v68-demo.yaml").write_text(
    "name: v68-demo\n"
    "description: synthetic demo recipe for audit verification\n"
    "steps:\n"
    "  - prompt: Report the workspace status.\n",
    encoding="utf-8",
)


# ---------------------------------------------------------------------------
# Result recording helpers
# ---------------------------------------------------------------------------


def expect(condition: Any, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def expect_raises(exc_type: type[BaseException], fn: Callable[[], Any], label: str) -> None:
    try:
        fn()
    except exc_type:
        return
    except Exception as exc:  # noqa: BLE001
        raise AssertionError(
            f"{label}: raised {type(exc).__name__} instead of {exc_type.__name__}: {exc}"
        ) from exc
    raise AssertionError(f"{label}: did not raise {exc_type.__name__}")


def record(name: str, ok: bool, detail: str, group: str) -> None:
    RESULTS.append((group, name, bool(ok), detail))
    tag = "PASS" if ok else "FAIL"
    if VERBOSE or not ok:
        print(f"[{tag}] {group} :: {name} -- {detail}", flush=True)
    else:
        print(f"[{tag}] {group} :: {name}", flush=True)


def skip(name: str, group: str, reason: str) -> None:
    SKIPPED.append((group, name, reason))
    print(f"[SKIP] {group} :: {name} -- {reason}", flush=True)


def observe(name: str, detail: str) -> None:
    OBSERVATIONS.append(f"{name}: {detail}")
    print(f"[OBSERVE] {name} -- {detail}", flush=True)


def run_check(name: str, group: str, fn: Callable[[], str]) -> None:
    try:
        detail = fn() or "ok"
    except Exception as exc:  # noqa: BLE001
        detail = f"{type(exc).__name__}: {exc}"
        record(name, False, detail, group)
        if VERBOSE:
            print(traceback.format_exc(limit=6), flush=True)
        return
    record(name, True, detail, group)


def expect_no_secret(text: str, label: str) -> None:
    for secret in SECRETS:
        expect(secret not in text, f"{label} leaks synthetic secret prefix {secret[:6]}...")


def _leftover_tasks() -> list[str]:
    current = asyncio.current_task()
    leftovers: list[str] = []
    for task in asyncio.all_tasks():
        if task is current or task.done():
            continue
        name = task.get_name()
        if name.startswith("forge-") or "v68" in name.lower():
            leftovers.append(name)
    return leftovers


def run_async_check(coro: Any) -> str:
    async def wrapper() -> str:
        result = await coro
        leftovers = _leftover_tasks()
        expect(not leftovers, f"leftover background tasks after check: {leftovers}")
        return result

    return asyncio.run(wrapper())


# ---------------------------------------------------------------------------
# SQLite raw helpers (tamper simulation and snapshots)
# ---------------------------------------------------------------------------


def _raw_exec(db: Path, sql: str, params: tuple[Any, ...] = ()) -> int:
    conn = sqlite3.connect(str(db), timeout=30.0)
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return int(cur.rowcount if cur.rowcount is not None else 0)
    finally:
        conn.close()


def _raw_rows(db: Path, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(str(db), timeout=30.0)
    try:
        return [tuple(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def _clone_db(src: Path, dst: Path) -> None:
    """Consistent SQLite snapshot (WAL-safe) via the online backup API."""
    if dst.exists():
        dst.unlink()
    source = sqlite3.connect(str(src), timeout=30.0)
    try:
        target = sqlite3.connect(str(dst), timeout=30.0)
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()


# ---------------------------------------------------------------------------
# 1. Hash chain integrity
# ---------------------------------------------------------------------------

CHAIN_EVENT_TYPES = (
    "approval_decided",
    "policy_denied",
    "file_mutated",
    "run_completed",
    "mcp_policy_changed",
    "handoff_adopted",
)


def _build_clean_chain(db: Path, count: int = 6) -> SessionStore:
    store = SessionStore(db)
    for index in range(1, count + 1):
        record_audit_event(
            store,
            event_type=CHAIN_EVENT_TYPES[(index - 1) % len(CHAIN_EVENT_TYPES)],
            actor=f"actor-{index}",
            session_id=f"sess-{index:02d}",
            resource=f"resource-{index}",
            outcome="ok",
            detail={"index": index, "label": f"event-{index}"},
            ts=f"2026-12-30T12:00:{index:02d}+00:00",
            entry_id=f"aud_v68_fixed_{index:02d}",
        )
    return store


def check_audit_empty_chain() -> str:
    db = DATA_DIR / "audit_empty.db"
    store = SessionStore(db)
    res = verify_audit_chain(store)
    expect(res["valid"] is True, f"empty chain valid={res['valid']!r}")
    expect(res["total"] == 0 and res["checked"] == 0, f"empty chain counts total={res['total']} checked={res['checked']}")
    expect(res["tampered_seq"] is None and res["first_bad_seq"] is None, "empty chain tampered markers must be None")
    expect(res["reason"] == "", f"empty chain reason={res['reason']!r}")
    expect(res["head_hash"] == AUDIT_GENESIS_HASH, "empty chain head must equal genesis")
    expect(res["genesis_hash"] == AUDIT_GENESIS_HASH, "empty chain genesis echo mismatch")
    expect(AUDIT_GENESIS_HASH == "0" * 64 and len(AUDIT_GENESIS_HASH) == 64, "genesis hash must be 64 zero hex chars")
    expect(verify_audit_chain([])["valid"] is True, "empty list must verify valid")
    expect(store.get_latest_audit_entry() is None, "empty store latest entry must be None")
    expect(store.get_audit_entry(1) is None, "empty store get(1) must be None")
    expect(store.count_audit_entries() == 0, "empty store count must be 0")
    expect(store.list_audit_entries() == [], "empty store list must be []")
    return "empty chain valid with genesis head; total/checked 0; markers None; store latest/get/count/list consistent"


def check_audit_canonical_json() -> str:
    a = {"b": 1, "a": [3, {"z": True, "y": None}], "c": "中文值"}
    b = {"c": "中文值", "a": [3, {"y": None, "z": True}], "b": 1}
    expect(canonical_json(a) == canonical_json(b), "canonical_json must be key-order independent")
    expect(canonical_json(a) == '{"a":[3,{"y":null,"z":true}],"b":1,"c":"中文值"}', f"canonical form mismatch: {canonical_json(a)!r}")
    expect(" " not in canonical_json(a).replace("中文值", ""), "canonical_json must use compact separators")
    expect("\\u4e2d" not in canonical_json(a), "canonical_json must keep non-ASCII characters unescaped")
    expect(canonical_json({"x": 1.5, "y": -2, "z": False}) == '{"x":1.5,"y":-2,"z":false}', "scalar canonical form mismatch")
    expect_raises(ValueError, lambda: canonical_json({"nan": float("nan")}), "canonical_json NaN")
    expect_raises(ValueError, lambda: canonical_json({"inf": float("inf")}), "canonical_json inf")
    h1 = compute_entry_hash(AUDIT_GENESIS_HASH, {"id": "x", "ts": "t"})
    h2 = compute_entry_hash(AUDIT_GENESIS_HASH, {"ts": "t", "id": "x"})
    expect(h1 == h2, "compute_entry_hash must be payload-key-order independent")
    expect(len(h1) == 64 and re.fullmatch(r"[0-9a-f]{64}", h1) is not None, f"hash must be 64 lowercase hex chars: {h1!r}")
    expect(h1 == __import__("hashlib").sha256((AUDIT_GENESIS_HASH + canonical_json({"id": "x", "ts": "t"})).encode("utf-8")).hexdigest(), "hash must equal SHA-256(prev_hash + canonical_json(payload))")
    expect(compute_entry_hash("f" * 64, {"id": "x", "ts": "t"}) != h1, "different prev_hash must change entry hash")
    expect(compute_entry_hash(AUDIT_GENESIS_HASH, {"id": "x", "ts": "t2"}) != h1, "different payload must change entry hash")
    return "canonical_json stable across key order / nesting / unicode; NaN and inf rejected; entry hash = SHA-256(prev + canonical_json) 64 hex"


def check_audit_record_and_link() -> str:
    db = DATA_DIR / "audit_clean.db"
    store = _build_clean_chain(db, 6)
    entries = store.list_audit_entries(ascending=True, limit=100)
    expect(len(entries) == 6, f"expected 6 entries, got {len(entries)}")
    expect([e["seq"] for e in entries] == [1, 2, 3, 4, 5, 6], f"seq not contiguous: {[e['seq'] for e in entries]}")
    expect(len({e["id"] for e in entries}) == 6, "entry ids must be unique")
    prev = AUDIT_GENESIS_HASH
    for e in entries:
        expect(e["prev_hash"] == prev, f"seq {e['seq']} prev_hash does not link to predecessor")
        payload = {
            "id": e["id"],
            "ts": e["ts"],
            "actor": e["actor"],
            "session_id": e["session_id"],
            "event_type": e["event_type"],
            "resource": e["resource"],
            "outcome": e["outcome"],
            "detail_json": e["detail_json"],
            "prev_hash": e["prev_hash"],
        }
        expect(e["entry_hash"] == compute_entry_hash(prev, payload), f"seq {e['seq']} entry_hash mismatch with recomputation")
        expect(e["detail_json"] == canonical_json(e["detail"]), f"seq {e['seq']} detail_json is not canonical form of detail")
        expect(isinstance(e["detail"], dict) and e["detail"]["index"] == e["seq"], f"seq {e['seq']} detail dict mismatch")
        prev = e["entry_hash"]
    res = verify_audit_chain(store)
    expect(res["valid"] is True, f"clean chain invalid: {res}")
    expect(res["total"] == 6 and res["checked"] == 6, f"clean chain counts total={res['total']} checked={res['checked']}")
    expect(res["tampered_seq"] is None and res["first_bad_seq"] is None and res["reason"] == "", "clean chain must have no tamper markers")
    expect(res["head_hash"] == entries[-1]["entry_hash"], "head_hash must equal last entry_hash")
    expect(res["genesis_hash"] == AUDIT_GENESIS_HASH, "genesis echo mismatch")
    latest = store.get_latest_audit_entry()
    expect(latest is not None and latest["seq"] == 6 and latest["entry_hash"] == res["head_hash"], "latest entry must be seq 6 head")
    one = store.get_audit_entry(3)
    expect(one is not None and one["event_type"] == "file_mutated" and one["actor"] == "actor-3" and one["session_id"] == "sess-03", "get_audit_entry(3) fields mismatch")
    expect(store.count_audit_entries() == 6, "count must be 6")
    # default ordering is newest-first
    desc = store.list_audit_entries(limit=10)
    expect([e["seq"] for e in desc] == [6, 5, 4, 3, 2, 1], f"default list order must be seq DESC: {[e['seq'] for e in desc]}")
    return "6 events: contiguous seq 1..6, prev_hash linked, entry_hash independently recomputed, head == last entry_hash, detail_json canonical, verify valid"


def check_audit_tamper_matrix(target_seq: int) -> str:
    base_db = DATA_DIR / "audit_clean.db"
    work_db = DATA_DIR / f"audit_tamper_{target_seq}.db"
    base_store = SessionStore(base_db)
    head = base_store.get_latest_audit_entry()["entry_hash"]  # type: ignore[index]
    cases: list[tuple[str, str, tuple[Any, ...], str]] = [
        ("detail_json", "UPDATE audit_log SET detail_json = ? WHERE seq = ?", ('{"tampered":true}', target_seq), "entry_hash_mismatch"),
        ("event_type", "UPDATE audit_log SET event_type = ? WHERE seq = ?", ("tampered_event", target_seq), "entry_hash_mismatch"),
        ("actor", "UPDATE audit_log SET actor = ? WHERE seq = ?", ("tampered_actor", target_seq), "entry_hash_mismatch"),
        ("resource", "UPDATE audit_log SET resource = ? WHERE seq = ?", ("tampered_resource", target_seq), "entry_hash_mismatch"),
        ("outcome", "UPDATE audit_log SET outcome = ? WHERE seq = ?", ("error", target_seq), "entry_hash_mismatch"),
        ("session_id", "UPDATE audit_log SET session_id = ? WHERE seq = ?", ("tampered_session", target_seq), "entry_hash_mismatch"),
        ("ts", "UPDATE audit_log SET ts = ? WHERE seq = ?", ("2030-01-01T00:00:00+00:00", target_seq), "entry_hash_mismatch"),
        ("id", "UPDATE audit_log SET id = ? WHERE seq = ?", (f"aud_tampered_{target_seq:04d}", target_seq), "entry_hash_mismatch"),
        ("prev_hash", "UPDATE audit_log SET prev_hash = ? WHERE seq = ?", ("f" * 64, target_seq), "prev_hash_mismatch"),
        ("entry_hash", "UPDATE audit_log SET entry_hash = ? WHERE seq = ?", ("e" * 64, target_seq), "entry_hash_mismatch"),
    ]
    for field_name, sql, params, expected_reason in cases:
        _clone_db(base_db, work_db)
        changed = _raw_exec(work_db, sql, params)
        expect(changed == 1, f"{field_name}: UPDATE affected {changed} rows")
        res = verify_audit_chain(SessionStore(work_db))
        expect(res["valid"] is False, f"{field_name}: tampered chain still reported valid")
        expect(res["tampered_seq"] == target_seq, f"{field_name}: tampered_seq={res['tampered_seq']} expected {target_seq}")
        expect(res["first_bad_seq"] == target_seq, f"{field_name}: first_bad_seq={res['first_bad_seq']} expected {target_seq}")
        expect(res["reason"] == expected_reason, f"{field_name}: reason={res['reason']!r} expected {expected_reason!r}")
        expect(res["total"] == 6, f"{field_name}: total={res['total']} expected 6")
        expect(res["checked"] == target_seq - 1, f"{field_name}: checked={res['checked']} expected {target_seq - 1}")
        if field_name == "entry_hash" and target_seq == 6:
            expect(res["head_hash"] == "e" * 64, f"{field_name}: head_hash must echo the stored last entry_hash")
        else:
            expect(res["head_hash"] == head, f"{field_name}: head_hash echo changed")
        expect(res["genesis_hash"] == AUDIT_GENESIS_HASH, f"{field_name}: genesis echo changed")
    return f"seq {target_seq}: all 10 field UPDATEs detected at tampered_seq/first_bad_seq={target_seq} with exact reason (payload fields -> entry_hash_mismatch, prev_hash -> prev_hash_mismatch, entry_hash -> entry_hash_mismatch), checked={target_seq - 1}"


def check_audit_delete_rows() -> str:
    base_db = DATA_DIR / "audit_clean.db"
    work_db = DATA_DIR / "audit_delete.db"
    # delete middle row -> next row prev_hash mismatch
    _clone_db(base_db, work_db)
    _raw_exec(work_db, "DELETE FROM audit_log WHERE seq = ?", (3,))
    res = verify_audit_chain(SessionStore(work_db))
    expect(res["valid"] is False, "deleted middle row still valid")
    expect(res["tampered_seq"] == 4 and res["first_bad_seq"] == 4, f"deleted middle: tampered_seq={res['tampered_seq']} first_bad={res['first_bad_seq']} expected 4")
    expect(res["reason"] == "prev_hash_mismatch", f"deleted middle: reason={res['reason']!r}")
    expect(res["total"] == 5 and res["checked"] == 2, f"deleted middle: total={res['total']} checked={res['checked']}")
    # delete first row -> seq 2 prev mismatch
    _clone_db(base_db, work_db)
    _raw_exec(work_db, "DELETE FROM audit_log WHERE seq = ?", (1,))
    res = verify_audit_chain(SessionStore(work_db))
    expect(res["valid"] is False, "deleted first row still valid")
    expect(res["tampered_seq"] == 2 and res["first_bad_seq"] == 2, f"deleted first: tampered_seq={res['tampered_seq']} expected 2")
    expect(res["reason"] == "prev_hash_mismatch", f"deleted first: reason={res['reason']!r}")
    expect(res["total"] == 5 and res["checked"] == 0, f"deleted first: total={res['total']} checked={res['checked']}")
    # delete two consecutive middle rows -> seq 5 prev mismatch
    _clone_db(base_db, work_db)
    _raw_exec(work_db, "DELETE FROM audit_log WHERE seq IN (3, 4)")
    res = verify_audit_chain(SessionStore(work_db))
    expect(res["valid"] is False and res["tampered_seq"] == 5 and res["reason"] == "prev_hash_mismatch", f"deleted 3,4: {res['tampered_seq']} {res['reason']!r}")
    expect(res["checked"] == 2, f"deleted 3,4: checked={res['checked']}")
    # delete tail row -> inherent truncation limitation (observation only)
    _clone_db(base_db, work_db)
    _raw_exec(work_db, "DELETE FROM audit_log WHERE seq = ?", (6,))
    tail = verify_audit_chain(SessionStore(work_db))
    expect(tail["valid"] is True and tail["total"] == 5 and tail["checked"] == 5, f"tail truncation behavior changed: {tail}")
    observe(
        "hash_chain_tail_truncation",
        "deleting the last row leaves a self-consistent prefix that still verifies valid (total 5); inherent limitation of an unanchored hash chain, external head anchoring is required to detect truncation",
    )
    return "deleting middle row -> tampered_seq 4 prev_hash_mismatch (checked 2); deleting first row -> tampered_seq 2 (checked 0); deleting rows 3,4 -> tampered_seq 5; tail deletion documented as inherent limitation"


def check_audit_reorder_duplicate() -> str:
    base_db = DATA_DIR / "audit_clean.db"
    work_db = DATA_DIR / "audit_reorder.db"
    # swap seq values of rows 2 and 3 (row content moves to a different position)
    _clone_db(base_db, work_db)
    _raw_exec(work_db, "UPDATE audit_log SET seq = 102 WHERE seq = 2")
    _raw_exec(work_db, "UPDATE audit_log SET seq = 2 WHERE seq = 3")
    _raw_exec(work_db, "UPDATE audit_log SET seq = 3 WHERE seq = 102")
    res = verify_audit_chain(SessionStore(work_db))
    expect(res["valid"] is False, "reordered rows still valid")
    expect(res["tampered_seq"] == 2 and res["first_bad_seq"] == 2, f"reorder: tampered_seq={res['tampered_seq']} expected 2")
    expect(res["reason"] == "prev_hash_mismatch", f"reorder: reason={res['reason']!r}")
    expect(res["checked"] == 1, f"reorder: checked={res['checked']}")
    # duplicate row 3 to the tail
    _clone_db(base_db, work_db)
    _raw_exec(
        work_db,
        "INSERT INTO audit_log (id, ts, actor, session_id, event_type, resource, outcome, detail_json, prev_hash, entry_hash) "
        "SELECT ?, ts, actor, session_id, event_type, resource, outcome, detail_json, prev_hash, entry_hash FROM audit_log WHERE seq = 3",
        ("aud_dup_copy_0007",),
    )
    res = verify_audit_chain(SessionStore(work_db))
    expect(res["valid"] is False, "duplicated tail row still valid")
    expect(res["tampered_seq"] == 7 and res["first_bad_seq"] == 7, f"duplicate tail: tampered_seq={res['tampered_seq']} expected 7")
    expect(res["reason"] == "prev_hash_mismatch", f"duplicate tail: reason={res['reason']!r}")
    expect(res["total"] == 7 and res["checked"] == 6, f"duplicate tail: total={res['total']} checked={res['checked']}")
    # duplicate row 1 (genesis-linked) to the tail
    _clone_db(base_db, work_db)
    _raw_exec(
        work_db,
        "INSERT INTO audit_log (id, ts, actor, session_id, event_type, resource, outcome, detail_json, prev_hash, entry_hash) "
        "SELECT ?, ts, actor, session_id, event_type, resource, outcome, detail_json, prev_hash, entry_hash FROM audit_log WHERE seq = 1",
        ("aud_dup_genesis_0007",),
    )
    res = verify_audit_chain(SessionStore(work_db))
    expect(res["valid"] is False and res["tampered_seq"] == 7 and res["reason"] == "prev_hash_mismatch", f"duplicate genesis tail: {res['tampered_seq']} {res['reason']!r}")
    # overwrite row 5 detail with row 2 detail (row copy in place)
    _clone_db(base_db, work_db)
    _raw_exec(work_db, "UPDATE audit_log SET detail_json = (SELECT detail_json FROM audit_log WHERE seq = 2) WHERE seq = 5")
    res = verify_audit_chain(SessionStore(work_db))
    expect(res["valid"] is False and res["tampered_seq"] == 5 and res["reason"] == "entry_hash_mismatch" and res["checked"] == 4, f"copy in place: {res}")
    # list-of-dicts input path with reordered entries
    store = SessionStore(base_db)
    entries = store.list_audit_entries(ascending=True, limit=100)
    entries[1], entries[2] = entries[2], entries[1]
    res = verify_audit_chain(entries)
    expect(res["valid"] is False and res["tampered_seq"] == 3 and res["reason"] == "prev_hash_mismatch", f"list reorder: {res['tampered_seq']} {res['reason']!r}")
    expect(res["checked"] == 1, f"list reorder checked={res['checked']}")
    return "seq swap -> tampered_seq 2 prev_hash_mismatch; duplicated row appended -> tampered_seq 7; in-place row copy -> entry_hash_mismatch seq 5; list input reorder detected at seq 3"


def check_audit_rehash_behavior() -> str:
    base_db = DATA_DIR / "audit_clean.db"
    work_db = DATA_DIR / "audit_rehash.db"
    store = SessionStore(base_db)
    row3 = store.get_audit_entry(3)
    row6 = store.get_audit_entry(6)
    assert row3 is not None and row6 is not None
    # (a) tamper middle row AND recompute its own entry_hash -> next row prev_hash mismatch
    _clone_db(base_db, work_db)
    new_detail = '{"tampered":true}'
    payload3 = {k: row3[k] for k in ("id", "ts", "actor", "session_id", "event_type", "resource", "outcome")}
    payload3["detail_json"] = new_detail
    payload3["prev_hash"] = row3["prev_hash"]
    new_hash3 = compute_entry_hash(row3["prev_hash"], payload3)
    _raw_exec(work_db, "UPDATE audit_log SET detail_json = ?, entry_hash = ? WHERE seq = 3", (new_detail, new_hash3))
    res = verify_audit_chain(SessionStore(work_db))
    expect(res["valid"] is False, "middle row rehash still valid")
    expect(res["tampered_seq"] == 4 and res["first_bad_seq"] == 4, f"middle rehash: tampered_seq={res['tampered_seq']} expected 4")
    expect(res["reason"] == "prev_hash_mismatch", f"middle rehash: reason={res['reason']!r}")
    expect(res["checked"] == 3, f"middle rehash: checked={res['checked']}")
    # (b) tamper tail row AND recompute its own entry_hash -> self-consistent (inherent limitation)
    _clone_db(base_db, work_db)
    payload6 = {k: row6[k] for k in ("id", "ts", "actor", "session_id", "event_type", "resource", "outcome")}
    payload6["detail_json"] = new_detail
    payload6["prev_hash"] = row6["prev_hash"]
    new_hash6 = compute_entry_hash(row6["prev_hash"], payload6)
    _raw_exec(work_db, "UPDATE audit_log SET detail_json = ?, entry_hash = ? WHERE seq = 6", (new_detail, new_hash6))
    res = verify_audit_chain(SessionStore(work_db))
    expect(res["valid"] is True and res["checked"] == 6 and res["head_hash"] == new_hash6, f"tail rehash behavior changed: {res}")
    observe(
        "hash_chain_tail_rehash",
        "tampering the last row and recomputing its own entry_hash yields a self-consistent chain that verifies valid (head changes to the new hash); inherent limitation of a hash chain without an external trusted anchor (e.g. published head hash / WORM sink), not a defect",
    )
    return "middle-row tamper + own rehash still detected at seq 4 prev_hash_mismatch (checked 3); tail-row tamper + own rehash documented as inherent limitation (observation)"


def check_audit_concurrent_append() -> str:
    db = DATA_DIR / "audit_concurrent.db"
    SessionStore(db)
    workers = 8
    per_worker = 5
    errors: list[str] = []

    def _worker(tid: int) -> None:
        try:
            local_store = SessionStore(db)
            for j in range(per_worker):
                record_audit_event(
                    local_store,
                    event_type="concurrent_event",
                    actor=f"thread-{tid}",
                    session_id="concurrent",
                    resource=f"res-{tid}-{j}",
                    outcome="ok",
                    detail={"thread": tid, "j": j},
                )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"t{tid}: {type(exc).__name__}: {exc}")

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_worker, i) for i in range(workers)]
        for fut in futures:
            fut.result()
    expect(not errors, f"concurrent append errors: {errors[:4]}")
    store = SessionStore(db)
    res = verify_audit_chain(store)
    expected = workers * per_worker
    expect(res["valid"] is True, f"concurrent chain invalid: {res}")
    expect(res["total"] == expected and res["checked"] == expected, f"concurrent total={res['total']} checked={res['checked']} expected {expected}")
    entries = store.list_audit_entries(ascending=True, limit=1000)
    seqs = [e["seq"] for e in entries]
    expect(seqs == list(range(1, expected + 1)), f"seq not contiguous 1..{expected}: {seqs[:10]}...")
    expect(len({e["id"] for e in entries}) == expected, "concurrent entry ids not unique")
    prev = AUDIT_GENESIS_HASH
    by_actor: dict[str, list[int]] = {}
    for e in entries:
        expect(e["prev_hash"] == prev, f"seq {e['seq']} prev_hash fork detected")
        prev = e["entry_hash"]
        by_actor.setdefault(e["actor"], []).append(int(e["detail"]["j"]))
    expect(len(by_actor) == workers, f"actor count={len(by_actor)} expected {workers}")
    expect(all(v == list(range(per_worker)) for v in by_actor.values()), f"per-thread ordering broken: {by_actor}")
    expect(res["head_hash"] == entries[-1]["entry_hash"], "concurrent head_hash mismatch")
    return f"{workers} threads x {per_worker} appends via independent SessionStore connections: valid, seq 1..{expected} contiguous, single chain with no fork, per-thread order preserved"


def check_audit_invalid_inputs() -> str:
    db = DATA_DIR / "audit_invalid.db"
    store = SessionStore(db)
    bad_event_types = ["", "   ", "Bad-Event", "1abc", "has space", "a" * 70, "中文事件", "UPPER"]
    for bad in bad_event_types:
        expect_raises(AuditError, lambda b=bad: record_audit_event(store, event_type=b), f"event_type {bad!r}")
    for bad_outcome in ["", "weird", "OK", "denied ", None]:
        expect_raises(AuditError, lambda b=bad_outcome: record_audit_event(store, event_type="valid_event", outcome=b), f"outcome {bad_outcome!r}")
    expect_raises(AuditError, lambda: record_audit_event(None, event_type="valid_event"), "store None")
    expect_raises(AuditError, lambda: record_audit_event(object(), event_type="valid_event"), "store without append_audit_entry")
    expect_raises(AuditError, lambda: record_audit_event(store, event_type=123), "non-string event_type")  # type: ignore[arg-type]
    expect(store.count_audit_entries() == 0, "invalid record calls must not append rows")
    expect_raises(AuditError, lambda: verify_audit_chain(None), "verify None")
    expect_raises(AuditError, lambda: verify_audit_chain(123), "verify non-iterable")
    res = verify_audit_chain([123])
    expect(res["valid"] is False and res["reason"] == "invalid_entry" and res["total"] == 1, f"non-dict entry: {res}")
    res = verify_audit_chain([{"seq": 1}])
    expect(res["valid"] is False and res["reason"] == "prev_hash_mismatch" and res["tampered_seq"] == 1, f"minimal dict entry: {res}")
    # append_audit_entry contract
    expect_raises(ValueError, lambda: store.append_audit_entry(lambda prev: "not-a-dict"), "build_row non-dict")  # type: ignore[arg-type,return-value]
    expect_raises(ValueError, lambda: store.append_audit_entry(lambda prev: {"id": "x"}), "build_row missing fields")
    expect_raises(
        ValueError,
        lambda: store.append_audit_entry(
            lambda prev: {
                "id": "aud_bad_prev",
                "ts": "2026-12-30T12:00:00+00:00",
                "event_type": "valid_event",
                "prev_hash": "f" * 64,
                "entry_hash": "e" * 64,
            }
        ),
        "build_row prev_hash mismatch",
    )
    expect(store.count_audit_entries() == 0, "failed append_audit_entry calls must not append rows")
    # custom genesis anchor rejects a normal chain
    good_db = DATA_DIR / "audit_clean.db"
    res = verify_audit_chain(SessionStore(good_db), genesis_hash="f" * 64)
    expect(res["valid"] is False and res["tampered_seq"] == 1 and res["reason"] == "prev_hash_mismatch", f"custom genesis: {res}")
    return "invalid event_type (8 cases) / outcome (5 cases) / store / verify inputs raise AuditError; append_audit_entry contract enforced with zero rows written; custom genesis anchor detects seq 1"


def check_audit_store_queries() -> str:
    db = DATA_DIR / "audit_queries.db"
    store = SessionStore(db)
    kinds = ["approval_decided", "policy_denied", "file_mutated", "run_completed"]
    outcomes = ["ok", "denied", "ok", "error"]
    for i in range(1, 13):
        record_audit_event(
            store,
            event_type=kinds[(i - 1) % 4],
            actor=f"actor-{i % 3}",
            session_id=f"sess-{i % 2}",
            resource=f"res-{i}",
            outcome=outcomes[(i - 1) % 4],
            detail={"i": i},
            ts=f"2026-12-30T12:{i:02d}:00+00:00",
            entry_id=f"aud_q_{i:02d}",
        )
    all_asc = store.list_audit_entries(ascending=True, limit=100)
    expect([e["seq"] for e in all_asc] == list(range(1, 13)), "ascending order mismatch")
    expect(store.count_audit_entries() == 12, "total count mismatch")
    by_type = store.list_audit_entries(event_type="policy_denied", ascending=True, limit=100)
    expect([e["seq"] for e in by_type] == [2, 6, 10], f"event_type filter: {[e['seq'] for e in by_type]}")
    expect(store.count_audit_entries(event_type="policy_denied") == 3, "event_type count mismatch")
    by_session = store.list_audit_entries(session_id="sess-1", ascending=True, limit=100)
    expect([e["seq"] for e in by_session] == [1, 3, 5, 7, 9, 11], f"session_id filter: {[e['seq'] for e in by_session]}")
    by_actor = store.list_audit_entries(actor="actor-1", ascending=True, limit=100)
    expect([e["seq"] for e in by_actor] == [1, 4, 7, 10], f"actor filter: {[e['seq'] for e in by_actor]}")
    by_outcome = store.list_audit_entries(outcome="denied", ascending=True, limit=100)
    expect([e["seq"] for e in by_outcome] == [2, 6, 10], f"outcome filter: {[e['seq'] for e in by_outcome]}")
    by_since = store.list_audit_entries(since="2026-12-30T12:10:00+00:00", ascending=True, limit=100)
    expect([e["seq"] for e in by_since] == [10, 11, 12], f"since filter: {[e['seq'] for e in by_since]}")
    by_until = store.list_audit_entries(until="2026-12-30T12:03:00+00:00", ascending=True, limit=100)
    expect([e["seq"] for e in by_until] == [1, 2, 3], f"until filter: {[e['seq'] for e in by_until]}")
    combo = store.list_audit_entries(event_type="policy_denied", outcome="denied", since="2026-12-30T12:05:00+00:00", until="2026-12-30T12:10:00+00:00", ascending=True, limit=100)
    expect([e["seq"] for e in combo] == [6, 10], f"combined filter: {[e['seq'] for e in combo]}")
    expect(store.count_audit_entries(event_type="policy_denied", outcome="denied", since="2026-12-30T12:05:00+00:00", until="2026-12-30T12:10:00+00:00") == 2, "combined count mismatch")
    combo_actor = store.list_audit_entries(event_type="policy_denied", actor="actor-1", ascending=True, limit=100)
    expect([e["seq"] for e in combo_actor] == [10], f"actor+event_type filter: {[e['seq'] for e in combo_actor]}")
    page1 = store.list_audit_entries(ascending=True, limit=5, offset=0)
    page2 = store.list_audit_entries(ascending=True, limit=5, offset=5)
    page3 = store.list_audit_entries(ascending=True, limit=5, offset=10)
    expect([e["seq"] for e in page1] == [1, 2, 3, 4, 5], f"page1: {[e['seq'] for e in page1]}")
    expect([e["seq"] for e in page2] == [6, 7, 8, 9, 10], f"page2: {[e['seq'] for e in page2]}")
    expect([e["seq"] for e in page3] == [11, 12], f"page3: {[e['seq'] for e in page3]}")
    expect(store.list_audit_entries(ascending=True, limit=5, offset=50) == [], "offset beyond total must return []")
    expect(len(store.list_audit_entries(limit=0)) == 1, "limit 0 must clamp to 1")
    expect(len(store.list_audit_entries(limit=-7)) == 1, "negative limit must clamp to 1")
    expect(len(store.list_audit_entries(limit=True)) == 12, "bool limit must fall back to default 100")  # type: ignore[arg-type]
    expect(len(store.list_audit_entries(limit="bad")) == 12, "non-numeric limit must fall back to default 100")  # type: ignore[arg-type]
    expect(len(store.list_audit_entries(limit=10 ** 9)) == 12, "huge limit must clamp to 100000 without error")
    expect([e["seq"] for e in store.list_audit_entries(limit=100, offset=-5, ascending=True)] == list(range(1, 13)), "negative offset must clamp to 0")
    expect(store.get_audit_entry(7)["resource"] == "res-7", "get_audit_entry(7) mismatch")
    expect(store.get_audit_entry(999) is None, "get_audit_entry(999) must be None")
    latest = store.get_latest_audit_entry()
    expect(latest is not None and latest["seq"] == 12, "latest must be seq 12")
    expect(all(json.loads(e["detail_json"]) == e["detail"] for e in all_asc), "detail dict must equal parsed detail_json")
    return "filters (event_type/session_id/actor/outcome/since/until/combined), count, ascending/descending, offset paging, limit clamping (0/-7/bool/str/1e9), negative offset, get/latest all consistent"


# ---------------------------------------------------------------------------
# 2. Audit redaction (detail / resource / export)
# ---------------------------------------------------------------------------


def _redaction_store() -> tuple[SessionStore, Path, dict[str, Any]]:
    db = DATA_DIR / "audit_redaction.db"
    if db.exists():
        db.unlink()
    store = SessionStore(db)
    env_line = "DB_PASSWORD = " + '"' + SECRET_PW + '"'
    detail = {
        "nested": {
            "api_key": SECRET_SK,
            "github": SECRET_GHP,
            "header": "Authorization: " + SECRET_BEARER,
            "aws": SECRET_AWS,
        },
        "env_line": env_line,
        "list": [SECRET_SK, dict(inner=SECRET_GHP), "tail " + SECRET_BEARER],
        "plain": "nothing-sensitive-here",
        "count": 3,
        "flag": True,
        "none": None,
    }
    resource = "tool:" + SECRET_SK + ":" + SECRET_GHP
    row = record_audit_event(
        store,
        event_type="redaction_probe",
        actor="tester",
        session_id="sess-redact",
        resource=resource,
        outcome="ok",
        detail=detail,
        entry_id="aud_redact_01",
    )
    return store, db, row


def check_redaction_record_detail_and_resource() -> str:
    store, db, row = _redaction_store()
    expect(row["seq"] == 1, f"first audit row seq={row['seq']}")
    blob = json.dumps(row, ensure_ascii=False, sort_keys=True)
    expect_no_secret(blob, "record_audit_event return value")
    expect_no_secret(str(row["detail_json"]), "detail_json")
    expect_no_secret(str(row["resource"]), "resource")
    detail_json = str(row["detail_json"])
    for placeholder in (
        "[REDACTED:api_key]",
        "[REDACTED:github_token]",
        "[REDACTED:bearer_token]",
        "[REDACTED:aws_key]",
        "[REDACTED:env_secret]",
    ):
        expect(placeholder in detail_json, f"detail_json missing placeholder {placeholder}")
    expect("[REDACTED:api_key]" in row["resource"] and "[REDACTED:github_token]" in row["resource"], f"resource not redacted: {row['resource']!r}")
    parsed = row["detail"]
    expect(parsed["count"] == 3 and parsed["flag"] is True and parsed["none"] is None, "non-string detail values changed")
    expect(parsed["plain"] == "nothing-sensitive-here", "plain detail string changed")
    expect(parsed["nested"]["api_key"] == "[REDACTED:secret_field]", f"nested api_key={parsed['nested']['api_key']!r}")
    expect("[REDACTED:secret_field]" in detail_json, "detail_json missing sensitive-key placeholder")
    expect(parsed["nested"]["github"] == "[REDACTED:github_token]", f"nested github={parsed['nested']['github']!r}")
    expect(parsed["nested"]["aws"] == "[REDACTED:aws_key]", f"nested aws={parsed['nested']['aws']!r}")
    expect("[REDACTED:bearer_token]" in parsed["nested"]["header"], f"nested header={parsed['nested']['header']!r}")
    expect("[REDACTED:env_secret]" in parsed["env_line"], f"env_line={parsed['env_line']!r}")
    expect(parsed["list"][0] == "[REDACTED:api_key]" and parsed["list"][1]["inner"] == "[REDACTED:github_token]", "list redaction mismatch")
    expect("[REDACTED:bearer_token]" in parsed["list"][2], "list bearer redaction mismatch")
    raw_rows = _raw_rows(db, "SELECT id, ts, actor, session_id, event_type, resource, outcome, detail_json, prev_hash, entry_hash FROM audit_log")
    expect(len(raw_rows) == 1, f"raw row count={len(raw_rows)}")
    expect_no_secret(" | ".join(str(v) for v in raw_rows[0]), "raw sqlite audit row")
    res = verify_audit_chain(store)
    expect(res["valid"] is True and res["total"] == 1 and res["checked"] == 1, f"redacted chain must stay valid: {res}")
    again = store.get_audit_entry(1)
    expect(again is not None and again["detail_json"] == row["detail_json"] and again["entry_hash"] == row["entry_hash"], "stored row differs from returned row")
    return "nested sk-/ghp_/Bearer/AKIA/PASSWORD-assignment secrets in detail and resource redacted before hashing; raw sqlite row clean; non-string values preserved; chain valid"


def check_redaction_export_clean() -> str:
    store, _db, _row = _redaction_store()
    entries = store.list_audit_entries(ascending=True, limit=100)
    jsonl = export_audit_jsonl(entries)
    csv_text = export_audit_csv(entries)
    expect_no_secret(jsonl, "export jsonl")
    expect_no_secret(csv_text, "export csv")
    expect("[REDACTED:api_key]" in jsonl and "[REDACTED:api_key]" in csv_text, "exports must keep redaction placeholders")
    for line in jsonl.splitlines():
        obj = json.loads(line)
        expect_no_secret(json.dumps(obj, ensure_ascii=False), "exported jsonl object")
    res = verify_audit_chain(store)
    expect(res["valid"] is True, "chain must stay valid after exports")
    return "jsonl and csv exports of redacted rows contain placeholders only; zero plaintext synthetic secrets; chain still valid"


def check_redaction_nonfinite_and_types() -> str:
    db = DATA_DIR / "audit_redaction_types.db"
    if db.exists():
        db.unlink()
    store = SessionStore(db)
    row = record_audit_event(
        store,
        event_type="redaction_types",
        detail={"nan": float("nan"), "inf": float("inf"), "neg_inf": float("-inf"), "nested": {"a": [1, 2, {"b": "c"}]}, "tuple": (1, "x")},
        entry_id="aud_types_01",
    )
    parsed = json.loads(row["detail_json"])
    expect(isinstance(parsed["nan"], str) and "nan" in parsed["nan"].lower(), f"NaN not stringified: {parsed['nan']!r}")
    expect(isinstance(parsed["inf"], str) and "inf" in parsed["inf"].lower(), f"inf not stringified: {parsed['inf']!r}")
    expect(isinstance(parsed["neg_inf"], str) and "inf" in parsed["neg_inf"].lower(), f"-inf not stringified: {parsed['neg_inf']!r}")
    expect(parsed["nested"] == {"a": [1, 2, {"b": "c"}]}, f"nested structure changed: {parsed['nested']!r}")
    expect(parsed["tuple"] == [1, "x"], f"tuple not converted to list: {parsed['tuple']!r}")
    row2 = record_audit_event(store, event_type="redaction_types", detail=["list", "detail"], entry_id="aud_types_02")
    expect(row2["detail"] == {"value": ["list", "detail"]}, f"non-dict detail wrapper: {row2['detail']!r}")
    row3 = record_audit_event(store, event_type="redaction_types", detail=None, entry_id="aud_types_03")
    expect(row3["detail"] == {} and row3["detail_json"] == "{}", f"None detail: {row3['detail']!r}")
    res = verify_audit_chain(store)
    expect(res["valid"] is True and res["total"] == 3 and res["checked"] == 3, f"types chain: {res}")
    return "NaN/inf/-inf stringified; nested dict/list preserved; tuple -> list; non-dict detail wrapped as {value: ...}; None -> {}; chain valid"


# ---------------------------------------------------------------------------
# 3. Export safety (CSV formula injection, JSONL, formats)
# ---------------------------------------------------------------------------

CSV_HEADER = ["seq", "id", "ts", "actor", "session_id", "event_type", "resource", "outcome", "detail", "prev_hash", "entry_hash"]
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _export_store() -> SessionStore:
    db = DATA_DIR / "audit_export.db"
    if db.exists():
        db.unlink()
    store = SessionStore(db)
    rows = [
        ("aud_f_01", "alice", "s1", "=CMD|' /C calc'!A0", "2026-12-30T12:00:01+00:00", {"expr": "=1+1", "plain": "ok"}),
        ("aud_f_02", "alice", "s1", "+1+1", "2026-12-30T12:00:02+00:00", {"expr": "+2"}),
        ("aud_f_03", "alice", "s1", "-2+3", "2026-12-30T12:00:03+00:00", {"expr": "-3"}),
        ("aud_f_04", "alice", "s1", "@SUM(A1)", "2026-12-30T12:00:04+00:00", {"expr": "@A1"}),
        ("aud_f_05", "alice", "s1", "\tTABCELL", "2026-12-30T12:00:05+00:00", {"expr": "\tT"}),
        ("aud_f_06", "alice", "s1", "\rCRCELL", "2026-12-30T12:00:06+00:00", {"expr": "\rC"}),
        ("aud_f_07", "alice", "s1", "plain_resource", "2026-12-30T12:00:07+00:00", {"expr": "plain"}),
        ("=id_formula", "+actor_formula", "@session_formula", "-ts_formula", "-ts_formula", {"expr": "=id"}),
    ]
    for entry_id, actor, session_id, resource, ts, detail in rows:
        record_audit_event(
            store,
            event_type="formula_probe",
            actor=actor,
            session_id=session_id,
            resource=resource,
            outcome="ok",
            detail=detail,
            ts=ts,
            entry_id=entry_id,
        )
    return store


def check_export_formula_escape() -> str:
    store = _export_store()
    entries = store.list_audit_entries(ascending=True, limit=100)
    expect(len(entries) == 8, f"export rows={len(entries)}")
    csv_text = export_audit_csv(entries)
    rows = list(csv.reader(io.StringIO(csv_text)))
    expect(rows[0] == CSV_HEADER, f"csv header mismatch: {rows[0]}")
    expect(len(rows) == 1 + len(entries), f"csv row count={len(rows)} expected {1 + len(entries)}")
    escaped_count = 0
    plain_count = 0
    for idx, entry in enumerate(entries):
        row = rows[idx + 1]
        expect(len(row) == 11, f"row {idx} has {len(row)} columns")
        expected = {
            "id": str(entry["id"]),
            "ts": str(entry["ts"]),
            "actor": str(entry["actor"]),
            "session_id": str(entry["session_id"]),
            "event_type": str(entry["event_type"]),
            "resource": str(entry["resource"]),
            "outcome": str(entry["outcome"]),
        }
        for col_name, col_idx in (("id", 1), ("ts", 2), ("actor", 3), ("session_id", 4), ("event_type", 5), ("resource", 6), ("outcome", 7)):
            raw = expected[col_name]
            cell = row[col_idx]
            if raw and raw[0] in FORMULA_PREFIXES:
                expect(cell == "'" + raw, f"seq {entry['seq']} {col_name} not escaped: {cell!r}")
                escaped_count += 1
            else:
                expect(cell == raw, f"seq {entry['seq']} {col_name} altered or over-escaped: {cell!r} vs {raw!r}")
                plain_count += 1
        expect(row[0] == str(entry["seq"]), f"seq column mismatch: {row[0]!r}")
        expect(row[8].startswith("{"), f"detail column must be a JSON object cell: {row[8][:20]!r}")
        expect(json.loads(row[8]) == entry["detail"], f"detail column JSON mismatch at seq {entry['seq']}")
        for hash_idx in (9, 10):
            expect(re.fullmatch(r"[0-9a-f]{64}", row[hash_idx]) is not None, f"hash column altered at seq {entry['seq']}: {row[hash_idx][:16]!r}")
    expect(escaped_count == 11, f"escaped cell count={escaped_count} expected 11")
    expect(plain_count == 45, f"plain cell count={plain_count} expected 45")
    # direct entry list input (not via store) must be escaped identically
    direct = [
        {
            "seq": 1,
            "id": "aud_direct_1",
            "ts": "2026-12-30T12:00:00+00:00",
            "actor": "=actor",
            "session_id": "sess",
            "event_type": "formula_probe",
            "resource": "+resource",
            "outcome": "ok",
            "detail": {"k": "@v"},
            "prev_hash": AUDIT_GENESIS_HASH,
            "entry_hash": "a" * 64,
        }
    ]
    direct_rows = list(csv.reader(io.StringIO(export_audit_csv(direct))))
    expect(direct_rows[0] == CSV_HEADER and len(direct_rows) == 2 and len(direct_rows[1]) == 11, "direct csv shape mismatch")
    expect(direct_rows[1][1] == "'=id_direct_1" or direct_rows[1][1] == "aud_direct_1", "direct id cell mismatch")
    expect(direct_rows[1][3] == "'=actor", f"direct actor cell={direct_rows[1][3]!r}")
    expect(direct_rows[1][6] == "'+resource", f"direct resource cell={direct_rows[1][6]!r}")
    return f"csv header exact; 8 rows x 11 columns; {escaped_count} formula-prefixed cells (=,+,-,@,TAB,CR on id/ts/actor/session_id/resource) single-quote escaped; {plain_count} plain cells untouched; detail JSON preserved; direct entry list escaped"


def check_export_jsonl_fields() -> str:
    store = _export_store()
    entries = store.list_audit_entries(ascending=True, limit=100)
    text = export_audit_jsonl(entries)
    expect(text.endswith("\n"), "jsonl must end with newline")
    lines = text.splitlines()
    expect(len(lines) == len(entries), f"jsonl lines={len(lines)} expected {len(entries)}")
    keys = {"seq", "id", "ts", "actor", "session_id", "event_type", "resource", "outcome", "detail", "prev_hash", "entry_hash"}
    for line, entry in zip(lines, entries):
        obj = json.loads(line)
        expect(isinstance(obj, dict) and set(obj.keys()) == keys, f"jsonl keys mismatch: {sorted(obj.keys())}")
        expect(obj["seq"] == entry["seq"] and obj["id"] == entry["id"] and obj["ts"] == entry["ts"], f"jsonl scalar mismatch at seq {entry['seq']}")
        expect(obj["resource"] == entry["resource"] and obj["actor"] == entry["actor"] and obj["session_id"] == entry["session_id"], f"jsonl field mismatch at seq {entry['seq']}")
        expect(isinstance(obj["detail"], dict) and obj["detail"] == entry["detail"], f"jsonl detail mismatch at seq {entry['seq']}")
        expect(obj["prev_hash"] == entry["prev_hash"] and obj["entry_hash"] == entry["entry_hash"], f"jsonl hash mismatch at seq {entry['seq']}")
    expect(export_audit(entries, "jsonl") == text, "export_audit(jsonl) must equal export_audit_jsonl")
    expect(export_audit(entries, " JSONL ") == text, "export_audit must tolerate case/whitespace")
    expect(export_audit(entries, "CSV") == export_audit_csv(entries), "export_audit(csv) must equal export_audit_csv")
    return "jsonl: one JSON object per line, 11 complete fields, detail dict, hashes equal store rows; export_audit dispatch consistent with case/whitespace tolerance"


def check_export_format_errors_and_empty() -> str:
    store = _export_store()
    entries = store.list_audit_entries(ascending=True, limit=100)
    for bad in ("xml", "yaml", "html", "json", "", "   ", "csv;drop", "ndjson"):
        expect_raises(AuditError, lambda b=bad: export_audit(entries, b), f"format {bad!r}")
    expect(export_audit_jsonl([]) == "", "empty jsonl must be empty string")
    empty_csv = export_audit_csv([])
    empty_rows = list(csv.reader(io.StringIO(empty_csv)))
    expect(empty_rows == [CSV_HEADER], f"empty csv must be header only: {empty_rows}")
    expect(export_audit([], "csv") == empty_csv, "export_audit empty csv mismatch")
    expect(export_audit([], "jsonl") == "", "export_audit empty jsonl mismatch")
    sparse_lines = export_audit_jsonl([{"bad": "row"}, "not-a-dict"]).splitlines()
    expect(len(sparse_lines) == 1, f"sparse jsonl line count={len(sparse_lines)}")
    sparse_obj = json.loads(sparse_lines[0])
    expect(sparse_obj["seq"] == 0 and sparse_obj["detail"] == {} and sparse_obj["entry_hash"] == "", f"sparse dict fallback changed: {sparse_obj}")
    expect(set(sparse_obj.keys()) == {"seq", "id", "ts", "actor", "session_id", "event_type", "resource", "outcome", "detail", "prev_hash", "entry_hash"}, "sparse dict must still expose 11 fields")
    return "xml/yaml/html/json/empty/ndjson formats raise AuditError; empty jsonl is empty string; empty csv is header-only; sparse dict export keeps 11 fields"


# ---------------------------------------------------------------------------
# 4. Bearer authentication and audit REST endpoints (httpx ASGITransport)
# ---------------------------------------------------------------------------


def _make_app(db_name: str, token: str = "", quota: float = 0.0) -> tuple[Any, Path]:
    from forge_agent.api.server import create_app

    db = DATA_DIR / db_name
    if db.exists():
        db.unlink()
    settings = Settings(
        _env_file=None,
        forge_db_path=str(db),
        forge_api_token=token,
        forge_tenant_daily_cost_usd=quota,
    )
    return create_app(settings), db


def _asgi_client(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


async def _check_auth_matrix() -> str:
    app, _db = _make_app("auth_main.db", token=API_TOKEN)
    protected = ["/api/sessions", "/api/audit", "/api/audit/verify", "/api/audit/export"]
    auth = {"Authorization": "Bearer " + API_TOKEN}
    async with _asgi_client(app) as client:
        health = await client.get("/api/health")
        expect(health.status_code == 200, f"/api/health without token status={health.status_code}")
        expect(API_TOKEN not in health.text, "health response leaks token")
        for path in protected:
            res = await client.get(path)
            expect(res.status_code == 401, f"{path} without token status={res.status_code}")
            expect(API_TOKEN not in res.text, f"{path} 401 body leaks token")
            expect("entries" not in res.text, f"{path} 401 body leaks audit data")
            for headers in (
                {"Authorization": "Bearer wrong-token"},
                {"Authorization": "Bearer " + API_TOKEN + "x"},
                {"Authorization": "Basic " + API_TOKEN},
                {"X-Forge-Token": "wrong-token"},
                {"X-Forge-Token": API_TOKEN + "x"},
            ):
                res = await client.get(path, headers=headers)
                expect(res.status_code == 401, f"{path} with wrong header {list(headers)[0]} status={res.status_code}")
            res = await client.get(path, params={"token": "wrong-token"})
            expect(res.status_code == 401, f"{path} with wrong query token status={res.status_code}")
            res = await client.get(path, params={"token": API_TOKEN + "x"})
            expect(res.status_code == 401, f"{path} with suffixed query token status={res.status_code}")
            res = await client.get(path, headers=auth)
            expect(res.status_code == 200, f"{path} with valid Bearer status={res.status_code}")
        # token variants accepted by the middleware contract
        for headers in (
            {"X-Forge-Token": API_TOKEN},
            {"Authorization": "bearer " + API_TOKEN},
            {"Authorization": "Bearer   " + API_TOKEN},
        ):
            res = await client.get("/api/audit", headers=headers)
            expect(res.status_code == 200, f"/api/audit with variant {list(headers)[0]} status={res.status_code}")
        res = await client.get("/api/audit", params={"token": API_TOKEN})
        expect(res.status_code == 200, f"/api/audit with query token status={res.status_code}")
        # mutating endpoints are protected too
        res = await client.post("/api/sessions", json={"title": "no-token"})
        expect(res.status_code == 401, f"POST /api/sessions without token status={res.status_code}")
        res = await client.post("/api/sessions", json={"title": "with-token"}, headers=auth)
        expect(res.status_code == 200, f"POST /api/sessions with token status={res.status_code}: {res.text[:160]}")
        res = await client.post("/api/sessions", json={"title": "wrong"}, headers={"Authorization": "Bearer wrong"})
        expect(res.status_code == 401, f"POST /api/sessions wrong token status={res.status_code}")
    return "health exempt (200); /api/sessions, /api/audit, /api/audit/verify, /api/audit/export: no token / wrong Bearer / suffixed Bearer / Basic / wrong X-Forge-Token / wrong query token all 401; valid Bearer + X-Forge-Token + lowercase bearer + query token 200; POST protected"


async def _check_auth_empty_token_compat() -> str:
    app, _db = _make_app("auth_open.db", token="")
    async with _asgi_client(app) as client:
        for path in ("/api/health", "/api/sessions", "/api/audit", "/api/audit/verify", "/api/audit/export"):
            res = await client.get(path)
            expect(res.status_code == 200, f"zero-config {path} status={res.status_code}")
        res = await client.post("/api/sessions", json={"title": "open"})
        expect(res.status_code == 200, f"zero-config POST /api/sessions status={res.status_code}")
        verify_body = (await client.get("/api/audit/verify")).json()
        expect(verify_body["valid"] is True and verify_body["total"] == 0, f"zero-config verify: {verify_body}")
    app_ws, _db2 = _make_app("auth_open_ws.db", token="   ")
    async with _asgi_client(app_ws) as client:
        res = await client.get("/api/audit")
        expect(res.status_code == 200, f"whitespace-only token must stay zero-config, status={res.status_code}")
    return "empty token (default) keeps local zero-config access: health/sessions/audit/verify/export 200, POST /api/sessions 200; whitespace-only token treated as unset"


async def _check_auth_audit_endpoints() -> str:
    app, db = _make_app("auth_audit.db", token=API_TOKEN)
    store = SessionStore(db)
    kinds = ("approval_decided", "policy_denied", "file_mutated")
    for i in range(1, 7):
        record_audit_event(
            store,
            event_type=kinds[(i - 1) % 3],
            actor=("alice" if i % 2 else "bob"),
            session_id=f"s{i % 2}",
            resource=f"r{i}",
            outcome=("ok" if i % 2 else "denied"),
            detail={"i": i, "api_key": SECRET_SK},
            ts=f"2026-12-30T12:00:0{i}+00:00",
            entry_id=f"aud_api_{i:02d}",
        )
    auth = {"Authorization": "Bearer " + API_TOKEN}
    head = store.get_latest_audit_entry()["entry_hash"]  # type: ignore[index]
    async with _asgi_client(app) as client:
        res = await client.get("/api/audit/verify", headers=auth)
        expect(res.status_code == 200, f"verify status={res.status_code}")
        body = res.json()
        expect(body["valid"] is True and body["total"] == 6 and body["checked"] == 6, f"verify body: {body}")
        expect(body["head_hash"] == head and body["genesis_hash"] == AUDIT_GENESIS_HASH, "verify hash echo mismatch")
        expect(body["tampered_seq"] is None and body["first_bad_seq"] is None and body["reason"] == "", f"verify markers: {body}")

        res = await client.get("/api/audit", headers=auth)
        expect(res.status_code == 200, f"list status={res.status_code}")
        body = res.json()
        expect(set(body.keys()) == {"entries", "count", "total", "limit", "offset"}, f"list keys: {sorted(body.keys())}")
        expect(body["total"] == 6 and body["count"] == 6 and body["limit"] == 50 and body["offset"] == 0, f"list envelope: {body['total']}/{body['count']}/{body['limit']}/{body['offset']}")
        expect([e["seq"] for e in body["entries"]] == [6, 5, 4, 3, 2, 1], f"default list order: {[e['seq'] for e in body['entries']]}")
        expect(all("detail" in e and isinstance(e["detail"], dict) for e in body["entries"]), "list entries must expose detail dict")
        expect(API_TOKEN not in res.text and SECRET_SK not in res.text, "list response leaks token or secret")

        async def _filter(params: dict[str, Any]) -> dict[str, Any]:
            r = await client.get("/api/audit", params=params, headers=auth)
            expect(r.status_code == 200, f"filter {params} status={r.status_code}")
            return r.json()

        b = await _filter({"event_type": "policy_denied"})
        expect([e["seq"] for e in b["entries"]] == [5, 2] and b["total"] == 2 and b["count"] == 2, f"event_type filter: {[e['seq'] for e in b['entries']]} total={b['total']}")
        b = await _filter({"session_id": "s1"})
        expect([e["seq"] for e in b["entries"]] == [5, 3, 1] and b["total"] == 3, f"session_id filter: {[e['seq'] for e in b['entries']]}")
        b = await _filter({"actor": "alice"})
        expect([e["seq"] for e in b["entries"]] == [5, 3, 1] and b["total"] == 3, f"actor filter: {[e['seq'] for e in b['entries']]}")
        b = await _filter({"outcome": "denied"})
        expect([e["seq"] for e in b["entries"]] == [6, 4, 2] and b["total"] == 3, f"outcome filter: {[e['seq'] for e in b['entries']]}")
        b = await _filter({"since": "2026-12-30T12:00:04+00:00"})
        expect([e["seq"] for e in b["entries"]] == [6, 5, 4] and b["total"] == 3, f"since filter: {[e['seq'] for e in b['entries']]}")
        b = await _filter({"until": "2026-12-30T12:00:02+00:00"})
        expect([e["seq"] for e in b["entries"]] == [2, 1] and b["total"] == 2, f"until filter: {[e['seq'] for e in b['entries']]}")
        b = await _filter({"event_type": "policy_denied", "outcome": "ok", "since": "2026-12-30T12:00:03+00:00", "ascending": "true"})
        expect([e["seq"] for e in b["entries"]] == [5] and b["total"] == 1, f"combined filter: {[e['seq'] for e in b['entries']]}")
        b = await _filter({"event_type": "policy_denied", "outcome": "denied", "until": "2026-12-30T12:00:02+00:00"})
        expect([e["seq"] for e in b["entries"]] == [2] and b["total"] == 1, f"combined filter 2: {[e['seq'] for e in b['entries']]}")
        b = await _filter({"ascending": "true", "limit": 2, "offset": 1})
        expect([e["seq"] for e in b["entries"]] == [2, 3] and b["limit"] == 2 and b["offset"] == 1 and b["total"] == 6 and b["count"] == 2, f"paging: {[e['seq'] for e in b['entries']]} limit={b['limit']} offset={b['offset']}")
        b = await _filter({"limit": 0})
        expect(b["limit"] == 1 and b["count"] == 1 and len(b["entries"]) == 1, f"limit 0 clamp: limit={b['limit']} count={b['count']}")
        b = await _filter({"limit": 100000})
        expect(b["limit"] == 500 and b["count"] == 6, f"limit upper clamp: limit={b['limit']} count={b['count']}")
        b = await _filter({"limit": -5})
        expect(b["limit"] == 1 and b["count"] == 1, f"negative limit clamp: limit={b['limit']}")
        b = await _filter({"offset": -3})
        expect(b["offset"] == 0 and b["count"] == 6, f"negative offset clamp: offset={b['offset']}")
        b = await _filter({"offset": 100})
        expect(b["entries"] == [] and b["count"] == 0 and b["total"] == 6, f"offset beyond total: {b['count']}/{b['total']}")
        res = await client.get("/api/audit", params={"limit": "abc"}, headers=auth)
        expect(res.status_code == 422, f"non-numeric limit status={res.status_code}")

        res = await client.get("/api/audit/export", params={"format": "jsonl"}, headers=auth)
        expect(res.status_code == 200, f"export jsonl status={res.status_code}")
        expect("application/x-ndjson" in res.headers.get("content-type", ""), f"jsonl content-type={res.headers.get('content-type')}")
        expect("attachment" in res.headers.get("content-disposition", "") and "forge_audit.jsonl" in res.headers.get("content-disposition", ""), f"jsonl disposition={res.headers.get('content-disposition')}")
        expect(res.headers.get("cache-control") == "no-store", f"jsonl cache-control={res.headers.get('cache-control')}")
        expect(SECRET_SK not in res.text and API_TOKEN not in res.text, "jsonl export leaks secret or token")
        expect("[REDACTED:secret_field]" in res.text, "jsonl export missing redaction placeholder")
        lines = res.text.splitlines()
        expect(len(lines) == 6, f"jsonl lines={len(lines)}")
        for line in lines:
            obj = json.loads(line)
            expect(obj["detail"]["api_key"] == "[REDACTED:secret_field]", "jsonl detail not redacted")

        res = await client.get("/api/audit/export", params={"format": "csv"}, headers=auth)
        expect(res.status_code == 200, f"export csv status={res.status_code}")
        expect("text/csv" in res.headers.get("content-type", ""), f"csv content-type={res.headers.get('content-type')}")
        expect("forge_audit.csv" in res.headers.get("content-disposition", ""), f"csv disposition={res.headers.get('content-disposition')}")
        expect(SECRET_SK not in res.text, "csv export leaks secret")
        rows = list(csv.reader(io.StringIO(res.text)))
        expect(rows[0] == CSV_HEADER and len(rows) == 7 and all(len(r) == 11 for r in rows), f"csv shape rows={len(rows)}")
        expect(all(json.loads(r[8])["api_key"] == "[REDACTED:secret_field]" for r in rows[1:]), "csv detail not redacted")

        res = await client.get("/api/audit/export", headers=auth)
        expect(res.status_code == 200 and "application/x-ndjson" in res.headers.get("content-type", "") and len(res.text.splitlines()) == 6, "export default format must be jsonl")
        res = await client.get("/api/audit/export", params={"format": "jsonl", "event_type": "policy_denied", "limit": 1}, headers=auth)
        expect(res.status_code == 200 and len(res.text.splitlines()) == 1, "export filter/limit mismatch")
        res = await client.get("/api/audit/export", params={"format": "xml"}, headers=auth)
        expect(res.status_code == 400, f"export xml status={res.status_code}")
        res = await client.get("/api/audit/export", params={"format": ""}, headers=auth)
        expect(res.status_code == 400, f"export empty format status={res.status_code}")

        # tamper -> verify reports exact seq; export still returns raw rows
        _raw_exec(db, "UPDATE audit_log SET detail_json = ? WHERE seq = 3", ('{"tampered":true}',))
        res = await client.get("/api/audit/verify", headers=auth)
        expect(res.status_code == 200, f"tampered verify status={res.status_code}")
        body = res.json()
        expect(body["valid"] is False and body["tampered_seq"] == 3 and body["first_bad_seq"] == 3 and body["reason"] == "entry_hash_mismatch", f"tampered verify body: {body}")
        expect(body["total"] == 6 and body["checked"] == 2, f"tampered verify counts: {body['total']}/{body['checked']}")
        res = await client.get("/api/audit/export", params={"format": "jsonl"}, headers=auth)
        expect(res.status_code == 200 and len(res.text.splitlines()) == 6, "tampered export must still return rows")
    return "verify valid (head/genesis echo); list envelope keys, DESC default, event_type/session_id/actor/outcome/since/until/combined filters, ascending, offset paging, limit clamp 0->1 / 1e5->500 / -5->1, offset -3->0, 422 on non-numeric; export jsonl/csv 200 with attachment/no-store/redaction; default jsonl; filter+limit; xml/empty -> 400; tampered verify pinpoints seq 3 (checked 2)"


# ---------------------------------------------------------------------------
# 5. Daily tenant cost quota (429 before any LLM / run / usage work)
# ---------------------------------------------------------------------------


def _today_start() -> datetime:
    return datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)


def _seed_usage(db: Path, costs: list[tuple[float, str]]) -> None:
    conn = sqlite3.connect(str(db), timeout=30.0)
    try:
        row = conn.execute("SELECT COALESCE(MAX(trace_id), 0) FROM usage_ledger").fetchone()
        next_id = int(row[0] or 0) + 1
        for offset, (cost, created_at) in enumerate(costs):
            conn.execute(
                "INSERT INTO usage_ledger (trace_id, kind, model, calls, prompt_tokens, completion_tokens, cached_tokens, cost_usd, price_revision, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (next_id + offset, "llm", "v68-stub-model", 1, 100, 20, 0, float(cost), "v68-test", created_at),
            )
        conn.commit()
    finally:
        conn.close()


def _db_stats(db: Path) -> dict[str, Any]:
    conn = sqlite3.connect(str(db), timeout=30.0)
    try:
        def _count(table: str) -> int:
            return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

        total = float(conn.execute("SELECT COALESCE(SUM(cost_usd), 0.0) FROM usage_ledger").fetchone()[0])
        return {
            "usage_rows": _count("usage_ledger"),
            "usage_total": round(total, 9),
            "sessions": _count("sessions"),
            "traces": _count("traces"),
            "audit_rows": _count("audit_log"),
            "job_runs": _count("job_runs"),
        }
    finally:
        conn.close()


def _spend_requests(sid: str, job_id: str) -> list[tuple[str, str, str]]:
    return [
        ("session_run", "POST", f"/api/sessions/{sid}/runs"),
        ("recipe_run", "POST", "/api/recipes/run"),
        ("eval_run", "POST", "/api/eval/runs"),
        ("schedule_run_now", "POST", f"/api/schedules/{job_id}/run-now"),
    ]


def _spend_payload(kind: str, sid: str) -> dict[str, Any]:
    if kind == "session_run":
        return {"prompt": "quota probe"}
    if kind == "recipe_run":
        return {"recipe": "v68-demo", "workspace": str(WS)}
    return {}


async def _check_quota_disabled_zero() -> str:
    app, db = _make_app("quota_disabled.db", token="", quota=0.0)
    store = SessionStore(db)
    session = store.create_session(workspace=str(WS), title="quota-off")
    _seed_usage(db, [(1000.0, _today_start().isoformat())])
    auth = {"Authorization": "Bearer " + API_TOKEN}
    async with _asgi_client(app) as client:
        for kind, method, path in _spend_requests(session["id"], "job_missing"):
            payload = _spend_payload(kind, session["id"]) if kind != "schedule_run_now" else None
            res = await client.request(method, path, json=payload, headers=auth)
            expect(res.status_code != 429, f"quota=0 must not block {path}, got 429")
        res = await client.post(f"/api/sessions/{session['id']}/runs", json={"prompt": "x"}, headers=auth)
        expect(res.status_code in (400, 404), f"quota=0 session run should fail on missing LLM config (400), got {res.status_code}: {res.text[:120]}")
        res = await client.post("/api/recipes/run", json={"recipe": "v68-demo", "workspace": str(WS)}, headers=auth)
        expect(res.status_code in (400, 404), f"quota=0 recipe run should fail on missing LLM config (400), got {res.status_code}: {res.text[:120]}")
        res = await client.post("/api/eval/runs", json={}, headers=auth)
        expect(res.status_code == 400, f"quota=0 eval run status={res.status_code}")
        res = await client.post("/api/schedules/job_missing/run-now", headers=auth)
        expect(res.status_code == 404, f"quota=0 schedule run-now status={res.status_code}")
    expect(store.count_audit_entries(event_type="quota_exceeded") == 0, "quota=0 must not write quota_exceeded audit rows")
    return "quota=0: all four spend endpoints reach routing (session/recipe fail 400 on missing LLM config, eval 400, schedule run-now 404), zero 429 and zero quota_exceeded audit rows despite $1000 usage"


async def _check_quota_exceeded_all_endpoints() -> str:
    app, db = _make_app("quota_exceeded.db", token=API_TOKEN, quota=1.0)
    store = SessionStore(db)
    session = store.create_session(workspace=str(WS), title="quota-over")
    sid = session["id"]
    job = app.state.scheduler.create_job(
        name="v68-quota-job",
        workspace=str(WS),
        cron_expr="*/15 * * * *",
        job_type="prompt",
        payload={"prompt": "quota probe"},
    )
    job_id = job["id"]
    _seed_usage(db, [(1.0, _today_start().isoformat())])
    before = _db_stats(db)
    auth = {"Authorization": "Bearer " + API_TOKEN}
    async with _asgi_client(app) as client:
        for kind, method, path in _spend_requests(sid, job_id):
            payload = _spend_payload(kind, sid) if kind != "schedule_run_now" else None
            res = await client.request(method, path, json=payload, headers=auth)
            expect(res.status_code == 429, f"{kind} expected 429, got {res.status_code}: {res.text[:160]}")
            expect("quota" in res.text.lower(), f"{kind} 429 body must mention quota: {res.text[:160]}")
            retry_after = res.headers.get("retry-after", "")
            expect(retry_after.isdigit() and int(retry_after) > 0, f"{kind} Retry-After invalid: {retry_after!r}")
            expect(1 <= int(retry_after) <= 86400, f"{kind} Retry-After out of range: {retry_after}")
            expect(API_TOKEN not in res.text, f"{kind} 429 body leaks token")
            expect_no_secret(res.text, f"{kind} 429 body")
    after = _db_stats(db)
    expect(after["usage_rows"] == before["usage_rows"] and after["usage_total"] == before["usage_total"], f"429 changed usage ledger: {before} -> {after}")
    expect(after["sessions"] == before["sessions"], f"429 created sessions: {before['sessions']} -> {after['sessions']}")
    expect(after["traces"] == before["traces"], f"429 created traces: {before['traces']} -> {after['traces']}")
    expect(after["job_runs"] == before["job_runs"], f"429 created job runs: {before['job_runs']} -> {after['job_runs']}")
    expect(after["audit_rows"] == before["audit_rows"] + 4, f"expected 4 quota_exceeded audit rows, audit {before['audit_rows']} -> {after['audit_rows']}")
    rows = store.list_audit_entries(event_type="quota_exceeded", ascending=True, limit=20)
    expect(len(rows) == 4, f"quota_exceeded rows={len(rows)}")
    expected_paths = [f"/api/sessions/{sid}/runs", "/api/recipes/run", "/api/eval/runs", f"/api/schedules/{job_id}/run-now"]
    for row, path in zip(rows, expected_paths):
        expect(row["outcome"] == "denied" and row["actor"] == "server", f"quota row outcome/actor: {row['outcome']}/{row['actor']}")
        expect(row["resource"] == path, f"quota row resource={row['resource']!r} expected {path!r}")
        detail = row["detail"]
        expect("spent_usd" in detail and "quota_usd" in detail, f"quota detail keys: {sorted(detail.keys())}")
        expect(abs(float(detail["spent_usd"]) - 1.0) < 1e-6 and abs(float(detail["quota_usd"]) - 1.0) < 1e-9, f"quota detail values: {detail}")
        expect(detail.get("tenant_id") == "default", f"quota detail tenant={detail.get('tenant_id')!r}")
        blob = json.dumps(row, ensure_ascii=False)
        expect(API_TOKEN not in blob, "quota audit row leaks token")
        expect_no_secret(blob, "quota audit row")
    verify = verify_audit_chain(store)
    expect(verify["valid"] is True and verify["total"] == 4 and verify["checked"] == 4, f"quota audit chain: {verify}")
    job_after = store.get_scheduled_job(job_id)
    expect(job_after is not None and job_after.get("last_run_at") in (None, ""), f"blocked run-now must not update job last_run_at: {job_after.get('last_run_at') if job_after else None}")
    return "quota=1.0 with today's usage == quota: sessions/{id}/runs, recipes/run, eval/runs, schedules/{id}/run-now all 429 with quota detail + positive integer Retry-After; usage rows/total, sessions, traces, job_runs unchanged; 4 quota_exceeded audit rows (actor server, outcome denied, resource path, detail spent_usd=1.0/quota_usd=1.0/tenant_id=default, no token/secret); chain valid"


async def _check_quota_boundary() -> str:
    auth = {"Authorization": "Bearer " + API_TOKEN}
    results: dict[str, str] = {}
    scenarios = [
        ("below_1e-6", 0.999999, 404),
        ("below_1e-9", 1.0 - 1e-9, 404),
        ("within_epsilon_5e-13", 1.0 - 5e-13, 429),
        ("equal_1.0", 1.0, 429),
        ("above_1.5", 1.5, 429),
    ]
    for label, cost, expected_run_status in scenarios:
        app, db = _make_app(f"quota_boundary_{label}.db", token=API_TOKEN, quota=1.0)
        _seed_usage(db, [(cost, _today_start().isoformat())])
        async with _asgi_client(app) as client:
            res = await client.post("/api/sessions/does-not-exist/runs", json={"prompt": "probe"}, headers=auth)
            expect(res.status_code == expected_run_status, f"{label}: runs status={res.status_code} expected {expected_run_status}: {res.text[:140]}")
            res = await client.post("/api/recipes/run", json={"recipe": "no-such-recipe", "workspace": str(WS)}, headers=auth)
            if expected_run_status == 429:
                expect(res.status_code == 429, f"{label}: recipes status={res.status_code} expected 429")
            else:
                expect(res.status_code == 404, f"{label}: recipes status={res.status_code} expected 404 (proves quota pass-through)")
            res = await client.post("/api/schedules/no-such-job/run-now", headers=auth)
            expect(res.status_code == expected_run_status, f"{label}: run-now status={res.status_code} expected {expected_run_status}")
            res = await client.post("/api/eval/runs", json={}, headers=auth)
            if expected_run_status == 429:
                expect(res.status_code == 429, f"{label}: eval status={res.status_code} expected 429")
            else:
                expect(res.status_code == 400, f"{label}: eval status={res.status_code} expected 400 (no LLM configured, proves pass-through)")
        store = SessionStore(db)
        rows = store.count_audit_entries(event_type="quota_exceeded")
        if expected_run_status == 429:
            expect(rows == 4, f"{label}: quota_exceeded rows={rows} expected 4")
        else:
            expect(rows == 0, f"{label}: quota_exceeded rows={rows} expected 0")
        results[label] = f"cost={cost} -> {expected_run_status}"
    return "boundary at quota=1.0: " + "; ".join(f"{k}: {v}" for k, v in results.items()) + " (spent >= quota - 1e-12 blocks; below tolerance passes through to 404/400 without LLM)"


async def _check_quota_yesterday_excluded() -> str:
    app, db = _make_app("quota_yesterday.db", token=API_TOKEN, quota=1.0)
    store = SessionStore(db)
    day_start = _today_start()
    yesterday_ts = (day_start - timedelta(hours=1)).isoformat()
    older_ts = (day_start - timedelta(days=2)).isoformat()
    _seed_usage(db, [(100.0, yesterday_ts), (50.0, older_ts)])
    spent_today = store.sum_usage_cost_since(day_start.isoformat())
    expect(spent_today == 0.0, f"today spend must be 0.0, got {spent_today}")
    since_yesterday = store.sum_usage_cost_since((day_start - timedelta(days=1)).isoformat())
    expect(abs(since_yesterday - 100.0) < 1e-9, f"since yesterday 00:00 expected 100.0 (only yesterday 23:00), got {since_yesterday}")
    since_two_days_ago = store.sum_usage_cost_since((day_start - timedelta(days=2)).isoformat())
    expect(abs(since_two_days_ago - 150.0) < 1e-9, f"since two days ago expected 150.0, got {since_two_days_ago}")
    auth = {"Authorization": "Bearer " + API_TOKEN}
    async with _asgi_client(app) as client:
        res = await client.post("/api/sessions/nope/runs", json={"prompt": "probe"}, headers=auth)
        expect(res.status_code == 404, f"yesterday usage must not block today: status={res.status_code}: {res.text[:140]}")
        res = await client.post("/api/eval/runs", json={}, headers=auth)
        expect(res.status_code == 400, f"yesterday usage must not block eval: status={res.status_code}")
        expect(store.count_audit_entries(event_type="quota_exceeded") == 0, "yesterday usage must not create quota_exceeded rows")
        # now add today's usage equal to quota -> blocked, detail reflects only today's spend
        _seed_usage(db, [(1.0, day_start.isoformat())])
        res = await client.post("/api/sessions/nope/runs", json={"prompt": "probe"}, headers=auth)
        expect(res.status_code == 429, f"today usage == quota must block: status={res.status_code}")
    rows = store.list_audit_entries(event_type="quota_exceeded", ascending=True, limit=10)
    expect(len(rows) == 1, f"quota_exceeded rows={len(rows)}")
    detail = rows[0]["detail"]
    expect(abs(float(detail["spent_usd"]) - 1.0) < 1e-6, f"spent_usd must only include today: {detail}")
    return "yesterday ($100) and older ($50) usage excluded: sum_usage_cost_since(today)=0.0, since-yesterday=150.0; runs passes to 404, eval to 400, zero quota rows; adding today's $1.0 triggers 429 with spent_usd=1.0 (yesterday not counted)"


async def _check_quota_read_endpoints_unaffected() -> str:
    app, db = _make_app("quota_reads.db", token=API_TOKEN, quota=1.0)
    store = SessionStore(db)
    _seed_usage(db, [(2.0, _today_start().isoformat())])
    record_audit_event(store, event_type="run_completed", actor="agent", resource="run_seed", outcome="ok", detail={"seed": True}, entry_id="aud_quota_seed")
    auth = {"Authorization": "Bearer " + API_TOKEN}
    async with _asgi_client(app) as client:
        for path in ("/api/health", "/api/sessions", "/api/audit", "/api/audit/verify", "/api/audit/export?format=jsonl", "/api/audit/export?format=csv"):
            res = await client.get(path, headers=auth)
            expect(res.status_code == 200, f"over-quota GET {path} status={res.status_code}")
        res = await client.get("/api/audit/verify", headers=auth)
        expect(res.json()["valid"] is True, "over-quota verify must stay valid")
        res = await client.post("/api/sessions", json={"title": "non-spend"}, headers=auth)
        expect(res.status_code == 200, f"over-quota POST /api/sessions (non-spend) status={res.status_code}: {res.text[:140]}")
        res = await client.get("/api/recipes/run", headers=auth)
        expect(res.status_code != 429, f"GET on spend path must not be quota-blocked, got {res.status_code}")
        res = await client.post("/api/sessions/any/runs", json={"prompt": "x"}, headers=auth)
        expect(res.status_code == 429, f"over-quota POST runs status={res.status_code}")
    return "over quota ($2.0 >= $1.0): GET health/sessions/audit/verify/export(jsonl,csv) 200, POST /api/sessions (non-spend) 200, GET on spend path not 429; POST runs still 429"


# ---------------------------------------------------------------------------
# 5. Remote SSE client (httpx.MockTransport, fully offline)
# ---------------------------------------------------------------------------

from forge_agent.core.remote_client import (  # noqa: E402
    RemoteAuthError,
    RemoteClientError,
    RemoteConfigError,
    RemoteConnectionError,
    RemoteForgeClient,
    validate_remote_url,
)


def _sse_frame(data: str, *, event: str | None = None, event_id: int | str | None = None) -> str:
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    if event is not None:
        lines.append(f"event: {event}")
    for data_line in data.split("\n"):
        lines.append(f"data: {data_line}")
    return "\n".join(lines) + "\n\n"


def _sse_response(body: str) -> httpx.Response:
    return httpx.Response(200, content=body.encode("utf-8"), headers={"content-type": "text/event-stream"})


def _static_transport(status: int, body: Any, headers: dict[str, str] | None = None) -> tuple[httpx.MockTransport, dict[str, Any]]:
    state: dict[str, Any] = {"count": 0, "requests": []}

    def handler(request: httpx.Request) -> httpx.Response:
        state["count"] += 1
        state["requests"].append(request)
        if isinstance(body, (dict, list)):
            return httpx.Response(status, json=body, headers=headers)
        return httpx.Response(status, text=str(body), headers=headers)

    return httpx.MockTransport(handler), state


def check_remote_url_validation() -> str:
    import socket as _socket

    expect(issubclass(RemoteConfigError, RemoteClientError), "RemoteConfigError must derive from RemoteClientError")
    expect(issubclass(RemoteConfigError, ValueError), "RemoteConfigError must derive from ValueError")
    expect(issubclass(RemoteAuthError, RemoteClientError), "RemoteAuthError must derive from RemoteClientError")
    expect(issubclass(RemoteConnectionError, RemoteClientError), "RemoteConnectionError must derive from RemoteClientError")

    reject_urls = [
        "file:///etc/passwd",
        "gopher://127.0.0.1:8000",
        "ftp://127.0.0.1",
        "ws://127.0.0.1:8000",
        "javascript:alert(1)",
        "http://",
        "http:///path",
        "",
        "   ",
        "http://user:pw@127.0.0.1:8000",
        "http://user@127.0.0.1:8000",
        "http://127.0.0.1:8000/?a=1",
        "http://127.0.0.1:8000/#frag",
        "http://127.0.0.1:8000/\x00",
        "http://127.0.0.1:8000/a b",
        "http://127.0.0.1:8000\\path",
        "http://127.0.0.1:8000\n",
        " http://127.0.0.1:8000",
        "http://127.0.0.1:8000/api",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://127.0.0.1:abc",
        "http://169.254.169.254",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0:8000",
        "http://[fe80::1]:8000",
        "http://[::ffff:169.254.169.254]",
        "http://metadata.google.internal",
        "http://metadata.tencentyun.com",
        "http://100.64.0.1",
        "http://100.127.255.254",
        "http://224.0.0.1",
        "http://240.0.0.1",
        "http://255.255.255.255",
        "http://[::]:8000",
        "http://[ff02::1]",
    ]
    for raw in reject_urls:
        expect_raises(RemoteConfigError, lambda raw=raw: validate_remote_url(raw), f"reject {raw!r}")

    allowed = {
        "http://127.0.0.1:8123": "http://127.0.0.1:8123",
        "http://localhost:8000": "http://localhost:8000",
        "https://example.com": "https://example.com",
        "https://example.com:8443": "https://example.com:8443",
        "http://127.0.0.1:8123/": "http://127.0.0.1:8123",
        "HTTP://127.0.0.1:8123": "http://127.0.0.1:8123",
        "https://Example.COM": "https://example.com",
        "http://[::1]:8000": "http://[::1]:8000",
        "http://10.1.2.3:8000": "http://10.1.2.3:8000",
        "http://192.168.1.10": "http://192.168.1.10",
        "http://127.0.0.1": "http://127.0.0.1",
    }
    for raw, expected in allowed.items():
        got = validate_remote_url(raw)
        expect(got == expected, f"normalize {raw!r} -> {got!r}, expected {expected!r}")

    for raw in ("http://127.0.0.1:8000", "http://localhost:8000", "http://[::1]:8000"):
        expect(validate_remote_url(raw, verify_tls=False) == raw, f"verify_tls=False must stay allowed for loopback {raw}")
    for raw in ("https://example.com", "http://192.168.1.10:8000", "http://10.0.0.5"):
        expect_raises(RemoteConfigError, lambda raw=raw: validate_remote_url(raw, verify_tls=False), f"verify_tls=False non-loopback {raw}")

    dns_note = ""
    try:
        resolved = _socket.getaddrinfo("nonexistent-v68.invalid", 80, type=_socket.SOCK_STREAM)
    except _socket.gaierror:
        expect_raises(RemoteConfigError, lambda: validate_remote_url("http://nonexistent-v68.invalid"), "unresolvable host must be rejected")
        dns_note = "unresolvable host rejected via RemoteConfigError"
    else:
        fake_ip = resolved[0][4][0] if resolved else ""
        got = validate_remote_url("http://nonexistent-v68.invalid")
        expect(got == "http://nonexistent-v68.invalid", f"resolved fake-ip host normalization: {got!r}")
        dns_note = f"local DNS is fake-IP (nonexistent-v68.invalid -> {fake_ip}); the unresolvable-host reject branch is not triggerable in this environment"

    client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN)
    try:
        text = repr(client)
        expect(API_TOKEN not in text and "127.0.0.1:8123" in text, f"client repr must show base_url only: {text!r}")
        expect(client._token == API_TOKEN, "client token attribute mismatch")
        expect(client._client.headers.get("authorization") == "Bearer " + API_TOKEN, "client must send Authorization: Bearer token")
        expect(client._client.follow_redirects is False, "client must not follow redirects")
        expect(str(client._client.base_url).rstrip("/") == "http://127.0.0.1:8123", f"client base_url: {client._client.base_url}")
        expect(client._client.timeout.read == 30.0 and client._client.timeout.connect == 10.0, f"client timeout: {client._client.timeout}")
    finally:
        asyncio.run(client.aclose())

    anon = RemoteForgeClient("http://127.0.0.1:8123", token="")
    try:
        expect(anon._client.headers.get("authorization") is None, "empty token must not add Authorization header")
    finally:
        asyncio.run(anon.aclose())

    for bad in (0, -1, True, 0.0):
        expect_raises(
            RemoteConfigError,
            lambda bad=bad: RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, timeout=bad),
            f"timeout={bad!r}",
        )
    expect_raises(RemoteConfigError, lambda: RemoteForgeClient("https://example.com", token=API_TOKEN, verify_tls=False), "client verify_tls=False for non-loopback")
    expect_raises(RemoteConfigError, lambda: RemoteForgeClient("file:///etc/passwd", token=API_TOKEN), "client rejects file://")
    loop_client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, verify_tls=False)
    try:
        expect(loop_client.base_url == "http://127.0.0.1:8123", "verify_tls=False loopback client base_url")
    finally:
        asyncio.run(loop_client.aclose())
    return (
        f"{len(reject_urls)} reject cases (scheme/credentials/query/fragment/control chars/path/port/metadata/link-local/"
        f"unspecified/multicast/CGNAT/reserved/IPv4-mapped); {len(allowed)} normalize cases; verify_tls=False loopback-only; "
        f"token only in Authorization header, redirects off, timeout validation; {dns_note}"
    )


async def _call_remote_expecting_error(transport: httpx.MockTransport, call: Any) -> BaseException:
    client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=transport)
    try:
        try:
            await call(client)
        except BaseException as exc:  # noqa: BLE001
            return exc
        raise AssertionError("expected an exception from remote client call")
    finally:
        await client.aclose()


async def _check_remote_auth_headers_and_errors() -> str:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"status": "ok", "version": "0.68.0"})

    client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(handler))
    try:
        data = await client.health()
        expect(data == {"status": "ok", "version": "0.68.0"}, f"health payload: {data}")
        expect(len(seen) == 1, f"health request count={len(seen)}")
        req = seen[0]
        expect(req.method == "GET" and req.url.path == "/api/health", f"health request line: {req.method} {req.url.path}")
        expect(req.headers.get("authorization") == "Bearer " + API_TOKEN, "health missing Bearer header")
        expect(API_TOKEN not in str(req.url), "token leaked into request URL")
        expect(len(req.url.params) == 0, f"health query params: {req.url.params}")
    finally:
        await client.aclose()

    anon_seen: list[httpx.Request] = []

    def anon_handler(request: httpx.Request) -> httpx.Response:
        anon_seen.append(request)
        return httpx.Response(200, json={"status": "ok"})

    anon = RemoteForgeClient("http://127.0.0.1:8123", token="", transport=httpx.MockTransport(anon_handler))
    try:
        await anon.health()
        expect(len(anon_seen) == 1, "anon health request count")
        expect("authorization" not in {k.lower() for k in anon_seen[0].headers.keys()}, "empty token must not send Authorization header")
    finally:
        await anon.aclose()

    for status in (401, 403):
        transport, _state = _static_transport(status, {"detail": "denied"})
        exc = await _call_remote_expecting_error(transport, lambda c: c.health())
        expect(isinstance(exc, RemoteAuthError), f"HTTP {status} -> {type(exc).__name__}")
        expect(f"HTTP {status}" in str(exc), f"auth error message: {exc}")
        expect(API_TOKEN not in str(exc), "auth error leaks token")

    transport, _state = _static_transport(500, {"detail": "boom " + API_TOKEN})
    exc = await _call_remote_expecting_error(transport, lambda c: c.health())
    expect(isinstance(exc, RemoteClientError) and not isinstance(exc, RemoteAuthError), f"HTTP 500 -> {type(exc).__name__}")
    msg = str(exc)
    expect("HTTP 500" in msg, f"HTTP 500 message: {msg}")
    expect(API_TOKEN not in msg, "HTTP 500 error leaks token")
    expect("[REDACTED]" in msg, f"HTTP 500 error must scrub echoed token: {msg}")

    transport, _state = _static_transport(404, {"detail": "not found"})
    exc = await _call_remote_expecting_error(transport, lambda c: c.health())
    expect(isinstance(exc, RemoteClientError) and not isinstance(exc, RemoteAuthError), f"HTTP 404 -> {type(exc).__name__}")
    expect("HTTP 404" in str(exc), f"HTTP 404 message: {exc}")

    transport, _state = _static_transport(200, "<html>not json</html>")
    exc = await _call_remote_expecting_error(transport, lambda c: c.health())
    expect(isinstance(exc, RemoteClientError) and "invalid JSON" in str(exc), f"invalid JSON -> {type(exc).__name__}: {exc}")

    transport, _state = _static_transport(200, [1, 2, 3])
    exc = await _call_remote_expecting_error(transport, lambda c: c.health())
    expect(isinstance(exc, RemoteClientError) and "unexpected JSON" in str(exc), f"non-dict JSON -> {type(exc).__name__}: {exc}")

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused for token " + API_TOKEN, request=request)

    exc = await _call_remote_expecting_error(httpx.MockTransport(refuse), lambda c: c.health())
    expect(isinstance(exc, RemoteConnectionError), f"ConnectError -> {type(exc).__name__}")
    msg = str(exc)
    expect("Cannot reach ForgeAgent server at http://127.0.0.1:8123" in msg, f"connection error message: {msg}")
    expect(API_TOKEN not in msg, "connection error leaks token")

    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("read timed out", request=request)

    exc = await _call_remote_expecting_error(httpx.MockTransport(slow), lambda c: c.health())
    expect(isinstance(exc, RemoteConnectionError), f"ReadTimeout -> {type(exc).__name__}")
    msg = str(exc)
    expect("Cannot reach ForgeAgent server at http://127.0.0.1:8123" in msg, f"timeout error message: {msg}")
    expect(API_TOKEN not in msg, "timeout error leaks token")

    transport, state = _static_transport(302, {"detail": "redirect"}, headers={"Location": "http://169.254.169.254/"})
    exc = await _call_remote_expecting_error(transport, lambda c: c.health())
    expect(isinstance(exc, RemoteClientError) and not isinstance(exc, RemoteAuthError), f"HTTP 302 -> {type(exc).__name__}")
    expect("HTTP 302" in str(exc), f"HTTP 302 message: {exc}")
    expect(state["count"] == 1, f"redirect must not be followed: requests={state['count']}")

    posted: list[httpx.Request] = []

    def create_handler(request: httpx.Request) -> httpx.Response:
        posted.append(request)
        return httpx.Response(200, json={"session": {"id": "sess_created_1", "title": "T"} })

    c = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(create_handler))
    try:
        created = await c.create_session(workspace=str(WS), title="v68 remote", provider="openai", model="m1")
        expect(created == {"id": "sess_created_1", "title": "T"}, f"create_session must unwrap session dict: {created}")
        expect(len(posted) == 1 and posted[0].method == "POST" and posted[0].url.path == "/api/sessions", "create_session request line")
        body = json.loads(posted[0].content)
        expect(
            body.get("workspace") == str(WS) and body.get("title") == "v68 remote" and body.get("provider") == "openai" and body.get("model") == "m1",
            f"create_session body: {body}",
        )
        expect("provider_id" not in body, f"unset optional fields must be omitted: {body}")
        expect(posted[0].headers.get("authorization") == "Bearer " + API_TOKEN, "create_session missing Bearer header")
    finally:
        await c.aclose()

    def flat_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": "sess_flat", "title": "flat"})

    c = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(flat_handler))
    try:
        created_flat = await c.create_session(title="flat")
        expect(created_flat == {"id": "sess_flat", "title": "flat"}, f"flat session response must pass through: {created_flat}")
    finally:
        await c.aclose()

    run_reqs: list[httpx.Request] = []

    def run_handler(request: httpx.Request) -> httpx.Response:
        run_reqs.append(request)
        return httpx.Response(200, json={"run_id": "run_started_1", "session_id": "sess_created_1"})

    c = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(run_handler))
    try:
        started = await c.start_run("sess/with space", "hello prompt", permission_mode=None, required_task_ids=["t1"])
        expect(started.get("run_id") == "run_started_1", f"start_run response: {started}")
        req = run_reqs[0]
        expect(req.method == "POST", f"start_run method: {req.method}")
        expect(req.url.raw_path.startswith(b"/api/sessions/sess%2Fwith%20space/runs"), f"start_run path must quote session id: {req.url.raw_path!r}")
        body = json.loads(req.content)
        expect(
            body.get("prompt") == "hello prompt"
            and body.get("require_approval_for_edits") is True
            and body.get("plan_only") is False
            and body.get("agent_mode") == "code"
            and body.get("enable_explorer") is True
            and body.get("require_verification") is False
            and body.get("required_task_ids") == ["t1"],
            f"start_run body: {body}",
        )
        expect("permission_mode" not in body, "permission_mode=None must be omitted")
        await c.start_run("sess_created_1", "p2", permission_mode="auto")
        expect(json.loads(run_reqs[1].content).get("permission_mode") == "auto", "explicit permission_mode must be sent")
    finally:
        await c.aclose()
    return (
        "health 200 Bearer header + no token in URL; empty token sends no Authorization header; 401/403 -> RemoteAuthError; "
        "500 -> RemoteClientError with echoed token scrubbed to [REDACTED]; 404 -> RemoteClientError; invalid/non-dict JSON rejected; "
        "ConnectError/ReadTimeout -> RemoteConnectionError with base_url and scrubbed token; 302 not followed (1 request); "
        "create_session/start_run payloads + session-id quoting verified"
    )


async def _check_remote_sse_framing() -> str:
    body = (
        ": keepalive comment line\n"
        "\n"
        + _sse_frame('{"type": "run_started", "run_id": "run_x"}', event="run_started", event_id=1)
        + _sse_frame('{"type": "step_started", "step": 1}', event="step_started", event_id=2)
        + _sse_frame('{"delta": "hel"}', event="llm_delta", event_id="not-an-int")
        + _sse_frame('{"type": "tool_result",\n "output": "multi"}', event_id=4)
        + "retry: 1000\n"
        + _sse_frame("[DONE]", event_id=45)
        + _sse_frame('{"type": "run_completed", "status": "completed"}', event="run_completed", event_id=5)
        + _sse_frame('{"type": "run_failed", "error": "must-not-be-yielded"}', event="run_failed", event_id=6)
    )
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return _sse_response(body)

    client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(handler))
    try:
        events: list[dict[str, Any]] = []
        async for ev in client.stream_run_events("run_x"):
            events.append(ev)
        expect(len(events) == 5, f"expected 5 events, got {len(events)}: {[e.get('type') or e.get('_sse_event') for e in events]}")
        expect(
            [e.get("type") or e.get("_sse_event") for e in events]
            == ["run_started", "step_started", "llm_delta", "tool_result", "run_completed"],
            f"event sequence: {[e.get('type') or e.get('_sse_event') for e in events]}",
        )
        expect(events[0]["_sse_id"] == 1 and events[0]["_sse_event"] == "run_started", f"event 1 meta: {events[0]}")
        expect(events[1]["_sse_id"] == 2 and events[1]["_sse_event"] == "step_started" and events[1]["step"] == 1, f"event 2: {events[1]}")
        expect(
            "type" not in events[2]
            and events[2]["delta"] == "hel"
            and events[2]["_sse_id"] == 2
            and events[2]["_sse_event"] == "llm_delta",
            f"event 3 (non-numeric id keeps previous id, event name fallback): {events[2]}",
        )
        expect(
            events[3]["type"] == "tool_result"
            and events[3]["output"] == "multi"
            and events[3]["_sse_id"] == 4
            and events[3]["_sse_event"] is None,
            f"event 4 (multi-line data joined): {events[3]}",
        )
        expect(
            events[4]["_sse_id"] == 5 and events[4]["_sse_event"] == "run_completed" and events[4]["status"] == "completed",
            f"event 5: {events[4]}",
        )
        expect(all(e.get("error") != "must-not-be-yielded" for e in events), "events after terminal run_completed must not be yielded")
        expect(len(requests) == 1 and requests[0].method == "GET", f"stream requests: {len(requests)}")
        expect(requests[0].url.raw_path.startswith(b"/api/runs/run_x/events"), f"stream path: {requests[0].url.raw_path!r}")
        expect(len(requests[0].url.params) == 0, f"after_id=0 must not send query: {requests[0].url}")
        expect(requests[0].headers.get("authorization") == "Bearer " + API_TOKEN, "stream missing Bearer header")
    finally:
        await client.aclose()

    requests.clear()
    client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(handler))
    try:
        got: list[dict[str, Any]] = []
        async for ev in client.stream_run_events("run_x", after_id=5):
            got.append(ev)
        expect(len(got) == 5, f"after_id=5 stream count: {len(got)}")
        expect(len(requests) == 1 and requests[0].url.params.get("after_id") == "5", f"after_id query: {requests[0].url}")
    finally:
        await client.aclose()

    requests.clear()
    terminal_body = _sse_frame('{"type": "run_completed", "status": "completed"}', event="run_completed", event_id=1)

    def terminal_handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return _sse_response(terminal_body)

    client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(terminal_handler))
    try:
        evs = [e async for e in client.stream_run_events("run/with space", after_id=7)]
        expect(len(evs) == 1 and evs[0]["type"] == "run_completed", f"quoted run_id events: {evs}")
        raw = requests[0].url.raw_path
        expect(raw.startswith(b"/api/runs/run%2Fwith%20space/events"), f"run_id must be quoted: {raw!r}")
        expect(requests[0].url.params.get("after_id") == "7", f"after_id=7 query: {requests[0].url}")
    finally:
        await client.aclose()
    return (
        "comment lines ignored; id/event/data framing; non-numeric id keeps previous id; event name fallback to _sse_event; "
        "multi-line data joined; retry/unknown fields ignored; [DONE] skipped; terminal run_completed stops the stream "
        "(later run_failed not yielded); after_id=0 omits query, after_id=5 sends after_id=5; run_id path-quoted"
    )


async def _expect_stream_error(transport: httpx.MockTransport, expected_type: type[BaseException], run_id: str = "run_err") -> BaseException:
    client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=transport)
    try:
        try:
            async for _ev in client.stream_run_events(run_id):
                pass
        except BaseException as exc:  # noqa: BLE001
            expect(isinstance(exc, expected_type), f"expected {expected_type.__name__}, got {type(exc).__name__}: {exc}")
            return exc
        raise AssertionError(f"expected {expected_type.__name__}, stream ended without error")
    finally:
        await client.aclose()


async def _check_remote_sse_terminal_and_eof() -> str:
    async def _collect(body: str, run_id: str) -> list[dict[str, Any]]:
        client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(lambda request: _sse_response(body)))
        try:
            return [ev async for ev in client.stream_run_events(run_id)]
        finally:
            await client.aclose()

    failed_body = (
        _sse_frame('{"type": "run_failed", "payload": {"error": "boom"} }', event="run_failed", event_id=1)
        + _sse_frame('{"type": "run_completed", "payload": {"status": "completed"} }', event="run_completed", event_id=2)
    )
    evs = await _collect(failed_body, "run_f")
    expect(len(evs) == 1 and evs[0]["type"] == "run_failed", f"run_failed terminal must stop stream: {evs}")

    cancelled_body = (
        _sse_frame('{"type": "run_cancelled", "payload": {"reason": "user cancelled"} }', event="run_cancelled", event_id=1)
        + _sse_frame('{"type": "run_completed", "payload": {"status": "completed"} }', event="run_completed", event_id=2)
    )
    evs = await _collect(cancelled_body, "run_c")
    expect(len(evs) == 1 and evs[0]["type"] == "run_cancelled", f"run_cancelled terminal must stop stream: {evs}")

    eof_body = _sse_frame('{"type": "run_started"}', event="run_started", event_id=1)
    exc = await _expect_stream_error(httpx.MockTransport(lambda request: _sse_response(eof_body)), RemoteConnectionError)
    expect("disconnected before run completed" in str(exc), f"EOF message: {exc}")

    exc = await _expect_stream_error(httpx.MockTransport(lambda request: _sse_response("")), RemoteConnectionError)
    expect("disconnected before run completed" in str(exc), f"empty body message: {exc}")

    exc = await _expect_stream_error(httpx.MockTransport(lambda request: _sse_response(": ping\n\n")), RemoteConnectionError)
    expect("disconnected before run completed" in str(exc), f"comment-only body message: {exc}")

    def connect_fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    exc = await _expect_stream_error(httpx.MockTransport(connect_fail), RemoteConnectionError)
    expect("Cannot reach ForgeAgent server at http://127.0.0.1:8123" in str(exc), f"stream ConnectError message: {exc}")

    def read_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("read timed out", request=request)

    exc = await _expect_stream_error(httpx.MockTransport(read_timeout), RemoteConnectionError)
    expect("disconnected before run completed" in str(exc), f"stream ReadTimeout message: {exc}")

    for status in (401, 403):
        transport, state = _static_transport(status, {"detail": "denied"})
        exc = await _expect_stream_error(transport, RemoteAuthError)
        expect(f"HTTP {status}" in str(exc), f"stream HTTP {status} message: {exc}")
        expect(state["count"] == 1, f"stream HTTP {status} request count={state['count']}")

    transport, state = _static_transport(500, {"detail": "boom " + API_TOKEN})
    exc = await _expect_stream_error(transport, RemoteClientError)
    expect(not isinstance(exc, RemoteAuthError), "stream HTTP 500 must not be RemoteAuthError")
    expect("HTTP 500" in str(exc) and "[REDACTED]" in str(exc), f"stream HTTP 500 message: {exc}")
    expect(API_TOKEN not in str(exc), "stream HTTP 500 leaks token")

    transport, state = _static_transport(404, {"detail": "not found"})
    exc = await _expect_stream_error(transport, RemoteClientError)
    expect(not isinstance(exc, RemoteAuthError) and "HTTP 404" in str(exc), f"stream HTTP 404 message: {exc}")

    return (
        "run_failed / run_cancelled terminal stop the stream; EOF / empty body / comment-only body -> RemoteConnectionError; "
        "ConnectError -> RemoteConnectionError with base_url; ReadTimeout -> disconnected message; stream 401/403 -> RemoteAuthError; "
        "500 -> RemoteClientError with token scrubbed; 404 -> RemoteClientError"
    )


async def _check_remote_sse_bad_json() -> str:
    bad_body = _sse_frame('{"type": "run_started"}', event="run_started", event_id=1) + _sse_frame("{not valid json", event="step_started", event_id=2)
    client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(lambda request: _sse_response(bad_body)))
    seen: list[dict[str, Any]] = []
    try:
        try:
            async for ev in client.stream_run_events("run_bad"):
                seen.append(ev)
            raise AssertionError("malformed JSON frame must raise RemoteConnectionError")
        except RemoteConnectionError as exc:
            expect("Invalid SSE JSON frame" in str(exc), f"bad JSON message: {exc}")
        expect(len(seen) == 1 and seen[0]["type"] == "run_started", f"events before bad frame: {seen}")
    finally:
        await client.aclose()

    for raw in ("[1, 2, 3]", '"just a string"', "42", "null"):
        body = _sse_frame(raw, event="step_started", event_id=1)
        exc = await _expect_stream_error(httpx.MockTransport(lambda request, body=body: _sse_response(body)), RemoteConnectionError, "run_nondict")
        expect("Invalid SSE JSON frame" in str(exc), f"non-dict JSON {raw!r} message: {exc}")

    return "malformed JSON frame and non-dict JSON frames ([1,2,3], string, number, null) raise RemoteConnectionError('Invalid SSE JSON frame'); prior events still delivered"


async def _check_remote_run_flow() -> str:
    flow_events = [
        {"type": "run_started", "run_id": "run_remote_1"},
        {"type": "step_started", "step": 1},
        {"type": "tool_call_requested", "tool": "read_file"},
        {"type": "llm_delta", "delta": "remote "},
        {
            "type": "run_completed",
            "payload": {
                "status": "completed",
                "final_answer": "remote answer",
                "total_tokens": 123,
                "estimated_cost_usd": 0.0123,
                "steps": 2,
            },
        },
    ]
    flow_sse = "".join(_sse_frame(json.dumps(ev), event=ev["type"], event_id=idx) for idx, ev in enumerate(flow_events, 1))
    calls: list[tuple[str, str]] = []
    auth_headers: list[str | None] = []
    session_bodies: list[dict[str, Any]] = []
    run_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        auth_headers.append(request.headers.get("authorization"))
        if request.method == "POST" and request.url.path == "/api/sessions":
            session_bodies.append(json.loads(request.content))
            return httpx.Response(200, json={"session": {"id": "sess_remote_1"} })
        if request.method == "POST" and request.url.path == "/api/sessions/sess_remote_1/runs":
            run_bodies.append(json.loads(request.content))
            return httpx.Response(200, json={"run_id": "run_remote_1"})
        if request.method == "GET" and request.url.path == "/api/runs/run_remote_1/events":
            return _sse_response(flow_sse)
        return httpx.Response(404, json={"detail": "unexpected " + request.method + " " + request.url.path})

    received: list[dict[str, Any]] = []
    client = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(handler))
    try:
        result = await client.run("hello", workspace=str(WS), title="v68 remote", on_event=received.append)
        expect(result["status"] == "completed", f"run status: {result['status']}")
        expect(result["final_answer"] == "remote answer", f"final_answer: {result['final_answer']!r}")
        expect(result["total_tokens"] == 123, f"total_tokens: {result['total_tokens']!r}")
        expect(abs(result["estimated_cost_usd"] - 0.0123) < 1e-12, f"estimated_cost_usd: {result['estimated_cost_usd']!r}")
        expect(result["steps"] == 2, f"steps: {result['steps']!r}")
        expect(result["run_id"] == "run_remote_1" and result["session_id"] == "sess_remote_1", f"ids: {result['run_id']}/{result['session_id']}")
        expect(result["event_count"] == 5, f"event_count: {result['event_count']!r}")
        expect(isinstance(result["terminal_event"], dict) and result["terminal_event"]["type"] == "run_completed", f"terminal_event: {result.get('terminal_event')}")
        expect([e["type"] for e in received] == [e["type"] for e in flow_events], f"sync callback events: {[e['type'] for e in received]}")
        expect(
            calls
            == [
                ("POST", "/api/sessions"),
                ("POST", "/api/sessions/sess_remote_1/runs"),
                ("GET", "/api/runs/run_remote_1/events"),
            ],
            f"call order: {calls}",
        )
        expect(all(h == "Bearer " + API_TOKEN for h in auth_headers), "every remote call must carry the Bearer token")
        expect(session_bodies == [{"workspace": str(WS), "title": "v68 remote"}], f"session create body: {session_bodies}")
        body = run_bodies[0]
        expect(
            body.get("prompt") == "hello"
            and body.get("require_approval_for_edits") is True
            and body.get("plan_only") is False
            and body.get("agent_mode") == "code"
            and body.get("enable_explorer") is True
            and body.get("require_verification") is False
            and body.get("required_task_ids") == [],
            f"run start body: {body}",
        )
        expect("permission_mode" not in body, f"permission_mode must be omitted when not given: {body}")
    finally:
        await client.aclose()
    expect(client._client.is_closed is True, "aclose must close the underlying httpx client")

    async with RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(handler)) as cm:
        expect(cm._client.is_closed is False, "client must be open inside async with")
    expect(cm._client.is_closed is True, "async with exit must close the client")

    scenarios: dict[str, tuple[str, list[dict[str, Any]]]] = {
        "second": (
            "run_existing_2",
            [
                {"type": "run_started"},
                {"type": "run_completed", "payload": {"status": "completed", "final_answer": "done2", "total_tokens": 7, "estimated_cost_usd": 0.5, "steps": 1} },
            ],
        ),
        "failed": ("run_existing_failed", [{"type": "run_failed", "payload": {"error": "remote exploded"} }]),
        "cancelled": ("run_existing_cancelled", [{"type": "run_cancelled", "payload": {"reason": "stopped by user"} }]),
        "status_cancelled": ("run_existing_sc", [{"type": "run_completed", "payload": {"status": "cancelled", "final_answer": "partial"} }]),
        "status_failed": ("run_existing_sf", [{"type": "run_completed", "payload": {"status": "failed", "final_answer": "bad"} }]),
        "status_weird": ("run_existing_sw", [{"type": "run_completed", "payload": {"status": "weird", "final_answer": "?"} }]),
    }
    run_id_to_events = {rid: evs for rid, evs in scenarios.values()}
    calls2: list[tuple[str, str]] = []

    def handler2(request: httpx.Request) -> httpx.Response:
        calls2.append((request.method, request.url.path))
        if request.method == "POST" and request.url.path == "/api/sessions/sess_existing/runs":
            payload = json.loads(request.content)
            prompt = str(payload.get("prompt") or "")
            if prompt not in scenarios:
                return httpx.Response(400, json={"detail": "unknown scenario"})
            return httpx.Response(200, json={"run_id": scenarios[prompt][0]})
        if request.method == "GET" and request.url.path.startswith("/api/runs/") and request.url.path.endswith("/events"):
            run_id = request.url.path[len("/api/runs/"):-len("/events")]
            evs = run_id_to_events.get(run_id)
            if evs is not None:
                sse = "".join(_sse_frame(json.dumps(ev), event=ev["type"], event_id=i) for i, ev in enumerate(evs, 1))
                return _sse_response(sse)
        return httpx.Response(404, json={"detail": "unexpected " + request.method + " " + request.url.path})

    received_async: list[dict[str, Any]] = []

    async def on_event_async(ev: dict[str, Any]) -> None:
        received_async.append(ev)

    client2 = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(handler2))
    try:
        r2 = await client2.run("second", session_id="sess_existing", on_event=on_event_async)
        expect(
            r2["status"] == "completed" and r2["final_answer"] == "done2" and r2["session_id"] == "sess_existing" and r2["run_id"] == "run_existing_2",
            f"reuse session result: {r2}",
        )
        expect(r2["total_tokens"] == 7 and abs(r2["estimated_cost_usd"] - 0.5) < 1e-12 and r2["steps"] == 1, f"reuse metrics: {r2}")
        expect(r2["event_count"] == 2, f"reuse event_count: {r2['event_count']}")
        expect([e["type"] for e in received_async] == ["run_started", "run_completed"], f"async callback events: {[e['type'] for e in received_async]}")
        expect(calls2 == [("POST", "/api/sessions/sess_existing/runs"), ("GET", "/api/runs/run_existing_2/events")], f"reuse session must not create a new session: {calls2}")

        rf = await client2.run("failed", session_id="sess_existing")
        expect(rf["status"] == "failed" and rf["final_answer"] == "remote exploded", f"run_failed result: {rf}")
        expect(rf["event_count"] == 1 and rf["terminal_event"]["type"] == "run_failed", f"run_failed terminal: {rf}")
        rc = await client2.run("cancelled", session_id="sess_existing")
        expect(rc["status"] == "cancelled" and rc["final_answer"] == "stopped by user", f"run_cancelled result: {rc}")
        rsc = await client2.run("status_cancelled", session_id="sess_existing")
        expect(rsc["status"] == "cancelled" and rsc["final_answer"] == "partial", f"run_completed status=cancelled passthrough: {rsc}")
        rsf = await client2.run("status_failed", session_id="sess_existing")
        expect(rsf["status"] == "failed" and rsf["final_answer"] == "bad", f"run_completed status=failed passthrough: {rsf}")
        rsw = await client2.run("status_weird", session_id="sess_existing")
        expect(rsw["status"] == "failed" and rsw["final_answer"] == "?", f"unknown status must map to failed: {rsw}")
    finally:
        await client2.aclose()

    def handler_no_ids(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/sessions":
            return httpx.Response(200, json={"session": {} })
        if request.method == "POST" and request.url.path.endswith("/runs"):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404, json={"detail": "unexpected"})

    c3 = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(handler_no_ids))
    try:
        try:
            await c3.run("no session id")
            raise AssertionError("missing session id must raise RemoteClientError")
        except RemoteClientError as exc:
            expect("session id" in str(exc), f"missing session id message: {exc}")
        try:
            await c3.run("no run id", session_id="sess_ok")
            raise AssertionError("missing run id must raise RemoteClientError")
        except RemoteClientError as exc:
            expect("run id" in str(exc), f"missing run id message: {exc}")
    finally:
        await c3.aclose()

    def handler_flat(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/sessions":
            return httpx.Response(200, json={"id": "sess_flat", "title": "flat"})
        if request.method == "POST" and request.url.path == "/api/sessions/sess_flat/runs":
            return httpx.Response(200, json={"run_id": "run_flat"})
        if request.method == "GET" and request.url.path == "/api/runs/run_flat/events":
            return _sse_response(
                _sse_frame('{"type": "run_completed", "payload": {"status": "completed", "final_answer": "flat ok"} }', event="run_completed", event_id=1)
            )
        return httpx.Response(404, json={"detail": "unexpected"})

    c4 = RemoteForgeClient("http://127.0.0.1:8123", token=API_TOKEN, transport=httpx.MockTransport(handler_flat))
    try:
        rflat = await c4.run("flat", title="flat title")
        expect(rflat["session_id"] == "sess_flat" and rflat["status"] == "completed" and rflat["final_answer"] == "flat ok", f"flat session response: {rflat}")
    finally:
        await c4.aclose()

    return (
        "run(): POST /api/sessions -> POST /api/sessions/{id}/runs -> GET /api/runs/{id}/events in order, every call Bearer-authed; "
        "result status/final_answer/total_tokens/estimated_cost_usd/steps/run_id/session_id/event_count/terminal_event verified; "
        "sync and async on_event callbacks receive all events; session_id reuse skips session creation; run_failed -> failed(error), "
        "run_cancelled -> cancelled(reason), run_completed status passthrough cancelled/failed and unknown -> failed; "
        "missing session id / run id -> RemoteClientError; flat session response accepted; aclose and async with close the client"
    )


# ---------------------------------------------------------------------------
# 6. CLI: remote failure handling, audit verify, audit export
# ---------------------------------------------------------------------------

import inspect  # noqa: E402

from forge_agent.core.llm import LLMResponse  # noqa: E402

CLI_EXPORT_DB = DATA_DIR / "cli_export.db"


def _cli_env(db: Path | None = None, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["FORGE_DB_PATH"] = str(db or CLI_DB)
    env["FORGE_DATA_DIR"] = str(DATA_DIR)
    env["FORGE_PLUGIN_DATA_DIR"] = str(DATA_DIR)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    env["TERM"] = "dumb"
    for key in (
        "OPENAI_API_KEY",
        "FORGE_API_KEY",
        "FORGE_API_TOKEN",
        "FORGE_FALLBACK_API_KEY",
        "DEEPSEEK_API_KEY",
        "FORGE_REMOTE_URL",
        "FORGE_TENANT_DAILY_COST_USD",
        "FORGE_ENABLE_SCHEDULER",
    ):
        env.pop(key, None)
    if extra:
        for key, value in extra.items():
            env[key] = value
    return env


def run_cli(
    args: list[str],
    *,
    db: Path | None = None,
    env_extra: dict[str, str] | None = None,
    timeout: float = 150.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-X", "utf8", "-m", "forge_agent.cli", *args],
        cwd=str(CLI_CWD),
        env=_cli_env(db, env_extra),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _remove_db_files(db: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(str(db) + suffix)
        if candidate.exists():
            candidate.unlink()


def check_cli_remote_connect_failure() -> str:
    cases: list[tuple[str, list[str], dict[str, str] | None]] = [
        ("--remote flag refused port", ["run", "hello", "--remote", "http://127.0.0.1:1", "--token", API_TOKEN], None),
        ("env FORGE_REMOTE_URL/FORGE_API_TOKEN", ["run", "hello"], {"FORGE_REMOTE_URL": "http://127.0.0.1:1", "FORGE_API_TOKEN": API_TOKEN}),
        ("--remote file scheme", ["run", "hello", "--remote", "file:///etc/passwd", "--token", API_TOKEN], None),
        ("--remote cloud metadata IP", ["run", "hello", "--remote", "http://169.254.169.254", "--token", API_TOKEN], None),
        ("--remote embedded credentials", ["run", "hello", "--remote", "http://user:pw@127.0.0.1:8123", "--token", API_TOKEN], None),
        ("--remote query string", ["run", "hello", "--remote", "http://127.0.0.1:8123/?token=" + API_TOKEN], None),
    ]
    for label, args, extra in cases:
        proc = run_cli(args, env_extra=extra)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        expect(proc.returncode != 0, f"{label}: rc={proc.returncode} stdout={proc.stdout[:200]!r} stderr={proc.stderr[:200]!r}")
        expect("Error" in (proc.stderr or ""), f"{label}: stderr must contain Error: {proc.stderr[:300]!r}")
        expect("Traceback" not in combined, f"{label}: traceback leaked: {combined[:300]!r}")
        expect(API_TOKEN not in combined, f"{label}: CLI output leaks token")
        if label == "--remote cloud metadata IP":
            expect("Blocked remote host" in (proc.stderr or ""), f"{label}: stderr={proc.stderr[:300]!r}")
        if label == "--remote embedded credentials":
            expect("embedded credentials" in (proc.stderr or ""), f"{label}: stderr={proc.stderr[:300]!r}")
        if label == "--remote file scheme":
            expect("http:// or https://" in (proc.stderr or ""), f"{label}: stderr={proc.stderr[:300]!r}")
    return (
        "6 failing remote CLI invocations (refused loopback port via --remote flag, env FORGE_REMOTE_URL + FORGE_API_TOKEN, "
        "file:// scheme, cloud metadata IP, embedded credentials, query string): non-zero exit, Error on stderr, no Traceback, token never echoed"
    )


def check_cli_audit_verify() -> str:
    _remove_db_files(CLI_DB)
    proc = run_cli(["audit", "verify", "--json"])
    expect(proc.returncode == 0, f"empty verify rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    empty = json.loads(proc.stdout)
    expect(empty.get("valid") is True and empty.get("total") == 0 and empty.get("checked") == 0, f"empty verify payload: {empty}")
    expect(empty.get("head_hash") == AUDIT_GENESIS_HASH and empty.get("genesis_hash") == AUDIT_GENESIS_HASH, f"empty verify head: {empty}")
    expect(empty.get("tampered_seq") is None and empty.get("first_bad_seq") is None and empty.get("reason") == "", f"empty verify markers: {empty}")
    expect("Traceback" not in (proc.stdout + proc.stderr), "empty verify traceback")

    store = SessionStore(CLI_DB)
    seeded_types = ("approval_decided", "policy_denied", "file_mutated", "run_completed")
    for idx, et in enumerate(seeded_types, 1):
        record_audit_event(
            store,
            event_type=et,
            actor="cli-tester",
            session_id="sess-cli",
            resource=f"cli-res-{idx}",
            outcome="ok",
            detail={"idx": idx, "api_key": SECRET_SK, "note": "Authorization: " + SECRET_BEARER},
            ts=f"2026-12-30T13:00:{idx:02d}+00:00",
            entry_id=f"aud_cli_verify_{idx}",
        )
    rows = store.list_audit_entries(ascending=True, limit=100)
    expect(len(rows) == 4, f"seed rows={len(rows)}")
    head = rows[-1]["entry_hash"]

    proc = run_cli(["audit", "verify", "--json"])
    expect(proc.returncode == 0, f"valid verify rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    valid_json = json.loads(proc.stdout)
    expect(valid_json.get("valid") is True and valid_json.get("total") == 4 and valid_json.get("checked") == 4, f"valid verify payload: {valid_json}")
    expect(valid_json.get("head_hash") == head and valid_json.get("tampered_seq") is None and valid_json.get("reason") == "", f"valid verify head/markers: {valid_json}")
    expect_no_secret(proc.stdout + proc.stderr, "cli audit verify --json output")

    proc = run_cli(["audit", "verify"])
    expect(proc.returncode == 0, f"text verify rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    for needle in ("valid: True", "total: 4", "checked: 4", "head_hash: " + head):
        expect(needle in proc.stdout, f"text verify missing {needle!r}: {proc.stdout[:300]!r}")

    _raw_exec(CLI_DB, "UPDATE audit_log SET detail_json=? WHERE seq=2", ('{"tampered":true}',))
    proc = run_cli(["audit", "verify", "--json"])
    expect(proc.returncode != 0, f"tampered verify rc={proc.returncode} (expected non-zero)")
    tampered = json.loads(proc.stdout)
    expect(tampered.get("valid") is False and tampered.get("tampered_seq") == 2 and tampered.get("first_bad_seq") == 2, f"tampered verify payload: {tampered}")
    expect(tampered.get("reason") == "entry_hash_mismatch", f"tampered verify reason: {tampered.get('reason')!r}")
    expect(tampered.get("checked") == 1 and tampered.get("total") == 4, f"tampered verify counts: {tampered.get('checked')}/{tampered.get('total')}")
    expect("Traceback" not in (proc.stdout + proc.stderr), "tampered verify --json traceback")

    proc = run_cli(["audit", "verify"])
    expect(proc.returncode != 0, f"tampered text verify rc={proc.returncode}")
    for needle in ("valid: False", "tampered_seq: 2", "reason: entry_hash_mismatch"):
        expect(needle in proc.stdout, f"tampered text verify missing {needle!r}: {proc.stdout[:300]!r}")
    expect("Traceback" not in (proc.stdout + proc.stderr), "tampered text verify traceback")
    return (
        "empty DB: verify --json valid/genesis head/checked 0 rc=0; 4 seeded entries: JSON + text output valid head=last entry_hash checked 4; "
        "raw UPDATE detail_json on seq 2: rc!=0 with valid False, tampered_seq/first_bad_seq 2, reason entry_hash_mismatch, checked 1/total 4 in JSON and text modes; "
        "no Traceback; no secrets in output"
    )


def check_cli_audit_export() -> str:
    _remove_db_files(CLI_EXPORT_DB)
    store = SessionStore(CLI_EXPORT_DB)
    events: list[tuple[str, str, str, str, str, dict[str, Any]]] = [
        ("policy_denied", "tester", "sess-export", "=CMD|' /C calc'!A0", "denied", {"api_key": SECRET_SK, "note": "Bearer " + SECRET_BEARER}),
        ("run_completed", "agent", "sess-export", "run_1", "ok", {"note": "github " + SECRET_GHP}),
        ("approval_decided", "local", "sess-other", "-2+3", "ok", {"nested": {"token": SECRET_PW}, "plain": "hello"}),
        ("mcp_policy_changed", "server", "sess-export", "@SUM(1+1)", "ok", {"aws": SECRET_AWS}),
    ]
    for idx, (et, actor, sid, resource, outcome, detail) in enumerate(events, 1):
        record_audit_event(
            store,
            event_type=et,
            actor=actor,
            session_id=sid,
            resource=resource,
            outcome=outcome,
            detail=detail,
            ts=f"2026-12-30T14:00:{idx:02d}+00:00",
            entry_id=f"aud_cli_export_{idx}",
        )
    total = len(events)
    expected_fields = {"seq", "id", "ts", "actor", "session_id", "event_type", "resource", "outcome", "detail", "prev_hash", "entry_hash"}

    proc = run_cli(["audit", "export", "--format", "jsonl"], db=CLI_EXPORT_DB)
    expect(proc.returncode == 0, f"jsonl export rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    expect("Exported" not in proc.stdout, "stdout jsonl export must not include status line")
    lines = proc.stdout.splitlines()
    expect(len(lines) == total, f"jsonl stdout lines={len(lines)} expected {total}")
    objs = [json.loads(line) for line in lines]
    expect([o["seq"] for o in objs] == [1, 2, 3, 4], f"jsonl seq order: {[o['seq'] for o in objs]}")
    expect(all(set(o.keys()) == expected_fields for o in objs), "jsonl rows must expose exactly 11 fields")
    expect(objs[0]["resource"] == "=CMD|' /C calc'!A0", f"jsonl export must keep raw resource value: {objs[0]['resource']!r}")
    expect(objs[0]["detail"]["api_key"] == "[REDACTED:secret_field]", f"jsonl detail api_key: {objs[0]['detail']}")
    expect("[REDACTED:" in proc.stdout, "jsonl stdout missing redaction placeholder")
    expect_no_secret(proc.stdout + proc.stderr, "cli audit export jsonl stdout")
    jsonl_stdout_lines = lines

    proc = run_cli(["audit", "export", "--format", "csv"], db=CLI_EXPORT_DB)
    expect(proc.returncode == 0, f"csv export rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    expect("\r\r\n" not in proc.stdout, "csv stdout must not contain CR-CR-LF doubled newlines")
    rows = list(csv.reader(io.StringIO(proc.stdout, newline="")))
    expect(rows[0] == CSV_HEADER, f"csv header: {rows[0]}")
    expect(len(rows) == total + 1, f"csv rows={len(rows)} expected {total + 1}")
    expect(all(len(r) == 11 for r in rows), f"csv column counts: {[len(r) for r in rows]}")
    resources = [r[6] for r in rows[1:]]
    expect(resources == ["'=CMD|' /C calc'!A0", "run_1", "'-2+3", "'@SUM(1+1)"], f"csv formula escaping: {resources}")
    expect(rows[1][0] == "1" and rows[1][1] == "aud_cli_export_1", f"csv seq/id: {rows[1][:2]}")
    expect(json.loads(rows[1][8])["api_key"] == "[REDACTED:secret_field]", f"csv detail api_key: {rows[1][8]}")
    expect_no_secret(proc.stdout + proc.stderr, "cli audit export csv stdout")

    out_dir = TMP_ROOT / "cli_out" / "nested"
    out_jsonl = out_dir / "audit.jsonl"
    proc = run_cli(["audit", "export", "--format", "jsonl", "--output", str(out_jsonl)], db=CLI_EXPORT_DB)
    expect(proc.returncode == 0, f"jsonl --output rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    expect("Exported 4 audit entries" in proc.stdout, f"jsonl --output status line: {proc.stdout[:200]!r}")
    expect(out_jsonl.exists(), "jsonl output file missing")
    file_text = out_jsonl.read_text(encoding="utf-8")
    expect(file_text.splitlines() == jsonl_stdout_lines, "jsonl file content differs from stdout export")
    expect("\r" not in file_text, "jsonl output file must use LF line endings")
    expect_no_secret(file_text, "cli audit export jsonl file")
    expect("[REDACTED:" in file_text, "jsonl file missing redaction placeholder")

    out_csv = out_dir / "audit.csv"
    proc = run_cli(["audit", "export", "--format", "csv", "--output", str(out_csv)], db=CLI_EXPORT_DB)
    expect(proc.returncode == 0, f"csv --output rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    expect("Exported 4 audit entries" in proc.stdout, f"csv --output status line: {proc.stdout[:200]!r}")
    expect(out_csv.exists(), "csv output file missing")
    raw_bytes = out_csv.read_bytes()
    expect(b"\r\r\n" not in raw_bytes, "csv output file must not contain CR-CR-LF doubled newlines")
    expect(b"\r\n" in raw_bytes, "csv output file must keep CSV CRLF rows")
    csv_text = out_csv.read_text(encoding="utf-8")
    file_rows = list(csv.reader(io.StringIO(csv_text, newline="")))
    expect(file_rows[0] == CSV_HEADER and len(file_rows) == total + 1, f"csv file shape rows={len(file_rows)} header={file_rows[0]}")
    expect(all(len(r) == 11 for r in file_rows), f"csv file column counts: {[len(r) for r in file_rows]}")
    expect([r[6] for r in file_rows[1:]] == resources, f"csv file formula escaping: {[r[6] for r in file_rows[1:]]}")
    expect(file_rows[1][10] == rows[1][10], "csv file entry_hash differs from stdout export")
    expect_no_secret(csv_text, "cli audit export csv file")

    proc = run_cli(["audit", "export", "--format", "jsonl", "--event-type", "policy_denied"], db=CLI_EXPORT_DB)
    expect(proc.returncode == 0, f"event-type filter rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    filtered = [json.loads(line) for line in proc.stdout.splitlines()]
    expect(len(filtered) == 1 and filtered[0]["event_type"] == "policy_denied" and filtered[0]["seq"] == 1, f"event-type filter rows: {[(o['seq'], o['event_type']) for o in filtered]}")
    proc = run_cli(["audit", "export", "--format", "jsonl", "--limit", "1"], db=CLI_EXPORT_DB)
    expect(proc.returncode == 0, f"limit filter rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    limited = [json.loads(line) for line in proc.stdout.splitlines()]
    expect(len(limited) == 1 and limited[0]["seq"] == 1, f"limit filter rows: {[o['seq'] for o in limited]}")
    proc = run_cli(["audit", "export", "--format", "jsonl", "--actor", "local", "--outcome", "ok"], db=CLI_EXPORT_DB)
    expect(proc.returncode == 0, f"actor/outcome filter rc={proc.returncode} stderr={proc.stderr[:300]!r}")
    ao = [json.loads(line) for line in proc.stdout.splitlines()]
    expect(len(ao) == 1 and ao[0]["seq"] == 3 and ao[0]["actor"] == "local", f"actor/outcome filter rows: {[(o['seq'], o['actor'], o['outcome']) for o in ao]}")

    proc = run_cli(["audit", "export", "--format", "xml"], db=CLI_EXPORT_DB)
    expect(proc.returncode != 0, f"xml format rc={proc.returncode} (expected non-zero)")
    expect(proc.stdout.strip() == "", f"xml format must not write export to stdout: {proc.stdout[:200]!r}")
    expect("Error" in (proc.stderr or ""), f"xml format stderr must contain Error: {proc.stderr[:300]!r}")
    expect("Traceback" not in (proc.stdout + proc.stderr), "xml format traceback")
    expect_no_secret(proc.stdout + proc.stderr, "cli audit export xml error")
    return (
        "jsonl stdout: 4 rows, 11 fields, raw formula resource, secrets redacted to [REDACTED:secret_field]/[REDACTED:*]; csv stdout: header + 4 rows x 11 cols, "
        "formula cells '=CMD...' / '-2+3' / '@SUM(1+1)' prefixed with apostrophe, LF-normalized stdout; --output into new nested dir: status line, "
        "jsonl file identical to stdout export (LF), csv file keeps CRLF without CR-CR-LF and parses to the same rows; filters --event-type/--limit/--actor+--outcome; "
        "invalid --format xml: rc!=0, Error on stderr, empty stdout, no Traceback"
    )


# ---------------------------------------------------------------------------
# 7. Audit wiring: approval, harness, MCP policy, auth_failed, handoff
# ---------------------------------------------------------------------------


class _ScriptedLLM:
    model = "v68-scripted-stub"

    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.calls = 0

    async def complete(
        self,
        messages: Any = None,
        tools: Any = None,
        on_delta: Any = None,
        on_reasoning_delta: Any = None,
        **kwargs: Any,
    ) -> Any:
        index = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        item = self._responses[index]
        if callable(item) and not isinstance(item, LLMResponse):
            item = item()
        if isinstance(item, BaseException):
            raise item
        if inspect.isawaitable(item):
            item = await item
        return item


def _build_wiring_harness(db: Path, ws: Path, llm: Any, *, max_steps: int = 8) -> tuple[Any, SessionStore]:
    from forge_agent.core.approval import ApprovalManager
    from forge_agent.core.factory import assemble_harness
    from forge_agent.sandbox.local import LocalSandbox

    ws.mkdir(parents=True, exist_ok=True)
    _remove_db_files(db)
    store = SessionStore(db)
    cfg = Settings(
        _env_file=None,
        forge_db_path=str(db),
        forge_max_steps=max_steps,
        forge_permission_mode="default",
        forge_adaptive_gating_threshold=0,
    )
    approvals = ApprovalManager(store=store)
    harness, _skills = assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(ws),
        store=store,
        approvals=approvals,
        require_approval_for_edits=True,
        permission_mode="default",
        enable_skills=False,
        enable_explorer=False,
        enable_worker_subagent=False,
        include_todo_tool=False,
        enable_episodic_memory=False,
        use_user_permissions=False,
        use_user_post_hooks=False,
        use_personal_context=False,
        post_edit_diagnostics=False,
        enable_failure_reflexion=False,
        enable_step_budget_guard=False,
        max_steps=max_steps,
    )
    return harness, store


async def _check_wiring_approval_decided() -> str:
    from forge_agent.core.approval import ApprovalManager

    db = DATA_DIR / "wiring_approval.db"
    _remove_db_files(db)
    store = SessionStore(db)
    mgr = ApprovalManager(store=store)
    sess = store.create_session(workspace=str(WS), title="v68-wiring-approval", provider="openai", model="v68-scripted-stub")
    sid = sess["id"]

    req1, fut1 = mgr.create_request(
        session_id=sid,
        run_id="run_wire",
        step=1,
        tool_name="write_file",
        arguments={"path": "notes.txt", "content": SECRET_SK},
        reason="edit requires approval",
        risk_level="medium",
    )
    expect(not fut1.done(), "new approval future must be pending")
    comment1 = "looks good " + SECRET_GHP
    expect(mgr.resolve(req1.id, True, comment=comment1) is True, "first resolve must return True")
    expect(fut1.done() and fut1.result().approved is True, "future must be resolved approved")
    expect(fut1.result().comment == comment1, "future comment mismatch")
    rows = store.list_audit_entries(ascending=True, limit=100)
    expect(len(rows) == 1, f"expected 1 audit row after approval, got {len(rows)}")
    row = rows[0]
    expect(row["event_type"] == "approval_decided" and row["outcome"] == "ok", f"row type/outcome: {row['event_type']}/{row['outcome']}")
    expect(row["actor"] == "local" and row["resource"] == "write_file" and row["session_id"] == sid, f"row identity: {row['actor']}/{row['resource']}/{row['session_id']}")
    d = row["detail"]
    expect(
        d["approved"] is True and d["tool_name"] == "write_file" and d["approval_id"] == req1.id and d["run_id"] == "run_wire" and d["step"] == 1,
        f"detail core fields: {d}",
    )
    expect(d["risk_level"] == "medium" and d["reason"] == "edit requires approval", f"detail risk/reason: {d}")
    expect("[REDACTED:github_token]" in d["comment"], f"comment must be redacted: {d['comment']!r}")
    expect(str(d["arguments"]["content"]).startswith("[REDACTED:"), f"argument secret must be redacted: {d['arguments']}")
    expect(d["arguments"]["path"] == "notes.txt", f"non-secret argument must be kept: {d['arguments']}")
    expect_no_secret(json.dumps(rows, ensure_ascii=False, default=str), "approval audit rows")

    expect(mgr.resolve(req1.id, True, comment="second click") is False, "second resolve on same id must return False")
    expect(mgr.resolve("apr_unknown_v68", True) is False, "unknown approval id must return False")
    expect(len(store.list_audit_entries(ascending=True, limit=100)) == 1, "re-resolve / unknown id must not append audit rows")

    req2, fut2 = mgr.create_request(
        session_id=sid,
        run_id="run_wire",
        step=2,
        tool_name="run_bash",
        arguments={"command": "echo " + SECRET_AWS},
        reason="shell requires approval",
        risk_level="high",
    )
    expect(mgr.resolve(req2.id, False, comment="no") is True, "reject resolve must return True")
    expect(fut2.done() and fut2.result().approved is False, "future must be resolved denied")
    rows = store.list_audit_entries(ascending=True, limit=100)
    expect(len(rows) == 2, f"expected 2 audit rows after denial, got {len(rows)}")
    row2 = rows[1]
    expect(row2["event_type"] == "approval_decided" and row2["outcome"] == "denied" and row2["resource"] == "run_bash", f"denial row: {row2['outcome']}/{row2['resource']}")
    expect(row2["detail"]["approved"] is False and row2["detail"]["tool_name"] == "run_bash" and row2["detail"]["risk_level"] == "high", f"denial detail: {row2['detail']}")
    expect_no_secret(json.dumps(rows, ensure_ascii=False, default=str), "approval audit rows after denial")

    req3, fut3 = mgr.create_request(
        session_id=sid,
        run_id="run_wire",
        step=3,
        tool_name="write_file",
        arguments={"path": "other.txt", "content": "x"},
        reason="edit requires approval",
        risk_level="medium",
    )
    expect(store.update_approval_status(req3.id, "approved", comment="done elsewhere") is True, "direct DB terminal update must succeed")
    expect(mgr.resolve(req3.id, True, comment="late click") is False, "resolve after DB terminal state must return False")
    expect(fut3.done() and fut3.result().approved is False, "late resolve must resolve future as denied")
    expect(len(store.list_audit_entries(ascending=True, limit=100)) == 2, "stale resolve must not append audit rows")

    req4, fut4 = mgr.create_request(
        session_id=sid,
        run_id="run_wire",
        step=4,
        tool_name="write_file",
        arguments={"path": "third.txt", "content": "y"},
        reason="edit requires approval",
        risk_level="medium",
    )
    fut4.cancel()
    expect(mgr.resolve(req4.id, True, comment="after cancel") is False, "resolve after future cancel must return False")
    expect(len(store.list_audit_entries(ascending=True, limit=100)) == 2, "cancelled future resolve must not append audit rows")

    res = verify_audit_chain(store)
    expect(res["valid"] is True and res["total"] == 2 and res["checked"] == 2, f"approval audit chain: {res}")
    return (
        "resolve(approved=True) -> approval_decided ok/approved (actor local, resource write_file, detail approval_id/run_id/step/risk/reason); "
        "comment github token and argument api key redacted; resolve(approved=False) -> outcome denied (resource run_bash); "
        "re-resolve, unknown id, stale DB-terminal resolve and cancelled-future resolve return False without audit rows; chain valid 2/2"
    )


async def _check_wiring_harness_events() -> str:
    from forge_agent.core.approval import ApprovalResult
    from forge_agent.core.llm import LLMResponse, ToolCall

    ws_run = TMP_ROOT / "ws_run"
    db = DATA_DIR / "wiring_harness.db"
    ws_run.mkdir(parents=True, exist_ok=True)
    env_file = ws_run / ".env"
    env_file.write_text("OPENAI_API_KEY=" + SECRET_SK + "\n", encoding="utf-8")
    notes = ws_run / "notes.txt"
    if notes.exists():
        notes.unlink()

    secret_content = "hello v68 " + SECRET_SK
    responses = [
        LLMResponse(
            content="writing notes",
            tool_calls=[ToolCall(id="call_w1", name="write_file", arguments={"path": "notes.txt", "content": secret_content})],
            prompt_tokens=100,
            completion_tokens=30,
        ),
        LLMResponse(
            content="reading env",
            tool_calls=[ToolCall(id="call_r1", name="read_file", arguments={"path": ".env"})],
            prompt_tokens=120,
            completion_tokens=20,
        ),
        LLMResponse(content="All done.", tool_calls=[], prompt_tokens=140, completion_tokens=10),
    ]
    llm = _ScriptedLLM(responses)
    harness, store = _build_wiring_harness(db, ws_run, llm)
    sess = store.create_session(workspace=str(ws_run), provider="openai", model="v68-scripted-stub", title="v68-wiring")
    approvals_seen: list[dict[str, Any]] = []

    async def resolver(req_dict: dict[str, Any]) -> ApprovalResult:
        approvals_seen.append(req_dict)
        return ApprovalResult(approved=True, comment="approved by v68 test")

    result = await harness.run(
        session_id=sess["id"],
        user_input="Write notes then read the env file",
        inline_approval_resolver=resolver,
        run_id="run_v68_wiring",
    )
    expect(result.status == "completed", f"harness run status: {result.status!r} final={getattr(result, 'final_answer', '')!r}")
    expect(notes.exists(), "write_file must have created notes.txt after approval")
    expect(notes.read_text(encoding="utf-8") == secret_content, "notes.txt content mismatch")
    expect(len(approvals_seen) == 1 and approvals_seen[0].get("tool_name") == "write_file", f"approval requests seen: {approvals_seen}")
    expect(llm.calls == 3, f"scripted llm call count: {llm.calls}")
    expect(env_file.read_text(encoding="utf-8").find(SECRET_SK) >= 0, "sanity: .env still contains its secret on disk")

    rows = store.list_audit_entries(ascending=True, limit=100)
    by_type: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_type.setdefault(row["event_type"], []).append(row)
    expect("approval_decided" in by_type, f"missing approval_decided in {sorted(by_type)}")
    expect("policy_denied" in by_type, f"missing policy_denied in {sorted(by_type)}")
    expect("file_mutated" in by_type, f"missing file_mutated in {sorted(by_type)}")
    expect("run_completed" in by_type, f"missing run_completed in {sorted(by_type)}")
    appr = by_type["approval_decided"][0]
    expect(appr["outcome"] == "ok" and appr["resource"] == "write_file" and appr["session_id"] == sess["id"], f"approval_decided row: {appr['outcome']}/{appr['resource']}")
    expect(appr["detail"].get("approved") is True and appr["detail"].get("run_id") == "run_v68_wiring", f"approval_decided detail: {appr['detail']}")
    denied = by_type["policy_denied"][0]
    expect(denied["outcome"] == "denied" and denied["resource"] == "read_file", f"policy_denied row: {denied['outcome']}/{denied['resource']}")
    expect(str(denied["detail"].get("arguments", {}).get("path", "")) == ".env", f"policy_denied detail: {denied['detail']}")
    mutated_resources = [r["resource"] for r in by_type["file_mutated"]]
    expect(any("notes.txt" in str(res) or "workspace_snapshot" in str(res) for res in mutated_resources), f"file_mutated resources: {mutated_resources}")
    expect(all(r["outcome"] == "ok" for r in by_type["file_mutated"]), f"file_mutated outcomes: {[r['outcome'] for r in by_type['file_mutated']]}")
    completed = [r for r in by_type["run_completed"] if r["detail"].get("status") == "completed"]
    expect(len(completed) == 1 and completed[0]["outcome"] == "ok" and completed[0]["resource"] == "run_v68_wiring", f"run_completed rows: {[(r['outcome'], r['detail'].get('status')) for r in by_type['run_completed']]}")
    expect(completed[0]["detail"].get("steps") == 3, f"run_completed steps: {completed[0]['detail'].get('steps')}")
    expect_no_secret(json.dumps(rows, ensure_ascii=False, default=str), "harness audit rows")
    chain = verify_audit_chain(store)
    expect(chain["valid"] is True and chain["total"] == len(rows) and chain["checked"] == len(rows), f"harness audit chain: {chain} total_rows={len(rows)}")
    return (
        f"{len(rows)} audit rows across {sorted(by_type)}: approval_decided(ok, approved, write_file), policy_denied(denied, read_file .env), "
        f"file_mutated({len(by_type['file_mutated'])} rows, resources {mutated_resources}), run_completed(ok, completed, steps 3); "
        f"notes.txt written only after approval; .env secret never persisted in audit rows; chain valid {chain['checked']}/{chain['total']}"
    )


async def _check_wiring_harness_failure_and_cancel() -> str:
    from forge_agent.core.llm import LLMResponse

    ws_fail = TMP_ROOT / "ws_fail"
    db_fail = DATA_DIR / "wiring_failure.db"
    llm_fail = _ScriptedLLM([RuntimeError("v68 stub llm failure")])
    harness_fail, store_fail = _build_wiring_harness(db_fail, ws_fail, llm_fail)
    sess_fail = store_fail.create_session(workspace=str(ws_fail), provider="openai", model="v68-scripted-stub", title="v68-wiring-fail")
    result_fail = await harness_fail.run(session_id=sess_fail["id"], user_input="trigger llm failure", run_id="run_v68_fail")
    expect(result_fail.status == "failed", f"failure run status: {result_fail.status!r}")
    rows_fail = store_fail.list_audit_entries(ascending=True, limit=100)
    fail_completed = [r for r in rows_fail if r["event_type"] == "run_completed"]
    expect(len(fail_completed) == 1, f"expected 1 run_completed on failure, got {len(fail_completed)} rows={[(r['event_type'], r['outcome']) for r in rows_fail]}")
    fc = fail_completed[0]
    expect(fc["outcome"] == "error" and fc["resource"] == "run_v68_fail", f"failure row outcome/resource: {fc['outcome']}/{fc['resource']}")
    expect(fc["detail"].get("status") == "failed", f"failure row detail.status: {fc['detail'].get('status')!r}")
    expect("v68 stub llm failure" in str(fc["detail"].get("error", "")), f"failure row detail.error: {fc['detail'].get('error')!r}")
    expect_no_secret(json.dumps(rows_fail, ensure_ascii=False, default=str), "failure audit rows")
    chain_fail = verify_audit_chain(store_fail)
    expect(chain_fail["valid"] is True and chain_fail["total"] == len(rows_fail) and chain_fail["checked"] == len(rows_fail), f"failure chain: {chain_fail}")
    expect(llm_fail.calls >= 1, "failure stub must be called at least once")

    ws_cancel = TMP_ROOT / "ws_cancel"
    db_cancel = DATA_DIR / "wiring_cancel.db"
    started = asyncio.Event()

    async def _hang() -> LLMResponse:
        started.set()
        await asyncio.sleep(30)
        return LLMResponse(content="never", tool_calls=[], prompt_tokens=1, completion_tokens=1)

    llm_cancel = _ScriptedLLM([_hang])
    harness_cancel, store_cancel = _build_wiring_harness(db_cancel, ws_cancel, llm_cancel)
    sess_cancel = store_cancel.create_session(workspace=str(ws_cancel), provider="openai", model="v68-scripted-stub", title="v68-wiring-cancel")
    task = asyncio.create_task(harness_cancel.run(session_id=sess_cancel["id"], user_input="cancel me", run_id="run_v68_cancel"))
    await asyncio.wait_for(started.wait(), timeout=15.0)
    task.cancel()
    result_cancel = None
    try:
        result_cancel = await asyncio.wait_for(task, timeout=20.0)
    except asyncio.CancelledError:
        result_cancel = None
    expect(result_cancel is not None, "harness.run must swallow cancellation and return a result (reraise_cancelled=False default)")
    expect(result_cancel.status == "cancelled", f"cancel run status: {result_cancel.status!r}")
    rows_cancel = store_cancel.list_audit_entries(ascending=True, limit=100)
    cancel_completed = [r for r in rows_cancel if r["event_type"] == "run_completed"]
    expect(len(cancel_completed) == 1, f"expected 1 run_completed on cancel, got {len(cancel_completed)} rows={[(r['event_type'], r['outcome']) for r in rows_cancel]}")
    cc = cancel_completed[0]
    expect(cc["outcome"] == "error" and cc["resource"] == "run_v68_cancel", f"cancel row outcome/resource: {cc['outcome']}/{cc['resource']}")
    expect(cc["detail"].get("status") == "cancelled", f"cancel row detail.status: {cc['detail'].get('status')!r}")
    expect(cc["detail"].get("reason") == "cancelled", f"cancel row detail.reason: {cc['detail'].get('reason')!r}")
    chain_cancel = verify_audit_chain(store_cancel)
    expect(chain_cancel["valid"] is True and chain_cancel["total"] == len(rows_cancel) and chain_cancel["checked"] == len(rows_cancel), f"cancel chain: {chain_cancel}")
    return (
        f"LLM failure -> status failed, run_completed outcome=error detail.status=failed error contains stub message (stub calls={llm_fail.calls}); "
        f"cancellation mid-LLM-call -> status cancelled, run_completed outcome=error detail.status=cancelled detail.reason=cancelled; "
        f"both chains valid (failure rows={len(rows_fail)}, cancel rows={len(rows_cancel)})"
    )


async def _check_wiring_mcp_policy_changed() -> str:
    import types
    from forge_agent.mcp.client import MCPServerConfig
    from forge_agent.mcp.manager import ConnectedMCPServer

    app, _db = _make_app("wiring_mcp.db", token=API_TOKEN)
    store = app.state.store
    mgr = app.state.mcp_manager
    stub_client = types.SimpleNamespace(server_info={"name": "v68-stub", "version": "0.0.1"})
    mgr._servers["v68-stub"] = ConnectedMCPServer(
        config=MCPServerConfig(name="v68-stub", transport="stdio", command="echo", args=["v68"]),
        client=stub_client,
    )
    auth = {"Authorization": "Bearer " + API_TOKEN}
    async with _asgi_client(app) as client:
        res = await client.patch("/api/mcp/servers/v68-stub/policy", json={"policy": "read_only"}, headers=auth)
        expect(res.status_code == 200, f"PATCH read_only status={res.status_code} body={res.text[:200]!r}")
        body = res.json()
        expect(body.get("policy") == "read_only" and body.get("server") == "v68-stub", f"PATCH response: {body}")
        expect(isinstance(body.get("servers"), list), f"PATCH response servers: {body.get('servers')!r}")
        rows = store.list_audit_entries(ascending=True, limit=100)
        expect(len(rows) == 1, f"expected 1 audit row after first PATCH, got {len(rows)}")
        r1 = rows[0]
        expect(
            r1["event_type"] == "mcp_policy_changed" and r1["outcome"] == "ok" and r1["actor"] == "server" and r1["resource"] == "v68-stub",
            f"row1 identity: {r1['event_type']}/{r1['outcome']}/{r1['actor']}/{r1['resource']}",
        )
        expect(r1["detail"] == {"server": "v68-stub", "previous_policy": "default", "new_policy": "read_only"}, f"row1 detail: {r1['detail']}")

        res = await client.patch("/api/mcp/servers/v68-stub/policy", json={"policy": "deny"}, headers=auth)
        expect(res.status_code == 200 and res.json().get("policy") == "deny", f"PATCH deny status={res.status_code} body={res.text[:200]!r}")
        rows = store.list_audit_entries(ascending=True, limit=100)
        expect(len(rows) == 2, f"expected 2 audit rows after second PATCH, got {len(rows)}")
        r2 = rows[1]
        expect(r2["detail"] == {"server": "v68-stub", "previous_policy": "read_only", "new_policy": "deny"}, f"row2 detail: {r2['detail']}")
        expect(r2["event_type"] == "mcp_policy_changed" and r2["outcome"] == "ok" and r2["actor"] == "server" and r2["resource"] == "v68-stub", f"row2 identity: {r2['event_type']}/{r2['outcome']}/{r2['actor']}/{r2['resource']}")

        res = await client.patch("/api/mcp/servers/v68-stub/policy", json={"policy": "bogus_policy"}, headers=auth)
        expect(res.status_code == 422, f"invalid policy status={res.status_code}")
        res = await client.patch("/api/mcp/servers/no-such-server/policy", json={"policy": "deny"}, headers=auth)
        expect(res.status_code == 404, f"unknown server status={res.status_code} body={res.text[:200]!r}")
        rows = store.list_audit_entries(ascending=True, limit=100)
        expect(len(rows) == 2, f"invalid/unknown PATCH must not append audit rows, got {len(rows)}")
        expect_no_secret(json.dumps(rows, ensure_ascii=False, default=str), "mcp audit rows")
        chain = verify_audit_chain(store)
        expect(chain["valid"] is True and chain["total"] == 2 and chain["checked"] == 2, f"mcp audit chain: {chain}")
    expect((DATA_DIR / "mcp_servers.json").exists(), "policy change must persist mcp_servers.json in the isolated data dir")
    return (
        "injected ConnectedMCPServer stub; PATCH /api/mcp/servers/v68-stub/policy read_only then deny: 200 with policy echo, "
        "audit mcp_policy_changed actor=server resource=v68-stub outcome=ok previous_policy default->read_only then read_only->deny; "
        "invalid policy 422, unknown server 404, neither appends audit; chain valid 2/2; mcp_servers.json persisted in isolated data dir"
    )


async def _check_wiring_auth_failed_audited() -> str:
    app, _db = _make_app("wiring_auth_failed.db", token=API_TOKEN)
    store = app.state.store
    async with _asgi_client(app) as client:
        res = await client.get("/api/audit", headers={"Authorization": "Bearer wrong-" + API_TOKEN})
        expect(res.status_code == 401, f"bad token status={res.status_code}")
        expect(API_TOKEN not in res.text and "wrong-" not in res.text, "401 response leaks supplied token")
        rows = store.list_audit_entries(ascending=True, limit=100)
        expect(len(rows) == 1, f"expected 1 auth_failed row, got {len(rows)}")
        row = rows[0]
        expect(
            row["event_type"] == "auth_failed" and row["outcome"] == "denied" and row["actor"] == "server" and row["resource"] == "/api/audit",
            f"auth_failed row: {row['event_type']}/{row['outcome']}/{row['actor']}/{row['resource']}",
        )
        d = row["detail"]
        expect(d.get("method") == "GET" and d.get("path") == "/api/audit" and d.get("reason") == "missing_or_invalid_token" and "client" in d, f"auth_failed detail: {d}")
        expect(API_TOKEN not in json.dumps(row, ensure_ascii=False, default=str), "auth_failed row leaks token")
        res = await client.get("/api/audit")
        expect(res.status_code == 401, f"missing token status={res.status_code}")
        res = await client.get("/api/audit", headers={"X-Forge-Token": "nope"})
        expect(res.status_code == 401, f"bad X-Forge-Token status={res.status_code}")
        rows = store.list_audit_entries(ascending=True, limit=100)
        expect(len(rows) == 3, f"expected 3 auth_failed rows, got {len(rows)}")
        expect(all(r["event_type"] == "auth_failed" and r["outcome"] == "denied" for r in rows), "all rows must be auth_failed denied")
        expect([r["detail"].get("reason") for r in rows] == ["missing_or_invalid_token"] * 3, "all reasons must be missing_or_invalid_token")
        expect([r["resource"] for r in rows] == ["/api/audit", "/api/audit", "/api/audit"], f"auth_failed resources: {[r['resource'] for r in rows]}")
        auth = {"Authorization": "Bearer " + API_TOKEN}
        res = await client.get("/api/audit", params={"event_type": "auth_failed"}, headers=auth)
        expect(res.status_code == 200, f"authed audit list status={res.status_code}")
        body = res.json()
        expect(body["total"] == 3 and body["count"] == 3 and all(e["event_type"] == "auth_failed" for e in body["entries"]), f"auth_failed filter: total={body.get('total')} count={body.get('count')}")
        res = await client.get("/api/audit/verify", headers=auth)
        vb = res.json()
        expect(vb["valid"] is True and vb["total"] == 3 and vb["checked"] == 3, f"auth_failed chain: {vb}")
        expect_no_secret(res.text, "auth_failed verify response")
    return (
        "401 responses (wrong Bearer, missing token, wrong X-Forge-Token) each append one auth_failed audit row "
        "(actor=server, outcome=denied, resource=path, detail method/path/reason=missing_or_invalid_token/client) without echoing supplied tokens; "
        "authed /api/audit?event_type=auth_failed returns 3 rows; chain valid 3/3"
    )


def check_wiring_handoff_adopted_static() -> str:
    server_src = (REPO_ROOT / "forge_agent" / "api" / "server.py").read_text(encoding="utf-8")
    single_start = server_src.index("async def adopt_session_handoff(")
    single_end = server_src.index("\n    @app.", single_start)
    single_block = server_src[single_start:single_end]
    expect('event_type="handoff_adopted"' in single_block, "single adopt endpoint must record handoff_adopted")
    expect('actor="server"' in single_block, "single adopt audit actor must be server")
    expect('resource=f"handoff:{handoff_id}"' in single_block, "single adopt audit resource must be handoff:{handoff_id}")
    expect('"handoff_id": handoff_id' in single_block, "single adopt audit detail must include handoff_id")
    expect('"adopted_paths": list(result.get("adopted_paths") or [])' in single_block, "single adopt audit detail must include adopted_paths")
    expect('"run_verification": req.run_verification' in single_block, "single adopt audit detail must include run_verification")
    expect('outcome="ok"' in single_block, "single adopt audit outcome must be ok")

    batch_start = server_src.index("async def batch_adopt_session_handoffs(")
    batch_end = server_src.index("\n    @app.", batch_start)
    batch_block = server_src[batch_start:batch_end]
    expect('event_type="handoff_adopted"' in batch_block, "batch adopt endpoint must record handoff_adopted")
    expect('actor="server"' in batch_block, "batch adopt audit actor must be server")
    expect('resource=f"batch:{len(adopted_ids)}"' in batch_block, "batch adopt audit resource must be batch:{len(adopted_ids)}")
    expect('"handoff_ids": adopted_ids' in batch_block, "batch adopt audit detail must include handoff_ids")
    expect('"adopted_paths": list(result.get("adopted_paths") or [])' in batch_block, "batch adopt audit detail must include adopted_paths")
    expect('"run_verification": req.run_verification' in batch_block, "batch adopt audit detail must include run_verification")
    expect('outcome="ok"' in batch_block, "batch adopt audit outcome must be ok")

    db = DATA_DIR / "wiring_handoff.db"
    _remove_db_files(db)
    store = SessionStore(db)
    row = record_audit_event(
        store,
        event_type="handoff_adopted",
        actor="server",
        session_id="sess_handoff",
        resource="handoff:hoff_v68",
        outcome="ok",
        detail={"handoff_id": "hoff_v68", "adopted_paths": ["notes.txt", "src/app.py"], "run_verification": True},
        entry_id="aud_v68_handoff_01",
    )
    expect(row["seq"] == 1 and row["event_type"] == "handoff_adopted" and row["detail"]["handoff_id"] == "hoff_v68", f"handoff audit row: {row}")
    batch_row = record_audit_event(
        store,
        event_type="handoff_adopted",
        actor="server",
        session_id="sess_handoff",
        resource="batch:2",
        outcome="ok",
        detail={"handoff_ids": ["hoff_v68", "hoff_v69"], "adopted_paths": ["notes.txt"], "run_verification": False},
        entry_id="aud_v68_handoff_02",
    )
    expect(batch_row["seq"] == 2 and batch_row["resource"] == "batch:2", f"batch handoff audit row: {batch_row}")
    chain = verify_audit_chain(store)
    expect(chain["valid"] is True and chain["total"] == 2 and chain["checked"] == 2, f"handoff audit chain: {chain}")
    return (
        "static source check: single adopt endpoint records handoff_adopted(actor=server, resource=handoff:{id}, "
        "detail handoff_id/adopted_paths/run_verification, outcome=ok) and batch adopt endpoint records "
        "handoff_adopted(actor=server, resource=batch:{n}, detail handoff_ids/adopted_paths/run_verification, outcome=ok); "
        "direct record_audit_event of both shapes links and verifies valid 2/2; no real git worktree adopt end-to-end in this offline harness"
    )


# ---------------------------------------------------------------------------
# 7. ci_gate_result audit wiring (CLI `ci review` + scheduler `_execute_ci_review`)
# ---------------------------------------------------------------------------

CI_REVIEW_DB = DATA_DIR / "cli_ci_review.db"
CI_SCHED_DB = DATA_DIR / "sched_ci_review.db"
CI_GATE_STUB_MODEL = "v68-review-stub-model"


def _force_rmtree(path: Path) -> None:
    if not path.exists():
        return
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            try:
                os.chmod(os.path.join(root, name), 0o777)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


def _init_ci_fixture_repo(repo: Path) -> None:
    _force_rmtree(repo)
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "README.md").write_text("# v68 ci fixture\n", encoding="utf-8")
    steps: list[list[str]] = [
        ["git", "init", "-q"],
        ["git", "config", "user.email", "v68@example.invalid"],
        ["git", "config", "user.name", "v68 fixture"],
        ["git", "config", "commit.gpgsign", "false"],
        ["git", "config", "core.autocrlf", "false"],
        ["git", "add", "README.md"],
        ["git", "commit", "-q", "-m", "init"],
    ]
    for cmd in steps:
        proc = subprocess.run(
            cmd, cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60
        )
        expect(proc.returncode == 0, f"fixture git {' '.join(cmd[1:3])} rc={proc.returncode}: {proc.stderr[:200]!r}")
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60
    )
    expect(status.returncode == 0 and status.stdout.strip() == "", f"fixture repo not clean: {status.stdout[:200]!r}")
    head = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD^{commit}"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    expect(head.returncode == 0 and len(head.stdout.strip()) == 40, f"fixture repo HEAD missing: {head.stdout!r} {head.stderr[:120]!r}")


async def _check_wiring_ci_gate_result_audited() -> str:
    from forge_agent.config import Settings
    from forge_agent.core.audit import verify_audit_chain
    from forge_agent.core.ci_gate import CIGateOutcome
    from forge_agent.core.llm import LLMResponse
    from forge_agent.core.scheduler import JobScheduler
    from forge_agent.storage.store import SessionStore
    import forge_agent.core.scheduler as scheduler_module

    repo = TMP_ROOT / "ci_gate_repo"
    try:
        _init_ci_fixture_repo(repo)

        # (a) real CLI subprocess: clean temp git repo, no diff, zero LLM calls.
        _remove_db_files(CI_REVIEW_DB)
        cli_llm_env = {
            "OPENAI_API_KEY": "sk-" + "v68ci" + "0000000000",
            "OPENAI_BASE_URL": "http://127.0.0.1:9/v1",
            "FORGE_MODEL": CI_GATE_STUB_MODEL,
        }
        proc = run_cli(
            ["ci", "review", "--workspace", str(repo), "--format", "json", "--fail-on", "low", "--base", "HEAD"],
            db=CI_REVIEW_DB,
            env_extra=cli_llm_env,
        )
        expect(proc.returncode == 0, f"cli ci review rc={proc.returncode} stderr={proc.stderr[:300]!r} stdout={proc.stdout[:200]!r}")
        expect("Traceback" not in proc.stderr, f"cli ci review stderr traceback: {proc.stderr[:300]!r}")
        cli_payload = json.loads(proc.stdout)
        cli_gate_brief = {
            "exit_code": cli_payload.get("exit_code"),
            "passed": cli_payload.get("passed"),
            "fail_on": cli_payload.get("fail_on"),
            "base": cli_payload.get("base"),
            "matching_findings_count": cli_payload.get("matching_findings_count"),
        }
        expect(cli_payload.get("exit_code") == 0 and cli_payload.get("passed") is True, f"cli ci review payload gate: {cli_gate_brief}")
        expect(cli_payload.get("fail_on") == "low" and cli_payload.get("base") == "HEAD", f"cli payload echo: {cli_gate_brief}")
        expect(cli_payload.get("matching_findings_count") == 0, f"cli payload matching findings: {cli_gate_brief}")
        cli_review = cli_payload.get("review")
        expect(isinstance(cli_review, dict), f"cli payload review type: {type(cli_review).__name__}")
        expect(cli_review.get("model") == CI_GATE_STUB_MODEL, f"cli review.model: {cli_review.get('model')!r}")
        expect_no_secret(proc.stdout + proc.stderr, "cli ci review output")

        store = SessionStore(CI_REVIEW_DB)
        rows = store.list_audit_entries(ascending=True, limit=100)
        expect(len(rows) == 1, f"cli ci_gate_result row count: {len(rows)}")
        row_cli = rows[0]
        cli_identity = (row_cli["event_type"], row_cli["actor"], row_cli["resource"], row_cli["outcome"])
        expect(cli_identity == ("ci_gate_result", "cli", "ci_review", "ok"), f"cli audit identity: {cli_identity}")
        expect(row_cli["session_id"] == "", f"cli no-diff audit session_id: {row_cli['session_id']!r}")
        detail_cli = row_cli["detail"]
        expected_cli_detail = {
            "exit_code": 0,
            "passed": True,
            "fail_on": "low",
            "base": "HEAD",
            "matching_findings_count": 0,
            "total_tokens": 0,
            "estimated_cost_usd": 0.0,
            "model": CI_GATE_STUB_MODEL,
        }
        expect(detail_cli == expected_cli_detail, f"cli ci_gate_result detail: {detail_cli}")
        expect(len(detail_cli) == 8, f"cli ci_gate_result detail key count: {sorted(detail_cli)}")
        expect(detail_cli.get("model") == cli_review.get("model"), f"cli detail.model vs review.model: {detail_cli.get('model')!r} vs {cli_review.get('model')!r}")
        chain_cli = verify_audit_chain(store)
        expect(chain_cli["valid"] is True and chain_cli["total"] == 1 and chain_cli["checked"] == 1, f"cli ci_gate_result chain: {chain_cli}")
        expect_no_secret(json.dumps(row_cli, ensure_ascii=False, default=str), "cli ci_gate_result row")

        proc_verify = run_cli(["audit", "verify", "--json"], db=CI_REVIEW_DB)
        expect(proc_verify.returncode == 0, f"cli audit verify rc={proc_verify.returncode} stderr={proc_verify.stderr[:200]!r}")
        verify_payload = json.loads(proc_verify.stdout)
        expect(
            verify_payload.get("valid") is True and verify_payload.get("total") == 1 and verify_payload.get("checked") == 1,
            f"cli audit verify payload: {verify_payload}",
        )
        expect(verify_payload.get("head_hash") == chain_cli["head_hash"], "cli audit verify head_hash mismatch")

        # (b) real scheduler `_execute_ci_review` on the clean repo (zero LLM calls).
        _remove_db_files(CI_SCHED_DB)
        sched_store = SessionStore(CI_SCHED_DB)
        cfg = Settings(_env_file=None, forge_db_path=str(CI_SCHED_DB), forge_tenant_daily_cost_usd=0.0)
        scheduler = JobScheduler(store=sched_store, settings=cfg)
        stub_llm = _ScriptedLLM([LLMResponse(content="unused", tool_calls=[])])
        outcome_ok = await scheduler._execute_ci_review({"base": "HEAD", "fail_on": "medium"}, cfg, repo, {"reviewer": stub_llm})
        ok_brief = {
            "status": outcome_ok.status,
            "exit_code": outcome_ok.exit_code,
            "error": outcome_ok.error,
            "session_id": outcome_ok.session_id,
            "total_tokens": outcome_ok.total_tokens,
            "cost_usd": outcome_ok.cost_usd,
        }
        expect(outcome_ok.status == "completed" and outcome_ok.exit_code == 0 and outcome_ok.error == "", f"scheduler ok outcome: {ok_brief}")
        expect(outcome_ok.session_id is None and outcome_ok.total_tokens == 0 and outcome_ok.cost_usd == 0.0, f"scheduler ok metrics: {ok_brief}")
        expect(stub_llm.calls == 0, f"scheduler no-diff path invoked the stub LLM {stub_llm.calls} times")
        rows_sched = sched_store.list_audit_entries(ascending=True, limit=100)
        expect(len(rows_sched) == 1, f"scheduler ok row count: {len(rows_sched)}")
        row_ok = rows_sched[0]
        ok_identity = (row_ok["event_type"], row_ok["actor"], row_ok["resource"], row_ok["outcome"])
        expect(ok_identity == ("ci_gate_result", "scheduler", "ci_review", "ok"), f"scheduler ok audit identity: {ok_identity}")
        expect(row_ok["session_id"] == "", f"scheduler ok session_id: {row_ok['session_id']!r}")
        detail_ok = row_ok["detail"]
        expected_ok_detail = {
            "exit_code": 0,
            "passed": True,
            "fail_on": "medium",
            "base": "HEAD",
            "matching_findings_count": 0,
            "total_tokens": 0,
            "estimated_cost_usd": 0.0,
        }
        expect(detail_ok == expected_ok_detail, f"scheduler ok detail: {detail_ok}")
        expect(len(detail_ok) == 7, f"scheduler ok detail key count: {sorted(detail_ok)}")
        chain_ok = verify_audit_chain(sched_store)
        expect(chain_ok["valid"] is True and chain_ok["total"] == 1 and chain_ok["checked"] == 1, f"scheduler ok chain: {chain_ok}")

        # (c) stubbed denied outcome through the real scheduler mapping + audit write.
        original_run_ci_review = scheduler_module.run_ci_review

        async def _fake_blocked_run_ci_review(**_kwargs: Any) -> CIGateOutcome:
            return CIGateOutcome(
                exit_code=2,
                passed=False,
                rendered="blocked stub report",
                payload={
                    "exit_code": 2,
                    "passed": False,
                    "matching_findings_count": 3,
                    "review": {
                        "session_id": "sess_ci_stub",
                        "total_tokens": 456,
                        "estimated_cost_usd": 0.0123,
                    },
                },
            )

        scheduler_module.run_ci_review = _fake_blocked_run_ci_review
        try:
            outcome_denied = await scheduler._execute_ci_review({"base": "main", "fail_on": "HIGH"}, cfg, repo, {"reviewer": stub_llm})
        finally:
            scheduler_module.run_ci_review = original_run_ci_review
        denied_brief = {
            "status": outcome_denied.status,
            "exit_code": outcome_denied.exit_code,
            "error": outcome_denied.error,
            "session_id": outcome_denied.session_id,
            "total_tokens": outcome_denied.total_tokens,
            "cost_usd": outcome_denied.cost_usd,
            "summary": outcome_denied.summary,
        }
        expect(outcome_denied.status == "failed" and outcome_denied.exit_code == 2, f"scheduler denied outcome: {denied_brief}")
        expect(outcome_denied.error == "ci_gate_exit_2", f"scheduler denied error: {denied_brief}")
        expect(outcome_denied.session_id == "sess_ci_stub" and outcome_denied.total_tokens == 456, f"scheduler denied metrics: {denied_brief}")
        expect(abs(float(outcome_denied.cost_usd) - 0.0123) < 1e-12, f"scheduler denied cost: {denied_brief}")
        expect(outcome_denied.summary == "blocked stub report", f"scheduler denied summary: {denied_brief}")
        rows_sched2 = sched_store.list_audit_entries(ascending=True, limit=100)
        expect(len(rows_sched2) == 2, f"scheduler denied row count: {len(rows_sched2)}")
        row_denied = rows_sched2[1]
        denied_identity = (row_denied["event_type"], row_denied["actor"], row_denied["resource"], row_denied["outcome"])
        expect(denied_identity == ("ci_gate_result", "scheduler", "ci_review", "denied"), f"scheduler denied audit identity: {denied_identity}")
        expect(row_denied["session_id"] == "sess_ci_stub", f"scheduler denied audit session_id: {row_denied['session_id']!r}")
        detail_denied = row_denied["detail"]
        expected_denied_detail = {
            "exit_code": 2,
            "passed": False,
            "fail_on": "high",
            "base": "main",
            "matching_findings_count": 3,
            "total_tokens": 456,
            "estimated_cost_usd": 0.0123,
        }
        expect(detail_denied == expected_denied_detail, f"scheduler denied detail: {detail_denied}")
        expect(len(detail_denied) == 7, f"scheduler denied detail key count: {sorted(detail_denied)}")
        chain_denied = verify_audit_chain(sched_store)
        expect(chain_denied["valid"] is True and chain_denied["total"] == 2 and chain_denied["checked"] == 2, f"scheduler denied chain: {chain_denied}")
        expect(chain_denied["head_hash"] != chain_ok["head_hash"], "scheduler chain head did not advance after denied row")
        expect_no_secret(json.dumps(rows_sched2, ensure_ascii=False, default=str), "scheduler ci_gate_result rows")
    finally:
        _force_rmtree(repo)

    return (
        "CLI subprocess `ci review --workspace <temp git repo> --format json --fail-on low --base HEAD` (synthetic key/base_url/model, clean repo, zero LLM calls): "
        "rc=0, audit ci_gate_result actor=cli resource=ci_review outcome=ok session_id='' detail 8 keys exact {exit_code:0, passed:true, fail_on:'low', base:'HEAD', "
        "matching_findings_count:0, total_tokens:0, estimated_cost_usd:0.0, model:'v68-review-stub-model'}, detail.model == payload.review.model; "
        "CLI `audit verify --json` valid 1/1 head matches; "
        "scheduler `_execute_ci_review` real no-diff path: status=completed exit_code=0, stub LLM calls=0, audit actor=scheduler resource=ci_review outcome=ok "
        "session_id='' detail 7 keys exact (no model; fail_on:'medium', base:'HEAD', zeros); "
        "scheduler run_ci_review monkeypatched to a denied outcome (exit_code=2, passed=false, 3 matching findings, session_id=sess_ci_stub, total_tokens=456, "
        "estimated_cost_usd=0.0123, fail_on 'HIGH' normalized to 'high'): JobRunOutcome status=failed error=ci_gate_exit_2 session_id=sess_ci_stub tokens=456 cost=0.0123, "
        "audit actor=scheduler outcome=denied session_id=sess_ci_stub detail 7 keys exact; chain valid 2/2 head advanced; temp git repo force-cleaned"
    )


# @@APPEND_CHECKS@@


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    global VERBOSE
    parser = argparse.ArgumentParser(description="ForgeAgent v0.68.0 security verification")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--strict-p3", action="store_true")
    parser.add_argument("--skip-cli", action="store_true")
    parser.add_argument("--skip-rest", action="store_true")
    args = parser.parse_args()
    VERBOSE = bool(args.verbose)
    print("ForgeAgent v0.68.0 audit/auth/quota/remote security verification", flush=True)
    print(f"repo={REPO_ROOT}", flush=True)
    print(f"python={sys.executable}", flush=True)
    print(f"tmp={TMP_ROOT}", flush=True)

    audit_checks: list[tuple[str, Callable[[], str]]] = [
        ("audit.empty_chain", check_audit_empty_chain),
        ("audit.canonical_json", check_audit_canonical_json),
        ("audit.record_and_link", check_audit_record_and_link),
        ("audit.tamper_middle_matrix", lambda: check_audit_tamper_matrix(3)),
        ("audit.tamper_tail_matrix", lambda: check_audit_tamper_matrix(6)),
        ("audit.delete_rows", check_audit_delete_rows),
        ("audit.reorder_duplicate", check_audit_reorder_duplicate),
        ("audit.rehash_behavior", check_audit_rehash_behavior),
        ("audit.concurrent_append", check_audit_concurrent_append),
        ("audit.invalid_inputs", check_audit_invalid_inputs),
        ("audit.store_queries", check_audit_store_queries),
    ]
    for name, fn in audit_checks:
        run_check(name, "audit", fn)

    redaction_checks: list[tuple[str, Callable[[], str]]] = [
        ("redaction.record_detail_and_resource", check_redaction_record_detail_and_resource),
        ("redaction.export_clean", check_redaction_export_clean),
        ("redaction.nonfinite_and_types", check_redaction_nonfinite_and_types),
    ]
    for name, fn in redaction_checks:
        run_check(name, "redaction", fn)

    export_checks: list[tuple[str, Callable[[], str]]] = [
        ("export.formula_escape", check_export_formula_escape),
        ("export.jsonl_fields", check_export_jsonl_fields),
        ("export.format_errors_and_empty", check_export_format_errors_and_empty),
    ]
    for name, fn in export_checks:
        run_check(name, "export", fn)

    auth_checks: list[tuple[str, Callable[[], str]]] = [
        ("auth.matrix_401_200", lambda: run_async_check(_check_auth_matrix())),
        ("auth.empty_token_compat", lambda: run_async_check(_check_auth_empty_token_compat())),
        ("auth.audit_endpoints", lambda: run_async_check(_check_auth_audit_endpoints())),
    ]
    for name, fn in auth_checks:
        run_check(name, "auth", fn)

    quota_checks: list[tuple[str, Callable[[], str]]] = [
        ("quota.disabled_zero", lambda: run_async_check(_check_quota_disabled_zero())),
        ("quota.exceeded_all_endpoints", lambda: run_async_check(_check_quota_exceeded_all_endpoints())),
        ("quota.boundary", lambda: run_async_check(_check_quota_boundary())),
        ("quota.yesterday_excluded", lambda: run_async_check(_check_quota_yesterday_excluded())),
        ("quota.read_endpoints_unaffected", lambda: run_async_check(_check_quota_read_endpoints_unaffected())),
    ]
    for name, fn in quota_checks:
        run_check(name, "quota", fn)

    if not args.skip_rest:
        remote_checks: list[tuple[str, Callable[[], str]]] = [
            ("remote.url_validation", check_remote_url_validation),
            ("remote.auth_headers_and_errors", lambda: run_async_check(_check_remote_auth_headers_and_errors())),
            ("remote.sse_framing", lambda: run_async_check(_check_remote_sse_framing())),
            ("remote.sse_terminal_and_eof", lambda: run_async_check(_check_remote_sse_terminal_and_eof())),
            ("remote.sse_bad_json", lambda: run_async_check(_check_remote_sse_bad_json())),
            ("remote.run_flow", lambda: run_async_check(_check_remote_run_flow())),
        ]
        for name, fn in remote_checks:
            run_check(name, "remote", fn)

        cli_checks: list[tuple[str, Callable[[], str]]] = [
            ("cli.remote_connect_failure", check_cli_remote_connect_failure),
            ("cli.audit_verify", check_cli_audit_verify),
            ("cli.audit_export", check_cli_audit_export),
        ]
        if args.skip_cli:
            for name, _fn in cli_checks:
                skip(name, "cli", "--skip-cli")
        else:
            for name, fn in cli_checks:
                run_check(name, "cli", fn)

        wiring_checks: list[tuple[str, Callable[[], str]]] = [
            ("wiring.approval_decided", lambda: run_async_check(_check_wiring_approval_decided())),
            ("wiring.harness_events", lambda: run_async_check(_check_wiring_harness_events())),
            ("wiring.harness_failure_and_cancel", lambda: run_async_check(_check_wiring_harness_failure_and_cancel())),
            ("wiring.mcp_policy_changed", lambda: run_async_check(_check_wiring_mcp_policy_changed())),
            ("wiring.auth_failed_audited", lambda: run_async_check(_check_wiring_auth_failed_audited())),
            ("wiring.handoff_adopted_static", check_wiring_handoff_adopted_static),
            ("wiring.ci_gate_result_audited", lambda: run_async_check(_check_wiring_ci_gate_result_audited())),
        ]
        for name, fn in wiring_checks:
            run_check(name, "wiring", fn)

    try:
        os.chdir(Path(tempfile.gettempdir()))
    except OSError:
        pass
    removed = False
    for _attempt in range(8):
        shutil.rmtree(TMP_ROOT, ignore_errors=True)
        if not TMP_ROOT.exists():
            removed = True
            break
        time.sleep(0.25)
    record("temp_root_removed", removed, f"TMP_ROOT removed={removed} ({TMP_ROOT.name})", "cleanup")

    passed = sum(1 for _g, _n, ok, _d in RESULTS if ok)
    failed = sum(1 for _g, _n, ok, _d in RESULTS if not ok)
    print("OBSERVATIONS: " + ("none" if not OBSERVATIONS else ""), flush=True)
    for item in OBSERVATIONS:
        print(f"  - {item}", flush=True)
    print(
        f"SUMMARY: {passed} passed, {failed} failed, {len(SKIPPED)} skipped, {len(OBSERVATIONS)} observations",
        flush=True,
    )
    if failed > 0:
        return 1
    if args.strict_p3 and OBSERVATIONS:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
