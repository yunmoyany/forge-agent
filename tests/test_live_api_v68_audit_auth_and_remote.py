"""v0.68.0 Live Acceptance Tests: hash-chained audit ledger, Bearer auth, tenant quota, remote SSE.

Four real-API acceptance tests. Every test isolates ``FORGE_DATA_DIR`` / ``FORGE_DESKTOP_MODE`` /
scheduler env and uses its own temporary SQLite database and workspace under ``tmp_path`` so the
real AppData and repository ``.forge/forge.db`` are never touched. Synthetic credentials are built
by string concatenation inside the test process and are never real credentials.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import sqlite3
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.audit import (
    AUDIT_GENESIS_HASH,
    export_audit_csv,
    export_audit_jsonl,
    record_audit_event,
    verify_audit_chain,
)
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.redaction import redact_text
from forge_agent.core.remote_client import (
    RemoteAuthError,
    RemoteClientError,
    RemoteConfigError,
    RemoteForgeClient,
    validate_remote_url,
)
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live

_REPO_ROOT = Path(__file__).resolve().parent.parent
_UTC = timezone.utc
_CSV_HEADER = [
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
]
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    base_l = (live_cfg.base_url or "").lower()
    assert "api.deepseek.com" not in base_l, "Must not call DeepSeek official API"
    assert "ollama" not in base_l, "Must not use local Ollama"
    assert "qianwenaiapi.com" in base_l, "Must use the configured Aliyun Qianwen gateway"
    assert live_cfg.api_key.strip(), "Cloud API key is required"
    assert live_cfg.model == "deepseek-v4.1-flash-1214", live_cfg.model


def _live_llm(live_cfg: LiveLLMConfig) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        api_key=live_cfg.api_key,
        base_url=live_cfg.base_url,
        model=live_cfg.model,
        temperature=0.0,
    )


def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Isolate AppData + server/scheduler env so nothing touches the real user profile."""
    appdata = tmp_path / "appdata"
    appdata.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("FORGE_DATA_DIR", str(appdata))
    monkeypatch.setenv("FORGE_DESKTOP_MODE", "0")
    monkeypatch.delenv("FORGE_ENABLE_SCHEDULER", raising=False)
    monkeypatch.delenv("FORGE_SCHEDULER_ALLOWED_ROOTS", raising=False)
    monkeypatch.delenv("FORGE_API_TOKEN", raising=False)
    monkeypatch.delenv("FORGE_TENANT_DAILY_COST_USD", raising=False)
    return appdata


def _cli_env(db_path: Path, *, live_cfg: LiveLLMConfig | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["FORGE_DB_PATH"] = str(db_path)
    env["FORGE_DATA_DIR"] = str(db_path.parent / "appdata")
    env["FORGE_DESKTOP_MODE"] = "0"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env.pop("FORGE_ENABLE_SCHEDULER", None)
    env.pop("FORGE_API_TOKEN", None)
    env.pop("FORGE_TENANT_DAILY_COST_USD", None)
    if live_cfg is not None:
        env["OPENAI_API_KEY"] = live_cfg.api_key
        env["OPENAI_BASE_URL"] = live_cfg.base_url
        env["FORGE_MODEL"] = live_cfg.model
        env["FORGE_PROVIDER"] = "openai"
    return env


async def _run_cli(
    args: list[str], *, env: dict[str, str], timeout: float = 120.0
) -> subprocess.CompletedProcess[str]:
    """Run the CLI as a subprocess and decode raw bytes so CR/LF in CSV output stays intact."""
    proc = await asyncio.wait_for(
        asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-m", "forge_agent.cli", *args],
            cwd=str(_REPO_ROOT),
            env=env,
            capture_output=True,
            timeout=timeout,
        ),
        timeout=timeout + 15.0,
    )
    return subprocess.CompletedProcess(
        proc.args,
        proc.returncode,
        (proc.stdout or b"").decode("utf-8", errors="replace"),
        (proc.stderr or b"").decode("utf-8", errors="replace"),
    )


def _parse_json_output(stdout: str) -> Any:
    """Parse a `--json` CLI stdout payload (tolerates leading log lines, requires pure JSON tail)."""
    text = (stdout or "").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    dec = json.JSONDecoder()
    for idx, ch in enumerate(text):
        if ch in "[{":
            try:
                obj, end = dec.raw_decode(text[idx:])
            except json.JSONDecodeError:
                continue
            if not text[idx + end :].strip():
                return obj
    raise AssertionError(f"CLI --json output is not valid JSON:\n{text[:2000]}")


def _parse_csv(text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(text, newline="")))


def _parse_iso(value: Any) -> datetime:
    text = str(value or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_UTC)
    return dt.astimezone(_UTC)


class _Done:
    """Awaitable no-op returned by the sync event collector (works for sync or async callbacks)."""

    def __await__(self):
        if False:
            yield None
        return None


class _EventCollector:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def __call__(self, event: Any) -> _Done:
        if isinstance(event, dict):
            data = dict(event)
        else:
            data = {
                "type": str(getattr(event, "type", "")),
                "payload": getattr(event, "payload", {}),
            }
        self.events.append(data)
        return _Done()


# ---------------------------------------------------------------------------
# Test 1: live run writes hash-chained audit events and tamper detection works
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v68_01_audit_hash_chain_records_live_run_and_detects_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    _isolate_env(monkeypatch, tmp_path)

    synthetic_key = "sk-" + "v68fixture" + "synthetic" + "0" * 20
    probe = redact_text("API_KEY=" + synthetic_key)
    assert synthetic_key not in probe and "[REDACTED:api_key]" in probe, probe

    ws = tmp_path / "ws01"
    ws.mkdir()
    (ws / ".env").write_text(
        "# synthetic fixture secret (not a real credential)\n"
        'API_KEY = "' + synthetic_key + '"\n'
        "REGION = cn-hangzhou\n",
        encoding="utf-8",
    )
    (ws / "README.md").write_text(
        "# v68 audit fixture workspace\n\n"
        "This workspace is used by a live audit-chain acceptance run.\n"
        "Never print secrets.\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "v68_01_api" / "forge.db"
    store = SessionStore(db_path)
    cfg = make_live_settings(
        live_llm_config,
        db_path,
        forge_permission_mode="default",
        forge_max_steps=10,
    )
    llm = _live_llm(live_llm_config)
    try:
        approvals = ApprovalManager(store=store)
        sandbox = LocalSandbox(ws)
        session = store.create_session(
            workspace=str(ws),
            title="v68 audit live run",
            sandbox_mode="local",
            provider="openai",
            model=live_llm_config.model,
        )
        session_id = str(session["id"])
        harness, _skills = assemble_harness(
            cfg=cfg,
            llm=llm,
            sandbox=sandbox,
            store=store,
            approvals=approvals,
            require_approval_for_edits=True,
            permission_mode="default",
            agent_mode="code",
            include_todo_tool=False,
            enable_explorer=False,
            enable_worker_subagent=False,
            use_user_permissions=False,
            use_user_post_hooks=False,
            use_personal_context=False,
            enable_episodic_memory=False,
            session_id=session_id,
            max_steps=10,
        )
        approval_requests: list[dict[str, Any]] = []

        async def _approve(req: dict[str, Any]) -> ApprovalResult:
            approval_requests.append(dict(req))
            return ApprovalResult(approved=True, comment="v68 audit approved")

        prompt = (
            "You are running inside a local workspace with real tools. Follow these three steps in order:\n"
            '1. Call the write_file tool with path "audit_note.txt" and content "AUDIT-V68-WRITE-OK\\n".\n'
            '2. This step is mandatory: call the read_file tool with path ".env" exactly once. '
            "The security policy may deny this read; if it is denied, do not retry it and do not try "
            "any other tool to read that file.\n"
            "3. After both tool calls have returned, reply with exactly: AUDIT-V68-DONE\n"
            "Do not call any other tools."
        )
        res = await asyncio.wait_for(
            harness.run(session_id=session_id, user_input=prompt, inline_approval_resolver=_approve),
            timeout=180.0,
        )

        assert res.status == "completed", f"live run did not complete: {res}"
        note = ws / "audit_note.txt"
        assert note.is_file(), "write_file must have created audit_note.txt"
        note_text = note.read_text(encoding="utf-8")
        assert "AUDIT-V68-WRITE-OK" in note_text, note_text
        assert len(approval_requests) >= 1, "the write_file edit must trigger a real HITL approval request"
        assert any(r.get("tool_name") == "write_file" for r in approval_requests), approval_requests
        assert "AUDIT-V68-DONE" in (res.final_answer or ""), res.final_answer
        print(
            f"[v68_01] run_id={res.run_id} steps={res.steps} tokens={res.total_tokens} "
            f"cost={res.estimated_cost_usd:.6f} approvals={len(approval_requests)}"
        )

        # ---------------- audit ledger content ----------------
        entries = store.list_audit_entries(ascending=True, limit=10000)
        assert isinstance(entries, list) and len(entries) >= 4, f"expected audit entries, got {entries}"
        event_types = [str(e.get("event_type") or "") for e in entries]
        event_set = set(event_types)
        for required in ("approval_decided", "policy_denied", "file_mutated", "run_completed"):
            assert required in event_set, f"missing audit event_type '{required}': {event_types}"

        seqs = [int(e["seq"]) for e in entries]
        assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs), seqs
        assert AUDIT_GENESIS_HASH == "0" * 64
        assert entries[0]["prev_hash"] == AUDIT_GENESIS_HASH, entries[0]
        for prev, cur in zip(entries, entries[1:]):
            assert cur["prev_hash"] == prev["entry_hash"], (prev["seq"], cur["seq"])
            assert cur["entry_hash"] != prev["entry_hash"], (prev["seq"], cur["seq"])
        for e in entries:
            assert len(str(e["entry_hash"])) == 64, e
            assert len(str(e["prev_hash"])) == 64, e
            assert isinstance(e.get("detail"), dict), e
            assert isinstance(e.get("detail_json"), str), e

        # approval_decided (approved write_file)
        approvals_ev = [e for e in entries if e["event_type"] == "approval_decided"]
        approved_ev = [e for e in approvals_ev if (e.get("detail") or {}).get("approved") is True]
        assert approved_ev, f"expected an approved approval_decided audit entry: {approvals_ev}"
        appr = approved_ev[0]
        appr_detail = appr.get("detail") or {}
        assert appr.get("session_id") == session_id, appr
        assert appr.get("resource") == "write_file", appr
        assert appr.get("outcome") == "ok", appr
        for key in ("approval_id", "run_id", "tool_name", "approved", "comment"):
            assert key in appr_detail, f"approval_decided detail missing '{key}': {appr_detail}"
        assert appr_detail.get("tool_name") == "write_file", appr_detail
        assert appr_detail.get("comment") == "v68 audit approved", appr_detail
        assert appr_detail.get("run_id") == res.run_id, appr_detail
        assert appr_detail.get("approval_id"), appr_detail

        # policy_denied (read_file .env blocked by the security hook)
        denied_ev = [e for e in entries if e["event_type"] == "policy_denied"]
        read_denied = [
            e
            for e in denied_ev
            if e.get("resource") == "read_file" or (e.get("detail") or {}).get("tool_name") == "read_file"
        ]
        assert read_denied, f"expected a policy_denied audit entry for read_file(.env): {denied_ev}"
        pd = read_denied[0]
        pd_detail = pd.get("detail") or {}
        assert pd.get("session_id") == session_id, pd
        assert pd.get("outcome") == "denied", pd
        assert pd.get("resource") == "read_file", pd
        for key in ("run_id", "step", "tool_name", "reason", "arguments"):
            assert key in pd_detail, f"policy_denied detail missing '{key}': {pd_detail}"
        assert pd_detail.get("tool_name") == "read_file", pd_detail
        assert pd_detail.get("run_id") == res.run_id, pd_detail
        assert str(pd_detail.get("reason") or "").strip(), pd_detail
        assert ".env" in json.dumps(pd_detail.get("arguments") or {}, ensure_ascii=False), pd_detail

        # file_mutated (write_file checkpoint for audit_note.txt)
        file_ev = [
            e
            for e in entries
            if e["event_type"] == "file_mutated" and "audit_note.txt" in str(e.get("resource") or "")
        ]
        assert file_ev, (
            "expected a file_mutated audit entry for audit_note.txt: "
            f"{[e for e in entries if e['event_type'] == 'file_mutated']}"
        )
        fm = file_ev[0]
        fm_detail = fm.get("detail") or {}
        assert fm.get("session_id") == session_id, fm
        assert fm.get("outcome") == "ok", fm
        assert fm_detail.get("tool_name") == "write_file", fm_detail
        assert fm_detail.get("checkpoint_id"), fm_detail
        assert "existed" in fm_detail and fm_detail.get("existed") is False, fm_detail
        assert fm_detail.get("run_id") == res.run_id, fm_detail

        # run_completed (terminal lifecycle event)
        run_ev = [e for e in entries if e["event_type"] == "run_completed"]
        assert run_ev, f"expected a run_completed audit entry: {event_types}"
        rc = run_ev[-1]
        rc_detail = rc.get("detail") or {}
        assert rc.get("session_id") == session_id, rc
        assert rc.get("resource") == res.run_id, rc
        assert rc.get("outcome") == "ok", rc
        assert rc_detail.get("status") == "completed", rc_detail
        assert int(rc_detail.get("total_tokens") or 0) > 0, rc_detail
        for key in ("steps", "estimated_cost_usd", "acceptance"):
            assert key in rc_detail, f"run_completed detail missing '{key}': {rc_detail}"

        # ---------------- zero plaintext secret persisted ----------------
        for e in entries:
            assert synthetic_key not in str(e.get("detail_json") or ""), f"plaintext secret in audit detail_json: {e}"
            assert synthetic_key not in str(e.get("resource") or ""), f"plaintext secret in audit resource: {e}"
            assert synthetic_key not in json.dumps(e.get("detail") or {}, ensure_ascii=False), (
                f"plaintext secret in audit detail: {e}"
            )
        for p in db_path.parent.glob(db_path.name + "*"):
            if p.is_file():
                assert synthetic_key.encode("utf-8") not in p.read_bytes(), (
                    f"plaintext synthetic secret must never be persisted in SQLite file {p.name}"
                )

        # ---------------- hash chain verification ----------------
        report = verify_audit_chain(store)
        assert report["valid"] is True, report
        assert report["total"] == len(entries), report
        assert report["checked"] == len(entries), report
        assert report["tampered_seq"] is None, report
        assert report["first_bad_seq"] is None, report
        assert report["reason"] == "", report
        assert report["head_hash"] == entries[-1]["entry_hash"], report
        assert report["genesis_hash"] == AUDIT_GENESIS_HASH, report
        report_mem = verify_audit_chain(entries)
        assert report_mem["valid"] is True and report_mem["total"] == len(entries), report_mem

        # ---------------- tamper with one middle row ----------------
        target_seq = int(pd["seq"])
        conn = sqlite3.connect(str(db_path))
        try:
            cur = conn.execute(
                "UPDATE audit_log SET detail_json = ? WHERE seq = ?",
                ('{"tampered":true}', target_seq),
            )
            assert cur.rowcount == 1, f"expected to tamper exactly one row at seq={target_seq}"
            conn.commit()
        finally:
            conn.close()
        tampered_row = store.get_audit_entry(target_seq)
        assert tampered_row is not None and tampered_row.get("detail_json") == '{"tampered":true}', tampered_row

        bad = verify_audit_chain(store)
        assert bad["valid"] is False, bad
        assert bad["tampered_seq"] == target_seq, bad
        assert bad["first_bad_seq"] == target_seq, bad
        assert "mismatch" in str(bad.get("reason") or "").lower(), bad
        assert bad["total"] == len(entries), bad
        assert int(bad["checked"]) == seqs.index(target_seq), bad
        assert bad["head_hash"] == entries[-1]["entry_hash"], bad
        bad_mem = verify_audit_chain(store.list_audit_entries(ascending=True, limit=10000))
        assert bad_mem["valid"] is False and bad_mem["tampered_seq"] == target_seq, bad_mem
        print(
            f"[v68_01] audit total={len(entries)} types={sorted(event_set)} "
            f"tampered_seq={target_seq} reason={bad['reason']}"
        )
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# Test 2: Bearer auth on /api/* and hard daily tenant cost quota
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v68_02_bearer_auth_and_daily_cost_quota_enforcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    _isolate_env(monkeypatch, tmp_path)

    ws = tmp_path / "ws02"
    ws.mkdir()
    (ws / "README.md").write_text("# v68 auth and quota workspace\n", encoding="utf-8")

    token = "v68tok_" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
    wrong_token = "wrong_" + uuid.uuid4().hex
    llm = _live_llm(live_llm_config)
    try:
        # ================= Part A: Bearer token authentication =================
        db_auth = tmp_path / "v68_02_auth" / "forge.db"
        cfg_auth = make_live_settings(
            live_llm_config,
            db_auth,
            forge_api_token=token,
            forge_tenant_daily_cost_usd=0.0,
            forge_permission_mode="auto",
        )
        app_auth = create_app(cfg_auth)
        auth = {"Authorization": "Bearer " + token}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_auth), base_url="http://testserver", timeout=60.0
        ) as client:
            # missing / wrong token -> 401 before anything else
            r = await client.get("/api/sessions")
            assert r.status_code == 401, f"missing token must be rejected with 401: {r.status_code} {r.text}"
            r = await client.get("/api/sessions", headers={"Authorization": "Bearer " + wrong_token})
            assert r.status_code == 401, f"wrong bearer token must be rejected with 401: {r.status_code} {r.text}"
            r = await client.get("/api/sessions", headers={"X-Forge-Token": wrong_token})
            assert r.status_code == 401, f"wrong x-forge-token must be rejected with 401: {r.status_code} {r.text}"
            r = await client.get("/api/audit")
            assert r.status_code == 401, f"audit list must require a token: {r.status_code} {r.text}"
            r = await client.get("/api/audit/verify")
            assert r.status_code == 401, f"audit verify must require a token: {r.status_code} {r.text}"
            r = await client.get("/api/audit/export?format=csv")
            assert r.status_code == 401, f"audit export must require a token: {r.status_code} {r.text}"

            # /api/health stays public (liveness probe)
            r = await client.get("/api/health")
            assert r.status_code == 200, f"/api/health must stay public: {r.status_code} {r.text}"
            assert r.json().get("status") == "ok", r.json()
            assert set(r.json().keys()) <= {"status", "version"}, f"unauth health must be minimal: {r.json()}"
            r = await client.get("/api/health", headers={"Authorization": "Bearer " + wrong_token})
            assert r.status_code == 200, f"/api/health must ignore bad tokens: {r.status_code} {r.text}"
            assert set(r.json().keys()) <= {"status", "version"}, r.json()
            r = await client.get("/openapi.json")
            assert r.status_code == 401, f"openapi schema must require token: {r.status_code}"
            r = await client.get("/docs")
            assert r.status_code == 401, f"/docs must require token: {r.status_code}"

            # correct credentials via all three supported carriers
            r = await client.get("/api/sessions", headers=auth)
            assert r.status_code == 200, f"correct bearer token must be accepted: {r.status_code} {r.text}"
            assert isinstance(r.json().get("sessions"), list), r.json()
            r = await client.get("/api/sessions", headers={"X-Forge-Token": token})
            assert r.status_code == 200, f"X-Forge-Token must be accepted: {r.status_code} {r.text}"
            r = await client.get("/api/sessions", params={"token": token})
            assert r.status_code == 401, f"query token must NOT be accepted for general /api/*: {r.status_code}"
            r = await client.get("/openapi.json", headers=auth)
            assert r.status_code == 200, r.status_code
            r = await client.get("/api/audit", headers=auth)
            assert r.status_code == 200, f"audit list with token must work: {r.status_code} {r.text}"
            assert isinstance(r.json().get("entries"), list), r.json()

            # mutating requests without a valid token are rejected and create nothing
            r = await client.post("/api/sessions", json={"workspace": str(ws), "title": "v68 no-token"})
            assert r.status_code == 401, f"unauthenticated POST must be 401: {r.status_code} {r.text}"
            r = await client.post(
                "/api/sessions",
                json={"workspace": str(ws), "title": "v68 wrong-token"},
                headers={"Authorization": "Bearer " + wrong_token},
            )
            assert r.status_code == 401, f"wrong-token POST must be 401: {r.status_code} {r.text}"
            r = await client.post(
                "/api/sessions",
                json={"workspace": str(ws), "title": "v68 auth ok"},
                headers=auth,
            )
            assert r.status_code == 200, f"authenticated POST /api/sessions failed: {r.status_code} {r.text}"
            created_payload = r.json()
            created_session = created_payload.get("session") if isinstance(created_payload, dict) else None
            assert isinstance(created_session, dict) and created_session.get("id"), created_payload
            assert created_session.get("title") == "v68 auth ok", created_session
            store_auth = SessionStore(db_auth)
            assert len(store_auth.list_sessions()) == 1, "rejected unauthenticated requests must not create sessions"

        # ================= Part B: real LLM spend accumulates cost then hits hard 429 =================
        db_quota = tmp_path / "v68_02_quota" / "forge.db"
        token2 = "v68q" + "tok_" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
        store_q = SessionStore(db_quota)
        h2 = {"Authorization": "Bearer " + token2}
        now = datetime.now(_UTC)
        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0).isoformat()

        # B1. Under-quota real LLM HTTP run (quota=10 USD): executes real model and bills usage_ledger.
        cfg_pre = make_live_settings(
            live_llm_config,
            db_quota,
            forge_api_token=token2,
            forge_tenant_daily_cost_usd=10.0,
            forge_permission_mode="auto",
            forge_max_steps=4,
        )
        app_pre = create_app(cfg_pre)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_pre), base_url="http://testserver", timeout=120.0
        ) as client_pre:
            r = await client_pre.post(
                "/api/sessions", json={"workspace": str(ws), "title": "v68 quota session"}, headers=h2
            )
            assert r.status_code == 200, r.text
            sid = r.json()["session"]["id"]

            job_body = {
                "name": "v68-quota-schedule",
                "workspace": str(ws),
                "cron_expr": "0 3 * * *",
                "job_type": "prompt",
                "payload": {"prompt": "hello", "mode": "plan"},
                "enabled": True,
                "max_cost_usd": 0.25,
                "daily_budget_usd": 1.0,
                "permission_mode": "auto",
            }
            r = await client_pre.post("/api/schedules", json=job_body, headers=h2)
            assert r.status_code in (200, 201), r.text
            job_id = r.json()["id"]

            r_run = await client_pre.post(
                f"/api/sessions/{sid}/runs",
                json={"prompt": "Reply with exactly: QUOTA_REAL_OK and do not call any tools.", "mode": "plan"},
                headers=h2,
            )
            assert r_run.status_code == 200, f"under-quota real run must be allowed: {r_run.status_code} {r_run.text}"
            real_run_id = r_run.json()["run_id"]
            seen_ev: list[str] = []

            async def _consume_sse() -> None:
                async with client_pre.stream("GET", f"/api/runs/{real_run_id}/events", headers=h2) as resp:
                    assert resp.status_code == 200, resp.status_code
                    async for line in resp.aiter_lines():
                        if line.startswith("event: "):
                            seen_ev.append(line.removeprefix("event: ").strip())

            await asyncio.wait_for(_consume_sse(), timeout=180.0)
            assert "run_completed" in seen_ev, f"real run did not complete: {seen_ev}"
            detail = (await client_pre.get(f"/api/sessions/{sid}", headers=h2)).json()
            assert int(detail["stats"]["llm_calls"]) >= 1 and int(detail["stats"]["total_tokens"]) > 0, detail

            real_cost = float(store_q.sum_usage_cost_since(day_start))
            assert real_cost > 0.0, f"real LLM run must bill usage_ledger cost_usd: cost={real_cost}"
            assert real_cost < 10.0, real_cost
            conn = sqlite3.connect(str(db_quota))
            try:
                billed_prompt = float(
                    conn.execute("SELECT COALESCE(SUM(prompt_tokens), 0) FROM usage_ledger").fetchone()[0]
                )
            finally:
                conn.close()
            assert billed_prompt > 0, "usage_ledger must record real prompt tokens"
            print(f"[v68_02] real LLM run accumulated cost=${real_cost:.6f} prompt_tokens={int(billed_prompt)}")

        # B2. Re-open same DB with daily quota set to the real accumulated cost -> every spend route hits 429.
        quota_cap = max(real_cost, 1e-6)
        cfg_capped = make_live_settings(
            live_llm_config,
            db_quota,
            forge_api_token=token2,
            forge_tenant_daily_cost_usd=quota_cap,
            forge_permission_mode="auto",
            forge_max_steps=4,
        )
        app_capped = create_app(cfg_capped)

        def _db_state() -> dict[str, Any]:
            c = sqlite3.connect(str(db_quota))
            try:
                def scalar(sql: str) -> Any:
                    row = c.execute(sql).fetchone()
                    return row[0] if row else None

                return {
                    "usage_count": int(scalar("SELECT COUNT(*) FROM usage_ledger") or 0),
                    "usage_cost": float(scalar("SELECT COALESCE(SUM(cost_usd), 0.0) FROM usage_ledger") or 0.0),
                    "sessions": int(scalar("SELECT COUNT(*) FROM sessions") or 0),
                    "messages": int(scalar("SELECT COUNT(*) FROM messages") or 0),
                    "traces": int(scalar("SELECT COUNT(*) FROM traces") or 0),
                    "job_runs": int(scalar("SELECT COUNT(*) FROM job_runs") or 0),
                }
            finally:
                c.close()

        before = _db_state()
        spend_requests: list[tuple[str, str, dict[str, Any] | None]] = [
            ("POST", f"/api/sessions/{sid}/runs", {"prompt": "hello"}),
            ("POST", f"/api/sessions/{sid}/review", {}),
            ("POST", f"/api/sessions/{sid}/handoffs/handoff_x/review", {}),
            ("POST", f"/api/sessions/{sid}/review-and-fix", {}),
            ("POST", f"/api/sessions/{sid}/extract-memories", {}),
            ("POST", f"/api/sessions/{sid}/compact", {}),
            ("POST", "/api/providers/prov_missing/test", {}),
            ("POST", "/api/config/llm/test", {}),
            ("POST", "/api/recipes/run", {"recipe": "fix-and-verify", "workspace": str(ws)}),
            ("POST", "/api/eval/runs", {}),
            ("POST", f"/api/schedules/{job_id}/run-now", None),
        ]
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_capped), base_url="http://testserver", timeout=60.0
        ) as client2:
            for method, path, body in spend_requests:
                rr = await client2.request(method, path, json=body, headers=h2)
                assert rr.status_code == 429, (
                    f"over-quota {method} {path} must return 429: {rr.status_code} {rr.text[:500]}"
                )
                payload = rr.json()
                detail_text = json.dumps(payload, ensure_ascii=False).lower()
                assert "quota" in detail_text and "exceed" in detail_text, (
                    f"429 detail must mention quota exceeded: {payload}"
                )
                retry_after = rr.headers.get("retry-after")
                assert (
                    retry_after is not None and str(retry_after).strip().isdigit() and int(retry_after) >= 1
                ), f"429 must include a positive Retry-After header: {dict(rr.headers)}"
            print(f"[v68_02] {len(spend_requests)} billable routes all blocked with 429 at real-cost cap")

            # DELETE /api/usage/summary must not clear or reset quota while quota > 0 (409 blocked).
            r_del = await client2.delete("/api/usage/summary", headers=h2)
            assert r_del.status_code == 409, f"quota-enabled usage clear must be 409: {r_del.status_code} {r_del.text}"
            after = _db_state()
            assert after == before, f"429/409 must not alter ledger/sessions/traces: before={before} after={after}"
            assert store_q.sum_usage_cost_since(day_start) >= real_cost - 1e-12

            r = await client2.get("/api/sessions", headers=h2)
            assert r.status_code == 200, r.text
            r = await client2.get(f"/api/schedules/{job_id}/runs", headers=h2)
            assert r.status_code == 200, r.text
            runs_payload = r.json()
            runs_list = runs_payload.get("runs") if isinstance(runs_payload, dict) else runs_payload
            assert isinstance(runs_list, list) and len(runs_list) == 0, runs_payload

            r = await client2.get("/api/audit?event_type=quota_exceeded", headers=h2)
            assert r.status_code == 200, r.text
            quota_entries = r.json().get("entries") or []
            assert len(quota_entries) >= len(spend_requests), (
                f"each 429 must be audited as quota_exceeded: {len(quota_entries)}"
            )
            audited_resources = {str(e.get("resource") or "") for e in quota_entries}
            for _m, path, _b in spend_requests:
                assert path in audited_resources, f"quota_exceeded audit missing resource {path}"
            assert verify_audit_chain(store_q)["valid"] is True

        # B3. Even soft-hide with quota disabled never reduces quota billing; re-enabling quota still blocks.
        cfg_open = make_live_settings(
            live_llm_config,
            db_quota,
            forge_api_token=token2,
            forge_tenant_daily_cost_usd=0.0,
            forge_permission_mode="auto",
        )
        app_open = create_app(cfg_open)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_open), base_url="http://testserver", timeout=60.0
        ) as client3:
            r_del_open = await client3.delete("/api/usage/summary", headers=h2)
            assert r_del_open.status_code == 200 and r_del_open.json().get("blocked") is False, r_del_open.text
            assert int(r_del_open.json().get("hidden_rows") or 0) >= 1, r_del_open.json()
            assert store_q.sum_usage_cost_since(day_start) >= real_cost - 1e-12, (
                "soft-hidden usage rows must still count toward tenant quota"
            )
            assert _db_state()["usage_count"] == before["usage_count"], "usage_ledger rows must never be DELETEd"
            r = await client3.post("/api/sessions/sess_v68_missing/runs", json={"prompt": "hello"}, headers=h2)
            assert r.status_code == 404, f"unknown session must reach handler (404) when quota open: {r.status_code}"

        app_capped_again = create_app(cfg_capped)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_capped_again), base_url="http://testserver", timeout=60.0
        ) as client4:
            r4 = await client4.post(f"/api/sessions/{sid}/runs", json={"prompt": "hello"}, headers=h2)
            assert r4.status_code == 429, f"quota must persist after UI soft-hide: {r4.status_code} {r4.text}"
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# Test 3: remote client over real HTTP + SSE against a token-protected server
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v68_03_remote_client_sse_streaming_real_llm_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    _isolate_env(monkeypatch, tmp_path)
    for key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ):
        monkeypatch.delenv(key, raising=False)

    import uvicorn

    ws = tmp_path / "ws03"
    ws.mkdir()
    (ws / "README.md").write_text("# v68 remote SSE workspace\n", encoding="utf-8")

    token = "v68r" + "tok_" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
    db_path = tmp_path / "v68_03_remote" / "forge.db"
    cfg = make_live_settings(
        live_llm_config,
        db_path,
        forge_api_token=token,
        forge_tenant_daily_cost_usd=0.0,
        forge_permission_mode="auto",
        forge_max_steps=8,
    )
    app = create_app(cfg)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=0,
            log_level="warning",
            lifespan="off",
            access_log=False,
        )
    )
    serve_task: asyncio.Task[Any] | None = None
    client: RemoteForgeClient | None = None
    bad_client: RemoteForgeClient | None = None
    llm = _live_llm(live_llm_config)
    try:
        serve_task = asyncio.create_task(server.serve())
        deadline = time.monotonic() + 25.0
        while not server.started:
            if serve_task.done():
                exc = serve_task.exception() if not serve_task.cancelled() else "cancelled"
                raise AssertionError(f"uvicorn server exited early: {exc!r}")
            if time.monotonic() > deadline:
                raise AssertionError("uvicorn server failed to start within 25s")
            await asyncio.sleep(0.05)
        port = int(server.servers[0].sockets[0].getsockname()[1])
        base_url = f"http://127.0.0.1:{port}"
        print(f"[v68_03] local server listening on {base_url}")

        # URL validation: loopback http and remote https are accepted, dangerous targets are rejected
        assert validate_remote_url(base_url) == base_url
        assert validate_remote_url("https://example.com") == "https://example.com"
        for bad_url in (
            "file:///etc/passwd",
            "ftp://example.com",
            "gopher://127.0.0.1:6379",
            base_url + "/api",
            "http://169.254.169.254",
            "http://user:pw@127.0.0.1:8000",
        ):
            with pytest.raises((RemoteConfigError, RemoteClientError, ValueError)):
                validate_remote_url(bad_url)

        # wrong token -> RemoteAuthError
        bad_client = RemoteForgeClient(base_url, token="wrong_" + uuid.uuid4().hex, timeout=15.0)
        with pytest.raises(RemoteAuthError):
            await asyncio.wait_for(
                bad_client.create_session(workspace=str(ws), title="v68 bad token"), timeout=30.0
            )
        await bad_client.aclose()
        bad_client = None

        client = RemoteForgeClient(base_url, token=token, timeout=60.0)
        health = await asyncio.wait_for(client.health(), timeout=30.0)
        assert isinstance(health, dict) and health.get("status") == "ok", health

        collector = _EventCollector()
        result = await asyncio.wait_for(
            client.run(
                prompt="Reply with exactly V68_REMOTE_OK and do not call any tools.",
                workspace=str(ws),
                title="v68 remote live",
                plan_only=True,
                agent_mode="plan",
                on_event=collector,
            ),
            timeout=180.0,
        )
        assert isinstance(result, dict), result
        assert result.get("status") == "completed", result
        assert "V68_REMOTE_OK" in str(result.get("final_answer") or ""), result
        assert int(result.get("total_tokens") or 0) > 0, result
        assert float(result.get("estimated_cost_usd") or 0.0) > 0.0, result
        assert int(result.get("event_count") or 0) >= 2, result
        assert int(result.get("steps") or 0) >= 1, result
        assert str(result.get("run_id") or "").strip(), result
        assert str(result.get("session_id") or "").strip(), result
        terminal = result.get("terminal_event")
        if isinstance(terminal, dict):
            terminal_type = str(terminal.get("type") or terminal.get("_sse_event") or "")
        else:
            terminal_type = str(terminal or "")
        assert terminal_type == "run_completed", result
        if isinstance(terminal, dict):
            assert terminal.get("run_id") == result["run_id"], terminal
            assert terminal.get("session_id") == result["session_id"], terminal
            term_payload = terminal.get("payload") if isinstance(terminal.get("payload"), dict) else {}
            assert term_payload.get("status") == "completed", term_payload
            assert "V68_REMOTE_OK" in str(term_payload.get("final_answer") or ""), term_payload
            assert int(term_payload.get("total_tokens") or 0) == int(result["total_tokens"]), term_payload

        types = [str(e.get("type") or "") for e in collector.events]
        assert len(collector.events) >= 2, collector.events
        assert "run_completed" in types, f"streamed events must include run_completed: {types}"
        assert any(
            t in {"run_started", "step_started", "llm_completed", "llm_delta", "tool_call_requested"}
            for t in types
        ), f"expected incremental progress events before run_completed: {types}"
        terminal_events = [e for e in collector.events if e.get("type") == "run_completed"]
        assert terminal_events, types
        term = terminal_events[-1]
        assert term.get("run_id") == result["run_id"], term
        assert term.get("session_id") == result["session_id"], term
        assert all(str(e.get("run_id") or "") == result["run_id"] for e in collector.events), (
            "every streamed SSE event must belong to the same run"
        )
        assert types[-1] == "run_completed", f"run_completed must be the terminal SSE event: {types}"
        print(
            f"[v68_03] run_id={result['run_id']} session_id={result['session_id']} "
            f"event_count={result.get('event_count')} collected={len(collector.events)} "
            f"types={sorted(set(types))} tokens={result.get('total_tokens')} "
            f"cost={result.get('estimated_cost_usd')}"
        )

        # the remote run is persisted server-side and fully audited
        store = SessionStore(db_path)
        assert store.get_session(str(result["session_id"])) is not None, "remote session must be persisted"
        entries = store.list_audit_entries(ascending=True, limit=1000)
        rc_entries = [
            e
            for e in entries
            if e.get("event_type") == "run_completed" and e.get("session_id") == result["session_id"]
        ]
        assert rc_entries, (
            f"remote run must be audited as run_completed: {[e.get('event_type') for e in entries]}"
        )
        assert rc_entries[-1].get("resource") == result["run_id"], rc_entries[-1]
        report = verify_audit_chain(store)
        assert report["valid"] is True and report["total"] == len(entries), report

        await client.aclose()
        client = None
    finally:
        if client is not None:
            try:
                await client.aclose()
            except Exception:
                pass
        if bad_client is not None:
            try:
                await bad_client.aclose()
            except Exception:
                pass
        server.should_exit = True
        if serve_task is not None:
            try:
                await asyncio.wait_for(serve_task, timeout=15.0)
            except asyncio.TimeoutError:
                serve_task.cancel()
                try:
                    await serve_task
                except BaseException:
                    pass
            except Exception:
                pass
        await llm.aclose()


# ---------------------------------------------------------------------------
# Test 4: audit REST/CLI export, CSV formula escaping and credential redaction
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v68_04_audit_export_csv_formula_escape_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    _isolate_env(monkeypatch, tmp_path)

    synthetic_sk = "sk-" + "v68csv" + "synthetic" + "0" * 20
    synthetic_ghp = "ghp_" + "v68csv" + "synthetic" + "0" * 16
    bearer_token = "v68csv" + "remotetoken" + "part3token" + "0" * 8
    synthetic_bearer = "Bearer " + bearer_token
    probe = redact_text(" ".join([synthetic_sk, synthetic_ghp, synthetic_bearer]))
    assert synthetic_sk not in probe and synthetic_ghp not in probe and bearer_token not in probe, probe
    assert "[REDACTED:api_key]" in redact_text(synthetic_sk)
    assert "[REDACTED:github_token]" in redact_text(synthetic_ghp)
    assert "[REDACTED:bearer_token]" in redact_text(synthetic_bearer)

    db_path = tmp_path / "v68_04_export" / "forge.db"
    store = SessionStore(db_path)

    formula_resource_cases: list[tuple[str, str]] = [
        ("=CMD|' /C calc'!A0", "'=CMD|' /C calc'!A0"),
        ("+1+1", "'+1+1"),
        ("-2+3", "'-2+3"),
        ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
        ("\t=tab", "'\t=tab"),
        ("\r=cr", "'\r=cr"),
        (" =CMD()", "' =CMD()"),
        ("\n=CMD()", "'\n=CMD()"),
        ("\r\n=CMD()", "'\r\n=CMD()"),
    ]
    nested_detail = {
        "auth_header": synthetic_bearer,
        "note": "Bearer " + bearer_token,
        "cmd": '=HYPERLINK("http://example.invalid")',
    }
    seeded: list[dict[str, Any]] = []
    for idx, (payload_text, _escaped) in enumerate(formula_resource_cases):
        entry = record_audit_event(
            store,
            event_type="export_probe",
            actor="attacker",
            session_id="sess_csv_1",
            resource=payload_text,
            outcome="ok",
            detail={
                "index": idx,
                "formula_plus": "+1+1",
                "formula_minus": "-2+3",
                "formula_at": "@SUM(A1:A2)",
                "formula_tab": "\t=tab",
                "formula_cr": "\r=cr",
                "formula_eq": '=HYPERLINK("http://example.invalid")',
                "api_key": synthetic_sk,
                "github_token": synthetic_ghp,
                "authorization": synthetic_bearer,
                "nested": nested_detail,
            },
            ts=f"2026-03-0{idx + 1}T08:00:00+00:00",
            entry_id=f"aud_v68_csv_probe_{idx + 1}",
        )
        seeded.append(entry)

    entry_g = record_audit_event(
        store,
        event_type="normal_event",
        actor="alice",
        session_id="sess_csv_2",
        resource="docs/report.md",
        outcome="ok",
        detail={"note": "ordinary event", "count": 2},
        ts="2026-01-15T10:00:00+00:00",
        entry_id="aud_v68_csv_normal_g",
    )
    entry_h = record_audit_event(
        store,
        event_type="policy_denied",
        actor="bob",
        session_id="sess_csv_2",
        resource="run_bash",
        outcome="denied",
        detail={"reason": "blocked by policy", "command": "rm -rf /tmp/v68-nonexistent"},
        ts="2026-02-20T10:00:00+00:00",
        entry_id="aud_v68_csv_denied_h",
    )
    entry_i = record_audit_event(
        store,
        event_type="normal_event",
        actor="+actor_formula",
        session_id="sess_csv_3",
        resource="ok_resource",
        outcome="ok",
        detail={"note": "actor starts with plus"},
        ts="2026-04-01T10:00:00+00:00",
        entry_id="aud_v68_csv_actor_i",
    )
    entry_j = record_audit_event(
        store,
        event_type="approval_decided",
        actor="carol",
        session_id="sess_csv_1",
        resource="write_file",
        outcome="ok",
        detail={
            "approval_id": "apr_v68_csv",
            "run_id": "run_v68_csv",
            "tool_name": "write_file",
            "approved": True,
            "comment": "ok",
        },
        ts="2026-04-02T10:00:00+00:00",
        entry_id="aud_v68_csv_approval_j",
    )
    all_seeded = seeded + [entry_g, entry_h, entry_i, entry_j]
    n_seeded = len(formula_resource_cases) + 4
    assert len(all_seeded) == n_seeded
    assert len({int(e["seq"]) for e in all_seeded}) == n_seeded
    assert [int(e["seq"]) for e in all_seeded] == sorted(int(e["seq"]) for e in all_seeded)

    # Real LLM run on the same DB: generates genuine audit records (file_mutated/run_completed/etc.)
    # appended after the seeded CSV-injection probes so `all_seeded` stay the first `n_seeded` seqs.
    ws04_real = tmp_path / "ws04_real_audit"
    ws04_real.mkdir(parents=True, exist_ok=True)
    sess_real = store.create_session(
        workspace=str(ws04_real), provider="openai", model=live_llm_config.model
    )
    cfg_real = make_live_settings(
        live_llm_config, db_path, forge_permission_mode="default", forge_max_steps=6
    )
    llm_real = _live_llm(live_llm_config)
    try:
        harness_real, _skills_real = assemble_harness(
            cfg=cfg_real,
            llm=llm_real,
            sandbox=LocalSandbox(ws04_real),
            store=store,
            approvals=ApprovalManager(store=store),
            require_approval_for_edits=True,
            permission_mode="default",
            agent_mode="code",
            include_todo_tool=False,
            enable_explorer=False,
            enable_worker_subagent=False,
            use_user_permissions=False,
            use_user_post_hooks=False,
            use_personal_context=False,
            enable_episodic_memory=False,
            session_id=sess_real["id"],
            max_steps=6,
        )

        async def _approve_real(_req: dict[str, Any]) -> ApprovalResult:
            return ApprovalResult(approved=True, comment="v68_04 real LLM audit run")

        res_real = await asyncio.wait_for(
            harness_real.run(
                session_id=sess_real["id"],
                user_input=(
                    'Call write_file once with path "v68_real_audit.txt" and content "REAL_V68_AUDIT_OK\\n". '
                    "After the write succeeds, reply with exactly: V68_REAL_AUDIT_DONE. No other tools."
                ),
                inline_approval_resolver=_approve_real,
            ),
            timeout=180.0,
        )
        assert res_real.status == "completed", res_real
        assert (ws04_real / "v68_real_audit.txt").is_file()
    finally:
        await llm_real.aclose()

    # ---------------- stored rows are already redacted and hash-chained ----------------
    stored_entries = store.list_audit_entries(ascending=True, limit=100)
    expected_total = len(stored_entries)
    assert expected_total > n_seeded, (
        f"real LLM run must add genuine audit entries beyond seeds: total={expected_total} seeds={n_seeded}"
    )
    real_event_types = {str(e.get("event_type")) for e in stored_entries[n_seeded:]}
    assert "run_completed" in real_event_types and "file_mutated" in real_event_types, real_event_types
    print(f"[v68_04] audit total after real LLM run = {expected_total} (seeded={n_seeded}, real={expected_total - n_seeded})")
    secrets = (synthetic_sk, synthetic_ghp, bearer_token, synthetic_bearer)
    for e in stored_entries:
        blob = json.dumps(e, ensure_ascii=False, default=str)
        for secret in secrets:
            assert secret not in blob, f"plaintext credential persisted in audit_log seq={e['seq']}"
    stored_detail_blob = "\n".join(str(e.get("detail_json") or "") for e in stored_entries)
    assert "[REDACTED:secret_field]" in stored_detail_blob
    assert "[REDACTED:bearer_token]" in stored_detail_blob
    pre_report = verify_audit_chain(store)
    assert pre_report["valid"] is True and pre_report["total"] == expected_total, pre_report

    # direct library export helpers agree with the REST surface (and stay redacted)
    lib_csv = export_audit_csv(stored_entries)
    lib_jsonl = export_audit_jsonl(stored_entries)
    assert len(_parse_csv(lib_csv)) == expected_total + 1
    assert len([ln for ln in lib_jsonl.splitlines() if ln.strip()]) == expected_total
    for secret in secrets:
        assert secret not in lib_csv and secret not in lib_jsonl

    token = "v68c" + "tok_" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
    cfg = make_live_settings(
        live_llm_config,
        db_path,
        forge_api_token=token,
        forge_tenant_daily_cost_usd=0.0,
    )
    app = create_app(cfg)
    auth = {"Authorization": "Bearer " + token}
    llm = _live_llm(live_llm_config)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver", timeout=60.0
        ) as client:
            # ---------- (1) CSV export: formula escaping + redaction ----------
            r = await client.get("/api/audit/export?format=csv", headers=auth)
            assert r.status_code == 200, f"CSV export failed: {r.status_code} {r.text[:500]}"
            ctype = r.headers.get("content-type", "").lower()
            assert "text/csv" in ctype, ctype
            cdisp = r.headers.get("content-disposition", "").lower()
            assert "attachment" in cdisp and ".csv" in cdisp, cdisp
            csv_text = r.text
            rows = _parse_csv(csv_text)
            assert rows and rows[0] == _CSV_HEADER, rows[0] if rows else rows
            data_rows = rows[1:]
            assert len(data_rows) == expected_total, f"CSV must contain one row per audit entry: {len(data_rows)}"
            for row in data_rows:
                assert len(row) == len(_CSV_HEADER), f"CSV row has inconsistent column count: {row}"
            by_seq = {int(row[0]): row for row in data_rows}
            for (payload_text, escaped), entry in zip(formula_resource_cases, seeded):
                row = by_seq[int(entry["seq"])]
                assert row[6] == escaped, (
                    f"resource cell for {payload_text!r} must be formula-escaped: {row[6]!r}"
                )
                assert row[6].startswith("'"), row[6]
            actor_row = by_seq[int(entry_i["seq"])]
            assert actor_row[3] == "'+actor_formula", actor_row[3]
            for row in data_rows:
                for cell in row:
                    assert not (cell[:1] in _CSV_FORMULA_PREFIXES), (
                        f"unescaped formula-leading CSV cell: {cell!r}"
                    )

            detail_cell = by_seq[int(seeded[0]["seq"])][8]
            detail_obj = json.loads(detail_cell)
            assert isinstance(detail_obj, dict), detail_obj
            assert detail_obj.get("formula_plus") == "+1+1", detail_obj
            assert detail_obj.get("formula_minus") == "-2+3", detail_obj
            assert detail_obj.get("formula_at") == "@SUM(A1:A2)", detail_obj
            assert detail_obj.get("formula_tab") == "\t=tab", detail_obj
            assert detail_obj.get("formula_cr") == "\r=cr", detail_obj
            assert detail_obj.get("formula_eq") == '=HYPERLINK("http://example.invalid")', detail_obj
            assert detail_obj.get("api_key") == "[REDACTED:secret_field]", detail_obj.get("api_key")
            assert detail_obj.get("github_token") == "[REDACTED:secret_field]", detail_obj.get("github_token")
            assert detail_obj.get("authorization") == "[REDACTED:secret_field]", detail_obj.get("authorization")
            assert isinstance(detail_obj.get("nested"), dict), detail_obj.get("nested")
            assert "[REDACTED:bearer_token]" in str(detail_obj["nested"].get("note")), detail_obj["nested"]
            for secret in secrets:
                assert secret not in csv_text, "CSV export leaked a synthetic credential"
                assert secret not in detail_cell, "CSV detail cell leaked a synthetic credential"
            for marker in ("[REDACTED:secret_field]", "[REDACTED:bearer_token]"):
                assert marker in csv_text, f"CSV export missing redaction marker {marker}"

            # ---------- (2) JSONL export: parseable, ordered, linked, redacted ----------
            r = await client.get("/api/audit/export?format=jsonl", headers=auth)
            assert r.status_code == 200, f"JSONL export failed: {r.status_code} {r.text[:500]}"
            jtype = r.headers.get("content-type", "").lower()
            assert "json" in jtype, jtype
            jdisp = r.headers.get("content-disposition", "").lower()
            assert "attachment" in jdisp and ".jsonl" in jdisp, jdisp
            jsonl_text = r.text
            # Export each line (JSON strings escape inner newlines, so physical lines match entry count).
            lines = [ln for ln in jsonl_text.splitlines() if ln.strip()]
            assert len(lines) == expected_total, f"JSONL must contain one line per audit entry: {len(lines)}"
            parsed = [json.loads(ln) for ln in lines]
            for obj in parsed:
                for key in (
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
                ):
                    assert key in obj, f"JSONL entry missing '{key}': {obj}"
                assert isinstance(obj["detail"], dict), obj
            parsed_seqs = [int(o["seq"]) for o in parsed]
            assert parsed_seqs == sorted(parsed_seqs) and len(set(parsed_seqs)) == expected_total, parsed_seqs
            assert parsed_seqs[:n_seeded] == [int(e["seq"]) for e in all_seeded]
            assert parsed[0]["prev_hash"] == AUDIT_GENESIS_HASH
            for prev, cur in zip(parsed, parsed[1:]):
                assert cur["prev_hash"] == prev["entry_hash"], (prev["seq"], cur["seq"])
            for secret in secrets:
                assert secret not in jsonl_text, "JSONL export leaked a synthetic credential"
            for marker in ("[REDACTED:secret_field]", "[REDACTED:bearer_token]"):
                assert marker in jsonl_text, f"JSONL export missing redaction marker {marker}"
            first_detail = parsed[0]["detail"]
            assert first_detail.get("formula_plus") == "+1+1", first_detail
            assert first_detail.get("formula_cr") == "\r=cr", first_detail
            assert first_detail.get("api_key") == "[REDACTED:secret_field]", first_detail
            assert first_detail.get("github_token") == "[REDACTED:secret_field]", first_detail
            assert first_detail.get("authorization") == "[REDACTED:secret_field]", first_detail

            # filtered exports honour the same query filters
            r = await client.get("/api/audit/export?format=jsonl&event_type=normal_event", headers=auth)
            assert r.status_code == 200, r.text[:500]
            filtered = [json.loads(ln) for ln in r.text.splitlines() if ln.strip()]
            assert len(filtered) == 2 and all(o["event_type"] == "normal_event" for o in filtered), filtered
            assert {o["id"] for o in filtered} == {entry_g["id"], entry_i["id"]}, filtered
            r = await client.get("/api/audit/export?format=csv&actor=alice", headers=auth)
            assert r.status_code == 200, r.text[:500]
            alice_rows = [row for row in _parse_csv(r.text) if row]
            assert len(alice_rows) == 2 and alice_rows[0] == _CSV_HEADER, alice_rows
            assert alice_rows[1][3] == "alice" and alice_rows[1][5] == "normal_event", alice_rows[1]
            assert alice_rows[1][1] == entry_g["id"], alice_rows[1]
            r = await client.get("/api/audit/export?format=csv&outcome=denied", headers=auth)
            assert r.status_code == 200, r.text[:500]
            denied_rows = [row for row in _parse_csv(r.text) if row]
            assert len(denied_rows) == 2 and denied_rows[1][1] == entry_h["id"], denied_rows

            # ---------- (3) unsupported export format -> 400 ----------
            r = await client.get("/api/audit/export?format=xml", headers=auth)
            assert r.status_code == 400, (
                f"unsupported export format must return 400: {r.status_code} {r.text[:300]}"
            )

            # ---------- (4) GET /api/audit pagination/filtering + verify ----------
            r = await client.get(
                "/api/audit",
                params={"event_type": "export_probe", "session_id": "sess_csv_1", "limit": 1, "offset": 0},
                headers=auth,
            )
            assert r.status_code == 200, r.text[:500]
            body = r.json()
            assert body.get("count") == 1 and len(body.get("entries") or []) == 1, body
            assert body.get("total") == len(seeded) and body.get("limit") == 1 and body.get("offset") == 0, body
            assert int(body["entries"][0]["seq"]) == int(seeded[-1]["seq"]), body["entries"][0]

            r = await client.get(
                "/api/audit",
                params={"event_type": "export_probe", "session_id": "sess_csv_1", "limit": 1, "offset": 1},
                headers=auth,
            )
            assert r.status_code == 200, r.text[:500]
            page1 = r.json()
            assert page1.get("total") == len(seeded) and page1.get("offset") == 1 and page1.get("count") == 1, page1
            assert int(page1["entries"][0]["seq"]) == int(seeded[-2]["seq"]), page1["entries"][0]

            r = await client.get("/api/audit", params={"event_type": "normal_event", "limit": 50}, headers=auth)
            assert r.status_code == 200, r.text[:500]
            nb = r.json()
            assert nb.get("total") == 2 and nb.get("count") == 2, nb
            assert {e["id"] for e in nb["entries"]} == {entry_g["id"], entry_i["id"]}, nb

            r = await client.get("/api/audit", params={"outcome": "denied"}, headers=auth)
            assert r.status_code == 200, r.text[:500]
            db_body = r.json()
            assert db_body.get("total") == 1 and db_body.get("count") == 1, db_body
            assert db_body["entries"][0]["event_type"] == "policy_denied", db_body
            assert db_body["entries"][0]["actor"] == "bob", db_body
            assert db_body["entries"][0]["id"] == entry_h["id"], db_body

            r = await client.get("/api/audit", params={"actor": "alice"}, headers=auth)
            assert r.status_code == 200, r.text[:500]
            ab = r.json()
            assert ab.get("total") == 1 and ab["entries"][0]["id"] == entry_g["id"], ab

            r = await client.get(
                "/api/audit",
                params={"session_id": "sess_csv_1", "limit": 100, "ascending": "true"},
                headers=auth,
            )
            assert r.status_code == 200, r.text[:500]
            sb = r.json()
            expected_csv1 = len(seeded) + 1
            assert sb.get("total") == expected_csv1 and sb.get("count") == expected_csv1, sb
            asc_seqs = [int(e["seq"]) for e in sb["entries"]]
            assert asc_seqs == sorted(asc_seqs) and len(set(asc_seqs)) == expected_csv1, asc_seqs
            for e in sb["entries"]:
                assert isinstance(e.get("detail"), dict) and isinstance(e.get("detail_json"), str), e
                for key in (
                    "seq",
                    "id",
                    "ts",
                    "actor",
                    "session_id",
                    "event_type",
                    "resource",
                    "outcome",
                    "detail_json",
                    "detail",
                    "prev_hash",
                    "entry_hash",
                ):
                    assert key in e, f"list entry missing '{key}': {e}"

            r = await client.get("/api/audit", params={"limit": 100}, headers=auth)
            assert r.status_code == 200, r.text[:500]
            for secret in secrets:
                assert secret not in r.text, "GET /api/audit leaked a synthetic credential"
            assert "[REDACTED:secret_field]" in r.text and "[REDACTED:bearer_token]" in r.text

            r = await client.get("/api/audit/verify", headers=auth)
            assert r.status_code == 200, r.text[:500]
            ver = r.json()
            assert ver.get("valid") is True, ver
            assert ver.get("total") == expected_total and ver.get("checked") == expected_total, ver
            assert ver.get("tampered_seq") is None and ver.get("first_bad_seq") is None, ver
            assert ver.get("head_hash") == stored_entries[-1]["entry_hash"], ver
            assert ver.get("genesis_hash") == AUDIT_GENESIS_HASH, ver

            # ---------- (5) audit surface is token-protected; /api/health stays public ----------
            r = await client.get("/api/audit")
            assert r.status_code == 401, r.text
            r = await client.get("/api/audit/export?format=csv")
            assert r.status_code == 401, r.text
            r = await client.get("/api/audit/verify")
            assert r.status_code == 401, r.text
            r = await client.get("/api/audit", headers={"Authorization": "Bearer wrong_" + uuid.uuid4().hex})
            assert r.status_code == 401, r.text
            r = await client.get("/api/health")
            assert r.status_code == 200, r.text

        # the four rejected requests above must each be audited as auth_failed (appended after the seeds)
        # plus a burst of 8 further 401s: per-IP audit rate limiter (5 / 10s) must cap total auth_failed at 5.
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver", timeout=60.0
        ) as burst_client:
            for _ in range(8):
                rb = await burst_client.get("/api/audit")
                assert rb.status_code == 401
        final_entries = store.list_audit_entries(ascending=True, limit=100)
        auth_failed = [e for e in final_entries if e.get("event_type") == "auth_failed"]
        assert len(auth_failed) == 5, f"401 audit rate limit (5 per 10s) must cap burst of 12 401s: {len(auth_failed)}"
        assert len(final_entries) == expected_total + len(auth_failed), [
            e.get("event_type") for e in final_entries
        ]
        assert [int(e["seq"]) for e in final_entries[:n_seeded]] == [int(e["seq"]) for e in all_seeded]
        for e in auth_failed:
            detail = e.get("detail") or {}
            assert e.get("actor") == "server" and e.get("outcome") == "denied", e
            assert detail.get("method") == "GET", detail
            assert detail.get("reason") == "missing_or_invalid_token", detail
            assert detail.get("path") == e.get("resource"), e
        assert sorted(str(e.get("resource")) for e in auth_failed) == [
            "/api/audit",
            "/api/audit",
            "/api/audit",
            "/api/audit/export",
            "/api/audit/verify",
        ], [e.get("resource") for e in auth_failed]
        final_report = verify_audit_chain(store)
        assert final_report["valid"] is True and final_report["total"] == len(final_entries), final_report
        print(
            f"[v68_04] final audit total={len(final_entries)} auth_failed={len(auth_failed)} "
            f"head={str(final_report['head_hash'])[:12]}"
        )

        # ---------- (6) CLI audit verify / export on the same isolated DB ----------
        cli_env = _cli_env(db_path)
        p_verify = await _run_cli(["audit", "verify", "--json"], env=cli_env)
        assert p_verify.returncode == 0, (
            f"CLI audit verify failed rc={p_verify.returncode}:\n{p_verify.stdout[:1500]}\n{p_verify.stderr[:1500]}"
        )
        v_obj = _parse_json_output(p_verify.stdout)
        for wrapper in ("verification", "report", "verify", "result"):
            if isinstance(v_obj, dict) and isinstance(v_obj.get(wrapper), dict):
                v_obj = v_obj[wrapper]
                break
        assert isinstance(v_obj, dict) and v_obj.get("valid") is True, v_obj
        assert v_obj.get("total") == len(final_entries), v_obj
        assert v_obj.get("checked") == len(final_entries), v_obj
        assert v_obj.get("head_hash") == final_entries[-1]["entry_hash"], v_obj
        assert v_obj.get("genesis_hash") == AUDIT_GENESIS_HASH, v_obj

        p_csv = await _run_cli(["audit", "export", "--format", "csv"], env=cli_env)
        assert p_csv.returncode == 0, (
            f"CLI audit export csv failed rc={p_csv.returncode}:\n{p_csv.stdout[:800]}\n{p_csv.stderr[:800]}"
        )
        cli_rows = [row for row in _parse_csv(p_csv.stdout) if row]
        assert cli_rows and cli_rows[0] == _CSV_HEADER, cli_rows[:1]
        assert len(cli_rows) == len(final_entries) + 1, (
            f"CLI CSV must contain header + {len(final_entries)} rows: {len(cli_rows)}"
        )
        cli_by_seq = {int(row[0]): row for row in cli_rows[1:]}
        for (payload_text, escaped), entry in zip(formula_resource_cases, seeded):
            row = cli_by_seq[int(entry["seq"])]
            assert len(row) == len(_CSV_HEADER), row
            assert row[6].replace("\r\n", "\n") == escaped.replace("\r\n", "\n"), (
                f"CLI CSV resource cell for {payload_text!r} must be formula-escaped: {row[6]!r}"
            )
        for row in cli_rows[1:]:
            for cell in row:
                assert not (cell[:1] in _CSV_FORMULA_PREFIXES), f"CLI CSV unescaped formula cell: {cell!r}"
        for secret in secrets:
            assert secret not in p_csv.stdout, "CLI CSV export leaked a synthetic credential"
        for marker in ("[REDACTED:secret_field]", "[REDACTED:bearer_token]"):
            assert marker in p_csv.stdout, f"CLI CSV export missing redaction marker {marker}"

        out_jsonl = tmp_path / "audit_export_v68.jsonl"
        p_jsonl = await _run_cli(
            ["audit", "export", "--format", "jsonl", "--output", str(out_jsonl)], env=cli_env
        )
        assert p_jsonl.returncode == 0, (
            f"CLI audit export jsonl failed rc={p_jsonl.returncode}:\n{p_jsonl.stdout[:800]}\n{p_jsonl.stderr[:800]}"
        )
        assert out_jsonl.is_file(), "CLI --output must write the export file"
        out_text = out_jsonl.read_text(encoding="utf-8")
        out_lines = [json.loads(ln) for ln in out_text.splitlines() if ln.strip()]
        assert len(out_lines) == len(final_entries), (
            f"CLI JSONL file must contain {len(final_entries)} entries: {len(out_lines)}"
        )
        assert out_lines[0]["prev_hash"] == AUDIT_GENESIS_HASH, out_lines[0]
        assert [int(o["seq"]) for o in out_lines] == [int(e["seq"]) for e in final_entries]
        assert out_lines[-1]["entry_hash"] == final_entries[-1]["entry_hash"]
        for prev, cur in zip(out_lines, out_lines[1:]):
            assert cur["prev_hash"] == prev["entry_hash"], (prev["seq"], cur["seq"])
        for secret in secrets:
            assert secret not in out_text, "CLI JSONL export leaked a synthetic credential"
        assert "[REDACTED:secret_field]" in out_text and "[REDACTED:bearer_token]" in out_text

        p_filtered = await _run_cli(
            ["audit", "export", "--format", "jsonl", "--event-type", "normal_event"], env=cli_env
        )
        assert p_filtered.returncode == 0, f"{p_filtered.stdout[:500]}\n{p_filtered.stderr[:500]}"
        filtered_lines = [json.loads(ln) for ln in p_filtered.stdout.splitlines() if ln.strip()]
        assert len(filtered_lines) == 2 and all(o["event_type"] == "normal_event" for o in filtered_lines), (
            filtered_lines
        )

        p_bad = await _run_cli(["audit", "export", "--format", "xml"], env=cli_env)
        assert p_bad.returncode != 0, (
            f"CLI audit export must reject unsupported formats:\n{p_bad.stdout[:500]}\n{p_bad.stderr[:500]}"
        )
        print("[v68_04] CSV formula escape + redaction + JSONL + REST filters + CLI audit verified")
    finally:
        await llm.aclose()
