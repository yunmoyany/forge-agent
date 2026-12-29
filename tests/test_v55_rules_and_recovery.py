"""Deterministic end-to-end tests for v0.55 R1 (Rule Provenance), R2 (Rule Change & Cache Diagnostics),
and R3 (Crash Recovery across awaiting-approval, after-file-write, and after-test-return scenarios).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.checkpoints import file_version
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.recovery import inspect_session_recovery
from forge_agent.core.rule_provenance import resolve_effective_rules
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolRegistry


class CapturingScriptLLM:
    model = "gpt-4o"

    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.sent_messages: list[list[dict]] = []

    async def complete(self, messages, tools, **kwargs):
        self.sent_messages.append(messages)
        if not self._responses:
            return LLMResponse("done", prompt_tokens=100, completion_tokens=10, cached_tokens=90, cache_reported=True)
        return self._responses.pop(0)


# ==================== R1: RULE PROVENANCE, ORDER, SCOPE, SKIP & TRUNCATION ====================


def test_r1_rule_provenance_order_scope_skip_and_truncation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    global_mem = tmp_path / "global_forge.md"
    global_mem.write_text("GLOBAL_RULE " + ("G" * 4200), encoding="utf-8")
    monkeypatch.setenv("FORGE_GLOBAL_MEMORY_PATH", str(global_mem))

    ws = tmp_path / "workspace"
    ws.mkdir()
    # Root FORGE.md (exceeds 12000 -> truncated) + Root AGENTS.md (overridden by FORGE.md -> skipped)
    (ws / "FORGE.md").write_text("ROOT_FORGE_RULE " + ("P" * 12200), encoding="utf-8")
    (ws / "AGENTS.md").write_text("ROOT_AGENTS_RULE should be skipped", encoding="utf-8")

    # .forge/rules/*.md: alwaysApply normal, alwaysApply overflow, conditional matched, conditional unmatched,
    # conditional no-trigger, invalid slug filename
    rules_dir = ws / ".forge" / "rules"
    rules_dir.mkdir(parents=True)
    (rules_dir / "01-always.md").write_text(
        "---\ndescription: Always style\nalwaysApply: true\n---\nUse strict typing.\n",
        encoding="utf-8",
    )
    (rules_dir / "02-always-big.md").write_text(
        "---\ndescription: Huge always rule\nalwaysApply: true\n---\n" + ("A" * 3300) + "\n",
        encoding="utf-8",
    )
    (rules_dir / "03-sql.md").write_text(
        "---\ndescription: SQL conventions\nglobs: [\"*.sql\"]\nkeywords: [\"migration\"]\nalwaysApply: false\n---\nAlways use transactions in SQL.\n",
        encoding="utf-8",
    )
    (rules_dir / "04-infra.md").write_text(
        "---\ndescription: Infra only\nglobs: [\"infra/**\"]\nalwaysApply: false\n---\nUse terraform plan.\n",
        encoding="utf-8",
    )
    (rules_dir / "05-empty-trigger.md").write_text(
        "---\ndescription: No trigger\nalwaysApply: false\n---\nOrphan rule text.\n",
        encoding="utf-8",
    )
    (rules_dir / "BAD NAME.md").write_text("Invalid filename rule", encoding="utf-8")

    # Subdirectory directory rules: services/billing has BOTH FORGE.md & AGENTS.md; services/auth has only AGENTS.md
    billing = ws / "services" / "billing"
    billing.mkdir(parents=True)
    (billing / "FORGE.md").write_text("Billing FORGE rule: use Decimal for currency.", encoding="utf-8")
    (billing / "AGENTS.md").write_text("Billing AGENTS rule: shadowed by FORGE.md.", encoding="utf-8")
    (billing / "invoice.py").write_text("AMOUNT = 1\n", encoding="utf-8")

    auth = ws / "services" / "auth"
    auth.mkdir(parents=True)
    (auth / "AGENTS.md").write_text("Auth AGENTS rule: never log passwords.", encoding="utf-8")
    (auth / "login.py").write_text("OK = True\n", encoding="utf-8")

    res = resolve_effective_rules(
        ws,
        prompt="Update SQL migration in services/billing/invoice.py",
        file_paths=["services/billing/invoice.py", "db/001.sql"],
    )
    report = res.to_report()
    entries = report["entries"]
    by_id = {e["id"]: e for e in entries}

    # Strict monotonic loading order 1..N
    assert [e["order"] for e in entries] == list(range(1, len(entries) + 1))

    # Layer 1: global truncated
    assert by_id["global:FORGE.md"]["status"] == "truncated"
    assert by_id["global:FORGE.md"]["injection_target"] == "workspace_prefix"
    assert "截断" in by_id["global:FORGE.md"]["reason"]

    # Layer 2: root FORGE.md truncated, root AGENTS.md explicitly skipped due to FORGE.md priority
    assert by_id["project:FORGE.md"]["status"] == "truncated"
    assert by_id["project:AGENTS.md"]["status"] == "skipped"
    assert "FORGE.md" in by_id["project:AGENTS.md"]["reason"]
    assert by_id["project:FORGE.md"]["order"] < by_id["project:AGENTS.md"]["order"]

    # Layer 3: alwaysApply normal loaded, huge second alwaysApply truncated by 3000-char budget
    assert by_id["rule:01-always"]["status"] == "loaded"
    assert by_id["rule:01-always"]["injection_target"] == "workspace_prefix"
    assert by_id["rule:02-always-big"]["status"] == "truncated"
    assert by_id["rule:02-always-big"]["injection_target"] == "workspace_prefix"

    # Layer 4: conditional rules (matched, unmatched, no-trigger, invalid filename)
    assert by_id["rule:03-sql"]["status"] == "loaded"
    assert by_id["rule:03-sql"]["injection_target"] == "turn_tail"
    assert any("keyword:migration" in m for m in by_id["rule:03-sql"]["matched_by"])
    assert by_id["rule:04-infra"]["status"] == "skipped"
    assert by_id["rule:05-empty-trigger"]["status"] == "skipped"
    assert "globs" in by_id["rule:05-empty-trigger"]["reason"]
    assert by_id["rule_file:BAD NAME.md"]["status"] == "skipped"
    assert "命名规范" in by_id["rule_file:BAD NAME.md"]["reason"]

    # Layer 5: subdirectory rules (billing FORGE wins, billing AGENTS skipped, untouched auth AGENTS skipped)
    assert by_id["dir:services/billing/FORGE.md"]["status"] == "loaded"
    assert by_id["dir:services/billing/FORGE.md"]["injection_target"] == "turn_tail"
    assert by_id["dir:services/billing/AGENTS.md"]["status"] == "skipped"
    assert "FORGE.md" in by_id["dir:services/billing/AGENTS.md"]["reason"]
    assert by_id["dir:services/auth/AGENTS.md"]["status"] == "skipped"
    assert "未涉及目录" in by_id["dir:services/auth/AGENTS.md"]["reason"]

    # Verify REST API `/api/workspace/rules/provenance` surfaces the exact provenance
    app = create_app(Settings(forge_db_path=str(tmp_path / "r1.db")))
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        resp = client.get(
            "/api/workspace/rules/provenance",
            params={
                "workspace": str(ws),
                "files": "services/billing/invoice.py,db/001.sql",
                "prompt": "SQL migration",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["summary"]["total"] == len(entries)
        assert body["summary"]["truncated"] >= 3
        assert body["summary"]["skipped"] >= 5


# ==================== R2: RULE UPDATE / DELETE / SWITCH + CACHE DIAGNOSTIC EXPLANATION ====================


async def test_r2_rule_update_delete_switch_verified_in_context_and_cache_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Isolate from host ~/.forge/FORGE.md
    monkeypatch.setenv("FORGE_GLOBAL_MEMORY_PATH", str(tmp_path / "nonexistent_global.md"))

    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "app.py").write_text("X = 1\n", encoding="utf-8")
    (ws / "AGENTS.md").write_text("AGENTS_POLICY_V1: run pytest", encoding="utf-8")
    rules_dir = ws / ".forge" / "rules"
    rules_dir.mkdir(parents=True)
    (rules_dir / "sql.md").write_text(
        "---\ndescription: SQL style\nglobs: [\"*.sql\"]\nalwaysApply: false\n---\nSQL_STYLE_RULE: use uppercase SELECT.\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "r2.db"
    store = SessionStore(db_path)
    sid = store.create_session(workspace=str(ws), model="gpt-4o")["id"]

    llm = CapturingScriptLLM(
        [
            LLMResponse("r1", prompt_tokens=300, completion_tokens=10, cached_tokens=0, cache_reported=True),
            LLMResponse("r2", prompt_tokens=350, completion_tokens=10, cached_tokens=300, cache_reported=True),
            LLMResponse("r3", prompt_tokens=400, completion_tokens=10, cached_tokens=0, cache_reported=True),
            LLMResponse("r4", prompt_tokens=450, completion_tokens=10, cached_tokens=0, cache_reported=True),
            LLMResponse("r5", prompt_tokens=500, completion_tokens=10, cached_tokens=440, cache_reported=True),
            LLMResponse("r6", prompt_tokens=550, completion_tokens=10, cached_tokens=0, cache_reported=True),
        ]
    )

    async def _run_turn(prompt: str):
        harness = AgentHarness(llm, ToolRegistry(), LocalSandbox(ws), SessionStore(db_path))
        res = await harness.run(sid, prompt)
        assert res.status == "completed"

    # Turn 1: AGENTS.md active (cold)
    await _run_turn("turn 1 check app.py")
    assert "[Project Instructions (AGENTS.md)]" in llm.sent_messages[0][1]["content"]
    assert "AGENTS_POLICY_V1" in llm.sent_messages[0][1]["content"]

    # Turn 2: No rule changes -> stable prefix
    await _run_turn("turn 2 follow-up")
    assert llm.sent_messages[0][:2] == llm.sent_messages[1][:2]

    # Turn 3: Switch root policy by creating FORGE.md (overrides AGENTS.md!)
    (ws / "FORGE.md").write_text("FORGE_POLICY_V1: strict ruff", encoding="utf-8")
    await _run_turn("turn 3 after adding FORGE.md")
    assert "[Project Instructions (FORGE.md)]" in llm.sent_messages[2][1]["content"]
    assert "FORGE_POLICY_V1" in llm.sent_messages[2][1]["content"]
    assert "[Project Instructions (AGENTS.md)]" not in llm.sent_messages[2][1]["content"]

    # Turn 4: Modify FORGE.md content
    (ws / "FORGE.md").write_text("FORGE_POLICY_V2: strict ruff and mypy", encoding="utf-8")
    await _run_turn("turn 4 after editing FORGE.md")
    assert "FORGE_POLICY_V2" in llm.sent_messages[3][1]["content"]

    # Turn 5: Add subdirectory rule + trigger conditional SQL rule -> tail updates while prefix stays STABLE!
    backend = ws / "backend"
    backend.mkdir()
    (backend / "FORGE.md").write_text("BACKEND_DIR_POLICY: async only", encoding="utf-8")
    (backend / "api.py").write_text("OK = 1\n", encoding="utf-8")
    await _run_turn("turn 5 inspect backend/api.py and db/001.sql")
    assert llm.sent_messages[4][1] == llm.sent_messages[3][1]  # Prefix preserved!
    assert "BACKEND_DIR_POLICY" in llm.sent_messages[4][-1]["content"]
    assert "SQL_STYLE_RULE" in llm.sent_messages[4][-1]["content"]

    # Turn 6: Delete FORGE.md -> switches back to AGENTS.md!
    (ws / "FORGE.md").unlink()
    await _run_turn("turn 6 after deleting FORGE.md")
    assert "[Project Instructions (AGENTS.md)]" in llm.sent_messages[5][1]["content"]
    assert "[Project Instructions (FORGE.md)]" not in llm.sent_messages[5][1]["content"]

    # Verify cache diagnostics and explanations in persisted LLM traces
    traces = [t["metadata"] for t in SessionStore(db_path).get_traces(sid) if t["kind"] == "llm"]
    assert len(traces) == 6
    assert [t["cache_reason"] for t in traces] == ["cold", "stable", "workspace", "workspace", "stable", "workspace"]
    assert [t["cache_detail_reason"] for t in traces] == [
        "cold",
        "stable",
        "workspace_rules",
        "workspace_rules",
        "tail_rules_updated",
        "workspace_rules",
    ]
    assert all(t["rules_context_verified"] is True for t in traces)
    assert any(c["kind"] == "added" and c["id"] == "project:FORGE.md" for c in traces[2]["rule_changes"])
    assert any(c["kind"] == "switched" and c["id"] == "project:AGENTS.md" for c in traces[2]["rule_changes"])
    assert "规则更新" in traces[2]["cache_explanation"]
    assert any(c["kind"] == "modified" and c["id"] == "project:FORGE.md" for c in traces[3]["rule_changes"])
    assert "保持稳定" in traces[4]["cache_explanation"] and "尾部" in traces[4]["cache_explanation"]
    assert any(c["kind"] == "deleted" and c["id"] == "project:FORGE.md" for c in traces[5]["rule_changes"])
    assert any(c["kind"] == "switched" and c["id"] == "project:AGENTS.md" for c in traces[5]["rule_changes"])

    # Also check pending diff preview API before next turn after an out-of-band edit
    (ws / "AGENTS.md").write_text("AGENTS_POLICY_V2: changed before next turn", encoding="utf-8")
    app = create_app(Settings(forge_db_path=str(db_path)))
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        prov = client.get(
            "/api/workspace/rules/provenance",
            params={"workspace": str(ws), "session_id": sid},
        ).json()
        assert prov["pending_diff"]["changed"] is True
        assert prov["pending_diff"]["prefix_changed"] is True
        assert prov["last_cache_explanation"]


# ==================== R3: CRASH RECOVERY ACROSS 3 INTERRUPTION SCENARIOS ====================


def test_r3_crash_scenario_1_awaiting_approval_expires_old_approval_and_preserves_draft(tmp_path: Path):
    ws = tmp_path / "ws1"
    ws.mkdir()
    db_path = tmp_path / "crash1.db"
    cfg = Settings(forge_db_path=str(db_path))

    # Process #1: run blocks on HITL approval for write_file, user saves a draft & queued follow-up, then crashes!
    app1 = create_app(cfg)
    store1 = app1.state.store
    sid = store1.create_session(workspace=str(ws), model="gpt-4o")["id"]

    # Simulate exact state written before crash while awaiting approval
    store1.begin_run(sid, "run_crash_apr", "create secret_out.py")
    store1.append_message(sid, "user", "create secret_out.py")
    store1.append_message(
        sid,
        "assistant",
        "I will write secret_out.py.",
        tool_calls=[
            {
                "id": "tc_apr_1",
                "type": "function",
                "function": {
                    "name": "write_file",
                    "arguments": json.dumps({"path": "secret_out.py", "content": "X = 1\n"}),
                },
            }
        ],
    )
    store1.record_approval_request(
        approval_id="apr_dead_001",
        session_id=sid,
        run_id="run_crash_apr",
        step=1,
        tool_call_id="tc_apr_1",
        tool_name="write_file",
        arguments={"path": "secret_out.py", "content": "X = 1\n"},
        reason="Write requires human approval",
        risk_level="medium",
    )
    store1.record_progress(sid, "run_crash_apr", "approval_required", 1, "write_file")
    draft_id = store1.save_draft(sid, "unsent user draft note")
    queue_id = store1.queue_prompt(sid, "queued follow-up prompt")

    # Process #2 restarts on the SAME SQLite database
    app2 = create_app(cfg)
    with TestClient(app2, base_url="http://127.0.0.1:8000") as client:
        sess = client.get(f"/api/sessions/{sid}").json()
        assert sess["progress"]["interrupted"] is True
        assert sess["pending_approvals"] == []
        assert sess["active_run_id"] is None
        assert sess["drafts"] == [{"id": draft_id, "prompt": "unsent user draft note"}]
        assert sess["queue"] == [{"id": queue_id, "prompt": "queued follow-up prompt"}]

        rec = sess["recovery"]
        assert rec["interrupted"] is True
        assert rec["scenario"] == "awaiting_approval"
        assert rec["can_auto_execute"] is False
        assert rec["completed_actions"] == []
        assert len(rec["expired_approvals"]) == 1
        assert rec["expired_approvals"][0]["id"] == "apr_dead_001"
        assert rec["expired_approvals"][0]["status"] == "expired"
        assert any(u["kind"] == "expired_approval" and u["executed"] is False for u in rec["uncertain_actions"])
        assert not (ws / "secret_out.py").exists()

        # Stale browser tab trying to approve the dead approval MUST get 409 and never execute!
        replay_resp = client.post(
            "/api/approvals/apr_dead_001",
            json={"approved": True, "comment": "stale click"},
        )
        assert replay_resp.status_code == 409
        assert "失效" in replay_resp.json()["detail"]
        assert not (ws / "secret_out.py").exists()


async def test_r3_crash_scenario_2_after_file_write_recovers_and_blocks_duplicate_write(tmp_path: Path):
    ws = tmp_path / "ws2"
    ws.mkdir()
    target = ws / "app.py"
    target.write_text("VALUE = 1\n", encoding="utf-8")
    db_path = tmp_path / "crash2.db"
    cfg = Settings(forge_db_path=str(db_path))

    # Process #1: write_file writes VALUE = 42 & persists file_checkpoint, then crashes BEFORE role="tool" message!
    store1 = SessionStore(db_path)
    sid = store1.create_session(workspace=str(ws), model="gpt-4o")["id"]
    store1.begin_run(sid, "run_crash_write", "update VALUE to 42 in app.py")
    store1.append_message(sid, "user", "update VALUE to 42 in app.py")
    store1.append_message(
        sid,
        "assistant",
        "Updating app.py now.",
        tool_calls=[
            {
                "id": "tc_write_1",
                "type": "function",
                "function": {
                    "name": "write_file",
                    "arguments": json.dumps({"path": "app.py", "content": "VALUE = 42\n"}),
                },
            }
        ],
    )
    target.write_text("VALUE = 42\n", encoding="utf-8")
    cp = store1.record_file_checkpoint(
        session_id=sid,
        run_id="run_crash_write",
        step=1,
        tool_name="write_file",
        rel_path="app.py",
        existed=True,
        before_content="VALUE = 1\n",
        after_version=file_version(ws, "app.py"),
    )
    store1.record_progress(sid, "run_crash_write", "tool_call_requested", 1, "write_file")
    draft_id = store1.save_draft(sid, "also remember to update docs later")

    # Process #2 restarts and audits recovery state
    app2 = create_app(cfg)
    with TestClient(app2, base_url="http://127.0.0.1:8000") as client:
        rec = client.get(f"/api/sessions/{sid}/recovery").json()
        assert rec["interrupted"] is True
        assert rec["scenario"] == "after_file_write"
        assert any(
            a["kind"] == "file_write"
            and a["target"] == "app.py"
            and a["checkpoint_id"] == cp["id"]
            and a["on_disk_matches_checkpoint"] is True
            for a in rec["completed_actions"]
        )
        assert any(u["kind"] == "partial_post_write" for u in rec["uncertain_actions"])
        assert rec["preserved_drafts"] == [{"id": draft_id, "prompt": "also remember to update docs later"}]
        assert "tc_write_1" in rec["fact_aware_tool_notes"]
        assert "Do NOT repeat" in rec["fact_aware_tool_notes"]["tc_write_1"]

    # Resume run where an LLM naively tries to repeat the EXACT same write_file -> guard prevents duplicate write!
    llm = CapturingScriptLLM(
        [
            LLMResponse(
                "",
                [ToolCall("tc_dup_1", "write_file", {"path": "app.py", "content": "VALUE = 42\n"})],
                prompt_tokens=300,
                completion_tokens=20,
            ),
            LLMResponse("Confirmed app.py already has VALUE = 42; no duplicate write made.", prompt_tokens=340, completion_tokens=20),
        ]
    )
    store2 = SessionStore(db_path)
    auto_hooks = HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="auto")])
    harness = AgentHarness(llm, build_default_registry(), LocalSandbox(ws), store2, hooks=auto_hooks)
    res = await harness.run(sid, rec["safe_resume_prompt"])
    assert res.status == "completed"

    # Verify fact-aware recovery note & placeholder reached the LLM
    first_sent_str = json.dumps(llm.sent_messages[0], ensure_ascii=False)
    assert "Interrupted Run Recovery Facts" in first_sent_str
    assert "Do NOT repeat" in first_sent_str

    # Verify ZERO duplicate write and ZERO duplicate checkpoint created!
    assert target.read_text(encoding="utf-8") == "VALUE = 42\n"
    cps_after = store2.list_checkpoints(sid, include_content=False)
    assert len(cps_after) == 1 and cps_after[0]["id"] == cp["id"]
    tool_traces = [t for t in store2.get_traces(sid) if t["kind"] == "tool" and t["name"] == "write_file"]
    assert any(t["metadata"].get("duplicate_write_prevented") is True for t in tool_traces)
    # Draft still preserved!
    assert store2.drafts(sid) == [{"id": draft_id, "prompt": "also remember to update docs later"}]


async def test_r3_crash_scenario_3_after_test_return_recovers_without_repeat_execution(tmp_path: Path):
    ws = tmp_path / "ws3"
    ws.mkdir()
    (ws / "calc.py").write_text("X = 2\n", encoding="utf-8")
    db_path = tmp_path / "crash3.db"
    cfg = Settings(forge_db_path=str(db_path))

    # Process #1: edited calc.py, ran test via run_bash (exit_code=0), Stop hook passed, then crashed before completion!
    store1 = SessionStore(db_path)
    sid = store1.create_session(workspace=str(ws), model="gpt-4o")["id"]
    store1.begin_run(sid, "run_crash_test", "fix calc.py and run tests")
    store1.append_message(sid, "user", "fix calc.py and run tests")
    store1.append_message(
        sid,
        "assistant",
        "Writing fix and running test.",
        tool_calls=[
            {
                "id": "tc_w_calc",
                "type": "function",
                "function": {
                    "name": "write_file",
                    "arguments": json.dumps({"path": "calc.py", "content": "X = 2\n"}),
                },
            },
            {
                "id": "tc_t_calc",
                "type": "function",
                "function": {
                    "name": "run_bash",
                    "arguments": json.dumps({"command": "pytest -q"}),
                },
            },
        ],
    )
    cp = store1.record_file_checkpoint(
        session_id=sid,
        run_id="run_crash_test",
        step=1,
        tool_name="write_file",
        rel_path="calc.py",
        existed=True,
        before_content="X = 1\n",
        after_version=file_version(ws, "calc.py"),
    )
    store1.append_message(sid, "tool", "Successfully wrote calc.py", tool_call_id="tc_w_calc", name="write_file")
    store1.append_message(
        sid,
        "tool",
        "exit_code=0\n1 passed in 0.04s",
        tool_call_id="tc_t_calc",
        name="run_bash",
    )
    store1.add_trace(
        sid,
        "run_crash_test",
        1,
        "hook",
        "stop_gate",
        "ok",
        latency_ms=25,
        metadata={"hook_event": "Stop", "results": [{"hook_id": "test", "passed": True}]},
    )
    store1.record_progress(sid, "run_crash_test", "post_hook_result", 1, "stop_gate")
    draft_id = store1.save_draft(sid, "draft: next refactor")
    queue_id = store1.queue_prompt(sid, "queued: push after review")

    # Process #2 restarts on the same SQLite database
    app2 = create_app(cfg)
    with TestClient(app2, base_url="http://127.0.0.1:8000") as client:
        data = client.get(f"/api/sessions/{sid}").json()
        assert data["progress"]["interrupted"] is True
        rec = data["recovery"]
        assert rec["interrupted"] is True
        assert rec["scenario"] == "after_test_result"
        assert rec["can_auto_execute"] is False
        assert any(a["kind"] == "file_write" and a["checkpoint_id"] == cp["id"] for a in rec["completed_actions"])
        assert any(a["kind"] == "command" and a["exit_code"] == 0 for a in rec["completed_actions"])
        assert any(a["kind"] == "stop_verification" and a["passed"] is True for a in rec["completed_actions"])
        assert any(u["kind"] == "unfinished_completion" for u in rec["uncertain_actions"])
        assert rec["preserved_drafts"] == [{"id": draft_id, "prompt": "draft: next refactor"}]
        assert rec["queued_prompts"] == [{"id": queue_id, "prompt": "queued: push after review"}]

        # Create/delete draft endpoint round-trip also works cleanly
        new_d = client.post(f"/api/sessions/{sid}/drafts", json={"prompt": "extra draft"}).json()
        assert new_d["prompt"] == "extra draft"
        del_r = client.delete(f"/api/sessions/{sid}/drafts/{new_d['id']}").json()
        assert del_r["removed"] is True

        # Start recovery run via API -> verify recovery_context is passed into harness and no duplicate writes occur
        resume_llm = CapturingScriptLLM(
            [
                LLMResponse(
                    "All edits (calc.py) and tests (pytest exit_code=0) already completed before interruption; verified cleanly.",
                    prompt_tokens=200,
                    completion_tokens=25,
                )
            ]
        )
        with patch.object(
            app2.state.llm_config, "build_role_clients", return_value=({"main": resume_llm}, [resume_llm])
        ):
            run_resp = client.post(
                f"/api/sessions/{sid}/runs",
                json={"prompt": rec["safe_resume_prompt"], "permission_mode": "auto"},
            )
            assert run_resp.status_code == 200
            rid2 = run_resp.json()["run_id"]
            ev = client.get(f"/api/runs/{rid2}/events")
            assert ev.status_code == 200

        # Verify recovery facts were injected, calc.py was NOT rewritten, and draft/queue survived!
        assert "Interrupted Run Recovery Facts" in json.dumps(resume_llm.sent_messages[0], ensure_ascii=False)
        assert len(app2.state.store.list_checkpoints(sid, include_content=False)) == 1
        assert app2.state.store.drafts(sid) == [{"id": draft_id, "prompt": "draft: next refactor"}]
        assert app2.state.store.queued_prompts(sid) == [{"id": queue_id, "prompt": "queued: push after review"}]
        after = client.get(f"/api/sessions/{sid}").json()
        assert after["progress"]["interrupted"] is False
        assert after["recovery"]["interrupted"] is False


def test_r3_real_subprocess_kill_and_restart_recovery(tmp_path: Path):
    """Real OS-process hard kill (`proc.kill()`) across awaiting-approval & after-file-write & after-test."""
    import http.server
    import os
    import socket
    import subprocess
    import sys
    import threading
    import time
    import urllib.error
    import urllib.request

    # Tiny local OpenAI-compatible mock server (zero external network, zero API key billing)
    script_queue: list[dict] = []
    request_seen = threading.Event()
    call_counter = {"n": 0}

    class _MockOpenAIHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw_req = self.rfile.read(length)
            req_json = json.loads(raw_req.decode("utf-8")) if raw_req else {}
            is_stream = bool(req_json.get("stream"))
            call_counter["n"] += 1
            spec = script_queue.pop(0) if script_queue else {"content": "all verified", "tool_calls": []}
            delay = float(spec.get("delay", 0.0))
            if spec.get("signal"):
                request_seen.set()
            if delay > 0:
                time.sleep(delay)
            tcs = spec.get("tool_calls") or []
            finish_reason = "tool_calls" if tcs else "stop"
            if is_stream:
                chunks: list[dict] = []
                if spec.get("content"):
                    chunks.append(
                        {
                            "id": f"chatcmpl-{call_counter['n']}",
                            "object": "chat.completion.chunk",
                            "model": "mock-model",
                            "choices": [{"index": 0, "delta": {"role": "assistant", "content": spec["content"]}, "finish_reason": None}],
                        }
                    )
                for idx, tc in enumerate(tcs):
                    chunks.append(
                        {
                            "id": f"chatcmpl-{call_counter['n']}",
                            "object": "chat.completion.chunk",
                            "model": "mock-model",
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "role": "assistant",
                                        "tool_calls": [
                                            {
                                                "index": idx,
                                                "id": tc["id"],
                                                "type": "function",
                                                "function": tc["function"],
                                            }
                                        ],
                                    },
                                    "finish_reason": None,
                                }
                            ],
                        }
                    )
                chunks.append(
                    {
                        "id": f"chatcmpl-{call_counter['n']}",
                        "object": "chat.completion.chunk",
                        "model": "mock-model",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
                        "usage": {"prompt_tokens": 120, "completion_tokens": 15, "total_tokens": 135},
                    }
                )
                payload = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
                body = payload.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            body = json.dumps(
                {
                    "id": f"chatcmpl-{call_counter['n']}",
                    "object": "chat.completion",
                    "model": "mock-model",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": spec.get("content", ""),
                                **({"tool_calls": tcs} if tcs else {}),
                            },
                            "finish_reason": finish_reason,
                        }
                    ],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 15, "total_tokens": 135},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    mock_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockOpenAIHandler)
    mock_port = mock_srv.server_address[1]
    mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    mock_thread.start()

    ws = tmp_path / "live_ws"
    ws.mkdir()
    (ws / "target.py").write_text("N = 1\n", encoding="utf-8")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    db_path = data_dir / "live_crash.db"

    def _free_port() -> int:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def _http(port: int, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=data,
            method=method,
            headers={"Content-Type": "application/json"} if data is not None else {},
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def _spawn_server(port: int) -> subprocess.Popen:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("FORGE_", "OPENAI_", "DEEPSEEK_", "ANTHROPIC_"))
        }
        clean_env.update(
            {
                "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
                "FORGE_DB_PATH": str(db_path),
                "OPENAI_API_KEY": "mock-local-key",
                "OPENAI_BASE_URL": f"http://127.0.0.1:{mock_port}/v1",
                "FORGE_MODEL": "mock-model",
                "FORGE_DEFAULT_WORKSPACE": str(ws),
                "NO_PROXY": "127.0.0.1",
                "PYTHONUTF8": "1",
            }
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "forge_agent.desktop_entry",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--data-dir",
                str(data_dir),
                "--log-level",
                "warning",
            ],
            cwd=str(ws),
            env=clean_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise RuntimeError(f"desktop_entry exited early with {proc.returncode}: {err_out}")
            try:
                st, _ = _http(port, "GET", "/api/health")
                if st == 200:
                    return proc
            except OSError:
                time.sleep(0.15)
        proc.kill()
        raise TimeoutError("Timed out waiting for child desktop_entry server")

    def _hard_kill(proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=10)

    proc: subprocess.Popen | None = None
    try:
        # ---- Crash A: Hard-kill while awaiting HITL approval ----
        p1 = _free_port()
        proc = _spawn_server(p1)
        st, sess_r = _http(p1, "POST", "/api/sessions", {"workspace": str(ws), "model": "mock-model"})
        assert st == 200
        sid = sess_r["session"]["id"]
        st, dr = _http(p1, "POST", f"/api/sessions/{sid}/drafts", {"prompt": "keep draft across sigkill"})
        assert st == 200
        draft_id = dr["id"]

        script_queue.append(
            {
                "content": "Requesting write approval",
                "tool_calls": [
                    {
                        "id": "live_tc_apr",
                        "type": "function",
                        "function": {
                            "name": "write_file",
                            "arguments": json.dumps({"path": "never_written.py", "content": "X = 9\n"}),
                        },
                    }
                ],
            }
        )
        st, _ = _http(
            p1,
            "POST",
            f"/api/sessions/{sid}/runs",
            {"prompt": "write never_written.py", "require_approval_for_edits": True, "permission_mode": "strict"},
        )
        assert st == 200
        # Wait until approval_required is active
        old_apr_id = ""
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            _, detail = _http(p1, "GET", f"/api/sessions/{sid}")
            if detail.get("pending_approvals"):
                old_apr_id = detail["pending_approvals"][0]["id"]
                break
            time.sleep(0.1)
        assert old_apr_id, "Expected pending approval before kill"
        _hard_kill(proc)
        proc = None

        # Restart fresh process #2 -> verify old approval expired + 409 on replay + draft preserved
        p2 = _free_port()
        proc = _spawn_server(p2)
        st, d2 = _http(p2, "GET", f"/api/sessions/{sid}")
        assert st == 200
        assert d2["progress"]["interrupted"] is True
        assert d2["recovery"]["scenario"] == "awaiting_approval"
        assert d2["pending_approvals"] == []
        assert any(a["id"] == old_apr_id and a["status"] == "expired" for a in d2["recovery"]["expired_approvals"])
        assert d2["drafts"] == [{"id": draft_id, "prompt": "keep draft across sigkill"}]
        st_replay, _ = _http(p2, "POST", f"/api/approvals/{old_apr_id}", {"approved": True})
        assert st_replay == 409
        assert not (ws / "never_written.py").exists()

        # ---- Crash B: Hard-kill AFTER write_file + run_bash test return (while step 2 LLM call is blocked) ----
        st, sess2_r = _http(p2, "POST", "/api/sessions", {"workspace": str(ws), "model": "mock-model"})
        sid2 = sess2_r["session"]["id"]
        _http(p2, "POST", f"/api/sessions/{sid2}/drafts", {"prompt": "draft survives test crash"})
        request_seen.clear()
        script_queue.clear()
        script_queue.extend(
            [
                {
                    "content": "Writing target.py and running test",
                    "tool_calls": [
                        {
                            "id": "live_tc_w",
                            "type": "function",
                            "function": {
                                "name": "write_file",
                                "arguments": json.dumps({"path": "target.py", "content": "N = 99\n"}),
                            },
                        },
                        {
                            "id": "live_tc_t",
                            "type": "function",
                            "function": {
                                "name": "run_bash",
                                "arguments": json.dumps({"command": "python -c \"import target; assert target.N == 99\""}),
                            },
                        },
                    ],
                },
                # Step 2 LLM call signals that step 1 write + test BOTH returned, then stalls so we hard-kill!
                {"content": "unreachable", "signal": True, "delay": 8.0},
            ]
        )
        st, _ = _http(
            p2,
            "POST",
            f"/api/sessions/{sid2}/runs",
            {"prompt": "set N=99 and test", "require_approval_for_edits": False, "permission_mode": "turbo"},
        )
        assert st == 200
        assert request_seen.wait(timeout=15), "Expected step 2 LLM call after write_file & run_bash returned"
        _hard_kill(proc)
        proc = None

        # Restart fresh process #3 -> verify write_file + run_bash listed as completed, draft preserved!
        p3 = _free_port()
        proc = _spawn_server(p3)
        st, rec3 = _http(p3, "GET", f"/api/sessions/{sid2}/recovery")
        assert st == 200
        assert rec3["interrupted"] is True
        assert rec3["scenario"] == "after_test_result"
        assert any(a["kind"] == "file_write" and a["target"] == "target.py" for a in rec3["completed_actions"])
        assert any(a["kind"] == "command" and a["exit_code"] == 0 for a in rec3["completed_actions"])
        assert rec3["preserved_drafts"][0]["prompt"] == "draft survives test crash"
        assert (ws / "target.py").read_text(encoding="utf-8") == "N = 99\n"
    finally:
        if proc is not None:
            _hard_kill(proc)
        mock_srv.shutdown()
        mock_srv.server_close()

