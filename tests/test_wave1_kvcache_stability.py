"""Wave 1 KV-Cache Stability regression suite covering K1–K8 and K10."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.cache_metrics import digest
from forge_agent.core.context import ContextManager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMResponse, ToolCall, inject_anthropic_cache_control
from forge_agent.core.loop import AgentHarness
from forge_agent.core.subagent import ExplorerSubagent, _prune_ephemeral_messages
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry, build_todo_write_tool
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry


class _CaptureLLM:
    def __init__(self, responses: list[LLMResponse], model: str = "deepseek-v4.1-flash-1214") -> None:
        self.model = model
        self.base_url = "https://mock.example/v1"
        self._responses = list(responses)
        self.sent_messages: list[list[dict[str, Any]]] = []
        self.sent_tools: list[list[dict[str, Any]]] = []

    async def complete(self, messages, tools, **kwargs) -> LLMResponse:
        self.sent_messages.append([dict(m) for m in messages])
        self.sent_tools.append(list(tools))
        if self._responses:
            return self._responses.pop(0)
        return LLMResponse("done", prompt_tokens=150, completion_tokens=15, cached_tokens=120, cache_reported=True)


@pytest.mark.asyncio
async def test_k1_k2_k3_no_floating_system_and_step1_to_step2_prefix_immutable(tmp_path: Path):
    # Setup subdirectory rule + conditional rule + file to read
    sub = tmp_path / "svc"
    sub.mkdir()
    (sub / "FORGE.md").write_text("SVC_DIR_RULE: always validate ids", encoding="utf-8")
    (sub / "handler.py").write_text("def handle():\n    return 1\n", encoding="utf-8")
    other = tmp_path / "billing"
    other.mkdir()
    (other / "FORGE.md").write_text("BILLING_DIR_RULE: use Decimal", encoding="utf-8")
    (other / "calc.py").write_text("AMOUNT = 10\n", encoding="utf-8")

    store = SessionStore(tmp_path / "k123.db")
    sid = store.create_session(workspace=str(tmp_path), model="deepseek-v4.1-flash-1214")["id"]
    # External todo present before run starts (K2)
    store.set_todos(sid, [{"id": "t1", "content": "Check handler", "status": "pending"}])

    llm = _CaptureLLM(
        [
            LLMResponse(
                "",
                [ToolCall("tc1", "read_file", {"path": "billing/calc.py"})],
                prompt_tokens=300,
                completion_tokens=20,
                cached_tokens=0,
                cache_reported=True,
            ),
            LLMResponse("All checked.", prompt_tokens=450, completion_tokens=20, cached_tokens=300, cache_reported=True),
        ]
    )
    reg = build_default_registry()
    reg.register(build_todo_write_tool(store))
    harness = AgentHarness(llm, reg, LocalSandbox(tmp_path), store)
    images = [{"name": "ui.png", "data_url": "data:image/png;base64,iVBORw0KGgo="}]
    res = await harness.run(sid, "Inspect svc/handler.py screenshot", images=images)
    assert res.status == "completed"
    assert len(llm.sent_messages) == 2

    m1, m2 = llm.sent_messages[0], llm.sent_messages[1]
    # K1: ZERO floating trailing role="system" messages beyond messages[0..1]
    assert all(m["role"] != "system" for m in m1[2:])
    assert all(m["role"] != "system" for m in m2[2:])
    # K1 + K2 + K3: Exact Step 1 prefix (including anchored U_current with initial rule + checklist + image!)
    # MUST be byte-identical in Step 2!
    assert m2[: len(m1)] == m1
    # K3: Image block remains present on U_current in BOTH Step 1 and Step 2
    u1_blocks = m1[2]["content"]
    assert isinstance(u1_blocks, list) and any(b.get("type") == "image_url" for b in u1_blocks)
    assert m2[2]["content"] == u1_blocks
    # K1: Newly triggered billing/FORGE.md rule on Step 2 arrives append-only as role="user", never system
    assert any(m["role"] == "user" and "BILLING_DIR_RULE" in str(m.get("content", "")) for m in m2[len(m1) :])
    # K2: No floating [Active Task Checklist] user message appended after tool output
    assert not any("[Active Task Checklist]" in str(m.get("content", "")) for m in m2[len(m1) :])

    # K2 + K3: Anthropic cache_control skips ephemeral checklist & marks last multimodal block (including image)
    anth_in = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": [{"type": "text", "text": "look"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64,abc"}}]},
        {"role": "user", "content": "[Active Task Checklist]\nt1?Check"},
    ]
    anth_out = inject_anthropic_cache_control(anth_in)
    assert "cache_control" not in anth_out[2]
    assert isinstance(anth_out[1]["content"], list)
    assert anth_out[1]["content"][-1].get("cache_control") == {"type": "ephemeral"}


@pytest.mark.asyncio
async def test_k4_stuck_guard_does_not_drop_sibling_parallel_tool_results(tmp_path: Path):
    reg = ToolRegistry()

    async def _fail_tool(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        return ToolExecutionResult(output=f"boom {args.get('n')}", is_error=True)

    async def _ok_tool(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        return ToolExecutionResult(output=f"SIBLING_RESULT_{args.get('n')}", is_error=False)

    reg.register(Tool("fail_ro", "fail", {"type": "object", "properties": {"n": {"type": "integer"}}}, _fail_tool, read_only=True))
    reg.register(Tool("ok_ro", "ok", {"type": "object", "properties": {"n": {"type": "integer"}}}, _ok_tool, read_only=True))

    store = SessionStore(tmp_path / "k4.db")
    sid = store.create_session(workspace=str(tmp_path), model="deepseek-v4")["id"]
    llm = _CaptureLLM(
        [
            # Step 1: 1 failing read-only call
            LLMResponse("", [ToolCall("c1", "fail_ro", {"n": 1})], prompt_tokens=100),
            # Step 2: 2 parallel calls: first fails (triggers stuck_guard nudge at threshold=2), second succeeds!
            LLMResponse(
                "",
                [ToolCall("c2", "fail_ro", {"n": 2}), ToolCall("c3", "ok_ro", {"n": 99})],
                prompt_tokens=150,
            ),
            LLMResponse("Recovered cleanly.", prompt_tokens=200),
        ]
    )
    hooks = HookEngine(
        [SecurityPolicyHook(require_approval_for_edits=False, read_only_tools=reg.read_only_names(), permission_mode="auto")]
    )
    harness = AgentHarness(llm, reg, LocalSandbox(tmp_path), store, hooks=hooks, doom_loop_threshold=2)
    res = await harness.run(sid, "run parallel tools")
    assert res.status == "completed"
    # Step 3 messages MUST contain sibling c3's real output AND stuck_guard as role="user" AFTER c3 (never role="system" between c2 and c3!)
    m3 = llm.sent_messages[2]
    assert all(m["role"] != "system" for m in m3[2:])
    tool_contents = [m["content"] for m in m3 if m.get("role") == "tool"]
    assert any("SIBLING_RESULT_99" in c for c in tool_contents)
    assert not any("interrupted before a result" in c for c in tool_contents)
    assert any(m["role"] == "user" and "[Stuck Guard]" in str(m.get("content", "")) for m in m3[2:])


@pytest.mark.asyncio
async def test_k5_k7_bind_session_compaction_gitignore_and_store_fork_rewind_prefix(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.py").write_text("def a():\n    return 1\n", encoding="utf-8")
    (root / "FORGE.md").write_text("INITIAL_MEMORY_POLICY", encoding="utf-8")

    store = SessionStore(tmp_path / "k57.db")
    sid = store.create_session(workspace=str(root), model="deepseek-v4")["id"]
    store.append_message(sid, "user", "turn 1")
    cm = ContextManager(compact_threshold_tokens=1200, prune_tool_age_messages=2, prune_tool_min_chars=200)
    cm.bind_session(store, sid, root, "local")
    cm.anchor_turn_attachment(1, "[@a.py excerpt]\ndef a(): return 1")
    ws_before = cm.to_openai_messages(store.get_messages(sid), root, "local")[1]["content"]

    # Mutate FORGE.md mid-run + add tool messages so compaction leaves NO user row in active!
    (root / "FORGE.md").write_text("MODIFIED_MID_RUN_POLICY", encoding="utf-8")
    (root / "new_file.py").write_text("def b():\n    return 2\n", encoding="utf-8")
    for i in range(4):
        store.append_message(sid, "assistant", f"a{i}", tool_calls=[{"id": f"t{i}", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}])
        store.append_message(sid, "tool", "x" * 600, tool_call_id=f"t{i}", name="read_file")

    # Force compaction (leaves only assistant+tool + summary, anchor == "")
    info = cm.maybe_compact(store, sid, root, "local", force=True)
    assert info is not None
    ws_after_compact = cm.to_openai_messages(store.get_messages(sid, include_compacted=False), root, "local")[1]["content"]
    # K5: messages[1] MUST stay byte-identical across mid-run compaction (base preserved even with anchor=="", frozen FORGE.md preserved!)
    assert ws_after_compact == ws_before
    assert "MODIFIED_MID_RUN_POLICY" not in ws_after_compact

    # K5: Editing .gitignore MUST NOT wipe active turn_attachments
    sid2 = store.create_session(workspace=str(root), model="deepseek-v4")["id"]
    m_u1 = store.append_message(sid2, "user", "first")
    m_a1 = store.append_message(sid2, "assistant", "ok")
    m_u2 = store.append_message(sid2, "user", "second")
    cm2 = ContextManager()
    cm2.bind_session(store, sid2, root, "local")
    cm2.anchor_turn_attachment(m_u1["seq"], "[Pinned @file attachment]")
    cm2.anchor_turn_attachment(m_u2["seq"], "[Second turn attachment]")
    (root / ".gitignore").write_text("*.log\n", encoding="utf-8")
    cm2.bind_session(store, sid2, root, "local")
    assert str(m_u1["seq"]) in cm2._turn_attachments

    # K7: fork_session copies & slices prefix_state; rewind_session(cutoff>0) preserves base & surviving attachments
    store.save_request_signature(sid2, {"route": "r1"})
    fork_full = store.fork_session(sid2)
    fp_state, fp_req = store.prefix_state(fork_full["id"])
    assert fp_state.get("base") and str(m_u1["seq"]) in fp_state.get("turn_attachments", {})
    assert fp_req == {"route": "r1"}

    fork_partial = store.fork_session(sid2, up_to_seq=m_a1["seq"])
    pp_state, pp_req = store.prefix_state(fork_partial["id"])
    assert str(m_u1["seq"]) in pp_state.get("turn_attachments", {})
    assert str(m_u2["seq"]) not in pp_state.get("turn_attachments", {})
    assert pp_req == {}

    store.rewind_session(sid2, up_to_seq=m_a1["seq"])
    rw_state, rw_req = store.prefix_state(sid2)
    assert rw_state.get("base")
    assert str(m_u1["seq"]) in rw_state.get("turn_attachments", {})
    assert str(m_u2["seq"]) not in rw_state.get("turn_attachments", {})
    assert rw_req == {}


@pytest.mark.asyncio
async def test_k6_subagent_batch_pruning_summary_preservation_and_synthesis_tools(tmp_path: Path):
    # 1. Explorer synthesis MUST keep tools=tool_schemas (never tools=[])
    (tmp_path / "f.py").write_text("X = 1\n", encoding="utf-8")
    llm = _CaptureLLM(
        [
            LLMResponse("", [ToolCall("e1", "read_file", {"path": "f.py"})], prompt_tokens=500),
            LLMResponse("Synthesized findings.", prompt_tokens=600),
        ]
    )
    exp = ExplorerSubagent(llm, LocalSandbox(tmp_path), max_steps=1)
    res = await exp.explore("check f.py")
    assert "Synthesized findings" in res.report
    assert len(llm.sent_tools) == 2
    assert llm.sent_tools[1] == llm.sent_tools[0] and len(llm.sent_tools[1]) > 0

    # 2. Tier-2 subagent collapse preserves strict user/assistant alternation & carries prior digest across cycles
    cm = ContextManager(compact_threshold_tokens=4_000)
    msgs: list[dict[str, Any]] = [
        {"role": "system", "content": "sys"},
        {"role": "system", "content": "ws"},
        {"role": "user", "content": "Explore architecture"},
    ]
    for i in range(6):
        # Include substantial assistant commentary so post-Tier-1 tokens still exceed 95% of 4000, exercising Tier-2
        msgs.append({"role": "assistant", "content": f"step {i}: " + ("analysis " * 320), "tool_calls": [{"id": f"c{i}", "type": "function", "function": {"name": "read_file", "arguments": json.dumps({"path": f"mod_{i}.py"})}}]})
        msgs.append({"role": "tool", "tool_call_id": f"c{i}", "name": "read_file", "content": ("A" * 3500)})
    state: dict[str, Any] = {"pruned_until": 3}
    assert _prune_ephemeral_messages(msgs, cm, keep_recent=4, state=state, observed_prompt_tokens=12_000) is True
    # Strict role alternation: msgs[2]=user -> msgs[3]=assistant(digest) -> msgs[4]=user(continue)
    assert msgs[2]["role"] == "user"
    assert msgs[3]["role"] == "assistant" and "[Subagent Compaction Digest]" in msgs[3]["content"]
    assert msgs[4]["role"] == "user"


@pytest.mark.asyncio
async def test_k8_k10_mode_explorer_pinning_digest_sort_and_recovery_placeholder_persistence(tmp_path: Path):
    # K10: digest is key-order invariant
    assert digest({"b": 1, "a": 2}) == digest({"a": 2, "b": 1})

    # K8: Mode switch & enable_explorer toggle mid-session preserve messages[1] & tools schemas!
    store = SessionStore(tmp_path / "k8.db")
    sid = store.create_session(workspace=str(tmp_path), model="deepseek-v4")["id"]
    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "k8.db"))
    llm1 = _CaptureLLM([LLMResponse("ok 1", prompt_tokens=100)])
    h1, _ = assemble_harness(
        cfg=cfg, llm=llm1, sandbox=LocalSandbox(tmp_path), store=store,
        approvals=ApprovalManager(), agent_mode="code", enable_explorer=True, session_id=sid,
    )
    await h1.run(sid, "turn 1 in code mode")

    llm2 = _CaptureLLM([LLMResponse("ok 2", prompt_tokens=200)])
    h2, _ = assemble_harness(
        cfg=cfg, llm=llm2, sandbox=LocalSandbox(tmp_path), store=store,
        approvals=ApprovalManager(), agent_mode="plan", enable_explorer=False, session_id=sid,
    )
    await h2.run(sid, "turn 2 switched to plan mode and disabled explorer")
    # messages[1] AND tools schemas MUST stay byte-identical across the switch!
    assert llm2.sent_messages[0][1] == llm1.sent_messages[0][1]
    assert llm2.sent_tools[0] == llm1.sent_tools[0]
    assert "[Execution Mode Update]" in llm2.sent_messages[0][-1]["content"]
    # And SecurityPolicyHook still enforces disabling delegate_explore!
    dec = h2.hooks.evaluate_pre_tool("delegate_explore", {"task": "test"})
    assert dec.action.value == "deny"

    # K10: Fact-aware recovery placeholder persisted once -> Run 2 and Run 3 have identical history
    store_r = SessionStore(tmp_path / "k10_rec.db")
    sid_r = store_r.create_session(workspace=str(tmp_path), model="deepseek-v4")["id"]
    store_r.begin_run(sid_r, "run_dead", "do work")
    store_r.append_message(sid_r, "user", "do work")
    store_r.append_message(
        sid_r, "assistant", "running",
        tool_calls=[{"id": "tc_dead", "type": "function", "function": {"name": "read_file", "arguments": '{"path":"x.py"}'}}],
    )
    store_r.record_progress(sid_r, "run_dead", "tool_call_requested", 1, "read_file")

    llm_r = _CaptureLLM([LLMResponse("resumed", prompt_tokens=150), LLMResponse("turn 3", prompt_tokens=200)])
    auto_hooks = HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="auto")])
    h_r = AgentHarness(llm_r, build_default_registry(), LocalSandbox(tmp_path), store_r, hooks=auto_hooks)
    await h_r.run(sid_r, "resume")
    await h_r.run(sid_r, "follow up")
    # Run 3 prefix MUST match Run 2 exactly (persisted tool placeholder did NOT mutate!)
    assert llm_r.sent_messages[1][: len(llm_r.sent_messages[0])] == llm_r.sent_messages[0]
