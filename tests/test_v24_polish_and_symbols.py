"""ForgeAgent v0.24.0 tests: subagent token & USD cost rollup into AgentHarness loop/budget,
AST-backed `code_symbols` (Go-to-Definition & Find-All-References), and 100% holdout hidden_tests
verification across all 14 multi-language Mini-SWE-Bench tasks.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.eval.grader import grade_submission
from forge_agent.eval.tasks import BENCHMARK_TASKS
from forge_agent.sandbox import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


# ---------------------------------------------------------------------------
# 1. Subagent Token & USD Cost Rollup into Parent RunResult & Budget Guardrail
# ---------------------------------------------------------------------------


async def test_subagent_tokens_and_cost_roll_into_parent_run(tmp_path: Path) -> None:
    (tmp_path / "mod.py").write_text("def target_fn():\n    return 1\n", encoding="utf-8")

    class _ParentAndSubLLM:
        model = "deepseek-chat"

        def __init__(self) -> None:
            self.parent_calls = 0

        async def complete(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
            on_delta: Any = None,
            on_reasoning_delta: Any = None,
        ) -> LLMResponse:
            sys_txt = str(messages[0].get("content", "")) if messages else ""
            if sys_txt.startswith("You are the Explorer Subagent"):
                return LLMResponse(
                    content="Explorer found target_fn in mod.py.",
                    prompt_tokens=2000,
                    completion_tokens=500,
                    cached_tokens=800,
                    model="gpt-4o",
                )
            self.parent_calls += 1
            if self.parent_calls == 1:
                return LLMResponse(
                    content="Delegating exploration.",
                    tool_calls=[
                        ToolCall(id="tc_exp_1", name="delegate_explore", arguments={"task": "find target_fn"})
                    ],
                    prompt_tokens=1000,
                    completion_tokens=100,
                    model=self.model,
                )
            return LLMResponse(
                content="Done exploring.",
                prompt_tokens=1200,
                completion_tokens=100,
                model=self.model,
            )

    cfg = Settings(
        forge_provider="openai",
        forge_db_path=str(tmp_path / "subcost.db"),
        forge_adaptive_gating_threshold=0,
        forge_enable_explorer_subagent=True,
    )
    store = SessionStore(tmp_path / "subcost.db")
    sess = store.create_session(workspace=str(tmp_path), title="subcost")
    harness, _ = assemble_harness(
        cfg=cfg,
        llm=_ParentAndSubLLM(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        approvals=ApprovalManager(),
        require_approval_for_edits=False,
        adaptive_file_threshold=0,
        enable_explorer=True,
    )
    res = await harness.run(session_id=sess["id"], user_input="Locate target_fn")
    assert res.status == "completed"
    # Parent (1000+100 + 1200+100 = 2400) + Explorer (2000+500 = 2500) == 4900 total tokens!
    assert res.prompt_tokens == 4200
    assert res.completion_tokens == 700
    assert res.total_tokens == 4900
    assert res.estimated_cost_usd > 0.0015
    for stats in [store.get_session_stats(sess["id"]), store.get_global_usage_summary()]:
        assert stats["total_tokens"] == res.total_tokens
        assert stats["estimated_cost_usd"] == res.estimated_cost_usd
        assert stats["cached_tokens"] == res.cached_tokens == 800
        assert stats["llm_calls"] == 3
        assert {m["model"]: m["tokens"] for m in stats["by_model"]} == {"gpt-4o": 2500, "deepseek-chat": 2400}


# ---------------------------------------------------------------------------
# 2. AST-backed `code_symbols` (Go-to-Definition & Find-All-References)
# ---------------------------------------------------------------------------


async def test_code_symbols_definition_and_references(tmp_path: Path) -> None:
    (tmp_path / "billing.py").write_text(
        "# compute_tax is mentioned in a comment and should not count as AST ref\n"
        "class TaxEngine:\n"
        "    def compute_tax(self, amount: float) -> float:\n"
        "        return amount * 0.1\n\n"
        "NOTE = 'compute_tax in string literal'\n",
        encoding="utf-8",
    )
    (tmp_path / "checkout.py").write_text(
        "from billing import TaxEngine\n\n"
        "def run_checkout(amt: float) -> float:\n"
        "    eng = TaxEngine()\n"
        "    return eng.compute_tax(amt)\n",
        encoding="utf-8",
    )
    (tmp_path / "client.mjs").write_text(
        "export function formatPrice(v) { return '$' + v; }\n"
        "const out = formatPrice(10);\n",
        encoding="utf-8",
    )

    reg = build_default_registry()
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1")

    # Python Go-to-Definition (exact method inside class scope)
    d_res = await reg.execute("code_symbols", {"action": "definition", "symbol": "compute_tax"}, ctx)
    assert not d_res.is_error
    assert d_res.metadata["hit_count"] == 1
    assert "billing.py:3:" in d_res.output
    assert "in TaxEngine" in d_res.output

    # Python Find-All-References (ignores comment & string literal, finds real attribute call!)
    r_res = await reg.execute("code_symbols", {"action": "references", "symbol": "compute_tax"}, ctx)
    assert not r_res.is_error
    assert r_res.metadata["hit_count"] == 1
    assert "checkout.py:5:" in r_res.output
    assert "billing.py:1:" not in r_res.output
    assert "billing.py:6:" not in r_res.output

    # JS polyglot Go-to-Definition
    js_res = await reg.execute("code_symbols", {"action": "definition", "symbol": "formatPrice"}, ctx)
    assert not js_res.is_error
    assert "client.mjs:1:" in js_res.output


# ---------------------------------------------------------------------------
# 3. 100% Holdout `hidden_tests` Coverage Across All Eval Tasks
# ---------------------------------------------------------------------------


async def test_all_eval_tasks_have_holdout_tests_and_reference_fixes_pass(tmp_path: Path) -> None:
    assert len(BENCHMARK_TASKS) == 18
    has_node = bool(shutil.which("node"))

    for task in BENCHMARK_TASKS:
        assert task.hidden_tests, f"{task.id} must define holdout hidden_tests"
        if task.test_command.startswith("node ") and not has_node:
            continue
        ws = tmp_path / task.id
        ws.mkdir(parents=True, exist_ok=True)
        for rel, content in task.files.items():
            dest = ws / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        # Apply reference edits and verify clean-workspace grading (visible + holdout tests!)
        for edit in task.reference_edits:
            fp = ws / edit["path"]
            orig = fp.read_text(encoding="utf-8")
            assert edit["old_text"] in orig, f"Reference edit old_text missing in {task.id}/{edit['path']}"
            fp.write_text(orig.replace(edit["old_text"], edit["new_text"], 1), encoding="utf-8")

        grade = await grade_submission(task, ws, "local", "unused")
        assert grade.exit_code == 0, f"{task.id} holdout grading failed:\n{grade.stdout}\n{grade.stderr}"
