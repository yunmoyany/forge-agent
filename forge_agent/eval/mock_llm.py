"""Deterministic offline benchmark LLM client that executes real tools against eval sandboxes.

Only used when `provider == "mock"` so users and CI can verify the full Mini-SWE-Bench
pipeline at zero API cost. Real LLMs (`provider == "openai"`) never touch `reference_edits`.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

from forge_agent.core.llm import DeltaCallback, LLMResponse, ToolCall
from forge_agent.eval.tasks import BenchmarkTask


class BenchmarkMockLLMClient:
    """Simulates realistic baseline_react vs full_harness behavior using real sandbox tool calls."""

    def __init__(
        self,
        task: BenchmarkTask,
        strategy_id: str,
        model: str = "mock-eval-v1",
    ) -> None:
        self.task = task
        self.strategy_id = strategy_id
        self.model = model

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: DeltaCallback | None = None,
        on_reasoning_delta: DeltaCallback | None = None,
    ) -> LLMResponse:
        start = time.perf_counter()
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        step_idx = len(tool_msgs)
        tool_names = {
            t.get("function", {}).get("name", "")
            for t in tools
            if isinstance(t, dict)
        }
        sys_text = str(messages[0].get("content", "")) if messages else ""
        source_files = [f for f in sorted(self.task.files.keys()) if not f.startswith("test_")]
        primary_file = source_files[0] if source_files else sorted(self.task.files.keys())[0]

        # 1. Explorer Subagent child loop (read-only isolated context)
        if sys_text.startswith("You are the Explorer Subagent"):
            if step_idx == 0 and "grep_search" in tool_names:
                return LLMResponse(
                    content="Locating target definitions in isolated read-only context.",
                    tool_calls=[
                        ToolCall(
                            id=f"call_{uuid.uuid4().hex[:8]}",
                            name="grep_search",
                            arguments={"pattern": "def "},
                        )
                    ],
                    prompt_tokens=160,
                    completion_tokens=24,
                    latency_ms=max(8, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )
            if step_idx == 1 and "read_file" in tool_names:
                return LLMResponse(
                    content=f"Inspecting `{primary_file}` inside isolated explorer window.",
                    tool_calls=[
                        ToolCall(
                            id=f"call_{uuid.uuid4().hex[:8]}",
                            name="read_file",
                            arguments={"path": primary_file},
                        )
                    ],
                    prompt_tokens=220,
                    completion_tokens=26,
                    latency_ms=max(8, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )
            return LLMResponse(
                content=f"Explorer report: root cause isolated to `{primary_file}` across {len(source_files)} module(s).",
                prompt_tokens=260,
                completion_tokens=48,
                latency_ms=max(8, int((time.perf_counter() - start) * 1000)),
                model=self.model,
            )

        # 2. Full / Adaptive / Compact Guided strategy path
        is_full = self.strategy_id in {"full_harness", "adaptive_harness"}
        is_guided = self.strategy_id in {"full_harness", "adaptive_harness", "compact_guided"}

        if is_guided:
            plan: list[tuple[str, str, dict[str, Any], int]] = []
            # Step 0: run pytest to reproduce
            plan.append(
                (
                    "Running test suite first to reproduce failure.",
                    "run_bash",
                    {"command": self.task.test_command},
                    360,
                )
            )
            # On hard multi-file tasks with explorer enabled, isolate exploration in subagent
            if is_full and self.task.difficulty == "hard" and "delegate_explore" in tool_names:
                plan.append(
                    (
                        "Delegating multi-file investigation to read-only Explorer Subagent.",
                        "delegate_explore",
                        {"task": f"Trace root cause across {', '.join(source_files)}", "focus_paths": source_files},
                        440,
                    )
                )
            else:
                if "load_skill" in tool_names and self.task.difficulty in {"medium", "hard"}:
                    plan.append(
                        (
                            "Activating python-debugging SOP on demand.",
                            "load_skill",
                            {"name": "python-debugging"},
                            410,
                        )
                    )
                plan.append(
                    (
                        f"Inspecting `{primary_file}`.",
                        "read_file",
                        {"path": primary_file},
                        480,
                    )
                )

            # Apply reference minimal edits
            for edit in self.task.reference_edits:
                plan.append(
                    (
                        f"Applying surgical fix to `{edit['path']}`.",
                        "edit_file",
                        {
                            "path": edit["path"],
                            "old_text": edit["old_text"],
                            "new_text": edit["new_text"],
                        },
                        590,
                    )
                )

            # Re-verify tests
            plan.append(
                (
                    "Re-running pytest to verify green suite.",
                    "run_bash",
                    {"command": self.task.test_command},
                    640,
                )
            )

            if step_idx < len(plan):
                thought, tname, targs, ptok = plan[step_idx]
                return LLMResponse(
                    content=thought,
                    tool_calls=[ToolCall(id=f"call_{uuid.uuid4().hex[:8]}", name=tname, arguments=targs)],
                    prompt_tokens=ptok,
                    completion_tokens=55,
                    latency_ms=max(10, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )

            return LLMResponse(
                content=f"Resolved `{self.task.id}` cleanly and verified `{self.task.test_command}` passed.",
                prompt_tokens=690,
                completion_tokens=45,
                latency_ms=max(10, int((time.perf_counter() - start) * 1000)),
                model=self.model,
            )

        # 3. Baseline ReAct path (higher token footprint from inline multi-file reads; fails hardest multi-file task)
        baseline_plan: list[tuple[str, str, dict[str, Any], int]] = [
            ("Running pytest.", "run_bash", {"command": self.task.test_command}, 520),
        ]
        # Baseline dumps all files directly into main context instead of isolated subagent
        for fname in sorted(self.task.files.keys()):
            baseline_plan.append(
                (f"Reading `{fname}` directly into main context.", "read_file", {"path": fname}, 780)
            )

        # Simulate realistic baseline failure on hard multi-file tasks (context dilution / wrong module guess)
        if self.task.difficulty == "hard" and self.task.id == "bug-10-event-dedup":
            if step_idx < len(baseline_plan):
                thought, tname, targs, ptok = baseline_plan[step_idx]
                return LLMResponse(
                    content=thought,
                    tool_calls=[ToolCall(id=f"call_{uuid.uuid4().hex[:8]}", name=tname, arguments=targs)],
                    prompt_tokens=ptok + step_idx * 180,
                    completion_tokens=70,
                    latency_ms=max(12, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )
            return LLMResponse(
                content="Unable to resolve cross-file TTL boundary discrepancy within baseline context.",
                prompt_tokens=1420,
                completion_tokens=64,
                latency_ms=max(12, int((time.perf_counter() - start) * 1000)),
                model=self.model,
            )

        for edit in self.task.reference_edits:
            baseline_plan.append(
                (
                    f"Editing `{edit['path']}`.",
                    "edit_file",
                    {
                        "path": edit["path"],
                        "old_text": edit["old_text"],
                        "new_text": edit["new_text"],
                    },
                    1080,
                )
            )
        baseline_plan.append(
            ("Verifying with pytest.", "run_bash", {"command": self.task.test_command}, 1220)
        )

        if step_idx < len(baseline_plan):
            thought, tname, targs, ptok = baseline_plan[step_idx]
            return LLMResponse(
                content=thought,
                tool_calls=[ToolCall(id=f"call_{uuid.uuid4().hex[:8]}", name=tname, arguments=targs)],
                prompt_tokens=ptok,
                completion_tokens=68,
                latency_ms=max(12, int((time.perf_counter() - start) * 1000)),
                model=self.model,
                finish_reason="tool_calls",
            )

        return LLMResponse(
            content=f"Completed `{self.task.id}` via baseline ReAct.",
            prompt_tokens=1310,
            completion_tokens=52,
            latency_ms=max(12, int((time.perf_counter() - start) * 1000)),
            model=self.model,
        )
