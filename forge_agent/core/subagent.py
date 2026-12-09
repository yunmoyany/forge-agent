"""Read-Only Explorer Subagent for context-isolated codebase search and summarization."""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.context import ContextManager
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookAction, HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMClient
from forge_agent.sandbox.base import SandboxBackend
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry

EXPLORER_SYSTEM_PROMPT = """You are the Explorer Subagent of ForgeAgent — a strictly read-only codebase researcher.

Rules:
1. You operate inside an isolated context window so the parent agent's context stays clean and compact.
2. You ONLY have read-only tools (`read_file`, `grep_search`, `glob_files`, `repo_map`). Never claim to edit files or run tests.
3. Call multiple read-only tools in parallel when inspecting several files—they execute concurrently.
4. Locate relevant files, symbols, call paths, and root-cause clues quickly in as few steps as possible.
5. Return a concise, high-signal report with exact file paths, line numbers, and key code observations."""


@dataclass(slots=True)
class SubagentResult:
    subagent_id: str
    report: str
    steps: int
    total_tokens: int
    latency_ms: int
    files_inspected: list[str] = field(default_factory=list)
    isolated_messages: int = 0


def build_readonly_explorer_registry() -> ToolRegistry:
    """Create a physically restricted ToolRegistry containing ONLY read-only inspection tools."""
    full = build_default_registry()
    readonly = ToolRegistry()
    for allowed_name in ("read_file", "grep_search", "glob_files", "repo_map"):
        tool = full.get(allowed_name)
        if tool is not None:
            readonly.register(tool)
    return readonly


class ExplorerSubagent:
    """Executes bounded read-only codebase exploration in an isolated ephemeral message window."""

    def __init__(
        self,
        llm: LLMClient,
        sandbox: SandboxBackend,
        max_steps: int = 6,
        max_token_budget: int = 16000,
        tool_output_max_chars: int = 3000,
    ) -> None:
        self.llm = llm
        self.sandbox = sandbox
        self.max_steps = max_steps
        self.max_token_budget = max_token_budget
        self.tools = build_readonly_explorer_registry()
        self.hooks = HookEngine(
            [
                SecurityPolicyHook(
                    require_approval_for_edits=True,
                    read_only_tools=self.tools.read_only_names(),
                    plan_only=True,
                )
            ]
        )
        self.context = ContextManager(tool_output_max_chars=tool_output_max_chars)

    async def explore(
        self,
        task: str,
        focus_paths: list[str] | None = None,
        parent_ctx: ToolContext | None = None,
    ) -> SubagentResult:
        sub_id = f"sub_{uuid.uuid4().hex[:8]}"
        start = time.perf_counter()
        workspace_root: Path = self.sandbox.workspace_root

        async def _emit_parent(ev_type: EventType, payload: dict[str, Any]) -> None:
            if parent_ctx is not None and parent_ctx.emit_event is not None:
                await parent_ctx.emit_event(
                    AgentEvent(
                        type=ev_type,
                        session_id=parent_ctx.session_id,
                        run_id=parent_ctx.run_id,
                        step=parent_ctx.step,
                        payload=payload,
                    )
                )

        await _emit_parent(
            EventType.SUBAGENT_STARTED,
            {
                "subagent_id": sub_id,
                "role": "explorer",
                "task": task,
                "focus_paths": focus_paths or [],
                "allowed_tools": self.tools.list_names(),
            },
        )

        focus_note = (
            f"\nSuggested focus paths: {', '.join(focus_paths)}" if focus_paths else ""
        )
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": EXPLORER_SYSTEM_PROMPT},
            {
                "role": "system",
                "content": f"[Explorer Workspace] root={workspace_root.name} mode=read_only",
            },
            {"role": "user", "content": f"Exploration task: {task}{focus_note}"},
        ]

        tool_schemas = self.tools.to_openai_schemas()
        total_tokens = 0
        steps_taken = 0
        files_inspected: list[str] = []
        final_report = ""

        child_tool_ctx = ToolContext(
            workspace_root=workspace_root,
            sandbox=self.sandbox,
            session_id=parent_ctx.session_id if parent_ctx else sub_id,
            run_id=parent_ctx.run_id if parent_ctx else sub_id,
        )

        for step in range(1, self.max_steps + 1):
            steps_taken = step
            resp = await self.llm.complete(messages=messages, tools=tool_schemas)
            total_tokens += resp.prompt_tokens + resp.completion_tokens

            assistant_msg: dict[str, Any] = {"role": "assistant", "content": resp.content}
            if resp.tool_calls:
                assistant_msg["tool_calls"] = [tc.to_openai_dict() for tc in resp.tool_calls]
            messages.append(assistant_msg)

            if not resp.tool_calls:
                final_report = resp.content
                break

            async def _run_sub_tc(tc_item: Any) -> tuple[Any, str]:
                # Enforce security hook (strictly blocks .env / private keys even in read-only mode)
                decision = self.hooks.evaluate_pre_tool(tc_item.name, tc_item.arguments)
                if decision.action != HookAction.ALLOW:
                    return tc_item, f"Blocked in read-only explorer subagent: {decision.reason}"
                if tc_item.name == "read_file" and tc_item.arguments.get("path"):
                    p = str(tc_item.arguments["path"])
                    if p not in files_inspected:
                        files_inspected.append(p)
                exec_res = await self.tools.execute(tc_item.name, tc_item.arguments, child_tool_ctx)
                out_str, _ = self.context.truncate_or_spill(
                    exec_res.output, workspace_root=workspace_root, tool_call_id=tc_item.id
                )
                return tc_item, out_str

            # Execute read-only tool calls in parallel via asyncio.gather while preserving result order
            batch_out = await asyncio.gather(*(_run_sub_tc(tc) for tc in resp.tool_calls))
            for tc, out in batch_out:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.name,
                        "content": out,
                    }
                )

            if total_tokens >= self.max_token_budget:
                break

        # If loop ended without a final synthesis (hit max_steps or budget), force a compact summary
        if not final_report:
            messages.append(
                {
                    "role": "user",
                    "content": "Exploration budget reached. Summarize your concrete findings concisely now.",
                }
            )
            synth = await self.llm.complete(messages=messages, tools=[])
            total_tokens += synth.prompt_tokens + synth.completion_tokens
            final_report = synth.content or "Explorer subagent reached step budget without findings."

        latency_ms = int((time.perf_counter() - start) * 1000)
        result = SubagentResult(
            subagent_id=sub_id,
            report=final_report,
            steps=steps_taken,
            total_tokens=total_tokens,
            latency_ms=latency_ms,
            files_inspected=files_inspected,
            isolated_messages=len(messages),
        )

        await _emit_parent(
            EventType.SUBAGENT_COMPLETED,
            {
                "subagent_id": sub_id,
                "role": "explorer",
                "steps": result.steps,
                "total_tokens": result.total_tokens,
                "latency_ms": result.latency_ms,
                "files_inspected": result.files_inspected,
                "isolated_messages": result.isolated_messages,
            },
        )
        return result


def build_explorer_subagent_tool(
    llm: LLMClient,
    sandbox: SandboxBackend,
    max_steps: int = 6,
    max_token_budget: int = 16000,
) -> Tool:
    """Expose `delegate_explore` as a read-only tool in the parent AgentHarness."""

    explorer = ExplorerSubagent(
        llm=llm,
        sandbox=sandbox,
        max_steps=max_steps,
        max_token_budget=max_token_budget,
    )

    async def _delegate_explore(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        task = str(args.get("task", "")).strip()
        if not task:
            return ToolExecutionResult(output="Error: 'task' is required.", is_error=True)
        raw_focus = args.get("focus_paths") or []
        focus_paths = [str(p) for p in raw_focus] if isinstance(raw_focus, list) else []

        sub_res = await explorer.explore(task=task, focus_paths=focus_paths, parent_ctx=ctx)
        header = (
            f"[Explorer Subagent {sub_res.subagent_id} | "
            f"steps={sub_res.steps} | isolated_msgs={sub_res.isolated_messages} | "
            f"tokens={sub_res.total_tokens} | files={', '.join(sub_res.files_inspected) or 'none'}]\n\n"
        )
        return ToolExecutionResult(
            output=header + sub_res.report,
            metadata={
                "subagent_id": sub_res.subagent_id,
                "subagent_steps": sub_res.steps,
                "subagent_tokens": sub_res.total_tokens,
                "subagent_latency_ms": sub_res.latency_ms,
                "files_inspected": sub_res.files_inspected,
                "isolated_messages": sub_res.isolated_messages,
            },
        )

    return Tool(
        name="delegate_explore",
        description=(
            "Delegate read-only codebase search and investigation to an isolated Explorer Subagent. "
            "Keeps your main context window clean by returning only a concise summary of relevant files, symbols, and clues."
        ),
        parameters={
            "type": "object",
            "properties": {
                "task": {
                    "type": "string",
                    "description": "Specific research question or files/symbols to locate.",
                },
                "focus_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of directories or file paths to prioritize.",
                },
            },
            "required": ["task"],
        },
        handler=_delegate_explore,
        read_only=True,
    )
