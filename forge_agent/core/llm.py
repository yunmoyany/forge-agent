"""Async LLM client abstraction: OpenAI-compatible streaming client + deterministic Mock client."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Protocol

from openai import AsyncOpenAI, BadRequestError


@dataclass(slots=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str = ""

    def to_openai_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": "function",
            "function": {
                "name": self.name,
                "arguments": self.raw_arguments or json.dumps(self.arguments, ensure_ascii=False),
            },
        }


@dataclass(slots=True)
class LLMResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    latency_ms: int = 0
    model: str = ""
    finish_reason: str = "stop"
    reasoning_content: str = ""


def estimate_llm_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
) -> float:
    """Estimate USD cost using published per-1M token pricing (with prompt cache discounts)."""
    m = (model or "").lower()
    uncached_prompt = max(0, prompt_tokens - cached_tokens)
    # (input_per_1M, cache_hit_per_1M, output_per_1M)
    if "deepseek" in m:
        in_rate, cache_rate, out_rate = 0.27, 0.07, 1.10
    elif "claude" in m and "haiku" in m:
        in_rate, cache_rate, out_rate = 0.80, 0.08, 4.00
    elif "claude" in m and "opus" in m:
        in_rate, cache_rate, out_rate = 15.00, 1.50, 75.00
    elif "claude" in m:
        in_rate, cache_rate, out_rate = 3.00, 0.30, 15.00
    elif "gpt-4o-mini" in m:
        in_rate, cache_rate, out_rate = 0.15, 0.075, 0.60
    elif "gpt-4o" in m:
        in_rate, cache_rate, out_rate = 2.50, 1.25, 10.00
    elif "qwen" in m:
        in_rate, cache_rate, out_rate = 0.30, 0.08, 0.90
    else:
        in_rate, cache_rate, out_rate = 0.27, 0.07, 1.10
    cost = (
        uncached_prompt * in_rate
        + cached_tokens * cache_rate
        + completion_tokens * out_rate
    ) / 1_000_000.0
    return round(cost, 6)


DeltaCallback = Callable[[str], Awaitable[None]]


class LLMClient(Protocol):
    model: str

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: DeltaCallback | None = None,
        on_reasoning_delta: DeltaCallback | None = None,
    ) -> LLMResponse: ...


def _rough_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def is_anthropic_model(model: str, base_url: str = "") -> bool:
    """Detect Anthropic Claude models (direct Anthropic gateway or OpenRouter)."""
    m = (model or "").lower()
    u = (base_url or "").lower()
    return "claude" in m or "anthropic" in m or "anthropic.com" in u


def _attach_ephemeral_cache(msg: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow copy of msg with `cache_control: {'type': 'ephemeral'}` on its last text block."""
    content = msg.get("content")
    if isinstance(content, str):
        if not content:
            return dict(msg)
        return {
            **msg,
            "content": [{"type": "text", "text": content, "cache_control": {"type": "ephemeral"}}],
        }
    if isinstance(content, list) and content:
        blocks = [dict(b) if isinstance(b, dict) else b for b in content]
        for idx in range(len(blocks) - 1, -1, -1):
            if isinstance(blocks[idx], dict) and blocks[idx].get("type") == "text":
                blocks[idx] = {**blocks[idx], "cache_control": {"type": "ephemeral"}}
                return {**msg, "content": blocks}
    return dict(msg)


def inject_anthropic_cache_control(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Inject explicit Anthropic/OpenRouter prompt-caching breakpoints (frozen system prefix + recent boundary)."""
    if not messages:
        return []
    out = [dict(m) for m in messages]
    # 1. Mark up to the first 2 system messages (static system prompt + frozen workspace/repo map prefix)
    sys_marked = 0
    for idx, msg in enumerate(out):
        if msg.get("role") == "system" and sys_marked < 2:
            out[idx] = _attach_ephemeral_cache(msg)
            sys_marked += 1
        elif msg.get("role") != "system":
            break
    # 2. Mark the latest historical user/tool turn so multi-step loops hit cache across steps
    for idx in range(len(out) - 1, -1, -1):
        if out[idx].get("role") in {"user", "tool"}:
            out[idx] = _attach_ephemeral_cache(out[idx])
            break
    return out


class OpenAICompatibleClient:
    """Native OpenAI-compatible async streaming client (works with DeepSeek/Qwen/OpenRouter/Anthropic/OpenAI)."""

    def __init__(
        self,
        api_key: str,
        base_url: str,
        model: str,
        temperature: float = 0.1,
    ) -> None:
        if not api_key:
            raise ValueError(
                "OPENAI_API_KEY is empty. Set it in .env or switch FORGE_PROVIDER=mock."
            )
        self.model = model
        self.base_url = base_url
        self.temperature = temperature
        self._client = AsyncOpenAI(api_key=api_key, base_url=base_url, timeout=60.0)

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: DeltaCallback | None = None,
        on_reasoning_delta: DeltaCallback | None = None,
    ) -> LLMResponse:
        start = time.perf_counter()
        use_anthropic_cache = is_anthropic_model(self.model, self.base_url)
        wire_messages = inject_anthropic_cache_control(messages) if use_anthropic_cache else messages
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": wire_messages,
            "temperature": self.temperature,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"

        try:
            stream = await self._client.chat.completions.create(**kwargs)
        except BadRequestError:
            # Some OpenAI-compatible gateways reject stream_options or structured cache_control blocks; retry cleanly.
            kwargs.pop("stream_options", None)
            if use_anthropic_cache:
                kwargs["messages"] = messages
            stream = await self._client.chat.completions.create(**kwargs)

        content_parts: list[str] = []
        reasoning_parts: list[str] = []
        tc_acc: dict[int, dict[str, str]] = {}
        prompt_tokens = 0
        completion_tokens = 0
        cached_tokens = 0
        finish_reason = "stop"

        async for chunk in stream:
            usage = getattr(chunk, "usage", None)
            if usage is not None:
                prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
                completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
                # Extract real KV-cache hit tokens across DeepSeek, Anthropic, and OpenAI schemas
                ds_cache = getattr(usage, "prompt_cache_hit_tokens", None)
                anth_cache = getattr(usage, "cache_read_input_tokens", None)
                if ds_cache is not None:
                    cached_tokens = int(ds_cache or 0)
                elif anth_cache is not None:
                    cached_tokens = int(anth_cache or 0)
                else:
                    details = getattr(usage, "prompt_tokens_details", None)
                    if details is not None:
                        cached_tokens = int(getattr(details, "cached_tokens", 0) or 0)

            if not chunk.choices:
                continue
            choice = chunk.choices[0]
            if choice.finish_reason:
                finish_reason = choice.finish_reason
            delta = choice.delta

            # Extract reasoning/thinking deltas across DeepSeek-R1 (`reasoning_content`), QwQ, OpenRouter (`reasoning`)
            r_delta = getattr(delta, "reasoning_content", None) or getattr(delta, "reasoning", None)
            if not r_delta and hasattr(delta, "model_extra") and isinstance(delta.model_extra, dict):
                r_delta = delta.model_extra.get("reasoning_content") or delta.model_extra.get("reasoning")
            if r_delta:
                r_str = str(r_delta)
                reasoning_parts.append(r_str)
                if on_reasoning_delta is not None:
                    await on_reasoning_delta(r_str)

            if delta.content:
                content_parts.append(delta.content)
                if on_delta is not None:
                    await on_delta(delta.content)

            if delta.tool_calls:
                for tc in delta.tool_calls:
                    idx = tc.index
                    entry = tc_acc.setdefault(
                        idx, {"id": "", "name": "", "arguments": ""}
                    )
                    if tc.id:
                        entry["id"] = tc.id
                    if tc.function and tc.function.name:
                        entry["name"] += tc.function.name
                    if tc.function and tc.function.arguments:
                        entry["arguments"] += tc.function.arguments

        content = "".join(content_parts)
        reasoning_content = "".join(reasoning_parts)
        parsed_calls: list[ToolCall] = []
        for idx in sorted(tc_acc.keys()):
            entry = tc_acc[idx]
            raw_args = entry["arguments"] or "{}"
            try:
                args_dict = json.loads(raw_args)
                if not isinstance(args_dict, dict):
                    args_dict = {"_raw": args_dict}
            except json.JSONDecodeError:
                args_dict = {"_parse_error": raw_args}
            parsed_calls.append(
                ToolCall(
                    id=entry["id"] or f"call_{uuid.uuid4().hex[:8]}",
                    name=entry["name"],
                    arguments=args_dict,
                    raw_arguments=raw_args,
                )
            )

        latency_ms = int((time.perf_counter() - start) * 1000)
        if prompt_tokens == 0:
            prompt_tokens = _rough_tokens(json.dumps(messages, ensure_ascii=False))
        if completion_tokens == 0:
            completion_tokens = _rough_tokens(
                reasoning_content + content + json.dumps(tc_acc, ensure_ascii=False)
            )

        return LLMResponse(
            content=content,
            tool_calls=parsed_calls,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cached_tokens=min(cached_tokens, prompt_tokens),
            latency_ms=latency_ms,
            model=self.model,
            finish_reason=finish_reason,
            reasoning_content=reasoning_content,
        )


class MockLLMClient:
    """Deterministic offline LLM for zero-cost demos and automated E2E tests.

    Simulates a realistic multi-step coding/debugging flow on the bundled
    `examples/buggy_calculator` workspace:
      1) Run pytest to discover failures
      2) Read `calculator.py`
      3) Edit `calculator.py` to fix the divide/discount bugs (triggers HITL approval!)
      4) Re-run pytest to verify green tests
      5) Summarize root cause and patch
    """

    def __init__(self, model: str = "mock-forge-v1") -> None:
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

        async def _emit(text: str) -> None:
            if on_delta is None:
                return
            for i in range(0, len(text), 12):
                await on_delta(text[i : i + 12])
                await asyncio.sleep(0.005)

        tool_names = {
            t.get("function", {}).get("name", "")
            for t in tools
            if isinstance(t, dict)
        }
        sys_text = str(messages[0].get("content", "")) if messages else ""
        first_user = next(
            (str(m.get("content", "")) for m in messages if m.get("role") == "user"),
            "",
        ).lower()

        # Branch A: Explorer Subagent isolated read-only mode
        if sys_text.startswith("You are the Explorer Subagent"):
            if step_idx == 0 and "grep_search" in tool_names:
                return LLMResponse(
                    content="Searching workspace symbols in isolated read-only context.",
                    tool_calls=[
                        ToolCall(
                            id=f"call_{uuid.uuid4().hex[:8]}",
                            name="grep_search",
                            arguments={"pattern": "def "},
                        )
                    ],
                    prompt_tokens=180,
                    completion_tokens=30,
                    latency_ms=max(10, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )
            if step_idx == 1 and "read_file" in tool_names:
                grep_out = str(tool_msgs[0].get("content", ""))
                target_file = "calculator.py" if "calculator.py" in grep_out else "."
                return LLMResponse(
                    content=f"Inspecting primary target `{target_file}`.",
                    tool_calls=[
                        ToolCall(
                            id=f"call_{uuid.uuid4().hex[:8]}",
                            name="read_file",
                            arguments={"path": target_file},
                        )
                    ],
                    prompt_tokens=260,
                    completion_tokens=28,
                    latency_ms=max(10, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )
            report = (
                "### Explorer Subagent Report (Read-Only)\n"
                "- Located functions in `calculator.py`: `add`, `safe_divide`, `apply_discount`.\n"
                "- Key anomalies spotted:\n"
                "  1. `safe_divide(a, b)` lacks `b == 0` guard (should raise `ValueError('Cannot divide by zero')`).\n"
                "  2. `apply_discount(price, discount_rate)` returns `price * discount_rate` instead of `price * (1 - discount_rate)`."
            )
            return LLMResponse(
                content=report,
                prompt_tokens=340,
                completion_tokens=85,
                latency_ms=max(10, int((time.perf_counter() - start) * 1000)),
                model=self.model,
            )

        # Branch B: Phase 2 showcase mode (triggered when user mentions skill / explore / mcp)
        phase2_keywords = ("skill", "技能", "explore", "探索", "子代理", "subagent", "mcp")
        if any(kw in first_user for kw in phase2_keywords) and (
            "load_skill" in tool_names or "delegate_explore" in tool_names
        ):
            mcp_tools = sorted(n for n in tool_names if n.startswith("mcp__"))
            if step_idx == 0 and "load_skill" in tool_names:
                thought = "先按需加载 `python-debugging` 技能 SOP（Progressive Disclosure），避免无关规则占满系统提示词。"
                await _emit(thought)
                return LLMResponse(
                    content=thought,
                    tool_calls=[
                        ToolCall(
                            id=f"call_{uuid.uuid4().hex[:8]}",
                            name="load_skill",
                            arguments={"name": "python-debugging"},
                        )
                    ],
                    prompt_tokens=380,
                    completion_tokens=36,
                    latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )
            if step_idx == 1 and "delegate_explore" in tool_names:
                thought = "派发只读 `Explorer Subagent` 在隔离上下文中排查工作区代码，防止主上下文膨胀。"
                await _emit(thought)
                return LLMResponse(
                    content=thought,
                    tool_calls=[
                        ToolCall(
                            id=f"call_{uuid.uuid4().hex[:8]}",
                            name="delegate_explore",
                            arguments={
                                "task": "定位工作区中的函数定义与潜在逻辑缺陷",
                                "focus_paths": ["calculator.py", "test_calculator.py"],
                            },
                        )
                    ],
                    prompt_tokens=620,
                    completion_tokens=48,
                    latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )
            if step_idx == 2 and mcp_tools:
                chosen_mcp = mcp_tools[0]
                thought = f"调用已挂载的外部 MCP 工具 `{chosen_mcp}` 采集仓库结构指标。"
                await _emit(thought)
                return LLMResponse(
                    content=thought,
                    tool_calls=[
                        ToolCall(
                            id=f"call_{uuid.uuid4().hex[:8]}",
                            name=chosen_mcp,
                            arguments={},
                        )
                    ],
                    prompt_tokens=790,
                    completion_tokens=35,
                    latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )

            final = (
                "### Phase 2 能力联调汇报（Skills + Explorer Subagent + MCP）\n"
                "1. **渐进式技能加载**：已按需激活 `python-debugging` SOP。\n"
                "2. **只读子代理隔离探索**：已通过 `delegate_explore` 在独立上下文完成代码定位，主上下文未受大量搜索日志污染。\n"
                "3. **结论**：已明确 `safe_divide` 与 `apply_discount` 缺陷位置，随时可发起补丁修改。"
            )
            await _emit(final)
            return LLMResponse(
                content=final,
                prompt_tokens=920,
                completion_tokens=96,
                latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                model=self.model,
            )

        if step_idx == 0:
            thought = "我先在沙箱中运行测试，确认当前工作区的报错详情。"
            await _emit(thought)
            tc = ToolCall(
                id=f"call_{uuid.uuid4().hex[:8]}",
                name="run_bash",
                arguments={"command": "python -m pytest -q"},
            )
            return LLMResponse(
                content=thought,
                tool_calls=[tc],
                prompt_tokens=420,
                completion_tokens=48,
                latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                model=self.model,
                finish_reason="tool_calls",
            )

        if step_idx == 1:
            thought = "已定位到测试失败，接下来读取 `calculator.py` 源码排查实现逻辑。"
            await _emit(thought)
            tc = ToolCall(
                id=f"call_{uuid.uuid4().hex[:8]}",
                name="read_file",
                arguments={"path": "calculator.py"},
            )
            return LLMResponse(
                content=thought,
                tool_calls=[tc],
                prompt_tokens=680,
                completion_tokens=45,
                latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                model=self.model,
                finish_reason="tool_calls",
            )

        if step_idx == 2:
            last_out = str(tool_msgs[-1].get("content", ""))
            if "return a * b" in last_out or "apply_discount" in last_out:
                thought = (
                    "找到问题：`apply_discount` 把折扣算成了 `price * rate`（折掉的金额而非折后价），"
                    "且 `safe_divide` 未处理除零异常。我现在使用 `edit_file` 提交补丁（将触发人工审批）。"
                )
                await _emit(thought)
                tc = ToolCall(
                    id=f"call_{uuid.uuid4().hex[:8]}",
                    name="edit_file",
                    arguments={
                        "path": "calculator.py",
                        "old_text": (
                            "def safe_divide(a: float, b: float) -> float:\n"
                            "    return a / b\n\n\n"
                            "def apply_discount(price: float, discount_rate: float) -> float:\n"
                            "    if discount_rate < 0 or discount_rate > 1:\n"
                            "        raise ValueError(\"discount_rate must be between 0 and 1\")\n"
                            "    return round(price * discount_rate, 2)"
                        ),
                        "new_text": (
                            "def safe_divide(a: float, b: float) -> float:\n"
                            "    if b == 0:\n"
                            "        raise ValueError(\"Cannot divide by zero\")\n"
                            "    return a / b\n\n\n"
                            "def apply_discount(price: float, discount_rate: float) -> float:\n"
                            "    if discount_rate < 0 or discount_rate > 1:\n"
                            "        raise ValueError(\"discount_rate must be between 0 and 1\")\n"
                            "    return round(price * (1 - discount_rate), 2)"
                        ),
                    },
                )
                return LLMResponse(
                    content=thought,
                    tool_calls=[tc],
                    prompt_tokens=940,
                    completion_tokens=120,
                    latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                    finish_reason="tool_calls",
                )

            final = "已完成工作区排查（Mock 模式未检测到 `calculator.py` 示例文件，已安全结束）。"
            await _emit(final)
            return LLMResponse(
                content=final,
                prompt_tokens=800,
                completion_tokens=40,
                latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                model=self.model,
            )

        if step_idx == 3:
            last_out = str(tool_msgs[-1].get("content", ""))
            if "Rejected by user" in last_out or "Denied by security policy" in last_out:
                final = f"收到指令，文件修改已被拦截或人工拒绝（{last_out}），我已停止修改并保持工作区原状。"
                await _emit(final)
                return LLMResponse(
                    content=final,
                    prompt_tokens=1050,
                    completion_tokens=55,
                    latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                    model=self.model,
                )

            thought = "补丁已生效，重新运行 `pytest` 回归验证所有测试用例。"
            await _emit(thought)
            tc = ToolCall(
                id=f"call_{uuid.uuid4().hex[:8]}",
                name="run_bash",
                arguments={"command": "python -m pytest -q"},
            )
            return LLMResponse(
                content=thought,
                tool_calls=[tc],
                prompt_tokens=1180,
                completion_tokens=42,
                latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
                model=self.model,
                finish_reason="tool_calls",
            )

        final = (
            "### 排障与修复总结\n"
            "1. **根因定位**：\n"
            "   - `safe_divide` 缺少 `b == 0` 校验，未按规范抛出 `ValueError`。\n"
            "   - `apply_discount` 误将折后价计算为 `price * discount_rate`，应为 `price * (1 - discount_rate)`。\n"
            "2. **修复验证**：已通过 `edit_file` 应用最小补丁，并重新运行 `python -m pytest -q` 全部通过。"
        )
        await _emit(final)
        return LLMResponse(
            content=final,
            prompt_tokens=1320,
            completion_tokens=110,
            latency_ms=max(15, int((time.perf_counter() - start) * 1000)),
            model=self.model,
        )
