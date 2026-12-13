"""Async LLM client abstraction: OpenAI-compatible streaming client (cloud and local APIs)."""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Protocol

import httpx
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


_OVERFLOW_PATTERNS = (
    "context_length_exceeded",
    "maximum context length",
    "context window",
    "prompt is too long",
    "prompt too long",
    "too many tokens",
    "reduce the length of the messages",
    "exceeds the maximum number of tokens",
    "input length and `max_tokens` exceed",
)


def is_context_overflow_error(exc: BaseException) -> bool:
    """Detect provider context-window / maximum-token overflow errors across OpenAI, DeepSeek, Anthropic, vLLM, and Ollama."""
    msg = str(exc).lower()
    if any(pat in msg for pat in _OVERFLOW_PATTERNS):
        return True
    code = str(getattr(exc, "code", "") or "").lower()
    if code == "context_length_exceeded":
        return True
    body = getattr(exc, "body", None)
    if isinstance(body, dict):
        err = body.get("error") if isinstance(body.get("error"), dict) else body
        err_code = str(err.get("code", "") or "").lower()
        err_msg = str(err.get("message", "") or "").lower()
        if err_code == "context_length_exceeded" or any(pat in err_msg for pat in _OVERFLOW_PATTERNS):
            return True
    return False


_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")
_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*([\s\S]*?)\s*```\s*$", re.IGNORECASE)


def repair_tool_arguments_json(raw_args: str) -> tuple[dict[str, Any], bool]:
    """Parse tool-call JSON with safe deterministic repair for common cloud/local LLM formatting glitches.

    Handles:
    - Markdown ```json ... ``` fences
    - Trailing commas before `}` or `]`
    - Leading/trailing prose wrapping a single `{...}` object
    - Trivial missing closing braces (e.g. truncated final `}`)

    Returns `(arguments_dict, ok)`. On unrecoverable input returns `({"_parse_error": raw_args}, False)`.
    """
    text = (raw_args or "").strip()
    if not text:
        return {}, True

    candidates: list[str] = [text]
    m_fence = _FENCE_RE.match(text)
    if m_fence:
        candidates.append(m_fence.group(1).strip())

    # Extract outermost {...} if surrounded by stray text
    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidates.append(text[first_brace : last_brace + 1].strip())

    # Try parsing each candidate directly, then with trailing commas stripped, then with balanced braces
    expanded: list[str] = []
    for c in candidates:
        expanded.append(c)
        no_trailing = _TRAILING_COMMA_RE.sub(r"\1", c)
        if no_trailing != c:
            expanded.append(no_trailing)
        open_b = no_trailing.count("{") - no_trailing.count("}")
        if 0 < open_b <= 3 and no_trailing.lstrip().startswith("{"):
            expanded.append(no_trailing + ("}" * open_b))

    seen: set[str] = set()
    for cand in expanded:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        try:
            parsed = json.loads(cand)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed, True
        return {"_raw": parsed}, True

    return {"_parse_error": raw_args}, False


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
        completions_path: str | None = None,
    ) -> None:
        from forge_agent.core.providers import (
            DEFAULT_COMPLETIONS_PATH,
            is_local_base_url,
            resolve_openai_sdk_base_url,
        )

        clean_url = (base_url or "").strip()
        clean_model = (model or "").strip()
        clean_key = (api_key or "").strip()
        if not clean_key and is_local_base_url(clean_url):
            clean_key = "ollama-local"
        if not clean_key:
            raise ValueError(
                "尚未配置可用的 API Key。请先在「模型供应商」页面添加并启用供应商，或在环境变量中配置 OPENAI_API_KEY。"
            )
        if not clean_url:
            raise ValueError("API Base URL 不能为空，请先配置模型供应商的网关地址。")
        if not clean_model:
            raise ValueError("尚未指定对话模型，请先在「模型供应商」中配置默认模型或手动选择模型。")

        sdk_base_url, custom_full_url = resolve_openai_sdk_base_url(
            clean_url, completions_path or DEFAULT_COMPLETIONS_PATH
        )
        self.model = clean_model
        self.base_url = sdk_base_url
        self.completions_path = completions_path or DEFAULT_COMPLETIONS_PATH
        self.temperature = temperature

        http_client: httpx.AsyncClient | None = None
        if custom_full_url:
            target_url = httpx.URL(custom_full_url)

            async def _rewrite_completions_url(request: httpx.Request) -> None:
                if request.url.path.endswith("/chat/completions"):
                    request.url = target_url

            http_client = httpx.AsyncClient(
                timeout=60.0,
                event_hooks={"request": [_rewrite_completions_url]},
            )
        self._client = AsyncOpenAI(
            api_key=clean_key,
            base_url=sdk_base_url,
            timeout=60.0,
            http_client=http_client,
        )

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
        except BadRequestError as exc:
            # Never swallow context-overflow errors into a redundant stream_options retry;
            # surface immediately so AgentHarness can run emergency compaction & recover.
            if is_context_overflow_error(exc):
                raise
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
            args_dict, _ = repair_tool_arguments_json(raw_args)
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
