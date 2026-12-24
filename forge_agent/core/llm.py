"""Async LLM client abstraction: OpenAI-compatible streaming client (cloud and local APIs)."""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Protocol

from openai import AsyncOpenAI, BadRequestError, DefaultAsyncHttpxClient, Timeout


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
    cache_reported: bool | None = None
    response_model: str = ""
    endpoint: str = ""

    @property
    def has_cache_usage(self) -> bool:
        if self.prompt_tokens <= 0 or not 0 <= self.cached_tokens <= self.prompt_tokens:
            return False
        return self.cache_reported if self.cache_reported is not None else self.cached_tokens > 0


def parse_cache_usage(usage) -> tuple[int, int, int, bool]:
    """Return total input, output, hits and whether input and hits were both observed."""
    def count(obj, name):
        n = obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)
        return n if type(n) is int and n >= 0 else None

    prompt = count(usage, "prompt_tokens")
    output = count(usage, "completion_tokens")
    details = usage.get("prompt_tokens_details") if isinstance(usage, dict) else getattr(usage, "prompt_tokens_details", None)
    hits = next((v for v in (count(usage, "prompt_cache_hit_tokens"), count(details, "cached_tokens"),
                              count(usage, "cache_read_input_tokens")) if v is not None), None)
    if prompt is None and (raw := count(usage, "input_tokens")) is not None:
        # Native Anthropic input_tokens excludes cache reads and writes.
        prompt = raw + (count(usage, "cache_read_input_tokens") or 0) + (count(usage, "cache_creation_input_tokens") or 0)
        output = count(usage, "output_tokens")
    if prompt is None and hits is not None and (miss := count(usage, "prompt_cache_miss_tokens")) is not None:
        prompt = hits + miss
    reported = bool(prompt and hits is not None and hits <= prompt)
    return prompt or 0, output or 0, hits if reported else 0, reported


def estimate_llm_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
    *,
    base_url: str = "",
) -> float:
    """Estimate USD cost using published per-1M token pricing (with prompt cache discounts)."""
    from forge_agent.core.providers import is_local_base_url

    if base_url and is_local_base_url(base_url):
        return 0.0
    m = (model or "").lower()
    # Local Ollama model tags (e.g. qwen2.5-coder:7b, llama3.1:8b) have zero cloud API cost
    if ":" in m and not m.startswith(("arn:", "http")):
        return 0.0
    uncached_prompt = max(0, prompt_tokens - cached_tokens)
    # (input_per_1M, cache_hit_per_1M, output_per_1M)
    if "deepseek" in m and ("reasoner" in m or "r1" in m):
        in_rate, cache_rate, out_rate = 0.55, 0.14, 2.19
    elif "deepseek" in m:
        in_rate, cache_rate, out_rate = 0.27, 0.07, 1.10
    elif "claude" in m and "haiku" in m:
        in_rate, cache_rate, out_rate = 0.80, 0.08, 4.00
    elif "claude" in m and "opus" in m:
        in_rate, cache_rate, out_rate = 15.00, 1.50, 75.00
    elif "claude" in m:
        in_rate, cache_rate, out_rate = 3.00, 0.30, 15.00
    elif "gemini" in m and "pro" in m:
        in_rate, cache_rate, out_rate = 1.25, 0.31, 10.00
    elif "gemini" in m:
        in_rate, cache_rate, out_rate = 0.15, 0.0375, 0.60
    elif "gpt-4.1-mini" in m or "gpt-4o-mini" in m:
        in_rate, cache_rate, out_rate = 0.15, 0.075, 0.60
    elif "gpt-4.1" in m:
        in_rate, cache_rate, out_rate = 2.00, 0.50, 8.00
    elif "gpt-4o" in m:
        in_rate, cache_rate, out_rate = 2.50, 1.25, 10.00
    elif "o3-mini" in m or "o4-mini" in m or "o1-mini" in m:
        in_rate, cache_rate, out_rate = 1.10, 0.55, 4.40
    elif "qwen" in m:
        in_rate, cache_rate, out_rate = 0.30, 0.08, 0.90
    elif "kimi" in m or "moonshot" in m:
        in_rate, cache_rate, out_rate = 0.60, 0.15, 2.50
    elif "glm-" in m:
        in_rate, cache_rate, out_rate = 0.40, 0.10, 1.20
    elif "doubao" in m:
        in_rate, cache_rate, out_rate = 0.12, 0.03, 0.30
    else:
        in_rate, cache_rate, out_rate = 0.27, 0.07, 1.10
    cost = (
        uncached_prompt * in_rate
        + cached_tokens * cache_rate
        + completion_tokens * out_rate
    ) / 1_000_000.0
    return round(cost, 6)


_OFFICIAL_TARIFF_HOSTS: dict[str, tuple[str, ...]] = {
    "deepseek": ("api.deepseek.com",),
    "openai": ("api.openai.com",),
    "anthropic": ("api.anthropic.com",),
    "gemini": ("generativelanguage.googleapis.com",),
}


def pricing_info(model: str, base_url: str = "") -> dict[str, Any]:
    """Classify whether `(model, base_url)` has a local ($0), known official, or unknown tariff.

    Third-party/custom gateways (e.g. Alibaba Cloud MaaS hosting DeepSeek variants) or unrecognized
    models are marked `status='unknown'` so benchmark reports can list unknown pricing separately
    while still exposing reference-rate estimates for relative cost comparisons.
    """
    from urllib.parse import urlparse
    from forge_agent.core.providers import is_local_base_url

    if base_url and is_local_base_url(base_url):
        return {"status": "local", "reason": "local_endpoint"}
    m = (model or "").strip().lower()
    if ":" in m and not m.startswith(("arn:", "http")):
        return {"status": "local", "reason": "local_model_tag"}

    host = (urlparse(base_url).hostname or "").lower() if base_url else ""
    if "deepseek" in m:
        if not host or host in _OFFICIAL_TARIFF_HOSTS["deepseek"]:
            if m in {"deepseek-chat", "deepseek-reasoner", "deepseek-v3", "deepseek-r1"}:
                return {"status": "known", "reason": "official_deepseek_tariff"}
        return {"status": "unknown", "reason": "third_party_gateway_or_custom_variant"}
    if any(p in m for p in ("gpt-4o", "gpt-4.1", "o1-mini", "o3-mini", "o4-mini")):
        if not host or host in _OFFICIAL_TARIFF_HOSTS["openai"]:
            return {"status": "known", "reason": "official_openai_tariff"}
        return {"status": "unknown", "reason": "third_party_gateway"}
    if "claude" in m:
        if not host or host in _OFFICIAL_TARIFF_HOSTS["anthropic"]:
            return {"status": "known", "reason": "official_anthropic_tariff"}
        return {"status": "unknown", "reason": "third_party_gateway"}
    if "gemini" in m:
        if not host or host in _OFFICIAL_TARIFF_HOSTS["gemini"]:
            return {"status": "known", "reason": "official_gemini_tariff"}
        return {"status": "unknown", "reason": "third_party_gateway"}
    return {"status": "unknown", "reason": "unpublished_model_tariff"}


_CTX_SUFFIX_RE = re.compile(r"(?:^|[-_/])(\d+)\s*([km])(?:$|[-_/])", re.IGNORECASE)


def infer_model_context_window(model: str) -> int:
    """Infer a model's context window (in tokens) from its identifier for dynamic compaction scaling."""
    m = (model or "").strip().lower()
    if not m:
        return 128_000
    # Honor explicit size suffixes like moonshot-v1-32k, doubao-1-5-pro-32k, qwen-1m, etc.
    suffix = _CTX_SUFFIX_RE.search(m)
    if suffix:
        val = int(suffix.group(1))
        unit = suffix.group(2).lower()
        if unit == "m" and 1 <= val <= 10:
            return val * 1_000_000
        if unit == "k" and 4 <= val <= 2048:
            return val * 1_000
    # 1M-context long-window families
    if (
        "deepseek-v4" in m
        or "deepseek-v4." in m
        or "gpt-4.1" in m
        or "gemini-1.5" in m
        or "gemini-2" in m
        or "qwen4" in m
        or "qwen-long" in m
        or "qwen-turbo" in m
    ):
        return 1_000_000
    # 200k-context families
    if "claude" in m or any(k in m for k in ("o1-", "o3-", "o4-")) or m in {"o1", "o3", "o4"}:
        return 200_000
    # Local Ollama tags without explicit window suffix (conservative 32k default)
    if ":" in m and not m.startswith(("arn:", "http")):
        return 32_000
    # Modern cloud standard (DeepSeek v3/chat/reasoner, GPT-4o, Qwen3/Plus/Max, Kimi K2, GLM-4)
    return 128_000


def resolve_compact_threshold(
    model: str,
    *,
    explicit_tokens: int = 0,
    ratio: float = 0.60,
    max_tokens: int = 512_000,
    min_tokens: int = 4_000,
) -> int:
    """Compute proactive compaction threshold as `ratio` (default 60%) of model context window, capped at 512k.

    When `explicit_tokens > 0`, returns the caller's explicit override verbatim.
    """
    if explicit_tokens and explicit_tokens > 0:
        return int(explicit_tokens)
    window = infer_model_context_window(model)
    scaled = int(window * max(0.20, min(0.90, float(ratio))))
    return max(min_tokens, min(max_tokens, scaled))


def resolve_session_compact_threshold(
    cfg: Any,
    model: str = "",
    *,
    explicit_tokens: int | None = None,
) -> int:
    """Resolve effective compaction threshold consistently across Harness, API pressure bars, and CLI.

    Priority:
    1. Caller's explicit `explicit_tokens > 0`.
    2. Dynamic model-window scaling (`ratio` of inferred context window, capped at 512k)
       when `cfg.forge_auto_compact_threshold` is enabled and `forge_compact_threshold_tokens`
       was not manually pinned via env/Settings override, and `model` is non-empty.
    3. Fallback to `cfg.forge_compact_threshold_tokens`.
    """
    if explicit_tokens is not None and explicit_tokens > 0:
        return int(explicit_tokens)
    auto = bool(getattr(cfg, "forge_auto_compact_threshold", True))
    fields_set = getattr(cfg, "model_fields_set", set()) or set()
    manual_override = (
        "forge_compact_threshold_tokens" in fields_set
        and "forge_auto_compact_threshold" not in fields_set
    )
    clean_model = (model or "").strip()
    if auto and not manual_override and clean_model:
        ratio = float(getattr(cfg, "forge_compact_threshold_ratio", 0.60) or 0.60)
        return resolve_compact_threshold(clean_model, ratio=ratio)
    return max(1000, int(getattr(cfg, "forge_compact_threshold_tokens", 64000) or 64000))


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


def supports_wire_reasoning_content(model: str, base_url: str = "") -> bool:
    """True for explicit reasoning models that require `reasoning_content` preserved on tool-call turns."""
    m = (model or "").lower()
    return any(tok in m for tok in ("reasoner", "r1", "qwq", "thinking"))


def _prepare_wire_messages(
    messages: list[dict[str, Any]],
    *,
    keep_reasoning_content: bool,
) -> list[dict[str, Any]]:
    """Strip non-standard `reasoning_content` keys when talking to providers that reject unknown message fields."""
    if keep_reasoning_content:
        return [dict(m) for m in messages]
    out: list[dict[str, Any]] = []
    for m in messages:
        if "reasoning_content" in m:
            cleaned = {k: v for k, v in m.items() if k != "reasoning_content"}
            out.append(cleaned)
        else:
            out.append(dict(m))
    return out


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
            if isinstance(blocks[idx], dict):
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
    # Skip ephemeral checklist messages that shift position between steps.
    for idx in range(len(out) - 1, -1, -1):
        role = out[idx].get("role")
        if role == "user" and isinstance(out[idx].get("content"), str) and out[idx]["content"].startswith("[Active Task Checklist]\n"):
            continue
        if role in {"user", "tool"}:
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
        self._wire_reasoning_override: bool | None = None

        stream_timeout = Timeout(connect=15.0, read=180.0, write=30.0, pool=15.0)
        http_client = None
        if custom_full_url:
            async def _rewrite_completions_url(request: Any) -> None:
                if request.url.path.endswith("/chat/completions"):
                    request.url = type(request.url)(custom_full_url)

            http_client = DefaultAsyncHttpxClient(
                timeout=stream_timeout,
                event_hooks={"request": [_rewrite_completions_url]},
            )
        self._custom_http_client = http_client
        self._client = AsyncOpenAI(
            api_key=clean_key,
            base_url=sdk_base_url,
            timeout=stream_timeout,
            http_client=http_client,
        )

    async def aclose(self) -> None:
        """Close the underlying AsyncOpenAI / httpx connection pool cleanly."""
        try:
            await self._client.close()
        except Exception:
            pass
        if self._custom_http_client is not None:
            try:
                await self._custom_http_client.aclose()
            except Exception:
                pass
            self._custom_http_client = None

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: DeltaCallback | None = None,
        on_reasoning_delta: DeltaCallback | None = None,
    ) -> LLMResponse:
        from forge_agent.core.providers import is_reasoning_only_temp_model

        start = time.perf_counter()
        use_anthropic_cache = is_anthropic_model(self.model, self.base_url)
        keep_reasoning = (
            supports_wire_reasoning_content(self.model, self.base_url)
            if self._wire_reasoning_override is None
            else self._wire_reasoning_override
        )
        sanitized_msgs = _prepare_wire_messages(messages, keep_reasoning_content=keep_reasoning)
        wire_messages = (
            inject_anthropic_cache_control(sanitized_msgs) if use_anthropic_cache else sanitized_msgs
        )
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": wire_messages,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if not is_reasoning_only_temp_model(self.model):
            kwargs["temperature"] = self.temperature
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
            # Some OpenAI-compatible gateways reject stream_options, temperature (o-series/R1),
            # reasoning_content, or structured cache_control blocks; retry cleanly.
            err_low = str(exc).lower()
            # A retry for temperature or content format should still collect usage.
            if ("stream_options" in err_low or "include_usage" in err_low or not any(
                key in err_low for key in ("temperature", "reasoning_content", "cache_control")
            )):
                kwargs.pop("stream_options", None)
            if "temperature" in err_low:
                kwargs.pop("temperature", None)
            if "reasoning_content" in err_low:
                flipped = not keep_reasoning
                self._wire_reasoning_override = flipped
                retried_msgs = _prepare_wire_messages(messages, keep_reasoning_content=flipped)
                kwargs["messages"] = (
                    inject_anthropic_cache_control(retried_msgs) if use_anthropic_cache else retried_msgs
                )
            elif use_anthropic_cache and (
                "cache_control" in err_low or ("temperature" not in err_low and "stream_options" not in err_low)
            ):
                kwargs["messages"] = _prepare_wire_messages(messages, keep_reasoning_content=False)
            stream = await self._client.chat.completions.create(**kwargs)

        content_parts: list[str] = []
        reasoning_parts: list[str] = []
        tc_acc: dict[int, dict[str, str]] = {}
        prompt_tokens = 0
        completion_tokens = 0
        cached_tokens = 0
        cache_reported = False
        finish_reason = "stop"
        response_model = ""

        async for chunk in stream:
            chunk_model = getattr(chunk, "model", None)
            if chunk_model:
                response_model = str(chunk_model)
            usage = getattr(chunk, "usage", None)
            if usage is not None:
                prompt, output, hits, reported = parse_cache_usage(usage)
                if prompt:
                    if reported or prompt != prompt_tokens:
                        cached_tokens, cache_reported = hits, reported
                    prompt_tokens = prompt
                completion_tokens = output or completion_tokens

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
            cached_tokens=cached_tokens,
            cache_reported=cache_reported,
            latency_ms=latency_ms,
            model=self.model,
            finish_reason=finish_reason,
            reasoning_content=reasoning_content,
            response_model=response_model,
            endpoint=self.base_url,
        )
