"""Async LLM client abstraction: OpenAI-compatible streaming client (cloud and local APIs)."""

from __future__ import annotations

import asyncio
import json
import random
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Protocol
from urllib.parse import urlparse

import httpx
from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AsyncOpenAI,
    BadRequestError,
    DefaultAsyncHttpxClient,
    InternalServerError,
    RateLimitError,
    Timeout,
)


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
    def get_field(obj, name):
        if obj is None:
            return None
        if isinstance(obj, dict):
            return obj.get(name)
        val = getattr(obj, name, None)
        if val is None:
            extra = getattr(obj, "model_extra", None)
            if isinstance(extra, dict):
                val = extra.get(name)
        return val

    def count(obj, name):
        n = get_field(obj, name)
        if isinstance(n, bool) or n is None:
            return None
        if isinstance(n, int) and n >= 0:
            return n
        if isinstance(n, float) and n >= 0 and n.is_integer():
            return int(n)
        return None

    prompt = count(usage, "prompt_tokens")
    output = count(usage, "completion_tokens")
    prompt_details = get_field(usage, "prompt_tokens_details")
    input_details = get_field(usage, "input_tokens_details")
    hit_candidates = [
        v
        for v in (
            count(usage, "prompt_cache_hit_tokens"),
            count(prompt_details, "cached_tokens"),
            count(input_details, "cached_tokens"),
            count(usage, "cache_read_input_tokens"),
            count(usage, "cached_tokens"),
            count(usage, "cached_content_token_count"),
        )
        if v is not None
    ]
    hits = max(hit_candidates) if hit_candidates else None
    if prompt is None and (raw := count(usage, "input_tokens")) is not None:
        # Native Anthropic input_tokens excludes cache reads and writes.
        prompt = raw + (count(usage, "cache_read_input_tokens") or 0) + (count(usage, "cache_creation_input_tokens") or 0)
        if output is None:
            output = count(usage, "output_tokens")
    if prompt is None and hits is not None and (miss := count(usage, "prompt_cache_miss_tokens")) is not None:
        prompt = hits + miss
    reported = bool(prompt and hits is not None and hits <= prompt)
    return prompt or 0, output or 0, hits if reported else 0, reported


_GATEWAY_ROUTING_SUFFIXES = frozenset({
    "free",
    "thinking",
    "nitro",
    "online",
    "extended",
    "floor",
    "exacto",
})


_OLLAMA_LOCAL_TAG_RE = re.compile(
    r"^(?:"
    r"latest"
    r"|\d+(?:\.\d+)?[bm](?:$|[-_])"
    r"|\d+[km](?:$|[-_])"
    r"|i?q\d"
    r"|(?:fp16|bf16|f16|f32|fp8|instruct|chat|base)(?:$|[-_])"
    r")"
    r"|(?:^|[-_])(?:i?q\d(?:_[a-z0-9]+)*|fp16|bf16|f16|f32)$",
    re.IGNORECASE,
)


def _split_model_id(model: str, base_url: str = "") -> tuple[str, str, bool, bool]:
    """Split a model ID into `(base_id, tag_suffix, is_local_tag, is_free_tier)`.

    - Strips `provider/` path prefixes from `base_id` (e.g. `openai/o3` -> `o3`).
    - Recognizes OpenAI fine-tune IDs (`ft:<base>:<org>:...`) as cloud models (`is_local_tag=False`).
    - Distinguishes gateway routing suffixes (`:free`, `:thinking`, `:nitro`, `:online`,
      `:extended`, `:floor`, `:exacto`, or any `provider/model:suffix` with `/` before `:`)
      and cloud deployment tags (`ep-2025:v1`, `deepseek-v3:250324`) from local Ollama
      model tags (e.g. `qwen2.5-coder:7b`, `deepseek-v4:7b`, `llama3.1:128k`, or any `:` tag
      on a local endpoint).
    """
    raw = (model or "").strip().lower()
    if not raw:
        return "", "", False, False
    if raw.startswith(("arn:", "http")):
        base = raw.rsplit("/", 1)[-1] if raw.startswith("arn:") and "/" in raw else raw
        return base, "", False, False
    if raw.startswith("ft:"):
        parts = raw.split(":")
        base_part = parts[1] if len(parts) >= 2 and parts[1] else raw
        base = base_part.rsplit("/", 1)[-1] if "/" in base_part else base_part
        suffix = ":".join(parts[2:]) if len(parts) > 2 else ""
        return base, suffix, False, False

    if ":" in raw:
        head, suffix = raw.rsplit(":", 1)
        has_slash_before_colon = "/" in head
        is_routing = has_slash_before_colon or (suffix in _GATEWAY_ROUTING_SUFFIXES)
        is_free_tier = suffix == "free"
        if is_routing:
            is_local_tag = False
        else:
            local_endpoint = False
            if base_url:
                from forge_agent.core.providers import is_local_base_url

                local_endpoint = is_local_base_url(base_url)
            is_local_tag = local_endpoint or bool(_OLLAMA_LOCAL_TAG_RE.search(suffix))
        base = head.rsplit("/", 1)[-1] if "/" in head else head
        return base, suffix, is_local_tag, is_free_tier

    base = raw.rsplit("/", 1)[-1] if "/" in raw else raw
    return base, "", False, False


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
    m, _suffix, is_local_tag, is_free_tier = _split_model_id(model, base_url=base_url)
    # Local Ollama model tags (e.g. qwen2.5-coder:7b, llama3.1:8b) and :free gateway tiers cost $0.00
    if is_local_tag or is_free_tier:
        return 0.0
    uncached_prompt = max(0, prompt_tokens - cached_tokens)
    # (input_per_1M, cache_hit_per_1M, output_per_1M)
    low_url = (base_url or "").lower()
    if "deepseek" in m and ("reasoner" in m or "r1" in m):
        in_rate, cache_rate, out_rate = 0.55, 0.14, 2.19
    elif (
        "deepseek-v4" in m
        and "flash" in m
        and any(h in low_url for h in ("qianwen", "dashscope", "aliyun"))
    ):
        # Alibaba Cloud Qianwen platform published deepseek-v4.1-flash idle rate (~¥1 / ¥0.02 / ¥4 per 1M)
        in_rate, cache_rate, out_rate = 0.14, 0.0028, 0.56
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
    elif "gpt-5-mini" in m:
        in_rate, cache_rate, out_rate = 0.25, 0.025, 2.00
    elif "gpt-5" in m:
        in_rate, cache_rate, out_rate = 1.25, 0.125, 10.00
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
    """Classify whether `(model, base_url)` has a local ($0), known official/free, or unknown tariff.

    Third-party/custom gateways (e.g. Alibaba Cloud MaaS hosting DeepSeek variants) or unrecognized
    models are marked `status='unknown'` so benchmark reports can list unknown pricing separately
    while still exposing reference-rate estimates for relative cost comparisons.
    """
    from urllib.parse import urlparse
    from forge_agent.core.providers import is_local_base_url

    if base_url and is_local_base_url(base_url):
        return {"status": "local", "reason": "local_endpoint"}
    m, _suffix, is_local_tag, is_free_tier = _split_model_id(model, base_url=base_url)
    if is_free_tier:
        return {"status": "known", "reason": "free_tier"}
    if is_local_tag:
        return {"status": "local", "reason": "local_model_tag"}

    host = (urlparse(base_url).hostname or "").lower() if base_url else ""
    if "deepseek" in m:
        if not host or host in _OFFICIAL_TARIFF_HOSTS["deepseek"]:
            if m in {"deepseek-chat", "deepseek-reasoner", "deepseek-v3", "deepseek-r1"}:
                return {"status": "known", "reason": "official_deepseek_tariff"}
        return {"status": "unknown", "reason": "third_party_gateway_or_custom_variant"}
    if any(p in m for p in ("gpt-5", "gpt-4o", "gpt-4.1", "o1-mini", "o3-mini", "o4-mini")):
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


_CTX_SUFFIX_RE = re.compile(r"(?:^|[-_/:.\[])(\d+)\s*([km])(?=$|[-_/:.\]])", re.IGNORECASE)
_O_SERIES_RE = re.compile(r"(?:^|[-_/])o[134](?:$|[-_.])")
_QWEN25_INSTRUCT_RE = re.compile(r"qwen2\.5-.+-instruct(?:$|[-_.])")


def infer_model_context_window_fallback(model: str, *, base_url: str = "") -> int:
    """Last-resort local heuristic for a model's context window when live API probe & user overrides have no data."""
    raw = (model or "").strip().lower()
    if not raw:
        return 128_000
    base, _suffix, is_local_tag, _is_free = _split_model_id(raw, base_url=base_url)

    # Guard known output-cap suffixes (MiniMax-M1-80k / 40k have 1M context; 80k/40k is output budget)
    is_minimax_m1_outcap = "minimax-m1" in base and any(
        tok in base for tok in ("-80k", "-40k", "_80k", "_40k")
    )

    # 1. Honor explicit size suffixes like moonshot-v1-32k, qwen2.5-coder:128k, claude-sonnet-4-6[1m]
    if not is_minimax_m1_outcap:
        for suffix_match in _CTX_SUFFIX_RE.finditer(raw):
            val = int(suffix_match.group(1))
            unit = suffix_match.group(2).lower()
            if unit == "m" and 1 <= val <= 10:
                return val * 1_000_000
            if unit == "k" and 4 <= val <= 2048:
                return val * 1_000

    # 2. Local Ollama tags or local endpoints without explicit size suffix (conservative 32k default)
    # Checked BEFORE cloud 1M rules so e.g. `deepseek-v4:7b` resolves to 32k rather than 1M.
    if is_local_tag:
        return 32_000
    if base_url:
        from forge_agent.core.providers import is_local_base_url

        if is_local_base_url(base_url):
            return 32_000

    # 3. 32k cloud families
    if (
        ("qwen-max" in base and "qwen3-max" not in base and "qwen2.5-max" not in base)
        or "hunyuan-pro" in base
        or (_QWEN25_INSTRUCT_RE.search(base) and "-1m" not in base and "-128k" not in base)
    ):
        return 32_000

    # 4. 1M-context long-window families
    if (
        "deepseek-v4" in base
        or "gpt-4.1" in base
        or "gemini-1.5" in base
        or "gemini-2" in base
        or "gemini-3" in base
        or "qwen4" in base
        or "qwen-long" in base
        or "qwen-turbo" in base
        or "qwen-plus" in base
        or "qwen-flash" in base
        or "qwen-doc-turbo" in base
        or "qwen3-coder-plus" in base
        or "qwen3-coder-flash" in base
        or "minimax-text-01" in base
        or "minimax-m1" in base
    ):
        return 1_000_000

    # 5. 400k-context families
    if "gpt-5" in base:
        return 400_000

    # 6. 256k-context families
    if (
        "qwen3-max" in base
        or "qwen3-coder" in base
        or "kimi-k2.5" in base
        or "kimi-k2-0905" in base
        or "kimi-k2-thinking" in base
        or "doubao-seed" in base
    ):
        return 256_000

    # 7. 200k-context families
    if (
        "claude" in base
        or _O_SERIES_RE.search(base)
        or "glm-4.6" in base
        or "glm-4.7" in base
        or "glm-5" in base
        or "minimax-m2" in base
    ):
        return 200_000

    # 8. Modern cloud standard fallback (DeepSeek v3/chat/reasoner, GPT-4o, Qwen2.5-Max, Kimi K2, GLM-4)
    return 128_000


def infer_model_context_window(model: str, *, base_url: str = "") -> int:
    """Resolve a model's context window dynamically (user_override > error_calibrated > api_probe > fallback)."""
    from forge_agent.core.model_limits import get_model_limits_registry

    known = get_model_limits_registry().get_known_limits(model, base_url=base_url)
    if known is not None:
        win = known.effective_context_window()
        if win is not None and win > 0:
            return win
    return infer_model_context_window_fallback(model, base_url=base_url)


def describe_compact_threshold(
    model: str,
    *,
    explicit_tokens: int = 0,
    ratio: float = 0.60,
    max_tokens: int | None = None,
    min_tokens: int = 4_000,
    base_url: str = "",
    limits: Any = None,
) -> dict[str, Any]:
    """Compute proactive compaction threshold AND full transparency metadata (source, limits, policy).

    Tiered dynamic compaction rule:
    - `explicit_tokens > 0`: returns the caller's explicit override verbatim.
    - `context_window >= 512_000`: applies configured `ratio` (default 60%, e.g. 50%-60%) to
      effective input capacity so ultra-long contexts compact before context rot.
    - `context_window < 512_000`: skips the 50%-60% early compaction and uses high-watermark
      compaction `min(max(85%, ratio) * input_ceiling, input_ceiling - output_reserve - safety_margin)`
      so smaller context windows are fully utilized without hitting HTTP 400 overflow.
    """
    from forge_agent.core.model_limits import (
        COMPACT_RATIO_MIN_WINDOW,
        ModelLimits,
        resolve_model_limits,
    )

    eff_limits: ModelLimits = (
        limits
        if isinstance(limits, ModelLimits)
        else resolve_model_limits(model, base_url=base_url, fallback_window_fn=lambda m, u: infer_model_context_window_fallback(m, base_url=u))
    )
    window = eff_limits.effective_context_window() or 128_000
    max_in = eff_limits.max_input_tokens
    max_out = eff_limits.max_output_tokens
    input_ceiling = eff_limits.effective_input_limit() or window

    if explicit_tokens and explicit_tokens > 0:
        thresh = int(explicit_tokens)
        return {
            "threshold_tokens": thresh,
            "context_window": window,
            "max_input_tokens": max_in,
            "max_output_tokens": max_out,
            "effective_input_limit": input_ceiling,
            "supports_vision": eff_limits.supports_vision,
            "supports_reasoning": eff_limits.supports_reasoning,
            "supports_tools": eff_limits.supports_tools,
            "source": eff_limits.source,
            "detail": eff_limits.detail,
            "policy": "explicit_override",
            "configured_ratio": float(ratio),
            "effective_ratio": round(thresh / max(1, input_ceiling), 4),
        }

    clamped_ratio = max(0.20, min(0.90, float(ratio)))
    safety_margin = min(4_096, int(input_ceiling * 0.05))
    has_separate_input_pool = bool(max_in and max_in > 0 and max_in < window)
    if has_separate_input_pool:
        output_reserve = 0
        headroom_target = max(1, input_ceiling - safety_margin)
    else:
        output_reserve = min(max_out, int(window * 0.25)) if (max_out and max_out > 0) else 0
        headroom_target = max(1, window - output_reserve - safety_margin)

    effective_min = min(min_tokens, int(input_ceiling * 0.60))

    if window >= COMPACT_RATIO_MIN_WINDOW:
        policy = "ratio_large_context"
        scaled = int(input_ceiling * clamped_ratio)
        target = min(scaled, headroom_target)
        if max_tokens is not None:
            target = min(target, int(max_tokens))
        threshold = max(effective_min, target)
    else:
        policy = "high_watermark_below_512k"
        high_ratio = max(0.85, clamped_ratio)
        ratio_target = int(input_ceiling * high_ratio)
        target = min(ratio_target, headroom_target)
        effective_cap = max(effective_min, int(input_ceiling * 0.92))
        if max_tokens is not None:
            effective_cap = min(effective_cap, int(max_tokens))
        threshold = max(effective_min, min(effective_cap, target))

    return {
        "threshold_tokens": int(threshold),
        "context_window": window,
        "max_input_tokens": max_in,
        "max_output_tokens": max_out,
        "effective_input_limit": input_ceiling,
        "output_reserve": output_reserve,
        "supports_vision": eff_limits.supports_vision,
        "supports_reasoning": eff_limits.supports_reasoning,
        "supports_tools": eff_limits.supports_tools,
        "source": eff_limits.source,
        "detail": eff_limits.detail,
        "policy": policy,
        "configured_ratio": clamped_ratio,
        "effective_ratio": round(threshold / max(1, input_ceiling), 4),
    }


def resolve_compact_threshold(
    model: str,
    *,
    explicit_tokens: int = 0,
    ratio: float = 0.60,
    max_tokens: int | None = None,
    min_tokens: int = 4_000,
    base_url: str = "",
    limits: Any = None,
) -> int:
    """Compute proactive compaction threshold using dynamically resolved model limits and tiered >=512k / <512k policy."""
    return int(
        describe_compact_threshold(
            model,
            explicit_tokens=explicit_tokens,
            ratio=ratio,
            max_tokens=max_tokens,
            min_tokens=min_tokens,
            base_url=base_url,
            limits=limits,
        )["threshold_tokens"]
    )


def resolve_session_compact_threshold(
    cfg: Any,
    model: str = "",
    *,
    explicit_tokens: int | None = None,
    base_url: str = "",
) -> int:
    """Resolve effective compaction threshold consistently across Harness, API pressure bars, and CLI.

    Priority:
    1. Caller's explicit `explicit_tokens > 0`.
    2. Dynamic tiered scaling (using live-probed / calibrated / overridden / fallback model limits;
       `>= 512k` uses configured ratio e.g. 50%-60%, `< 512k` uses high-watermark preservation)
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
        return resolve_compact_threshold(clean_model, ratio=ratio, base_url=base_url)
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


_DATA_IMAGE_URI_RE = re.compile(r"data:image/[a-z0-9.+-]+(?:;base64)?,[a-z0-9+/=_-]+", re.IGNORECASE)
_IMAGE_BLOCK_TYPES = frozenset({"image_url", "input_image", "image"})


def _rough_tokens(text: str) -> int:
    """CJK-aware rough token estimator (~4 chars/token for ASCII, ~1.5 chars/token for non-ASCII)."""
    if not text:
        return 1
    non_ascii = sum(1 for ch in text if ord(ch) > 127)
    ascii_chars = len(text) - non_ascii
    return max(1, int((ascii_chars / 4.0) + (non_ascii / 1.5)))


def _rough_messages_tokens(messages: list[dict[str, Any]]) -> int:
    """Vision-safe fallback token estimator that counts image blocks/data URIs as 1024 tokens each."""
    if not messages:
        return 1
    vision_tokens = 0
    normalized: list[dict[str, Any]] | None = None

    def _strip_data_images(val: str) -> str:
        nonlocal vision_tokens
        if "data:image/" not in val:
            return val
        cleaned, count = _DATA_IMAGE_URI_RE.subn("", val)
        if count:
            vision_tokens += count * 1024
        return cleaned

    for idx, msg in enumerate(messages):
        content = msg.get("content")
        if isinstance(content, list):
            if normalized is None:
                normalized = list(messages[:idx])
            clean_blocks: list[Any] = []
            for block in content:
                if isinstance(block, dict):
                    btype = str(block.get("type") or "").lower()
                    if btype in _IMAGE_BLOCK_TYPES:
                        vision_tokens += 1024
                        clean_blocks.append({"type": "image_url"})
                        continue
                    text_val = block.get("text")
                    if isinstance(text_val, str) and "data:image/" in text_val:
                        clean_blocks.append({**block, "text": _strip_data_images(text_val)})
                        continue
                elif isinstance(block, str) and "data:image/" in block:
                    clean_blocks.append(_strip_data_images(block))
                    continue
                clean_blocks.append(block)
            normalized.append({**msg, "content": clean_blocks})
        elif isinstance(content, str) and "data:image/" in content:
            if normalized is None:
                normalized = list(messages[:idx])
            normalized.append({**msg, "content": _strip_data_images(content)})
        elif normalized is not None:
            normalized.append(msg)

    raw = json.dumps(normalized if normalized is not None else messages, ensure_ascii=False)
    return max(1, _rough_tokens(raw) + vision_tokens)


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
    # DashScope / Qwen
    "range of input length",
    "输入长度超过",
    "输入过长",
    "prompt超长",
    "token数超过限制",
    "上下文长度超过",
    "超过最大上下文",
    # Moonshot / Kimi
    "exceeded model token limit",
    "token limit:",
    # Doubao / Ark
    "exceed max message tokens",
    "exceeds max input tokens",
    # Bedrock / OpenRouter / OpenAI
    "input is too long for requested model",
    "string_above_max_length",
    "model_context_window_exceeded",
    # llama.cpp / SGLang / vLLM
    "exceeds the available context size",
    "exceed_context_size_error",
    "longer than the model's context length",
    "exceeds max_model_len",
    "maximum model length",
)

_OVERFLOW_ERROR_CODES = frozenset({
    "context_length_exceeded",
    "string_above_max_length",
    "model_context_window_exceeded",
    "exceed_context_size_error",
})


def is_context_overflow_error(exc: BaseException) -> bool:
    """Detect provider context-window / maximum-token overflow errors across cloud and local APIs."""
    # Walk exception cause chain (e.g. ModelRouterClient wrapping BadRequestError in RuntimeError)
    seen: set[int] = set()
    chain: list[BaseException] = []
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen and len(chain) < 4:
        seen.add(id(cur))
        chain.append(cur)
        cur = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)

    for item in chain:
        status_code = getattr(item, "status_code", None)
        if status_code is None:
            resp = getattr(item, "response", None)
            status_code = getattr(resp, "status_code", None) if resp is not None else None
        if status_code == 429:
            return False
        if status_code == 413:
            return True

    texts: list[str] = []
    codes: list[str] = []
    for item in chain:
        texts.append(str(item).lower())
        for attr in ("code", "type"):
            val = getattr(item, attr, None)
            if val is not None and val != "":
                codes.append(str(val).lower())

        body = getattr(item, "body", None)
        err: dict[str, Any] | None = None
        if isinstance(body, str) and body:
            texts.append(body.lower())
        elif isinstance(body, dict):
            err_obj = body.get("error")
            err = err_obj if isinstance(err_obj, dict) else body
            for k in ("code", "type"):
                v = err.get(k)
                if v is not None and v != "":
                    codes.append(str(v).lower())
            for k in ("message", "detail", "error_msg"):
                v = err.get(k)
                if v:
                    texts.append(str(v).lower())
            meta = err.get("metadata")
            if isinstance(meta, dict):
                raw = meta.get("raw")
                if isinstance(raw, str) and raw:
                    texts.append(raw.lower())
                elif isinstance(raw, dict):
                    texts.append(json.dumps(raw, ensure_ascii=False).lower())
        resp = getattr(item, "response", None)
        if resp is not None:
            rtxt = getattr(resp, "text", None)
            if isinstance(rtxt, str) and rtxt:
                texts.append(rtxt[:2000].lower())
            raw_body = getattr(resp, "json", None)
            if callable(raw_body):
                try:
                    payload = raw_body()
                except Exception:
                    payload = None
                if isinstance(payload, dict):
                    raw_err = payload.get("error") if isinstance(payload.get("error"), dict) else payload
                    for k in ("code", "type"):
                        v = raw_err.get(k)
                        if v is not None and v != "":
                            codes.append(str(v).lower())
        if isinstance(body, dict) and err is not body:
            if body.get("code") is not None and body.get("code") != "":
                codes.append(str(body.get("code")).lower())
            if body.get("message"):
                texts.append(str(body.get("message")).lower())

    if any(c in _OVERFLOW_ERROR_CODES or c == "413" for c in codes):
        return True
    return any(pat in txt for txt in texts for pat in _OVERFLOW_PATTERNS)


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


def _is_direct_anthropic_url(base_url: str) -> bool:
    """True only when targeting Anthropic's own API host directly (not OpenRouter/proxies)."""
    if not base_url:
        return False
    host = (urlparse(base_url).hostname or "").strip().lower().rstrip(".")
    return host == "anthropic.com" or host.endswith(".anthropic.com")


def _is_direct_openai_url(base_url: str) -> bool:
    """True only when targeting OpenAI's official API host directly."""
    if not base_url:
        return False
    host = (urlparse(base_url).hostname or "").strip().lower().rstrip(".")
    return host == "api.openai.com"


def supports_wire_reasoning_content(model: str, base_url: str = "") -> bool:
    """True for explicit or dynamically observed reasoning models that preserve `reasoning_content` on tool-call turns."""
    from forge_agent.core.model_limits import get_model_limits_registry

    known = get_model_limits_registry().get_known_limits(model, base_url=base_url)
    if known is not None and known.supports_reasoning is not None:
        return bool(known.supports_reasoning)
    m = (model or "").lower()
    return any(tok in m for tok in ("reasoner", "r1", "qwq", "thinking"))


def _prepare_wire_messages(
    messages: list[dict[str, Any]],
    *,
    keep_reasoning_content: bool,
    backfill_missing_reasoning: bool = False,
) -> list[dict[str, Any]]:
    """Strip or preserve (and optionally backfill) `reasoning_content` for wire compatibility."""
    if keep_reasoning_content:
        out: list[dict[str, Any]] = []
        for m in messages:
            copied = dict(m)
            if (
                backfill_missing_reasoning
                and copied.get("role") == "assistant"
                and copied.get("tool_calls")
                and ("reasoning_content" not in copied or copied["reasoning_content"] is None)
            ):
                copied["reasoning_content"] = ""
            out.append(copied)
        return out
    out = []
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


def _has_attachable_content(msg: dict[str, Any]) -> bool:
    content = msg.get("content")
    if isinstance(content, str):
        return bool(content)
    if isinstance(content, list):
        return any(isinstance(b, dict) for b in content)
    return False


def inject_anthropic_tools_cache_control(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a shallow-copied tool list with Anthropic ephemeral `cache_control` on the last tool."""
    if not tools:
        return []
    out = [dict(t) if isinstance(t, dict) else t for t in tools]
    if isinstance(out[-1], dict):
        out[-1] = {**out[-1], "cache_control": {"type": "ephemeral"}}
    return out


def inject_anthropic_cache_control(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Inject explicit Anthropic/OpenRouter prompt-caching breakpoints (frozen system prefix + recent boundary)."""
    if not messages:
        return []
    out = [dict(m) for m in messages]
    # 1. Mark leading static system prefix (up to 2 breakpoints).
    # Avoid wasting a breakpoint on a short messages[0] (<3600 chars, ~1024 tokens minimum on Anthropic)
    # when messages[1] is also a system message and the combined prefix reaches >= 3600 chars.
    sys0_len = len(str(out[0].get("content") or "")) if out[0].get("role") == "system" else 0
    sys1_len = (
        len(str(out[1].get("content") or ""))
        if len(out) > 1 and out[1].get("role") == "system"
        else 0
    )
    skip_sys0 = (
        len(out) > 1
        and out[0].get("role") == "system"
        and out[1].get("role") == "system"
        and sys0_len < 3600
        and (sys0_len + sys1_len) >= 3600
    )
    sys_marked = 0
    for idx, msg in enumerate(out):
        if msg.get("role") == "system" and sys_marked < 2:
            if idx == 0 and skip_sys0:
                continue
            out[idx] = _attach_ephemeral_cache(msg)
            sys_marked += 1
        elif msg.get("role") != "system":
            break
    # 2. Mark the latest eligible assistant/user turn so multi-step loops hit cache across steps.
    # Never convert role="tool" string content into an array (Anthropic OpenAI-compat proxies reject it
    # with HTTP 400), and skip ephemeral checklist messages that shift position between steps.
    for idx in range(len(out) - 1, -1, -1):
        role = out[idx].get("role")
        if role == "user" and isinstance(out[idx].get("content"), str) and out[idx]["content"].startswith("[Active Task Checklist]\n"):
            continue
        if role in {"assistant", "user"} and _has_attachable_content(out[idx]):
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
        max_tokens: int | None = None,
        max_transient_retries: int = 2,
        transient_backoff_sec: float = 0.8,
    ) -> None:
        from forge_agent.core.providers import (
            DEFAULT_COMPLETIONS_PATH,
            is_local_base_url,
            is_reasoning_only_temp_model,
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
        self.raw_base_url = clean_url
        self._api_key = clean_key
        self.completions_path = completions_path or DEFAULT_COMPLETIONS_PATH
        self.temperature = temperature
        self.max_tokens: int | None = (
            max_tokens
            if isinstance(max_tokens, int) and not isinstance(max_tokens, bool) and max_tokens > 0
            else None
        )
        self._wire_reasoning_override: bool | None = None
        self._backfill_missing_reasoning: bool = False
        self._disable_stream_options: bool = False
        self._disable_temperature: bool = False
        self._disable_anthropic_cache: bool = False
        self._disable_prompt_cache_key: bool = False
        self._use_max_completion_tokens: bool = is_reasoning_only_temp_model(clean_model)
        self.max_transient_retries: int = max(0, int(max_transient_retries))
        self.transient_backoff_sec: float = max(0.0, float(transient_backoff_sec))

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
            max_retries=0,
        )

    def _compute_transient_delay(self, exc: BaseException, attempt: int) -> float:
        """Compute bounded jittered backoff delay (respecting Retry-After header up to 15s)."""
        resp = getattr(exc, "response", None)
        headers = getattr(resp, "headers", None)
        if headers is not None and hasattr(headers, "get"):
            raw_ra = headers.get("retry-after") or headers.get("Retry-After")
            if raw_ra is not None:
                try:
                    return max(0.0, min(15.0, float(str(raw_ra).strip())))
                except ValueError:
                    pass
        if self.transient_backoff_sec <= 0:
            return 0.0
        base = self.transient_backoff_sec * (2**attempt)
        return min(15.0, base * random.uniform(0.75, 1.25))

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
        max_tokens: int | None = None,
        prompt_cache_key: str | None = None,
    ) -> LLMResponse:
        from forge_agent.core.providers import is_reasoning_only_temp_model

        start = time.perf_counter()
        use_anthropic_cache = (
            not self._disable_anthropic_cache
            and is_anthropic_model(self.model, self.base_url)
        )
        keep_reasoning = (
            supports_wire_reasoning_content(self.model, self.base_url)
            if self._wire_reasoning_override is None
            else self._wire_reasoning_override
        )
        sanitized_msgs = _prepare_wire_messages(
            messages,
            keep_reasoning_content=keep_reasoning,
            backfill_missing_reasoning=self._backfill_missing_reasoning,
        )
        wire_messages = (
            inject_anthropic_cache_control(sanitized_msgs) if use_anthropic_cache else sanitized_msgs
        )
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": wire_messages,
            "stream": True,
        }
        if not self._disable_stream_options:
            kwargs["stream_options"] = {"include_usage": True}
        if not self._disable_temperature and not is_reasoning_only_temp_model(self.model):
            kwargs["temperature"] = self.temperature

        effective_max_tokens = max_tokens if max_tokens is not None else self.max_tokens
        from forge_agent.core.model_limits import (
            calibrate_limits_from_error,
            get_model_limits_registry,
            is_vision_unsupported_error,
            observe_limits_from_usage,
        )

        limits_base_url = self.raw_base_url or self.base_url
        known_limits = get_model_limits_registry().get_known_limits(self.model, base_url=limits_base_url)
        probed_max_out = known_limits.max_output_tokens if known_limits is not None else None
        resolved_max_tokens: int | None = None
        if (
            isinstance(effective_max_tokens, int)
            and not isinstance(effective_max_tokens, bool)
            and effective_max_tokens > 0
        ):
            resolved_max_tokens = effective_max_tokens
            if probed_max_out and probed_max_out > 0:
                resolved_max_tokens = min(resolved_max_tokens, probed_max_out)
        elif effective_max_tokens is None and _is_direct_anthropic_url(self.base_url):
            resolved_max_tokens = (
                min(probed_max_out, 32_768) if (probed_max_out and probed_max_out > 0) else 8192
            )

        if resolved_max_tokens is not None:
            # D10: Pre-flight `input + max_tokens <= context_window` clamp for unified window pools
            if (
                known_limits is not None
                and known_limits.context_window
                and known_limits.context_window > 0
                and not (
                    known_limits.max_input_tokens
                    and known_limits.max_input_tokens > 0
                    and known_limits.max_input_tokens < known_limits.context_window
                )
            ):
                est_in = _rough_messages_tokens(sanitized_msgs) + (
                    _rough_tokens(json.dumps(tools, ensure_ascii=False)) if tools else 0
                )
                if est_in + resolved_max_tokens > known_limits.context_window:
                    resolved_max_tokens = min(
                        resolved_max_tokens,
                        max(512, known_limits.context_window - est_in - 512),
                    )
            out_param = "max_completion_tokens" if self._use_max_completion_tokens else "max_tokens"
            kwargs[out_param] = resolved_max_tokens

        clean_cache_key = (prompt_cache_key or "").strip() if isinstance(prompt_cache_key, str) else ""
        if clean_cache_key and not self._disable_prompt_cache_key and _is_direct_openai_url(self.base_url):
            kwargs["extra_body"] = {"prompt_cache_key": clean_cache_key}

        if tools:
            kwargs["tools"] = (
                inject_anthropic_tools_cache_control(tools) if use_anthropic_cache else tools
            )
            kwargs["tool_choice"] = "auto"

        stream: Any = None
        param_retries = 0
        transient_retries = 0
        # Track sticky compatibility flag toggles tentatively and commit them onto `self`
        # ONLY after `create(**kwargs)` actually succeeds, so unrelated 400s never poison the client.
        tentative_use_max_completion_tokens: bool | None = None
        tentative_disable_stream_options = False
        tentative_disable_temperature = False
        tentative_disable_prompt_cache_key = False
        tentative_disable_anthropic_cache = False
        tentative_wire_reasoning_override: bool | None = None
        tentative_backfill_missing_reasoning: bool | None = None
        tentative_supports_reasoning: bool | None = None
        while True:
            try:
                stream = await self._client.chat.completions.create(**kwargs)
                if tentative_use_max_completion_tokens is not None:
                    self._use_max_completion_tokens = tentative_use_max_completion_tokens
                if tentative_disable_stream_options:
                    self._disable_stream_options = True
                if tentative_disable_temperature:
                    self._disable_temperature = True
                if tentative_disable_prompt_cache_key:
                    self._disable_prompt_cache_key = True
                if tentative_disable_anthropic_cache:
                    self._disable_anthropic_cache = True
                if tentative_wire_reasoning_override is not None:
                    self._wire_reasoning_override = tentative_wire_reasoning_override
                if tentative_backfill_missing_reasoning is not None:
                    self._backfill_missing_reasoning = tentative_backfill_missing_reasoning
                if tentative_supports_reasoning is not None:
                    get_model_limits_registry().record_runtime_capability(
                        limits_base_url,
                        self.model,
                        supports_reasoning=tentative_supports_reasoning,
                    )
                break
            except BadRequestError as exc:
                # Self-calibrate exact model limits if the server disclosed context/input/output/vision bounds!
                calibrated = calibrate_limits_from_error(exc, model=self.model, base_url=limits_base_url)
                try:
                    setattr(exc, "_forge_calibrated", True)
                except Exception:
                    pass
                # Never swallow context-overflow or vision-unsupported errors into a redundant stream_options retry;
                # surface immediately so AgentHarness can run emergency compaction or strip images cleanly.
                if is_context_overflow_error(exc) or is_vision_unsupported_error(exc):
                    raise
                if param_retries >= 3:
                    raise
                param_retries += 1
                # Some OpenAI-compatible gateways reject stream_options, temperature (o-series/R1/GPT-5),
                # reasoning_content, prompt_cache_key, max_tokens/max_completion_tokens, or structured cache_control
                # — and strict gateways often report only one unsupported parameter per 400 response.
                # Adapt sequentially (bounded to 3 retries) and remember unsupported capabilities via sticky flags.
                exc_body = getattr(exc, "body", None)
                if isinstance(exc_body, dict):
                    err_low = f"{exc} {json.dumps(exc_body, ensure_ascii=False)}".lower()
                elif isinstance(exc_body, str) and exc_body:
                    err_low = f"{exc} {exc_body}".lower()
                else:
                    err_low = str(exc).lower()

                retried_change = False
                cur_use_max_completion_tokens = (
                    self._use_max_completion_tokens
                    if tentative_use_max_completion_tokens is None
                    else tentative_use_max_completion_tokens
                )
                # D1: Automatically adapt between `max_tokens` and `max_completion_tokens`
                if "max_tokens" in kwargs and "max_completion_tokens" in err_low:
                    old_val = kwargs.pop("max_tokens")
                    tentative_use_max_completion_tokens = True
                    kwargs["max_completion_tokens"] = old_val
                    retried_change = True
                elif (
                    cur_use_max_completion_tokens
                    and "max_completion_tokens" in kwargs
                    and "max_completion_tokens" in err_low
                    and not (calibrated is not None and calibrated.max_output_tokens)
                    and any(
                        tok in err_low
                        for tok in (
                            "unknown",
                            "unsupported",
                            "unrecognized",
                            "not supported",
                            "not allowed",
                            "not permitted",
                            "extra",
                            "unexpected",
                            "invalid parameter",
                            "invalid field",
                            "use 'max_tokens'",
                            'use "max_tokens"',
                            "use `max_tokens`",
                        )
                    )
                ):
                    old_val = kwargs.pop("max_completion_tokens")
                    tentative_use_max_completion_tokens = False
                    kwargs["max_tokens"] = old_val
                    retried_change = True

                if calibrated is not None and calibrated.max_output_tokens:
                    for out_key in ("max_tokens", "max_completion_tokens"):
                        if out_key in kwargs and int(kwargs[out_key]) > calibrated.max_output_tokens:
                            kwargs[out_key] = calibrated.max_output_tokens
                            retried_change = True

                # A retry for temperature or content format should still collect usage.
                if (
                    "stream_options" in err_low
                    or "include_usage" in err_low
                    or not any(
                        key in err_low
                        for key in (
                            "temperature",
                            "reasoning_content",
                            "cache_control",
                            "prompt_cache_key",
                            "max_tokens",
                            "max_completion_tokens",
                        )
                    )
                ):
                    if "stream_options" in kwargs:
                        kwargs.pop("stream_options", None)
                        tentative_disable_stream_options = True
                        retried_change = True

                if "temperature" in err_low and "temperature" in kwargs:
                    kwargs.pop("temperature", None)
                    tentative_disable_temperature = True
                    retried_change = True

                if "prompt_cache_key" in err_low and "extra_body" in kwargs:
                    extra = dict(kwargs["extra_body"])
                    if "prompt_cache_key" in extra:
                        extra.pop("prompt_cache_key", None)
                        tentative_disable_prompt_cache_key = True
                        if extra:
                            kwargs["extra_body"] = extra
                        else:
                            kwargs.pop("extra_body", None)
                        retried_change = True

                disable_cache_now = use_anthropic_cache and (
                    "cache_control" in err_low
                    or (
                        "temperature" not in err_low
                        and "stream_options" not in err_low
                        and "include_usage" not in err_low
                        and "reasoning_content" not in err_low
                        and "max_tokens" not in err_low
                        and "max_completion_tokens" not in err_low
                    )
                )
                if disable_cache_now:
                    tentative_disable_anthropic_cache = True
                    use_anthropic_cache = False
                    kwargs["messages"] = sanitized_msgs
                    if tools:
                        kwargs["tools"] = tools
                    retried_change = True

                if "reasoning_content" in err_low:
                    needs_reasoning = (
                        "missing" in err_low
                        or "required" in err_low
                        or ("must" in err_low and "must not" not in err_low)
                    )
                    target_keep = bool(needs_reasoning)
                    tentative_wire_reasoning_override = target_keep
                    tentative_backfill_missing_reasoning = target_keep
                    tentative_supports_reasoning = target_keep
                    retried_msgs = _prepare_wire_messages(
                        messages,
                        keep_reasoning_content=target_keep,
                        backfill_missing_reasoning=target_keep,
                    )
                    kwargs["messages"] = (
                        inject_anthropic_cache_control(retried_msgs) if use_anthropic_cache else retried_msgs
                    )
                    retried_change = True

                if not retried_change:
                    raise
            except (RateLimitError, InternalServerError, APIConnectionError, APITimeoutError, httpx.RemoteProtocolError) as exc:
                if transient_retries >= self.max_transient_retries:
                    raise
                delay = self._compute_transient_delay(exc, transient_retries)
                transient_retries += 1
                if delay > 0:
                    await asyncio.sleep(delay)
            except APIStatusError as exc:
                calibrate_limits_from_error(exc, model=self.model, base_url=limits_base_url)
                try:
                    setattr(exc, "_forge_calibrated", True)
                except Exception:
                    pass
                status = getattr(exc, "status_code", None)
                if status in {429, 500, 502, 503, 504} and transient_retries < self.max_transient_retries:
                    delay = self._compute_transient_delay(exc, transient_retries)
                    transient_retries += 1
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                raise
            except Exception as exc:
                calibrate_limits_from_error(exc, model=self.model, base_url=limits_base_url)
                try:
                    setattr(exc, "_forge_calibrated", True)
                except Exception:
                    pass
                raise
        if stream is None:
            raise RuntimeError("LLM completion stream was not initialized.")

        try:
            content_parts: list[str] = []
            reasoning_parts: list[str] = []
            structured_reasoning_seen = False
            think_state = "init"  # "init" | "inside" | "done"
            think_buf = ""
            tc_acc: dict[int, dict[str, str]] = {}
            next_slot = 0
            index_to_slot: dict[int, int] = {}
            prompt_tokens = 0
            completion_tokens = 0
            cached_tokens = 0
            cache_reported = False
            finish_reason = "stop"
            response_model = ""

            async def _emit_content(text: str) -> None:
                if not text:
                    return
                content_parts.append(text)
                if on_delta is not None:
                    await on_delta(text)

            async def _emit_reasoning(text: str) -> None:
                if not text:
                    return
                reasoning_parts.append(text)
                if on_reasoning_delta is not None:
                    await on_reasoning_delta(text)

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

                # Extract reasoning/thinking deltas across DeepSeek-R1 (`reasoning_content`),
                # QwQ/OpenRouter (`reasoning`), and Anthropic/Ollama/vLLM proxies (`thinking`).
                r_delta = (
                    getattr(delta, "reasoning_content", None)
                    or getattr(delta, "reasoning", None)
                    or getattr(delta, "thinking", None)
                )
                if not r_delta and hasattr(delta, "model_extra") and isinstance(delta.model_extra, dict):
                    r_delta = (
                        delta.model_extra.get("reasoning_content")
                        or delta.model_extra.get("reasoning")
                        or delta.model_extra.get("thinking")
                    )
                if isinstance(r_delta, dict):
                    r_delta = r_delta.get("text") or r_delta.get("thinking") or r_delta.get("content") or ""
                if r_delta:
                    structured_reasoning_seen = True
                    if think_state == "init" and think_buf:
                        await _emit_content(think_buf)
                        think_buf = ""
                    think_state = "done"
                    await _emit_reasoning(str(r_delta))

                if delta.content:
                    if think_state == "done":
                        await _emit_content(delta.content)
                    elif think_state == "init":
                        think_buf += delta.content
                        stripped = think_buf.lstrip()
                        if not stripped:
                            if len(think_buf) > 16:
                                await _emit_content(think_buf)
                                think_buf = ""
                                think_state = "done"
                        elif "<think>".startswith(stripped) and len(stripped) < len("<think>"):
                            pass
                        elif stripped.startswith("<think>"):
                            think_state = "inside"
                            after_open = stripped[len("<think>") :]
                            think_buf = after_open
                            close_idx = think_buf.find("</think>")
                            if close_idx != -1:
                                thought_piece = think_buf[:close_idx]
                                rest = think_buf[close_idx + len("</think>") :].lstrip("\r\n")
                                think_buf = ""
                                think_state = "done"
                                await _emit_reasoning(thought_piece)
                                await _emit_content(rest)
                            elif len(think_buf) > 7:
                                await _emit_reasoning(think_buf[:-7])
                                think_buf = think_buf[-7:]
                        else:
                            await _emit_content(think_buf)
                            think_buf = ""
                            think_state = "done"
                    else:  # think_state == "inside"
                        think_buf += delta.content
                        close_idx = think_buf.find("</think>")
                        if close_idx != -1:
                            thought_piece = think_buf[:close_idx]
                            rest = think_buf[close_idx + len("</think>") :].lstrip("\r\n")
                            think_buf = ""
                            think_state = "done"
                            await _emit_reasoning(thought_piece)
                            await _emit_content(rest)
                        elif len(think_buf) > 7:
                            await _emit_reasoning(think_buf[:-7])
                            think_buf = think_buf[-7:]

                if delta.tool_calls:
                    for tc in delta.tool_calls:
                        tc_index = getattr(tc, "index", None)
                        tc_id = getattr(tc, "id", None) or ""
                        if tc_index is not None:
                            slot = index_to_slot.get(tc_index)
                            if slot is None:
                                slot = next_slot
                                next_slot += 1
                                index_to_slot[tc_index] = slot
                            elif tc_id and tc_acc[slot]["id"] and tc_id != tc_acc[slot]["id"]:
                                slot = next_slot
                                next_slot += 1
                                index_to_slot[tc_index] = slot
                        else:
                            if not tc_acc or (tc_id and tc_id != tc_acc[next_slot - 1]["id"]):
                                slot = next_slot
                                next_slot += 1
                            else:
                                slot = next_slot - 1
                        entry = tc_acc.setdefault(
                            slot, {"id": "", "name": "", "arguments": ""}
                        )
                        if tc_id:
                            entry["id"] = tc_id
                        if tc.function and tc.function.name:
                            entry["name"] += tc.function.name
                        if tc.function and tc.function.arguments:
                            entry["arguments"] += tc.function.arguments

            if think_buf:
                if think_state == "inside":
                    await _emit_reasoning(think_buf)
                else:
                    await _emit_content(think_buf)

            content = "".join(content_parts)
            reasoning_content = "".join(reasoning_parts)

            # D2: Dynamically learn structured reasoning capability when observed live
            if structured_reasoning_seen and reasoning_content and self._wire_reasoning_override is None:
                self._wire_reasoning_override = True
                get_model_limits_registry().record_runtime_capability(
                    limits_base_url,
                    self.model,
                    supports_reasoning=True,
                )

            parsed_calls: list[ToolCall] = []
            for idx in sorted(tc_acc.keys()):
                entry = tc_acc[idx]
                raw_args = entry["arguments"] or "{}"
                native_dict_ok = False
                try:
                    native_parsed = json.loads(raw_args)
                    if isinstance(native_parsed, dict):
                        native_dict_ok = True
                        args_dict: dict[str, Any] = native_parsed
                        ok = True
                except json.JSONDecodeError:
                    pass
                if not native_dict_ok:
                    args_dict, ok = repair_tool_arguments_json(raw_args)

                if native_dict_ok:
                    wire_raw_args = raw_args
                elif ok:
                    wire_raw_args = json.dumps(args_dict, ensure_ascii=False)
                else:
                    wire_raw_args = "{}"

                parsed_calls.append(
                    ToolCall(
                        id=entry["id"] or f"call_{uuid.uuid4().hex[:8]}",
                        name=entry["name"],
                        arguments=args_dict,
                        raw_arguments=wire_raw_args,
                    )
                )

            latency_ms = int((time.perf_counter() - start) * 1000)
            # Self-heal stale probed/calibrated limits using server-reported usage (before client rough estimates)
            if prompt_tokens > 0 or completion_tokens > 0:
                observe_limits_from_usage(
                    limits_base_url,
                    self.model,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                )
            if prompt_tokens == 0:
                prompt_tokens = _rough_messages_tokens(messages)
                if tools:
                    prompt_tokens += _rough_tokens(json.dumps(tools, ensure_ascii=False))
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
        finally:
            # Close SSE stream on cancellation or callback error so HTTP connections are released cleanly.
            closer = getattr(stream, "close", None)
            if callable(closer):
                try:
                    res = closer()
                    import inspect as _inspect
                    if _inspect.isawaitable(res):
                        await res
                except BaseException:
                    pass
