"""Dynamic model capability discovery (context window, max input, max output),
in-memory/DB-synced caching, and runtime error self-calibration.

Precedence (highest -> lowest):
  1. `user_override`    — Explicitly configured per-model limits in ProviderStore / UI.
  2. `error_calibrated` — Exact limit extracted at runtime from a live provider error message.
  3. `api_probe`        — Live HTTP discovery via `(base_url, api_key, model)` (`/models/{id}`,
                          `/models`, local `/api/show`, `/api/v0/models`, `/model/info`).
  4. `fallback_estimate`— Last-resort local heuristic when the remote API does not expose limits.
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal
from urllib.parse import quote, urlparse

import httpx

LimitSource = Literal["user_override", "error_calibrated", "api_probe", "fallback_estimate"]

# Models with context window < 512k skip the 50%-60% early compaction ratio and instead
# use high-watermark compaction (min(85%, effective_input - output_reserve)) so tight
# context windows are not prematurely halved.
COMPACT_RATIO_MIN_WINDOW = 512_000

_POSITIVE_CACHE_TTL_SEC = 3600.0
_NEGATIVE_CACHE_TTL_SEC = 600.0
_MIN_VALID_CONTEXT = 1_024
_MAX_VALID_CONTEXT = 50_000_000
_MIN_VALID_OUTPUT = 64
_MAX_VALID_OUTPUT = 4_000_000


def _to_pos_int(val: Any, *, lo: int = 1, hi: int = _MAX_VALID_CONTEXT) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if lo <= val <= hi else None
    if isinstance(val, float) and val.is_integer():
        iv = int(val)
        return iv if lo <= iv <= hi else None
    if isinstance(val, str):
        s = val.strip().replace(",", "").replace("_", "")
        if not s:
            return None
        try:
            iv = int(s)
            return iv if lo <= iv <= hi else None
        except ValueError:
            return None
    return None


def normalize_base_url_key(base_url: str) -> str:
    """Normalize a provider base_url into a stable lookup key (unifying optional trailing `/v1`)."""
    raw = (base_url or "").strip().rstrip("/")
    if not raw:
        return ""
    for tail in ("/chat/completions", "/completions", "/models"):
        if raw.lower().endswith(tail):
            raw = raw[: -len(tail)].rstrip("/")
    if raw.lower().endswith("/v1"):
        raw = raw[:-3].rstrip("/")
    try:
        parsed = urlparse(raw)
        if parsed.scheme and parsed.netloc:
            scheme = parsed.scheme.lower()
            netloc = parsed.netloc.lower()
            path = (parsed.path or "").rstrip("/")
            if path.lower().endswith("/v1"):
                path = path[:-3].rstrip("/")
            return f"{scheme}://{netloc}{path}"
    except ValueError:
        pass
    return raw.lower()


def _origin_of(base_url: str) -> str:
    try:
        parsed = urlparse((base_url or "").strip())
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    except ValueError:
        pass
    return ""


def _normalize_model_key(model: str) -> str:
    m = (model or "").strip()
    if m.startswith("models/") and len(m) > 7:
        m = m[7:]
    return m.lower()


@dataclass(slots=True)
class ModelLimits:
    context_window: int | None = None
    max_input_tokens: int | None = None
    max_output_tokens: int | None = None
    supports_vision: bool | None = None
    supports_reasoning: bool | None = None
    supports_tools: bool | None = None
    source: LimitSource = "fallback_estimate"
    fetched_at: float = 0.0
    model: str = ""
    base_url: str = ""
    detail: str = ""

    def effective_context_window(self) -> int | None:
        if self.context_window and self.context_window > 0:
            return self.context_window
        if self.max_input_tokens and self.max_input_tokens > 0:
            return self.max_input_tokens
        return None

    def effective_input_limit(self) -> int | None:
        if self.max_input_tokens and self.max_input_tokens > 0:
            if self.context_window and self.context_window > 0:
                return min(self.max_input_tokens, self.context_window)
            return self.max_input_tokens
        return self.context_window if (self.context_window and self.context_window > 0) else None

    def has_numeric_limits(self) -> bool:
        return bool(
            (self.context_window and self.context_window > 0)
            or (self.max_input_tokens and self.max_input_tokens > 0)
            or (self.max_output_tokens and self.max_output_tokens > 0)
        )

    def has_capabilities(self) -> bool:
        return (
            self.supports_vision is not None
            or self.supports_reasoning is not None
            or self.supports_tools is not None
        )

    def has_any_limit(self) -> bool:
        return self.has_numeric_limits() or self.has_capabilities()

    def has_complete_limits(self) -> bool:
        return bool(self.effective_context_window() and self.max_output_tokens)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contextWindow": self.context_window,
            "maxInputTokens": self.max_input_tokens,
            "maxOutputTokens": self.max_output_tokens,
            "context_window": self.context_window,
            "max_input_tokens": self.max_input_tokens,
            "max_output_tokens": self.max_output_tokens,
            "supportsVision": self.supports_vision,
            "supportsReasoning": self.supports_reasoning,
            "supportsTools": self.supports_tools,
            "supports_vision": self.supports_vision,
            "supports_reasoning": self.supports_reasoning,
            "supports_tools": self.supports_tools,
            "source": self.source,
            "fetchedAt": self.fetched_at,
            "model": self.model,
            "baseUrl": self.base_url,
            "detail": self.detail,
        }

    def to_storage_dict(self) -> dict[str, Any]:
        """Compact JSON-serializable representation for SQLite `model_limits_json`."""
        out: dict[str, Any] = {"source": self.source}
        if self.context_window is not None:
            out["contextWindow"] = int(self.context_window)
        if self.max_input_tokens is not None:
            out["maxInputTokens"] = int(self.max_input_tokens)
        if self.max_output_tokens is not None:
            out["maxOutputTokens"] = int(self.max_output_tokens)
        if self.supports_vision is not None:
            out["supportsVision"] = bool(self.supports_vision)
        if self.supports_reasoning is not None:
            out["supportsReasoning"] = bool(self.supports_reasoning)
        if self.supports_tools is not None:
            out["supportsTools"] = bool(self.supports_tools)
        if self.fetched_at:
            out["fetchedAt"] = round(float(self.fetched_at), 3)
        if self.detail:
            out["detail"] = self.detail[:160]
        return out

    @classmethod
    def from_dict(
        cls,
        raw: Any,
        *,
        model: str = "",
        base_url: str = "",
        default_source: LimitSource = "user_override",
    ) -> ModelLimits | None:
        if not isinstance(raw, dict):
            return None
        ctx = _to_pos_int(
            raw.get("contextWindow") if raw.get("contextWindow") is not None else raw.get("context_window"),
            lo=_MIN_VALID_CONTEXT,
        )
        max_in = _to_pos_int(
            raw.get("maxInputTokens") if raw.get("maxInputTokens") is not None else raw.get("max_input_tokens"),
            lo=_MIN_VALID_CONTEXT,
        )
        max_out = _to_pos_int(
            raw.get("maxOutputTokens") if raw.get("maxOutputTokens") is not None else raw.get("max_output_tokens"),
            lo=_MIN_VALID_OUTPUT,
            hi=_MAX_VALID_OUTPUT,
        )

        def _opt_bool(camel: str, snake: str) -> bool | None:
            v = raw.get(camel) if camel in raw else raw.get(snake)
            return v if isinstance(v, bool) else None

        sv = _opt_bool("supportsVision", "supports_vision")
        sr = _opt_bool("supportsReasoning", "supports_reasoning")
        st = _opt_bool("supportsTools", "supports_tools")
        if ctx is None and max_in is None and max_out is None and sv is None and sr is None and st is None:
            return None
        src_raw = str(raw.get("source") or default_source).strip()
        src: LimitSource = (
            src_raw  # type: ignore[assignment]
            if src_raw in {"user_override", "error_calibrated", "api_probe", "fallback_estimate"}
            else default_source
        )
        fetched_raw = raw.get("fetchedAt", raw.get("fetched_at", 0.0))
        try:
            fetched_at = float(fetched_raw or 0.0)
        except (TypeError, ValueError):
            fetched_at = 0.0
        return cls(
            context_window=ctx,
            max_input_tokens=max_in,
            max_output_tokens=max_out,
            supports_vision=sv,
            supports_reasoning=sr,
            supports_tools=st,
            source=src,
            fetched_at=fetched_at,
            model=model or str(raw.get("model") or ""),
            base_url=base_url or str(raw.get("baseUrl") or raw.get("base_url") or ""),
            detail=str(raw.get("detail") or ""),
        )


def merge_limits(primary: ModelLimits | None, secondary: ModelLimits | None) -> ModelLimits | None:
    """Merge two ModelLimits where `primary` fields win and `secondary` fills missing fields.

    Important: when an authoritative `user_override` or `error_calibrated` explicitly sets
    `context_window` without `max_input_tokens`, never inherit a stale lower-priority
    `max_input_tokens` that would silently cap the authoritative limit.
    """
    if primary is None:
        return secondary
    if secondary is None:
        return primary
    inherit_max_in = not (
        primary.source in {"user_override", "error_calibrated"}
        and primary.context_window is not None
        and primary.max_input_tokens is None
    )
    merged_ctx = primary.context_window if primary.context_window is not None else secondary.context_window
    merged_in = (
        primary.max_input_tokens
        if primary.max_input_tokens is not None
        else (secondary.max_input_tokens if inherit_max_in else None)
    )
    if (
        primary.source in {"user_override", "error_calibrated"}
        and primary.max_input_tokens is not None
        and merged_ctx is not None
        and merged_ctx < primary.max_input_tokens
    ):
        merged_ctx = primary.max_input_tokens
    if (
        primary.source == "error_calibrated"
        and primary.context_window is not None
        and merged_in is not None
        and primary.max_input_tokens is None
        and merged_in < primary.context_window
    ):
        merged_in = None
    return ModelLimits(
        context_window=merged_ctx,
        max_input_tokens=merged_in,
        max_output_tokens=primary.max_output_tokens if primary.max_output_tokens is not None else secondary.max_output_tokens,
        supports_vision=primary.supports_vision if primary.supports_vision is not None else secondary.supports_vision,
        supports_reasoning=primary.supports_reasoning if primary.supports_reasoning is not None else secondary.supports_reasoning,
        supports_tools=primary.supports_tools if primary.supports_tools is not None else secondary.supports_tools,
        source=primary.source,
        fetched_at=max(primary.fetched_at, secondary.fetched_at),
        model=primary.model or secondary.model,
        base_url=primary.base_url or secondary.base_url,
        detail=primary.detail or secondary.detail,
    )


def _pick_int(dicts: list[dict[str, Any]], keys: tuple[str, ...], *, lo: int, hi: int) -> int | None:
    for d in dicts:
        for k in keys:
            if k in d:
                val = _to_pos_int(d.get(k), lo=lo, hi=hi)
                if val is not None:
                    return val
    return None


_OLLAMA_NUM_CTX_RE = re.compile(r"\bnum_ctx\s+(\d+)\b", re.IGNORECASE)


def extract_limits_from_model_payload(
    entry: Any,
    *,
    model: str = "",
    base_url: str = "",
    detail: str = "api_probe",
) -> ModelLimits | None:
    """Extract normalized `(context_window, max_input_tokens, max_output_tokens)` from a model metadata object.

    Supports OpenRouter, vLLM, SGLang, LiteLLM, LM Studio, Ollama `/api/show`, Gemini,
    SiliconFlow, DashScope, Together, Fireworks, DeepInfra, OneAPI/NewAPI, and similar gateways.
    """
    if not isinstance(entry, dict):
        return None

    # Gather primary + nested capability dicts in breadth-first priority order (up to depth 3),
    # supporting OpenRouter `top_provider`, LiteLLM `model_info`, OneAPI/NewAPI `limits`/`meta`, etc.
    # IMPORTANT: Explicitly skip generation/sampling default preset dicts (e.g. Alibaba Cloud MaaS
    # `extra_info.default_envs` containing `seed`, `temperature`, `top_p`, `num_beams`, `stop_words_list`
    # alongside a stale boilerplate `131072/129024/8192` template across 1M-context models).
    _priority_subkeys = (
        "top_provider",
        "limits",
        "model_info",
        "extra_info",
        "capabilities",
        "architecture",
        "meta",
        "metadata",
        "spec",
        "config",
        "parameters",
        "data",
    )
    _skip_subkeys = {
        "pricing",
        "permission",
        "permissions",
        "rates",
        "costs",
        "default_envs",
        "default_params",
        "default_parameters",
        "generation_config",
        "default_generation_config",
        "sampling_params",
    }
    _sampling_preset_keys = {
        "temperature",
        "top_p",
        "top_k",
        "do_sample",
        "num_beams",
        "seed",
        "repetition_penalty",
        "presence_penalty",
        "frequency_penalty",
        "length_penalty",
        "stop_words_list",
        "early_stopping",
        "best_of",
    }
    _hard_capacity_keys = {
        "loaded_context_length",
        "context_length",
        "max_context_length",
        "max_model_len",
        "context_window",
        "n_ctx",
        "max_seq_len",
        "max_sequence_length",
        "max_total_tokens",
        "context_size",
        "inputtokenlimit",
        "input_token_limit",
    }

    def _is_sampling_preset_dict(d: dict[str, Any]) -> bool:
        low_keys = {str(k).lower() for k in d.keys()}
        if low_keys & _hard_capacity_keys:
            return False
        return len(low_keys & _sampling_preset_keys) >= 2

    nested_dicts: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    queue: list[tuple[dict[str, Any], int]] = [(entry, 0)]
    while queue:
        cur, depth = queue.pop(0)
        if id(cur) in seen_ids:
            continue
        seen_ids.add(id(cur))
        if depth > 0 and _is_sampling_preset_dict(cur):
            continue
        nested_dicts.append(cur)
        if depth >= 3:
            continue
        for sub_key in _priority_subkeys:
            if sub_key.lower() in _skip_subkeys:
                continue
            sub = cur.get(sub_key)
            if isinstance(sub, dict) and id(sub) not in seen_ids:
                queue.append((sub, depth + 1))
        for k, v in cur.items():
            if k in _priority_subkeys or str(k).lower() in _skip_subkeys:
                continue
            if isinstance(v, dict) and id(v) not in seen_ids:
                queue.append((v, depth + 1))

    ctx = _pick_int(
        nested_dicts,
        (
            "loaded_context_length",
            "context_length",
            "max_context_length",
            "max_model_len",
            "context_window",
            "n_ctx",
            "max_seq_len",
            "max_sequence_length",
            "max_total_tokens",
            "context_size",
        ),
        lo=_MIN_VALID_CONTEXT,
        hi=_MAX_VALID_CONTEXT,
    )

    max_in = _pick_int(
        nested_dicts,
        (
            "max_input_tokens",
            "input_token_limit",
            "inputTokenLimit",
            "max_prompt_tokens",
            "max_input_length",
            "input_tokens",
        ),
        lo=_MIN_VALID_CONTEXT,
        hi=_MAX_VALID_CONTEXT,
    )

    max_out = _pick_int(
        nested_dicts,
        (
            "max_output_tokens",
            "max_completion_tokens",
            "output_token_limit",
            "outputTokenLimit",
            "max_output_length",
            "max_generation_tokens",
            "output_tokens",
        ),
        lo=_MIN_VALID_OUTPUT,
        hi=_MAX_VALID_OUTPUT,
    )

    # Ollama `/api/show`: `model_info["<arch>.context_length"]` and runtime `parameters: "num_ctx 65536"`
    model_info = entry.get("model_info")
    if isinstance(model_info, dict) and ctx is None:
        for k, v in model_info.items():
            if isinstance(k, str) and k.endswith(".context_length"):
                val = _to_pos_int(v, lo=_MIN_VALID_CONTEXT, hi=_MAX_VALID_CONTEXT)
                if val is not None:
                    ctx = val
                    break
    params_raw = entry.get("parameters")
    if isinstance(params_raw, str):
        m_ctx = _OLLAMA_NUM_CTX_RE.search(params_raw)
        if m_ctx:
            runtime_ctx = _to_pos_int(m_ctx.group(1), lo=_MIN_VALID_CONTEXT, hi=_MAX_VALID_CONTEXT)
            if runtime_ctx is not None:
                ctx = runtime_ctx

    # Disambiguate generic `max_tokens`:
    # - Gateways that expose `max_tokens` as total context window alongside explicit `max_input_tokens`
    #   + `max_output_tokens` (where `max_tokens >= max_input_tokens > max_output_tokens`) use
    #   `max_tokens` as total context window.
    # - Gateways that expose `max_input_tokens` + `max_tokens` (without `max_output_tokens` or `context_length`)
    #   where `max_tokens > max_input_tokens` use `max_tokens` as the total context window, NOT max output.
    # - Other gateways expose `max_tokens` as max_output when `context_length` or `max_input_tokens` is present.
    used_max_tokens_as_ctx = False
    if ctx is None and max_out is not None:
        raw_ctx_mt = _pick_int(nested_dicts, ("max_tokens",), lo=_MIN_VALID_CONTEXT, hi=_MAX_VALID_CONTEXT)
        if raw_ctx_mt is not None and raw_ctx_mt > max_out and (max_in is None or raw_ctx_mt >= max_in):
            ctx = raw_ctx_mt
            used_max_tokens_as_ctx = True
    elif ctx is None and max_in is not None and max_out is None:
        raw_ctx_mt = _pick_int(nested_dicts, ("max_tokens",), lo=_MIN_VALID_CONTEXT, hi=_MAX_VALID_CONTEXT)
        if raw_ctx_mt is not None and raw_ctx_mt > max_in:
            ctx = raw_ctx_mt
            used_max_tokens_as_ctx = True
    if max_out is None and not used_max_tokens_as_ctx:
        raw_mt = _pick_int(nested_dicts, ("max_tokens",), lo=_MIN_VALID_OUTPUT, hi=_MAX_VALID_OUTPUT)
        if raw_mt is not None:
            if ctx is not None and raw_mt <= ctx:
                max_out = raw_mt
            elif max_in is not None and raw_mt <= max_in:
                max_out = raw_mt

    # Gemini-style: inputTokenLimit + outputTokenLimit without explicit context_length
    if ctx is None and max_in is not None:
        ctx = max_in

    # Extract optional multimodal / reasoning / tool-calling capabilities from API metadata
    supports_vision: bool | None = None
    supports_reasoning: bool | None = None
    supports_tools: bool | None = None

    for d in nested_dicts:
        if supports_vision is None:
            for vk in ("supports_vision", "vision", "multimodal", "supports_image_input", "image_input"):
                v = d.get(vk)
                if isinstance(v, bool):
                    supports_vision = v
                    break
        if supports_vision is None:
            for mk in ("input_modalities", "modalities"):
                mv = d.get(mk)
                if isinstance(mv, list) and mv:
                    lower_items = {str(x).strip().lower() for x in mv if x}
                    if lower_items & {"image", "vision", "video", "multimodal"}:
                        supports_vision = True
                    elif lower_items == {"text"}:
                        supports_vision = False
                    break
            if supports_vision is None and isinstance(d.get("modality"), str) and d["modality"].strip():
                mod_str = d["modality"].strip().lower()
                in_part = mod_str.split("->", 1)[0]
                if "image" in in_part or "vision" in in_part:
                    supports_vision = True
                elif in_part.strip() == "text":
                    supports_vision = False

        if supports_reasoning is None:
            for rk in ("supports_reasoning", "reasoning", "supports_thinking", "thinking"):
                rv = d.get(rk)
                if isinstance(rv, bool):
                    supports_reasoning = rv
                    break

        if supports_tools is None:
            for tk in ("supports_function_calling", "supports_tools", "tool_use", "function_calling"):
                tv = d.get(tk)
                if isinstance(tv, bool):
                    supports_tools = tv
                    break

        caps_list = d.get("capabilities")
        if isinstance(caps_list, list) and caps_list:
            cap_set = {str(x).strip().lower() for x in caps_list if x}
            if supports_vision is None and ("vision" in cap_set or "image" in cap_set):
                supports_vision = True
            if supports_reasoning is None and ("thinking" in cap_set or "reasoning" in cap_set):
                supports_reasoning = True
            if supports_tools is None and ("tools" in cap_set or "function_calling" in cap_set):
                supports_tools = True

        sp_list = d.get("supported_parameters")
        if isinstance(sp_list, list) and sp_list:
            sp_set = {str(x).strip().lower() for x in sp_list if x}
            if supports_reasoning is None and (sp_set & {"reasoning", "include_reasoning"}):
                supports_reasoning = True
            if supports_tools is None and ("tools" in sp_set):
                supports_tools = True

    if (
        ctx is None
        and max_in is None
        and max_out is None
        and supports_vision is None
        and supports_reasoning is None
        and supports_tools is None
    ):
        return None

    # Sanity guard: max_output_tokens cannot exceed context_window unless separate input/output pools
    if ctx is not None and max_out is not None and max_in is None and max_out > ctx:
        max_out = None

    resolved_model = model or str(
        entry.get("id") or entry.get("model_name") or entry.get("model") or entry.get("name") or ""
    ).strip()
    if resolved_model.startswith("models/") and len(resolved_model) > 7:
        resolved_model = resolved_model[7:]

    return ModelLimits(
        context_window=ctx,
        max_input_tokens=max_in,
        max_output_tokens=max_out,
        supports_vision=supports_vision,
        supports_reasoning=supports_reasoning,
        supports_tools=supports_tools,
        source="api_probe",
        fetched_at=time.time(),
        model=resolved_model,
        base_url=base_url,
        detail=detail,
    )


def extract_model_limits_map(
    payload: Any,
    *,
    base_url: str = "",
    detail: str = "GET /models",
) -> dict[str, ModelLimits]:
    """Parse a `/models`, `/api/v0/models`, or LiteLLM `/model/info` response into `{model_id: ModelLimits}`."""
    entries: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        for key in ("data", "models"):
            arr = payload.get(key)
            if isinstance(arr, list):
                entries.extend(item for item in arr if isinstance(item, dict))
        if not entries and any(k in payload for k in ("id", "model_name", "model_info", "context_length", "max_model_len", "inputTokenLimit")):
            entries.append(payload)
    elif isinstance(payload, list):
        entries.extend(item for item in payload if isinstance(item, dict))

    result: dict[str, ModelLimits] = {}
    for entry in entries:
        mid = str(
            entry.get("id")
            or entry.get("model_name")
            or entry.get("model")
            or entry.get("name")
            or ""
        ).strip()
        if mid.startswith("models/") and len(mid) > 7:
            mid = mid[7:]
        if not mid:
            continue
        limits = extract_limits_from_model_payload(entry, model=mid, base_url=base_url, detail=detail)
        if limits is not None:
            result[mid] = limits
    return result


# ---- Runtime error self-calibration patterns ----
_ERR_MAX_INPUT_PATTERNS: tuple[re.Pattern[str], ...] = (
    # DashScope / Aliyun Qwen: "Range of input length should be [1, 1048576]"
    re.compile(r"range\s+of\s+input\s+length\s+should\s+be\s*\[\s*[\d,]+\s*,\s*([\d,]+)\s*\]", re.IGNORECASE),
    re.compile(r"input\s+(?:token\s+)?length[^0-9]{0,40}(?:max|limit|exceeds?)[^0-9]{0,20}([\d,]{4,12})", re.IGNORECASE),
    re.compile(r"输入(?:长度|token)[^0-9]{0,20}(?:不能超过|超过最大限制|上限为?)[^0-9]{0,12}([\d,]{4,12})", re.IGNORECASE),
)

_ERR_CONTEXT_WINDOW_PATTERNS: tuple[re.Pattern[str], ...] = (
    # OpenAI / DeepSeek / vLLM / SGLang / OpenRouter / Kimi / Anthropic / llama.cpp
    re.compile(r"maximum\s+context\s+(?:length|window|size)\s*(?:is|of|:|=)?\s*([\d,]{4,12})\s*(?:tokens)?", re.IGNORECASE),
    re.compile(r"max_model_len\s*(?:is|=|:|\()?\s*([\d,]{4,12})", re.IGNORECASE),
    re.compile(r"exceeds?\s+(?:the\s+)?available\s+context\s+size\s*\(\s*([\d,]{4,12})\s*\)", re.IGNORECASE),
    re.compile(r"exceeded\s+model\s+token\s+limit\s*[:(\s]+([\d,]{4,12})", re.IGNORECASE),
    re.compile(r"prompt\s+is\s+too\s+long\s*:\s*[\d,]+\s+tokens?\s*>\s*([\d,]{4,12})\s*maximum", re.IGNORECASE),
    re.compile(r"exceeds?\s+(?:the\s+)?maximum\s+number\s+of\s+tokens(?:\s+allowed)?\s*[:(\s]+([\d,]{4,12})", re.IGNORECASE),
    re.compile(r"context\s+limit\s+(?:is|of|:)\s*([\d,]{4,12})", re.IGNORECASE),
)

_ERR_MAX_OUTPUT_PATTERNS: tuple[re.Pattern[str], ...] = (
    # e.g. "max_tokens must be <= 8192", "Range of max_tokens should be [1, 393216]", "max_completion_tokens cannot exceed 32768"
    re.compile(r"range\s+of\s+(?:max_tokens|max_completion_tokens|max_output_tokens)\s+should\s+be\s*\[\s*[\d,]+\s*,\s*([\d,]+)\s*\]", re.IGNORECASE),
    re.compile(
        r"(?:max_tokens|max_completion_tokens|max_output_tokens)[^0-9]{0,40}"
        r"(?:must\s+be\s*<=|cannot\s+exceed|exceeds?\s+(?:the\s+)?(?:limit|maximum)|at\s+most|less\s+than\s+or\s+equal\s+to|<=|max(?:imum)?\s*(?:is|of|:))\s*([\d,]{3,9})",
        re.IGNORECASE,
    ),
)


def _flatten_error_text(exc: BaseException) -> str:
    parts: list[str] = []
    seen: set[int] = set()
    cur: BaseException | None = exc
    depth = 0
    while cur is not None and id(cur) not in seen and depth < 4:
        seen.add(id(cur))
        depth += 1
        parts.append(str(cur))
        body = getattr(cur, "body", None)
        if body is not None:
            try:
                parts.append(json.dumps(body, ensure_ascii=False) if isinstance(body, (dict, list)) else str(body))
            except Exception:
                parts.append(str(body))
        resp = getattr(cur, "response", None)
        if resp is not None:
            txt = getattr(resp, "text", None)
            if isinstance(txt, str) and txt:
                parts.append(txt[:2000])
        cur = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)
    return "\n".join(parts)


_ERR_VISION_UNSUPPORTED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"image_url[^.\n]{0,60}(?:not\s+supported|unsupported|unknown\s+variant|invalid)", re.IGNORECASE),
    re.compile(r"(?:does\s+not|doesn't)\s+support\s+(?:image|vision|multimodal)", re.IGNORECASE),
    re.compile(r"(?:vision|image\s+input|multimodal)[^.\n]{0,40}(?:not\s+supported|unsupported|disabled)", re.IGNORECASE),
    re.compile(r"unknown\s+variant\s+[`'\" ]*image_url", re.IGNORECASE),
    re.compile(r"(?:不支持|未启用)(?:图片|图像|视觉|多模态)", re.IGNORECASE),
)


def is_vision_unsupported_error(exc: BaseException) -> bool:
    """Return True when a provider error indicates the target model does not accept image inputs."""
    text = _flatten_error_text(exc)
    if not text:
        return False
    return any(pat.search(text) for pat in _ERR_VISION_UNSUPPORTED_PATTERNS)


def extract_limits_from_error_message(
    exc: BaseException,
    *,
    model: str = "",
    base_url: str = "",
) -> ModelLimits | None:
    """Parse exact context_window / max_input_tokens / max_output_tokens / vision support revealed by an API error."""
    text = _flatten_error_text(exc)
    if not text:
        return None

    max_in: int | None = None
    ctx: int | None = None
    max_out: int | None = None
    supports_vision: bool | None = False if any(pat.search(text) for pat in _ERR_VISION_UNSUPPORTED_PATTERNS) else None

    for pat in _ERR_MAX_INPUT_PATTERNS:
        m = pat.search(text)
        if m:
            max_in = _to_pos_int(m.group(1), lo=_MIN_VALID_CONTEXT, hi=_MAX_VALID_CONTEXT)
            if max_in is not None:
                break

    for pat in _ERR_CONTEXT_WINDOW_PATTERNS:
        m = pat.search(text)
        if m:
            ctx = _to_pos_int(m.group(1), lo=_MIN_VALID_CONTEXT, hi=_MAX_VALID_CONTEXT)
            if ctx is not None:
                break

    for pat in _ERR_MAX_OUTPUT_PATTERNS:
        m = pat.search(text)
        if m:
            max_out = _to_pos_int(m.group(1), lo=_MIN_VALID_OUTPUT, hi=_MAX_VALID_OUTPUT)
            if max_out is not None:
                break

    if ctx is None and max_in is None and max_out is None and supports_vision is None:
        return None

    return ModelLimits(
        context_window=ctx,
        max_input_tokens=max_in,
        max_output_tokens=max_out,
        supports_vision=supports_vision,
        source="error_calibrated",
        fetched_at=time.time(),
        model=model,
        base_url=base_url,
        detail="runtime error self-calibration",
    )


class ModelLimitsRegistry:
    """Thread-safe layered cache for dynamic model limits across `(base_url, model)`.

    Precedence: `user_override` > `error_calibrated` > `api_probe` > `fallback_estimate`.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._user_overrides: dict[tuple[str, str], ModelLimits] = {}
        self._calibrated: dict[tuple[str, str], ModelLimits] = {}
        self._probed: dict[tuple[str, str], ModelLimits] = {}
        self._runtime_capabilities: dict[tuple[str, str], ModelLimits] = {}
        self._negative_probes: dict[tuple[str, str], float] = {}
        self._inflight: dict[tuple[str, str], asyncio.Task[ModelLimits | None]] = {}
        self._calibration_listeners: dict[str, Callable[[str, str, ModelLimits], None]] = {}

    def register_calibration_listener(
        self, listener_id: str, callback: Callable[[str, str, ModelLimits], None]
    ) -> None:
        """Register a persistence callback invoked whenever runtime error/capability calibration occurs."""
        with self._lock:
            self._calibration_listeners[listener_id] = callback

    def unregister_calibration_listener(self, listener_id: str) -> None:
        with self._lock:
            self._calibration_listeners.pop(listener_id, None)

    def reset(self) -> None:
        """Clear all cached entries (for test isolation)."""
        with self._lock:
            self._user_overrides.clear()
            self._calibrated.clear()
            self._probed.clear()
            self._runtime_capabilities.clear()
            self._negative_probes.clear()
            self._inflight.clear()
            self._calibration_listeners.clear()

    @staticmethod
    def _key(base_url: str, model: str) -> tuple[str, str]:
        return (normalize_base_url_key(base_url), _normalize_model_key(model))

    def set_user_override(self, base_url: str, model: str, limits: ModelLimits | None) -> None:
        key = self._key(base_url, model)
        if not key[1]:
            return
        with self._lock:
            if limits is None or not limits.has_any_limit():
                self._user_overrides.pop(key, None)
            else:
                self._user_overrides[key] = ModelLimits(
                    context_window=limits.context_window,
                    max_input_tokens=limits.max_input_tokens,
                    max_output_tokens=limits.max_output_tokens,
                    supports_vision=limits.supports_vision,
                    supports_reasoning=limits.supports_reasoning,
                    supports_tools=limits.supports_tools,
                    source="user_override",
                    fetched_at=limits.fetched_at or time.time(),
                    model=model,
                    base_url=base_url,
                    detail=limits.detail or "provider override",
                )

    def record_calibration(self, base_url: str, model: str, limits: ModelLimits) -> ModelLimits:
        # Capability-only observations (e.g. vision unsupported error without numeric token bounds)
        # must stay in the separate `_runtime_capabilities` layer so they never block `/models` probes
        # or overwrite an existing `api_probe` numeric source into `error_calibrated`.
        if not limits.has_numeric_limits():
            obs = self.record_runtime_capability(
                base_url,
                model,
                supports_vision=limits.supports_vision,
                supports_reasoning=limits.supports_reasoning,
                supports_tools=limits.supports_tools,
            )
            return obs or limits

        key = self._key(base_url, model)
        with self._lock:
            prev = self._calibrated.get(key)
            merged = merge_limits(limits, prev) or limits
            merged.source = "error_calibrated"
            merged.fetched_at = time.time()
            merged.model = model
            merged.base_url = base_url
            self._calibrated[key] = merged
            if limits.has_capabilities():
                cap_patch = ModelLimits(
                    supports_vision=limits.supports_vision,
                    supports_reasoning=limits.supports_reasoning,
                    supports_tools=limits.supports_tools,
                    source="fallback_estimate",
                    fetched_at=merged.fetched_at,
                    model=model,
                    base_url=base_url,
                    detail="runtime capability observation",
                )
                prev_cap = self._runtime_capabilities.get(key)
                self._runtime_capabilities[key] = merge_limits(cap_patch, prev_cap) or cap_patch
            self._negative_probes.pop(key, None)
            listeners = list(self._calibration_listeners.values())
        for cb in listeners:
            try:
                cb(base_url, model, merged)
            except Exception:
                pass
        return merged

    def record_runtime_capability(
        self,
        base_url: str,
        model: str,
        *,
        supports_vision: bool | None = None,
        supports_reasoning: bool | None = None,
        supports_tools: bool | None = None,
    ) -> ModelLimits | None:
        """Persist dynamically observed runtime capabilities in a dedicated layer without altering numeric limit sources."""
        if supports_vision is None and supports_reasoning is None and supports_tools is None:
            return None
        key = self._key(base_url, model)
        if not key[1]:
            return None
        now = time.time()
        with self._lock:
            existing = self._runtime_capabilities.get(key)
            if (
                existing is not None
                and (supports_vision is None or existing.supports_vision == supports_vision)
                and (supports_reasoning is None or existing.supports_reasoning == supports_reasoning)
                and (supports_tools is None or existing.supports_tools == supports_tools)
            ):
                return existing
            patch = ModelLimits(
                supports_vision=supports_vision,
                supports_reasoning=supports_reasoning,
                supports_tools=supports_tools,
                source="fallback_estimate",
                fetched_at=now,
                model=model,
                base_url=base_url,
                detail="runtime capability observation",
            )
            merged_cap = merge_limits(patch, existing) or patch
            merged_cap.source = "fallback_estimate"
            merged_cap.fetched_at = now
            merged_cap.model = model
            merged_cap.base_url = base_url
            merged_cap.detail = "runtime capability observation"
            self._runtime_capabilities[key] = merged_cap
            listeners = list(self._calibration_listeners.values())
        for cb in listeners:
            try:
                cb(base_url, model, merged_cap)
            except Exception:
                pass
        return merged_cap

    def record_probe(
        self,
        base_url: str,
        model: str,
        limits: ModelLimits | None,
        *,
        clear_stale: bool = False,
    ) -> None:
        key = self._key(base_url, model)
        if not key[1]:
            return
        now = time.time()
        with self._lock:
            if limits is None or not limits.has_any_limit():
                if clear_stale:
                    self._probed.pop(key, None)
                self._negative_probes[key] = now
                return
            prev = None if clear_stale else self._probed.get(key)
            merged = merge_limits(limits, prev) or limits
            merged.source = "api_probe"
            merged.fetched_at = limits.fetched_at or now
            merged.model = model
            merged.base_url = base_url
            self._probed[key] = merged
            self._negative_probes.pop(key, None)

    def observe_runtime_usage(
        self,
        base_url: str,
        model: str,
        *,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
    ) -> ModelLimits | None:
        """Self-heal stale probed/calibrated limits when a real API response succeeds with larger usage.

        Example: if a proxy `/models` endpoint reported an outdated 128k/8k cap, yet a live
        call succeeds with `prompt_tokens=162036` or `completion_tokens=12000`, immediately
        invalidate the contradicted lower bound (never overriding explicit `user_override`).
        """
        key = self._key(base_url, model)
        if not key[1] or (prompt_tokens <= 0 and completion_tokens <= 0):
            return None
        changed = False
        now = time.time()
        with self._lock:
            url_key, model_key = key
            origin = _origin_of(url_key) if url_key else ""
            if self._lookup_layer(self._user_overrides, url_key, model_key) is not None:
                return None

            def _prune_layer(layer: dict[tuple[str, str], ModelLimits]) -> bool:
                any_hit = False
                for lk, lim in list(layer.items()):
                    if lk[1] != model_key:
                        continue
                    if (
                        lk[0] != url_key
                        and lk[0] != ""
                        and not (origin and _origin_of(lk[0]) == origin)
                    ):
                        continue
                    item_hit = False
                    new_ctx = lim.context_window
                    new_in = lim.max_input_tokens
                    new_out = lim.max_output_tokens
                    if prompt_tokens > 0:
                        if new_in is not None and prompt_tokens > new_in:
                            new_in = None
                            item_hit = True
                        if new_ctx is not None and prompt_tokens > new_ctx:
                            new_ctx = None
                            item_hit = True
                    if completion_tokens > 0 and new_out is not None and completion_tokens > new_out:
                        new_out = None
                        item_hit = True
                    if item_hit:
                        any_hit = True
                        updated = ModelLimits(
                            context_window=new_ctx,
                            max_input_tokens=new_in,
                            max_output_tokens=new_out,
                            supports_vision=lim.supports_vision,
                            supports_reasoning=lim.supports_reasoning,
                            supports_tools=lim.supports_tools,
                            source=lim.source,
                            fetched_at=now,
                            model=lim.model or model,
                            base_url=lim.base_url or base_url,
                            detail=f"{lim.detail}; invalidated stale bound by live usage" if lim.detail else "invalidated stale bound by live usage",
                        )
                        if updated.has_any_limit():
                            layer[lk] = updated
                        else:
                            layer.pop(lk, None)
                return any_hit

            if _prune_layer(self._probed):
                changed = True
            if _prune_layer(self._calibrated):
                changed = True

            # If even known probed/fallback context is smaller than observed prompt_tokens, record observed floor!
            from forge_agent.core.llm import infer_model_context_window_fallback

            fb_win = infer_model_context_window_fallback(model, base_url=base_url)
            probed_now = self._lookup_layer(self._probed, url_key, model_key, ttl_sec=_POSITIVE_CACHE_TTL_SEC)
            known_floor = max(fb_win, (probed_now.effective_input_limit() or 0) if probed_now else 0)
            if prompt_tokens > 0 and prompt_tokens > known_floor:
                existing_cal = self._calibrated.get(key)
                if existing_cal is None or (existing_cal.effective_input_limit() or 0) < prompt_tokens:
                    floor_lim = ModelLimits(
                        context_window=prompt_tokens,
                        max_input_tokens=prompt_tokens,
                        max_output_tokens=existing_cal.max_output_tokens if existing_cal else None,
                        source="error_calibrated",
                        fetched_at=now,
                        model=model,
                        base_url=base_url,
                        detail=f"runtime observed prompt_tokens={prompt_tokens}",
                    )
                    self._calibrated[key] = floor_lim
                    changed = True

            if not changed:
                return None
            resolved = self.get_known_limits(model, base_url=base_url)
            listeners = list(self._calibration_listeners.values())

        effective = resolved or resolve_model_limits(model, base_url=base_url)
        for cb in listeners:
            try:
                cb(base_url, model, effective)
            except Exception:
                pass
        return effective

    def record_probe_batch(self, base_url: str, limits_map: dict[str, ModelLimits]) -> None:
        for mid, lim in limits_map.items():
            self.record_probe(base_url, mid, lim)

    def sync_provider_limits(
        self,
        base_url: str,
        raw_model_limits: dict[str, Any] | None,
        *,
        clear_existing_overrides: bool = True,
    ) -> None:
        """Load persisted `model_limits_json` from a ProviderStore record into the registry."""
        url_key = normalize_base_url_key(base_url)
        if not url_key:
            return
        with self._lock:
            if clear_existing_overrides:
                for k in [k for k in self._user_overrides if k[0] == url_key]:
                    self._user_overrides.pop(k, None)
            if not isinstance(raw_model_limits, dict):
                return
            for model_id, entry in raw_model_limits.items():
                lim = ModelLimits.from_dict(entry, model=str(model_id), base_url=base_url)
                if lim is None:
                    continue
                if lim.source == "user_override":
                    self.set_user_override(base_url, str(model_id), lim)
                elif not lim.has_numeric_limits() and lim.has_capabilities():
                    key = self._key(base_url, str(model_id))
                    prev_cap = self._runtime_capabilities.get(key)
                    merged_cap = merge_limits(lim, prev_cap) or lim
                    merged_cap.source = "fallback_estimate"
                    self._runtime_capabilities[key] = merged_cap
                elif lim.source == "error_calibrated":
                    self.record_calibration(base_url, str(model_id), lim)
                elif lim.source == "api_probe":
                    self.record_probe(base_url, str(model_id), lim)

    def evict_model(self, base_url: str, model: str) -> None:
        """Remove a specific `(base_url, model)` across all layers (overrides, calibrated, probed, capabilities, negative)."""
        url_key = normalize_base_url_key(base_url)
        model_key = _normalize_model_key(model)
        if not model_key:
            return
        origin = _origin_of(url_key) if url_key else ""
        with self._lock:
            for store in (
                self._user_overrides,
                self._calibrated,
                self._probed,
                self._runtime_capabilities,
                self._negative_probes,
            ):
                to_drop = [
                    k
                    for k in store
                    if k[1] == model_key
                    and (
                        k[0] == url_key
                        or (not url_key)
                        or (origin and _origin_of(k[0]) == origin)
                    )
                ]
                for k in to_drop:
                    store.pop(k, None)

    def clear_provider_limits(self, base_url: str) -> None:
        url_key = normalize_base_url_key(base_url)
        if not url_key:
            return
        with self._lock:
            for store in (
                self._user_overrides,
                self._calibrated,
                self._probed,
                self._runtime_capabilities,
            ):
                for k in [k for k in store if k[0] == url_key]:
                    store.pop(k, None)
            for k in [k for k in self._negative_probes if k[0] == url_key]:
                self._negative_probes.pop(k, None)

    def get_probed_limits(self, model: str, *, base_url: str = "") -> ModelLimits | None:
        """Return fresh `api_probe` limits directly (without being masked by user_override or error_calibrated)."""
        model_key = _normalize_model_key(model)
        if not model_key:
            return None
        url_key = normalize_base_url_key(base_url)
        with self._lock:
            return self._lookup_layer(self._probed, url_key, model_key, ttl_sec=_POSITIVE_CACHE_TTL_SEC)

    def _lookup_layer(
        self,
        layer: dict[tuple[str, str], ModelLimits],
        url_key: str,
        model_key: str,
        *,
        ttl_sec: float | None = None,
    ) -> ModelLimits | None:
        now = time.time()

        def _fresh(item: ModelLimits | None) -> ModelLimits | None:
            if item is None:
                return None
            if ttl_sec is not None and item.fetched_at > 0 and (now - item.fetched_at) > ttl_sec:
                return None
            return item

        # 1. Exact (base_url, model) match
        exact = _fresh(layer.get((url_key, model_key)))
        if exact is not None:
            return exact
        # 2. Same origin match when base_url path differs slightly (e.g. /v1 vs /v1/chat/completions)
        if url_key:
            origin = _origin_of(url_key)
            if origin:
                for (k_url, k_mod), val in layer.items():
                    if k_mod == model_key and _origin_of(k_url) == origin:
                        hit = _fresh(val)
                        if hit is not None:
                            return hit
        # 3. When caller didn't pass base_url, allow unambiguous match across known providers
        if not url_key:
            matches = [
                hit
                for (_k_url, k_mod), val in layer.items()
                if k_mod == model_key and (hit := _fresh(val)) is not None
            ]
            if len(matches) == 1:
                return matches[0]
            if matches:
                return max(matches, key=lambda item: item.fetched_at)
        return None

    def get_known_limits(self, model: str, *, base_url: str = "") -> ModelLimits | None:
        """Return merged known limits (user_override > error_calibrated > api_probe) plus runtime capabilities."""
        model_key = _normalize_model_key(model)
        if not model_key:
            return None
        url_key = normalize_base_url_key(base_url)
        with self._lock:
            u = self._lookup_layer(self._user_overrides, url_key, model_key)
            c = self._lookup_layer(self._calibrated, url_key, model_key)
            p = self._lookup_layer(self._probed, url_key, model_key, ttl_sec=_POSITIVE_CACHE_TTL_SEC)
            cap = self._lookup_layer(self._runtime_capabilities, url_key, model_key)
        # Merge numeric layers in strict precedence order: user_override > error_calibrated > api_probe
        combined: ModelLimits | None = None
        for layer_val in (u, c, p):
            combined = merge_limits(combined, layer_val)
        if cap is None:
            return combined
        if combined is None:
            return ModelLimits(
                supports_vision=cap.supports_vision,
                supports_reasoning=cap.supports_reasoning,
                supports_tools=cap.supports_tools,
                source="fallback_estimate",
                fetched_at=cap.fetched_at,
                model=cap.model or model,
                base_url=cap.base_url or base_url,
                detail=cap.detail or "runtime capability observation",
            )
        # Overlay runtime capability observations without altering the numeric `source`!
        # User overrides take precedence over runtime observations; runtime observations take
        # precedence over stale `api_probe` capabilities (e.g. a model emitting reasoning or rejecting images live).
        def _pick_cap(attr: str) -> bool | None:
            for src_obj in (u, cap, c, p):
                if src_obj is not None:
                    val = getattr(src_obj, attr)
                    if val is not None:
                        return val
            return None

        return ModelLimits(
            context_window=combined.context_window,
            max_input_tokens=combined.max_input_tokens,
            max_output_tokens=combined.max_output_tokens,
            supports_vision=_pick_cap("supports_vision"),
            supports_reasoning=_pick_cap("supports_reasoning"),
            supports_tools=_pick_cap("supports_tools"),
            source=combined.source,
            fetched_at=max(combined.fetched_at, cap.fetched_at),
            model=combined.model or cap.model,
            base_url=combined.base_url or cap.base_url,
            detail=combined.detail,
        )

    def has_fresh_probe_or_override(self, model: str, *, base_url: str = "") -> bool:
        model_key = _normalize_model_key(model)
        url_key = normalize_base_url_key(base_url)
        if not model_key:
            return True
        now = time.time()
        with self._lock:
            u = self._lookup_layer(self._user_overrides, url_key, model_key)
            if u is not None and u.effective_context_window() is not None:
                return True
            c = self._lookup_layer(self._calibrated, url_key, model_key)
            if c is not None and c.effective_context_window() is not None:
                return True
            p = self._lookup_layer(self._probed, url_key, model_key, ttl_sec=_POSITIVE_CACHE_TTL_SEC)
            if p is not None and p.has_numeric_limits():
                return True
            neg_ts = self._negative_probes.get((url_key, model_key))
            if neg_ts is not None and (now - neg_ts) < _NEGATIVE_CACHE_TTL_SEC:
                return True
        return False


_GLOBAL_REGISTRY = ModelLimitsRegistry()


def get_model_limits_registry() -> ModelLimitsRegistry:
    return _GLOBAL_REGISTRY


async def probe_model_limits(
    base_url: str,
    api_key: str,
    model: str,
    *,
    timeout: float = 6.0,
    force_refresh: bool = False,
) -> ModelLimits | None:
    """Actively query the remote OpenAI-compatible / local gateway API for a model's context, input & output limits.

    Uses SSRF-safe `_safe_provider_request`. Never raises on network failures — returns None cleanly.
    """
    clean_url = (base_url or "").strip()
    clean_model = (model or "").strip()
    if not clean_url or not clean_model:
        return None
    if not clean_url.lower().startswith(("http://", "https://")):
        return None

    reg = get_model_limits_registry()
    if not force_refresh and reg.has_fresh_probe_or_override(clean_model, base_url=clean_url):
        return reg.get_known_limits(clean_model, base_url=clean_url)

    from forge_agent.core.providers import (
        _safe_provider_request,
        build_models_candidate_urls,
        is_local_base_url,
        validate_provider_url_async,
    )

    ok_url, _ = await validate_provider_url_async(clean_url)
    if not ok_url:
        return None

    headers: dict[str, str] = {"Accept": "application/json"}
    clean_key = (api_key or "").strip()
    if clean_key:
        headers["Authorization"] = f"Bearer {clean_key}"

    target_key = _normalize_model_key(clean_model)
    best: ModelLimits | None = None
    models_urls = build_models_candidate_urls(clean_url)
    origin = _origin_of(clean_url)
    deadline = time.monotonic() + max(0.5, float(timeout))

    def _remaining() -> float:
        return deadline - time.monotonic()

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        # 1. Single-model endpoint: `GET {models_url}/{model_id}` (tiny payload when supported)
        for m_url in models_urls:
            if _remaining() <= 0.15:
                break
            if m_url.endswith("/api/tags"):
                continue
            encoded = quote(clean_model, safe="")
            single_url = f"{m_url.rstrip('/')}/{encoded}"
            try:
                status, body, _ = await _safe_provider_request(client, "GET", single_url, headers=headers)
            except (httpx.HTTPError, ValueError):
                continue
            if 200 <= status < 300:
                try:
                    data = json.loads(body.decode("utf-8", errors="replace"))
                except Exception:
                    data = None
                parsed = extract_limits_from_model_payload(
                    data, model=clean_model, base_url=clean_url, detail=f"GET {single_url}"
                )
                if parsed is not None:
                    best = merge_limits(best, parsed)
                    if best is not None and best.has_complete_limits():
                        reg.record_probe(clean_url, clean_model, best, clear_stale=force_refresh)
                        return best
                break

        # 2. Full `/models` list endpoint (caches ALL models on this gateway in one shot!)
        models_endpoint_supported = False
        if (best is None or not best.has_complete_limits()) and _remaining() > 0.15:
            for m_url in models_urls:
                if _remaining() <= 0.15:
                    break
                if m_url.endswith("/api/tags"):
                    continue
                try:
                    status, body, _ = await _safe_provider_request(client, "GET", m_url, headers=headers)
                except (httpx.HTTPError, ValueError):
                    continue
                if 200 <= status < 300:
                    models_endpoint_supported = True
                    try:
                        data = json.loads(body.decode("utf-8", errors="replace"))
                    except Exception:
                        continue
                    limits_map = extract_model_limits_map(data, base_url=clean_url, detail=f"GET {m_url}")
                    if limits_map:
                        reg.record_probe_batch(clean_url, limits_map)
                        for mid, lim in limits_map.items():
                            if _normalize_model_key(mid) == target_key:
                                best = merge_limits(best, lim)
                                break
                    break

        # 3. Local inference server metadata (Ollama `/api/show` & LM Studio `/api/v0/models`)
        # Only executed against the user's configured local `base_url` over HTTP (never spawns CLI).
        # Safety: only POST `/api/show` if the server is confirmed Ollama (port 11434 or GET `/api/tags` returns models),
        # so we never send unsolicited POSTs to non-Ollama local servers or mocks!
        if (best is None or not best.has_complete_limits()) and is_local_base_url(clean_url) and origin and _remaining() > 0.2:
            parsed_u = urlparse(clean_url)
            is_ollama_confirmed = parsed_u.port == 11434
            if not is_ollama_confirmed:
                try:
                    st_tags, body_tags, _ = await _safe_provider_request(
                        client, "GET", f"{origin}/api/tags", headers=headers
                    )
                    if 200 <= st_tags < 300:
                        tags_json = json.loads(body_tags.decode("utf-8", errors="replace"))
                        if isinstance(tags_json, dict) and isinstance(tags_json.get("models"), list):
                            is_ollama_confirmed = True
                except Exception:
                    pass

            if is_ollama_confirmed and _remaining() > 0.15:
                try:
                    show_url = f"{origin}/api/show"
                    status, body, _ = await _safe_provider_request(
                        client,
                        "POST",
                        show_url,
                        headers={**headers, "Content-Type": "application/json"},
                        json_body={"name": clean_model},
                    )
                    if 200 <= status < 300:
                        data = json.loads(body.decode("utf-8", errors="replace"))
                        parsed = extract_limits_from_model_payload(
                            data, model=clean_model, base_url=clean_url, detail=f"POST {show_url}"
                        )
                        best = merge_limits(best, parsed)
                except Exception:
                    pass

            if (best is None or not best.has_complete_limits()) and _remaining() > 0.15:
                try:
                    lms_url = f"{origin}/api/v0/models"
                    status, body, _ = await _safe_provider_request(client, "GET", lms_url, headers=headers)
                    if 200 <= status < 300:
                        data = json.loads(body.decode("utf-8", errors="replace"))
                        limits_map = extract_model_limits_map(data, base_url=clean_url, detail=f"GET {lms_url}")
                        if limits_map:
                            reg.record_probe_batch(clean_url, limits_map)
                            for mid, lim in limits_map.items():
                                if _normalize_model_key(mid) == target_key:
                                    best = merge_limits(best, lim)
                                    break
                except Exception:
                    pass

        # 4. LiteLLM proxy `/model/info` fallback when standard `/models` succeeded without token limits
        if (best is None or not best.has_complete_limits()) and models_endpoint_supported and origin and _remaining() > 0.2:
            try:
                info_url = f"{origin}/model/info"
                status, body, _ = await _safe_provider_request(client, "GET", info_url, headers=headers)
                if 200 <= status < 300:
                    data = json.loads(body.decode("utf-8", errors="replace"))
                    limits_map = extract_model_limits_map(data, base_url=clean_url, detail=f"GET {info_url}")
                    if limits_map:
                        reg.record_probe_batch(clean_url, limits_map)
                        for mid, lim in limits_map.items():
                            if _normalize_model_key(mid) == target_key:
                                best = merge_limits(best, lim)
                                break
            except Exception:
                pass

    reg.record_probe(clean_url, clean_model, best, clear_stale=force_refresh)
    return reg.get_known_limits(clean_model, base_url=clean_url) or best


async def ensure_model_limits(
    model: str,
    *,
    base_url: str = "",
    api_key: str = "",
    timeout: float = 4.0,
    force_refresh: bool = False,
    fallback_window_fn: Callable[[str, str], int] | None = None,
) -> ModelLimits:
    """Async single-flight resolver: returns cached/user/calibrated limits immediately, or probes API once."""
    reg = get_model_limits_registry()
    clean_url = (base_url or "").strip()
    clean_model = (model or "").strip()
    key = reg._key(clean_url, clean_model)

    if clean_url and clean_model and clean_url.lower().startswith(("http://", "https://")):
        if force_refresh or not reg.has_fresh_probe_or_override(clean_model, base_url=clean_url):
            loop = asyncio.get_running_loop()
            task: asyncio.Task[ModelLimits | None]
            with reg._lock:
                existing = reg._inflight.get(key)
                if (
                    existing is not None
                    and not existing.done()
                    and not force_refresh
                    and existing.get_loop() is loop
                ):
                    task = existing
                else:
                    task = asyncio.create_task(
                        probe_model_limits(
                            clean_url,
                            api_key,
                            clean_model,
                            timeout=timeout,
                            force_refresh=force_refresh,
                        )
                    )
                    reg._inflight[key] = task

                    def _cleanup_inflight(done_task: asyncio.Task[ModelLimits | None]) -> None:
                        with reg._lock:
                            if reg._inflight.get(key) is done_task:
                                reg._inflight.pop(key, None)
                        if not done_task.cancelled():
                            try:
                                done_task.exception()
                            except Exception:
                                pass

                    task.add_done_callback(_cleanup_inflight)
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cur = asyncio.current_task()
                cancelling = getattr(cur, "cancelling", None)
                if not task.cancelled() or (callable(cancelling) and cancelling() > 0):
                    raise
            except Exception:
                pass

    return resolve_model_limits(clean_model, base_url=clean_url, fallback_window_fn=fallback_window_fn)


def resolve_model_limits(
    model: str,
    *,
    base_url: str = "",
    fallback_window_fn: Callable[[str, str], int] | None = None,
) -> ModelLimits:
    """Synchronously resolve effective ModelLimits (user_override > error_calibrated > api_probe > fallback)."""
    reg = get_model_limits_registry()
    known = reg.get_known_limits(model, base_url=base_url)

    def _fallback_win() -> int:
        if fallback_window_fn is not None:
            return int(fallback_window_fn(model, base_url))
        from forge_agent.core.llm import infer_model_context_window_fallback

        return infer_model_context_window_fallback(model, base_url=base_url)

    if known is not None and known.effective_context_window() is not None:
        return known

    # If we only know e.g. `max_output_tokens` or capabilities from API/override/runtime, fill context_window via fallback
    fb_win = _fallback_win()
    if known is not None:
        resolved_source: LimitSource = (
            "user_override"
            if (known.source == "user_override" and known.has_numeric_limits())
            else "fallback_estimate"
        )
        return ModelLimits(
            context_window=known.context_window or fb_win,
            max_input_tokens=known.max_input_tokens,
            max_output_tokens=known.max_output_tokens,
            supports_vision=known.supports_vision,
            supports_reasoning=known.supports_reasoning,
            supports_tools=known.supports_tools,
            source=resolved_source,
            fetched_at=known.fetched_at,
            model=model,
            base_url=base_url,
            detail=(
                known.detail
                if resolved_source == "user_override"
                else (known.detail or "partial probe/capability + fallback context")
            ),
        )
    return ModelLimits(
        context_window=fb_win,
        max_input_tokens=None,
        max_output_tokens=None,
        source="fallback_estimate",
        fetched_at=0.0,
        model=model,
        base_url=base_url,
        detail="fallback estimate (API did not report model limits)",
    )


def calibrate_limits_from_error(
    exc: BaseException,
    *,
    model: str,
    base_url: str = "",
) -> ModelLimits | None:
    """Extract & cache any exact model limits disclosed by a live provider error."""
    extracted = extract_limits_from_error_message(exc, model=model, base_url=base_url)
    if extracted is None:
        return None
    return get_model_limits_registry().record_calibration(base_url, model, extracted)


def observe_limits_from_usage(
    base_url: str,
    model: str,
    *,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
) -> ModelLimits | None:
    """Invalidate/upgrade stale cached limits if a live API call succeeded with larger real usage."""
    return get_model_limits_registry().observe_runtime_usage(
        base_url,
        model,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
    )
