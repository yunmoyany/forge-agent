"""Multi-model provider presets, encrypted SQLite CRUD store, /models discovery, and live probing."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urljoin, urlparse

import httpx

from forge_agent.core.crypto import SecretCipher, is_encrypted_secret, mask_api_key

DEFAULT_COMPLETIONS_PATH = "/v1/chat/completions"

PROVIDER_CATEGORIES: list[dict[str, str]] = [
    {"id": "all", "label": "全部"},
    {"id": "domestic", "label": "国内厂商"},
    {"id": "international", "label": "国际厂商"},
    {"id": "aggregator_local", "label": "聚合与本地"},
    {"id": "custom", "label": "自定义"},
]

QUICK_PROVIDER_IDS: list[str] = ["deepseek", "qwen", "kimi", "openai", "ollama"]

# Exact 15 preset providers covering domestic, international, aggregator/local, and custom OpenAI-compatible gateways.
PROVIDER_PRESETS: list[dict[str, Any]] = [
    # ---- 国内厂商 (8) ----
    {
        "id": "deepseek",
        "name": "DeepSeek",
        "providerType": "deepseek",
        "category": "domestic",
        "categoryLabel": "国内厂商",
        "domain": "api.deepseek.com",
        "description": "深度求索官方 OpenAI 兼容接口",
        "baseUrl": "https://api.deepseek.com",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "deepseek-chat",
        "models": ["deepseek-chat", "deepseek-reasoner"],
        "requiresApiKey": True,
        "quick": True,
    },
    {
        "id": "qwen",
        "name": "通义千问 / 阿里云百炼",
        "providerType": "qwen",
        "category": "domestic",
        "categoryLabel": "国内厂商",
        "domain": "dashscope.aliyuncs.com",
        "description": "阿里云百炼 DashScope OpenAI 兼容模式",
        "baseUrl": "https://dashscope.aliyuncs.com/compatible-mode",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "qwen-plus",
        "models": ["qwen-plus", "qwen-max", "qwen-turbo", "qwen3-coder-plus"],
        "requiresApiKey": True,
        "quick": True,
    },
    {
        "id": "kimi",
        "name": "Kimi（月之暗面）",
        "providerType": "kimi",
        "category": "domestic",
        "categoryLabel": "国内厂商",
        "domain": "api.moonshot.cn",
        "description": "Moonshot AI 长上下文与 K2 模型接口",
        "baseUrl": "https://api.moonshot.cn",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "moonshot-v1-32k",
        "models": ["moonshot-v1-8k", "moonshot-v1-32k", "moonshot-v1-128k", "kimi-k2-0711-preview"],
        "requiresApiKey": True,
        "quick": True,
    },
    {
        "id": "doubao",
        "name": "火山引擎 / 豆包",
        "providerType": "doubao",
        "category": "domestic",
        "categoryLabel": "国内厂商",
        "domain": "ark.cn-beijing.volces.com",
        "description": "字节跳动火山方舟 Ark 推理接入点",
        "baseUrl": "https://ark.cn-beijing.volces.com/api/v3",
        "completionsPath": "/chat/completions",
        "defaultModel": "doubao-1-5-pro-32k-250115",
        "models": ["doubao-1-5-pro-32k-250115", "doubao-1-5-lite-32k-250115", "deepseek-r1-250120"],
        "requiresApiKey": True,
        "quick": False,
    },
    {
        "id": "zhipu",
        "name": "智谱 GLM",
        "providerType": "zhipu",
        "category": "domestic",
        "categoryLabel": "国内厂商",
        "domain": "open.bigmodel.cn",
        "description": "智谱 AI 开放平台 BigModel V4 接口",
        "baseUrl": "https://open.bigmodel.cn/api/paas/v4",
        "completionsPath": "/chat/completions",
        "defaultModel": "glm-4-plus",
        "models": ["glm-4-plus", "glm-4-air", "glm-4-flash"],
        "requiresApiKey": True,
        "quick": False,
    },
    {
        "id": "minimax",
        "name": "MiniMax",
        "providerType": "minimax",
        "category": "domestic",
        "categoryLabel": "国内厂商",
        "domain": "api.minimax.chat",
        "description": "MiniMax 开放平台 OpenAI 兼容接口",
        "baseUrl": "https://api.minimax.chat",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "MiniMax-Text-01",
        "models": ["MiniMax-Text-01", "abab6.5s-chat"],
        "requiresApiKey": True,
        "quick": False,
    },
    {
        "id": "hunyuan",
        "name": "腾讯混元",
        "providerType": "hunyuan",
        "category": "domestic",
        "categoryLabel": "国内厂商",
        "domain": "api.hunyuan.cloud.tencent.com",
        "description": "腾讯云混元大模型 OpenAI 兼容端点",
        "baseUrl": "https://api.hunyuan.cloud.tencent.com",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "hunyuan-turbo",
        "models": ["hunyuan-turbo", "hunyuan-pro", "hunyuan-lite"],
        "requiresApiKey": True,
        "quick": False,
    },
    {
        "id": "qianfan",
        "name": "百度千帆",
        "providerType": "qianfan",
        "category": "domestic",
        "categoryLabel": "国内厂商",
        "domain": "qianfan.baidubce.com",
        "description": "百度智能云千帆 ModelBuilder V2 接口",
        "baseUrl": "https://qianfan.baidubce.com/v2",
        "completionsPath": "/chat/completions",
        "defaultModel": "ernie-4.0-8k",
        "models": ["ernie-4.0-8k", "ernie-3.5-8k", "ernie-speed-128k"],
        "requiresApiKey": True,
        "quick": False,
    },
    # ---- 国际厂商 (3) ----
    {
        "id": "openai",
        "name": "OpenAI",
        "providerType": "openai",
        "category": "international",
        "categoryLabel": "国际厂商",
        "domain": "api.openai.com",
        "description": "OpenAI 官方 GPT / o 系列 API",
        "baseUrl": "https://api.openai.com",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "gpt-4o-mini",
        "models": ["gpt-4o-mini", "gpt-4o", "o3-mini", "gpt-4.1"],
        "requiresApiKey": True,
        "quick": True,
    },
    {
        "id": "gemini",
        "name": "Google Gemini",
        "providerType": "gemini",
        "category": "international",
        "categoryLabel": "国际厂商",
        "domain": "generativelanguage.googleapis.com",
        "description": "Google AI Studio OpenAI 兼容层",
        "baseUrl": "https://generativelanguage.googleapis.com/v1beta/openai",
        "completionsPath": "/chat/completions",
        "defaultModel": "gemini-2.5-flash",
        "models": ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"],
        "requiresApiKey": True,
        "quick": False,
    },
    {
        "id": "anthropic",
        "name": "Anthropic Claude",
        "providerType": "anthropic",
        "category": "international",
        "categoryLabel": "国际厂商",
        "domain": "api.anthropic.com",
        "description": "Anthropic Claude OpenAI 兼容网关",
        "baseUrl": "https://api.anthropic.com",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "claude-sonnet-4-20250514",
        "models": ["claude-sonnet-4-20250514", "claude-3-7-sonnet-20250219", "claude-3-5-haiku-20241022"],
        "requiresApiKey": True,
        "quick": False,
    },
    # ---- 聚合与本地 (3) ----
    {
        "id": "openrouter",
        "name": "OpenRouter",
        "providerType": "openrouter",
        "category": "aggregator_local",
        "categoryLabel": "聚合与本地",
        "domain": "openrouter.ai",
        "description": "全球多模型统一聚合路由网关",
        "baseUrl": "https://openrouter.ai/api",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "anthropic/claude-3.7-sonnet",
        "models": [
            "anthropic/claude-3.7-sonnet",
            "openai/gpt-4o",
            "google/gemini-2.5-pro",
            "deepseek/deepseek-chat",
        ],
        "requiresApiKey": True,
        "quick": False,
    },
    {
        "id": "siliconflow",
        "name": "硅基流动 SiliconFlow",
        "providerType": "siliconflow",
        "category": "aggregator_local",
        "categoryLabel": "聚合与本地",
        "domain": "api.siliconflow.cn",
        "description": "高速国产算力与开源大模型聚合平台",
        "baseUrl": "https://api.siliconflow.cn",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "deepseek-ai/DeepSeek-V3",
        "models": [
            "deepseek-ai/DeepSeek-V3",
            "deepseek-ai/DeepSeek-R1",
            "Qwen/Qwen2.5-72B-Instruct",
        ],
        "requiresApiKey": True,
        "quick": False,
    },
    {
        "id": "ollama",
        "name": "本地 Ollama",
        "providerType": "ollama",
        "category": "aggregator_local",
        "categoryLabel": "聚合与本地",
        "domain": "127.0.0.1:11434",
        "description": "本机离线推理服务（API Key 可留空）",
        "baseUrl": "http://127.0.0.1:11434",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "qwen2.5-coder:7b",
        "models": ["qwen2.5-coder:7b", "deepseek-r1:8b", "llama3.1:8b"],
        "requiresApiKey": False,
        "quick": True,
    },
    # ---- 自定义 (1) ----
    {
        "id": "custom",
        "name": "自定义 OpenAI 兼容",
        "providerType": "custom",
        "category": "custom",
        "categoryLabel": "自定义",
        "domain": "OneAPI / NewAPI / vLLM / 自建中转",
        "description": "接入任意 OpenAI 协议中转站、私有网关或局域网服务",
        "baseUrl": "",
        "completionsPath": "/v1/chat/completions",
        "defaultModel": "",
        "models": [],
        "requiresApiKey": True,
        "quick": False,
    },
]

_PRESETS_BY_TYPE: dict[str, dict[str, Any]] = {p["providerType"]: p for p in PROVIDER_PRESETS}

_MAX_PROVIDER_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB response body cap
_MAX_PROVIDER_REDIRECTS = 3
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
}
_SHORTHAND_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$", re.IGNORECASE)
_ALIBABA_METADATA_IP = ipaddress.ip_address("100.100.100.200")
_AWS_IMDSV6_IP = ipaddress.ip_address("fd00:ec2::254")


def _is_blocked_provider_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip == _ALIBABA_METADATA_IP
        or ip == _AWS_IMDSV6_IP
    )


def url_origin(url: str) -> tuple[str, str, int] | None:
    """Return canonical `(scheme, hostname_lower, port)` for an HTTP(S) URL, or None if invalid."""
    raw = (url or "").strip()
    if not raw:
        return None
    try:
        parsed = urlparse(raw)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme not in {"http", "https"} or not host:
        return None
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    return (scheme, host, port)


def same_origin(url_a: str, url_b: str) -> bool:
    """True when both URLs are valid HTTP(S) URLs sharing the exact same scheme, hostname, and port."""
    oa = url_origin(url_a)
    ob = url_origin(url_b)
    return oa is not None and oa == ob


def validate_provider_url(url: str) -> tuple[bool, str]:
    """Validate provider gateway URL against SSRF to cloud metadata / link-local endpoints.

    Intentionally permits localhost/127.0.0.1 and private LAN addresses so local Ollama, vLLM,
    LM Studio, and internal OneAPI/NewAPI gateways continue to work seamlessly.
    """
    origin = url_origin(url)
    if origin is None:
        return False, "API Base URL 无效，请填写以 http:// 或 https:// 开头的网关地址。"
    _scheme, host, _port = origin
    if host in _BLOCKED_METADATA_HOSTS or host.endswith(".internal"):
        return False, f"已拦截云元数据或内部受限地址 '{host}'（SSRF 防护）。"
    try:
        ip = ipaddress.ip_address(host)
        if _is_blocked_provider_ip(ip):
            return False, f"已拦截链路本地、云元数据或保留 IP 地址 '{host}'（SSRF 防护）。"
    except ValueError:
        # Reject obfuscated decimal / hex / octal / shorthand IPv4 literals (e.g. 2852039166, 0xa9fea9fe)
        if _SHORTHAND_IPV4_RE.match(host):
            return False, f"已拦截非标准数值/进制 IP 地址 '{host}'（SSRF 防护）。"
    return True, ""


async def validate_provider_url_async(url: str) -> tuple[bool, str]:
    """Validate provider URL including async DNS resolution against cloud metadata / link-local SSRF."""
    ok, err = validate_provider_url(url)
    if not ok:
        return False, err
    origin = url_origin(url)
    assert origin is not None
    _scheme, host, port = origin
    try:
        ipaddress.ip_address(host)
        return True, ""
    except ValueError:
        pass
    if host == "localhost" or host.endswith(".localhost"):
        return True, ""
    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM)
    except OSError:
        # Let caller's HTTP client handle DNS/network errors cleanly; no metadata IP resolved
        return True, ""
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _is_blocked_provider_ip(ip):
            return False, f"域名 '{host}' 解析到受限云元数据/链路本地地址 '{addr}'（SSRF 防护）。"
    return True, ""


def is_reasoning_only_temp_model(model: str) -> bool:
    """Return True for OpenAI o-series / GPT-5 reasoning models that reject custom `temperature` values."""
    m = (model or "").strip().lower()
    base = m.split("/")[-1]
    return bool(re.match(r"^(?:o1|o3|o4|gpt-5)(?:$|[-_.:])", base))


async def _safe_provider_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    json_body: dict[str, Any] | None = None,
) -> tuple[int, bytes, str]:
    """Execute a bounded HTTP request with pre-hop redirect validation and cross-origin Authorization stripping."""
    current_url = url
    req_headers = dict(headers)
    for hop in range(_MAX_PROVIDER_REDIRECTS + 1):
        ok, err_msg = await validate_provider_url_async(current_url)
        if not ok:
            raise ValueError(err_msg)
        kwargs: dict[str, Any] = {"headers": req_headers}
        if json_body is not None:
            kwargs["json"] = json_body
        async with client.stream(method, current_url, **kwargs) as resp:
            if resp.status_code in _REDIRECT_STATUSES:
                loc = (resp.headers.get("location") or "").strip()
                if not loc:
                    raise ValueError(f"HTTP {resp.status_code} 重定向缺少 Location 头。")
                if hop >= _MAX_PROVIDER_REDIRECTS:
                    raise ValueError(f"重定向次数过多（超过 {_MAX_PROVIDER_REDIRECTS} 次限制）。")
                next_url = urljoin(current_url, loc)
                if not same_origin(current_url, next_url):
                    req_headers.pop("Authorization", None)
                current_url = next_url
                continue
            buf = bytearray()
            async for chunk in resp.aiter_bytes():
                buf.extend(chunk)
                if len(buf) > _MAX_PROVIDER_RESPONSE_BYTES:
                    raise ValueError("供应商响应体超过 2 MB 安全上限，已中止读取。")
            return resp.status_code, bytes(buf), current_url
    raise ValueError("重定向次数过多。")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_local_base_url(base_url: str, provider_type: str = "") -> bool:
    """Return True for local inference servers (Ollama / vLLM / LM Studio) where API keys may be empty."""
    if (provider_type or "").strip().lower() == "ollama":
        return True
    raw = (base_url or "").strip().lower()
    if not raw:
        return False
    try:
        host = (urlparse(raw).hostname or "").lower()
    except ValueError:
        host = ""
    return host in {"127.0.0.1", "localhost", "0.0.0.0", "::1"} or host.endswith(".local")


def normalize_completions_path(path: str | None) -> str:
    raw = (path or "").strip()
    if not raw:
        return DEFAULT_COMPLETIONS_PATH
    if not raw.startswith("/"):
        raw = "/" + raw
    return raw


def normalize_models_list(models: list[str] | None, default_model: str = "") -> tuple[list[str], str]:
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in models or []:
        m = str(item or "").strip()
        if m and m not in seen:
            seen.add(m)
            cleaned.append(m)
    chosen_default = (default_model or "").strip()
    if chosen_default and chosen_default not in seen:
        cleaned.insert(0, chosen_default)
        seen.add(chosen_default)
    if not chosen_default and cleaned:
        chosen_default = cleaned[0]
    return cleaned, chosen_default


_VERSIONED_BASE_PATH_RE = re.compile(r"/v\d+(?:alpha|beta)?(?:/openai)?$", re.IGNORECASE)


def resolve_completions_url(base_url: str, completions_path: str | None = DEFAULT_COMPLETIONS_PATH) -> str:
    """Safely join `baseUrl` and `completionsPath` without duplicating versioned prefixes or `/chat/completions`."""
    base = (base_url or "").strip().rstrip("/")
    if not base:
        return ""
    if base.endswith("/chat/completions"):
        return base
    path = normalize_completions_path(completions_path)
    base_path = urlparse(base).path.rstrip("/")
    if path.startswith("/v1/") and re.search(r"/v1$", base_path, re.IGNORECASE):
        return f"{base}{path[3:]}"
    if path == DEFAULT_COMPLETIONS_PATH and _VERSIONED_BASE_PATH_RE.search(base_path):
        return f"{base}{path[3:]}"
    return f"{base}{path}"


def resolve_openai_sdk_base_url(
    base_url: str,
    completions_path: str | None = DEFAULT_COMPLETIONS_PATH,
) -> tuple[str, str | None]:
    """Return `(sdk_base_url, custom_completions_url_or_none)` for `AsyncOpenAI`.

    When `resolve_completions_url` ends with `/chat/completions`, `AsyncOpenAI(base_url=sdk_base_url)`
    hits the exact target endpoint natively. For unusual custom paths (e.g. `/custom/chat`),
    the second element provides the exact full URL so the client can rewrite the request target.
    """
    full_url = resolve_completions_url(base_url, completions_path)
    if not full_url:
        return "", None
    suffix = "/chat/completions"
    if full_url.endswith(suffix):
        return full_url[: -len(suffix)], None
    return (base_url or "").strip().rstrip("/"), full_url


def build_models_candidate_urls(base_url: str) -> list[str]:
    """Build ordered candidate `/models` URLs from a user-supplied `baseUrl`."""
    raw = (base_url or "").strip().rstrip("/")
    if not raw:
        return []
    for tail in ("/chat/completions", "/completions"):
        if raw.endswith(tail):
            raw = raw[: -len(tail)].rstrip("/")
            break

    candidates: list[str] = []

    def _add(url: str) -> None:
        if url and url not in candidates:
            candidates.append(url)

    if raw.endswith("/models"):
        _add(raw)
        return candidates

    if re.search(r"/v1$", raw, re.IGNORECASE):
        _add(f"{raw}/models")
    elif re.search(r"/(?:v\d+(?:beta)?(?:/openai)?|api/v\d+|paas/v\d+)$", raw, re.IGNORECASE):
        _add(f"{raw}/models")
        _add(f"{raw}/v1/models")
    else:
        _add(f"{raw}/v1/models")
        _add(f"{raw}/models")

    # Also support native Ollama `/api/tags` when probing local endpoints
    if is_local_base_url(raw):
        parsed = urlparse(raw)
        if parsed.scheme and parsed.netloc:
            _add(f"{parsed.scheme}://{parsed.netloc}/api/tags")

    return candidates


def _extract_model_ids(payload: Any) -> list[str]:
    ids: list[str] = []
    seen: set[str] = set()

    def _push(val: Any) -> None:
        s = str(val or "").strip()
        if s.startswith("models/") and len(s) > 7:
            s = s[7:]
        if s and s not in seen:
            seen.add(s)
            ids.append(s)

    if isinstance(payload, dict):
        items = payload.get("data")
        if isinstance(items, list):
            for entry in items:
                if isinstance(entry, dict):
                    _push(entry.get("id") or entry.get("model") or entry.get("name"))
                elif isinstance(entry, str):
                    _push(entry)
        ollama_items = payload.get("models")
        if isinstance(ollama_items, list):
            for entry in ollama_items:
                if isinstance(entry, dict):
                    _push(entry.get("name") or entry.get("model") or entry.get("id"))
                elif isinstance(entry, str):
                    _push(entry)
    elif isinstance(payload, list):
        for entry in payload:
            if isinstance(entry, dict):
                _push(entry.get("id") or entry.get("name") or entry.get("model"))
            elif isinstance(entry, str):
                _push(entry)

    ids.sort(key=lambda s: s.lower())
    return ids


async def fetch_remote_models(
    base_url: str,
    api_key: str = "",
    *,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Probe `/v1/models` and `/models` on an OpenAI-compatible gateway and return sorted model IDs."""
    clean_base = (base_url or "").strip()
    ok_url, url_err = validate_provider_url(clean_base)
    if not ok_url:
        return {
            "ok": False,
            "models": [],
            "triedUrls": [],
            "message": url_err,
        }

    candidates = build_models_candidate_urls(clean_base)
    headers: dict[str, str] = {"Accept": "application/json"}
    clean_key = (api_key or "").strip()
    if clean_key:
        headers["Authorization"] = f"Bearer {clean_key}"

    last_error = "未返回模型列表"
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        for url in candidates:
            try:
                status_code, body_bytes, final_url = await _safe_provider_request(
                    client, "GET", url, headers=headers
                )
            except (httpx.HTTPError, ValueError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                continue

            body_text = body_bytes.decode("utf-8", errors="replace")
            if status_code >= 400:
                detail = ""
                try:
                    body = json.loads(body_text)
                    if isinstance(body, dict):
                        err = body.get("error")
                        if isinstance(err, dict):
                            detail = str(err.get("message") or "")
                        elif isinstance(err, str):
                            detail = err
                except Exception:
                    detail = body_text[:140]
                last_error = f"HTTP {status_code}" + (f": {detail.strip()[:120]}" if detail.strip() else "")
                continue

            try:
                data = json.loads(body_text)
            except Exception:
                last_error = "返回内容不是有效的 JSON"
                continue

            model_ids = _extract_model_ids(data)
            if model_ids:
                from forge_agent.core.model_limits import (
                    extract_model_limits_map,
                    get_model_limits_registry,
                )

                limits_map = extract_model_limits_map(
                    data, base_url=clean_base, detail=f"GET {final_url}"
                )
                if limits_map:
                    get_model_limits_registry().record_probe_batch(clean_base, limits_map)
                return {
                    "ok": True,
                    "models": model_ids,
                    "modelLimits": {mid: lim.to_storage_dict() for mid, lim in limits_map.items()},
                    "limitsDetectedCount": len(limits_map),
                    "count": len(model_ids),
                    "sourceUrl": final_url,
                    "triedUrls": candidates,
                    "message": (
                        f"成功拉取 {len(model_ids)} 个模型（其中 {len(limits_map)} 个已自动读取上下文/输出上限）。"
                        if limits_map
                        else f"成功拉取 {len(model_ids)} 个模型（该接口未返回上下文上限字段，可在下方手动补充或自动兜底）。"
                    ),
                }
            last_error = "接口返回空模型列表"

    return {
        "ok": False,
        "models": [],
        "count": 0,
        "triedUrls": candidates,
        "message": f"未能自动拉取模型列表（{last_error}）。部分供应商不支持 /models 接口，请在下方手动输入模型 ID 添加。",
    }


async def probe_provider_connection(
    *,
    base_url: str,
    completions_path: str = DEFAULT_COMPLETIONS_PATH,
    api_key: str = "",
    model: str = "",
    provider_type: str = "custom",
    timeout: float = 25.0,
) -> dict[str, Any]:
    """Send a minimal `max_tokens` real probe request and measure latency in milliseconds."""
    endpoint = resolve_completions_url(base_url, completions_path)
    chosen_model = (model or "").strip()
    start = time.perf_counter()

    ok_url, url_err = validate_provider_url(endpoint)
    if not ok_url:
        return {
            "ok": False,
            "model": chosen_model,
            "latencyMs": 0,
            "latency_ms": 0,
            "endpoint": endpoint,
            "error": url_err,
        }
    if not chosen_model:
        return {
            "ok": False,
            "model": "",
            "latencyMs": 0,
            "latency_ms": 0,
            "endpoint": endpoint,
            "error": "尚未配置默认模型或可用模型，请先添加至少一个模型 ID。",
        }

    effective_key = (api_key or "").strip()
    if not effective_key:
        if is_local_base_url(base_url, provider_type):
            effective_key = "ollama-local"
        else:
            return {
                "ok": False,
                "model": chosen_model,
                "latencyMs": 0,
                "latency_ms": 0,
                "endpoint": endpoint,
                "error": "API Key 未配置，请先填写该供应商的 API Key。",
            }

    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {effective_key}",
    }
    payload: dict[str, Any] = {
        "model": chosen_model,
        "messages": [{"role": "user", "content": "Reply with OK"}],
        "stream": False,
    }
    if is_reasoning_only_temp_model(chosen_model):
        payload["max_completion_tokens"] = 16
    else:
        payload["max_tokens"] = 16
        payload["temperature"] = 0

    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            status_code, body_bytes, _final_url = await _safe_provider_request(
                client, "POST", endpoint, headers=headers, json_body=payload
            )
            body_text = body_bytes.decode("utf-8", errors="replace")
            # Retry for reasoning models (o1/o3/o4/deepseek-reasoner) that reject max_tokens or temperature=0
            if status_code == 400 and (
                "max_completion_tokens" in body_text or "temperature" in body_text.lower()
            ):
                retry_payload = {
                    k: v for k, v in payload.items() if k not in {"max_tokens", "temperature"}
                }
                retry_payload["max_completion_tokens"] = 16
                status_code, body_bytes, _final_url = await _safe_provider_request(
                    client, "POST", endpoint, headers=headers, json_body=retry_payload
                )
                body_text = body_bytes.decode("utf-8", errors="replace")

        latency_ms = int((time.perf_counter() - start) * 1000)
        if status_code >= 400:
            err_msg = f"HTTP {status_code}"
            try:
                body = json.loads(body_text)
                if isinstance(body, dict):
                    err = body.get("error")
                    if isinstance(err, dict) and err.get("message"):
                        err_msg = f"HTTP {status_code}: {err['message']}"
                    elif isinstance(err, str) and err:
                        err_msg = f"HTTP {status_code}: {err}"
                    elif body.get("message"):
                        err_msg = f"HTTP {status_code}: {body['message']}"
            except Exception:
                snippet = body_text.strip()[:180]
                if snippet:
                    err_msg = f"HTTP {status_code}: {snippet}"
            return {
                "ok": False,
                "model": chosen_model,
                "latencyMs": latency_ms,
                "latency_ms": latency_ms,
                "endpoint": endpoint,
                "error": err_msg,
            }

        data = json.loads(body_text)
        actual_model = str(data.get("model") or chosen_model) if isinstance(data, dict) else chosen_model
        reply = ""
        if isinstance(data, dict) and isinstance(data.get("choices"), list) and data["choices"]:
            msg = data["choices"][0].get("message") or {}
            reply = str(
                msg.get("content")
                or msg.get("reasoning_content")
                or msg.get("reasoning")
                or msg.get("thinking")
                or ""
            ).strip()
        model_limits_dict: dict[str, Any] | None = None
        try:
            from forge_agent.core.model_limits import ensure_model_limits

            lim = await ensure_model_limits(
                actual_model or chosen_model,
                base_url=base_url,
                api_key=effective_key,
                timeout=4.0,
            )
            model_limits_dict = lim.to_dict()
        except Exception:
            model_limits_dict = None
        return {
            "ok": True,
            "model": actual_model,
            "requestedModel": chosen_model,
            "latencyMs": latency_ms,
            "latency_ms": latency_ms,
            "reply": (reply or "OK")[:120],
            "endpoint": endpoint,
            "modelLimits": model_limits_dict,
        }
    except Exception as exc:
        latency_ms = int((time.perf_counter() - start) * 1000)
        return {
            "ok": False,
            "model": chosen_model,
            "latencyMs": latency_ms,
            "latency_ms": latency_ms,
            "endpoint": endpoint,
            "error": f"{type(exc).__name__}: {exc}",
        }


class ProviderStore:
    """SQLite persistence layer for multi-model providers with AES-256-GCM encrypted API keys.

    Strictly never seeds hardcoded placeholder providers on initialization.
    """

    def __init__(self, db_path: str | Path, master_key: str | None = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.cipher = SecretCipher(self.db_path.parent, master_key=master_key)
        self._sync_guard = threading.local()
        self._init_db()
        self.sync_all_limits_to_registry()
        self._register_calibration_listener()

    @contextmanager
    def _suppress_calibration_listener(self) -> Iterator[None]:
        depth = getattr(self._sync_guard, "depth", 0)
        self._sync_guard.depth = depth + 1
        try:
            yield
        finally:
            self._sync_guard.depth = depth

    def _register_calibration_listener(self) -> None:
        from forge_agent.core.model_limits import get_model_limits_registry

        listener_id = f"provider_store:{self.db_path.resolve()}"
        get_model_limits_registry().register_calibration_listener(
            listener_id,
            self._on_runtime_calibration,
        )

    def _on_runtime_calibration(self, base_url: str, model: str, limits: Any) -> None:
        """Persist runtime error/capability calibrations back into SQLite without clobbering user overrides."""
        if getattr(self._sync_guard, "depth", 0) > 0:
            return
        clean_url = (base_url or "").strip()
        clean_model = (model or "").strip()
        if not clean_url or not clean_model or not self.db_path.exists():
            return
        try:
            origin_matches = [
                p
                for p in self.list_providers(include_disabled=False, include_secret=False)
                if same_origin(clean_url, str(p.get("baseUrl") or ""))
            ]
            if not origin_matches:
                return
            model_low = clean_model.lower()
            targets = [
                p
                for p in origin_matches
                if str(p.get("defaultModel") or "").strip().lower() == model_low
                or any(str(m).strip().lower() == model_low for m in (p.get("models") or []))
            ]
            if not targets and len(origin_matches) == 1:
                targets = origin_matches
            storage_entry = limits.to_storage_dict()
            is_cap_only = not limits.has_numeric_limits()
            for prov in targets:
                target_model_key = clean_model
                for m in [prov.get("defaultModel"), *(prov.get("models") or [])]:
                    ms = str(m or "").strip()
                    if ms and ms.lower() == model_low:
                        target_model_key = ms
                        break
                self.update_provider_model_limits(
                    str(prov["id"]),
                    {target_model_key: storage_entry},
                    overwrite_user=False,
                    default_source="fallback_estimate" if is_cap_only else "error_calibrated",
                    sync_to_registry=False,
                )
        except Exception:
            pass

    @contextmanager
    def _connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
            isolation_level=None if immediate else "",
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000;")
        if immediate:
            conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS llm_providers (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    provider_type TEXT NOT NULL DEFAULT 'custom',
                    base_url TEXT NOT NULL DEFAULT '',
                    completions_path TEXT NOT NULL DEFAULT '/v1/chat/completions',
                    api_key_encrypted TEXT NOT NULL DEFAULT '',
                    models_json TEXT NOT NULL DEFAULT '[]',
                    model_limits_json TEXT NOT NULL DEFAULT '{}',
                    default_model TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    is_default INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_llm_providers_default
                    ON llm_providers(is_default DESC, enabled DESC, created_at ASC);
                """
            )
            cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(llm_providers)").fetchall()
            }
            if "model_limits_json" not in cols:
                conn.execute(
                    "ALTER TABLE llm_providers ADD COLUMN model_limits_json TEXT NOT NULL DEFAULT '{}'"
                )

    @staticmethod
    def _normalize_model_limits_map(raw_map: Any, *, default_source: str = "user_override") -> dict[str, dict[str, Any]]:
        from forge_agent.core.model_limits import ModelLimits

        if not isinstance(raw_map, dict):
            return {}
        out: dict[str, dict[str, Any]] = {}
        for mid, entry in raw_map.items():
            clean_mid = str(mid or "").strip()
            if not clean_mid:
                continue
            lim = ModelLimits.from_dict(entry, model=clean_mid, default_source=default_source)  # type: ignore[arg-type]
            if lim is not None:
                out[clean_mid] = lim.to_storage_dict()
        return out

    def sync_url_limits_to_registry(self, base_url: str) -> None:
        """Sync all enabled providers sharing `base_url` without sibling providers clobbering each other's overrides."""
        from forge_agent.core.model_limits import get_model_limits_registry, normalize_base_url_key

        url_key = normalize_base_url_key(base_url)
        if not url_key:
            return
        reg = get_model_limits_registry()
        enabled = [
            p
            for p in self.list_providers(include_disabled=False, include_secret=False)
            if normalize_base_url_key(str(p.get("baseUrl") or "")) == url_key
        ]
        # Apply non-default providers first, then default provider last so default wins on exact conflict.
        enabled.sort(key=lambda p: (bool(p.get("isDefault")), str(p.get("createdAt") or "")))
        with self._suppress_calibration_listener():
            if not enabled:
                reg.clear_provider_limits(base_url)
                return
            reg.sync_provider_limits(base_url, {}, clear_existing_overrides=True)
            for prov in enabled:
                reg.sync_provider_limits(
                    str(prov.get("baseUrl") or base_url),
                    prov.get("modelLimits"),
                    clear_existing_overrides=False,
                )

    def sync_all_limits_to_registry(self) -> None:
        """Push all persisted provider model_limits into the global in-memory ModelLimitsRegistry."""
        from forge_agent.core.model_limits import normalize_base_url_key

        seen_keys: set[str] = set()
        for prov in self.list_providers(include_disabled=False, include_secret=False):
            raw_url = str(prov.get("baseUrl") or "")
            uk = normalize_base_url_key(raw_url)
            if uk and uk not in seen_keys:
                seen_keys.add(uk)
                self.sync_url_limits_to_registry(raw_url)

    def _decrypt_stored_key(self, encrypted_value: str) -> tuple[str, bool]:
        raw = (encrypted_value or "").strip()
        if not raw:
            return "", False
        if is_encrypted_secret(raw):
            try:
                return self.cipher.decrypt(raw), False
            except ValueError:
                return "", True
        return "", True

    def _row_to_dict(self, row: sqlite3.Row, *, include_secret: bool = False) -> dict[str, Any]:
        raw_enc = str(row["api_key_encrypted"] or "")
        decrypted_key, decrypt_failed = self._decrypt_stored_key(raw_enc)
        base_url = str(row["base_url"] or "")
        provider_type = str(row["provider_type"] or "custom")
        local = is_local_base_url(base_url, provider_type)
        try:
            models_raw = json.loads(row["models_json"] or "[]")
            if not isinstance(models_raw, list):
                models_raw = []
        except (TypeError, json.JSONDecodeError):
            models_raw = []
        try:
            limits_raw = json.loads(row["model_limits_json"] or "{}") if "model_limits_json" in row.keys() else {}
            if not isinstance(limits_raw, dict):
                limits_raw = {}
        except (TypeError, json.JSONDecodeError):
            limits_raw = {}
        models, default_model = normalize_models_list(models_raw, str(row["default_model"] or ""))
        item: dict[str, Any] = {
            "id": str(row["id"]),
            "name": str(row["name"]),
            "providerType": provider_type,
            "baseUrl": base_url,
            "completionsPath": normalize_completions_path(str(row["completions_path"] or "")),
            "apiKeyMasked": mask_api_key(decrypted_key),
            "hasApiKey": bool(decrypted_key),
            "decryptionError": decrypt_failed,
            "requiresApiKey": not local,
            "isReady": bool(decrypted_key) or local,
            "models": models,
            "modelLimits": limits_raw,
            "defaultModel": default_model,
            "enabled": bool(row["enabled"]),
            "isDefault": bool(row["is_default"]),
            "createdAt": str(row["created_at"]),
            "updatedAt": str(row["updated_at"]),
        }
        if include_secret:
            item["apiKey"] = decrypted_key
        return item

    def list_providers(self, *, include_disabled: bool = True, include_secret: bool = False) -> list[dict[str, Any]]:
        where = "" if include_disabled else "WHERE enabled = 1"
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM llm_providers
                {where}
                ORDER BY is_default DESC, enabled DESC, created_at ASC
                """
            ).fetchall()
        return [self._row_to_dict(r, include_secret=include_secret) for r in rows]

    def get_provider(self, provider_id: str, *, include_secret: bool = False) -> dict[str, Any] | None:
        pid = (provider_id or "").strip()
        if not pid:
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM llm_providers WHERE id = ?", (pid,)).fetchone()
        if not row:
            return None
        return self._row_to_dict(row, include_secret=include_secret)

    def get_raw_encrypted_key(self, provider_id: str) -> str:
        """Inspect raw DB ciphertext (used for verification & unit tests)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT api_key_encrypted FROM llm_providers WHERE id = ?",
                (provider_id,),
            ).fetchone()
        return str(row["api_key_encrypted"] or "") if row else ""

    def get_default_provider(self, *, include_secret: bool = False) -> dict[str, Any] | None:
        enabled = self.list_providers(include_disabled=False, include_secret=include_secret)
        if not enabled:
            return None
        for p in enabled:
            if p["isDefault"] and p["isReady"]:
                return p
        for p in enabled:
            if p["isReady"]:
                return p
        for p in enabled:
            if p["isDefault"]:
                return p
        return enabled[0]

    def find_provider_for_model(self, model: str, *, include_secret: bool = False) -> dict[str, Any] | None:
        target = (model or "").strip()
        if not target:
            return self.get_default_provider(include_secret=include_secret)
        enabled = self.list_providers(include_disabled=False, include_secret=include_secret)
        matching = [p for p in enabled if p["defaultModel"] == target or target in p["models"]]
        if not matching:
            return None
        for p in matching:
            if p["isDefault"] and p["isReady"]:
                return p
        for p in matching:
            if p["isReady"]:
                return p
        for p in matching:
            if p["isDefault"]:
                return p
        return matching[0]

    def has_available_provider(self) -> bool:
        enabled = self.list_providers(include_disabled=False)
        return any(p["isReady"] and bool(p["defaultModel"] or p["models"]) for p in enabled)

    def create_provider(
        self,
        *,
        name: str,
        provider_type: str = "custom",
        base_url: str,
        completions_path: str = DEFAULT_COMPLETIONS_PATH,
        api_key: str = "",
        models: list[str] | None = None,
        model_limits: dict[str, Any] | None = None,
        default_model: str = "",
        enabled: bool = True,
        is_default: bool | None = None,
    ) -> dict[str, Any]:
        clean_name = (name or "").strip()
        clean_url = (base_url or "").strip()
        clean_type = (provider_type or "custom").strip().lower() or "custom"
        clean_path = normalize_completions_path(completions_path)
        if not clean_name:
            raise ValueError("供应商名称不能为空。")
        ok_url, url_err = validate_provider_url(clean_url)
        if not ok_url:
            raise ValueError(url_err)

        clean_models, clean_default_model = normalize_models_list(models, default_model)
        clean_limits = self._normalize_model_limits_map(model_limits)
        encrypted_key = self.cipher.encrypt(api_key) if (api_key or "").strip() else ""
        pid = f"prov_{uuid.uuid4().hex[:10]}"
        now = _utc_now()

        with self._connect(immediate=True) as conn:
            has_active_def = conn.execute(
                "SELECT 1 FROM llm_providers WHERE is_default = 1 AND enabled = 1 LIMIT 1"
            ).fetchone()
            make_default = (
                bool(is_default) and enabled
                if is_default is not None
                else (has_active_def is None and enabled)
            )
            if make_default:
                conn.execute("UPDATE llm_providers SET is_default = 0")
            conn.execute(
                """
                INSERT INTO llm_providers (
                    id, name, provider_type, base_url, completions_path,
                    api_key_encrypted, models_json, model_limits_json, default_model,
                    enabled, is_default, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid,
                    clean_name,
                    clean_type,
                    clean_url,
                    clean_path,
                    encrypted_key,
                    json.dumps(clean_models, ensure_ascii=False),
                    json.dumps(clean_limits, ensure_ascii=False),
                    clean_default_model,
                    1 if enabled else 0,
                    1 if make_default else 0,
                    now,
                    now,
                ),
            )
        created = self.get_provider(pid)
        if created and enabled:
            self.sync_url_limits_to_registry(created["baseUrl"])
        return created  # type: ignore[return-value]

    def update_provider(
        self,
        provider_id: str,
        *,
        name: str | None = None,
        provider_type: str | None = None,
        base_url: str | None = None,
        completions_path: str | None = None,
        api_key: str | None = None,
        clear_api_key: bool = False,
        models: list[str] | None = None,
        model_limits: dict[str, Any] | None = None,
        default_model: str | None = None,
        enabled: bool | None = None,
        is_default: bool | None = None,
    ) -> dict[str, Any] | None:
        with self._connect(immediate=True) as conn:
            row = conn.execute("SELECT * FROM llm_providers WHERE id = ?", (provider_id,)).fetchone()
            if not row:
                return None

            new_name = row["name"] if name is None else name.strip()
            if not new_name:
                raise ValueError("供应商名称不能为空。")

            new_type = row["provider_type"] if provider_type is None else (provider_type.strip().lower() or "custom")
            new_url = row["base_url"] if base_url is None else base_url.strip()
            ok_url, url_err = validate_provider_url(new_url)
            if not ok_url:
                raise ValueError(url_err)

            new_path = (
                row["completions_path"]
                if completions_path is None
                else normalize_completions_path(completions_path)
            )

            # Critical security rule: preserve existing encrypted key ONLY when editing within the SAME origin.
            # Changing baseUrl to a different origin without supplying a new apiKey (or explicitly clearing)
            # could exfiltrate the stored decrypted key to an attacker-controlled host.
            old_url = str(row["base_url"] or "")
            existing_enc = str(row["api_key_encrypted"] or "")
            origin_changed = bool(base_url is not None and old_url and not same_origin(old_url, new_url))
            if clear_api_key:
                new_enc_key = ""
            elif api_key is not None and api_key.strip():
                new_enc_key = self.cipher.encrypt(api_key.strip())
            elif origin_changed and existing_enc:
                raise ValueError(
                    "更换供应商 Base URL 域名/端口时必须重新填写 API Key 或显式清空旧密钥，以防止已存密钥外泄。"
                )
            else:
                new_enc_key = existing_enc

            existing_models = json.loads(row["models_json"] or "[]")
            target_models = existing_models if models is None else models
            target_default = str(row["default_model"] or "") if default_model is None else default_model
            clean_models, clean_default_model = normalize_models_list(target_models, target_default)

            try:
                existing_limits = (
                    json.loads(row["model_limits_json"] or "{}")
                    if "model_limits_json" in row.keys()
                    else {}
                )
                if not isinstance(existing_limits, dict):
                    existing_limits = {}
            except (TypeError, json.JSONDecodeError):
                existing_limits = {}
            clean_limits = (
                existing_limits
                if model_limits is None
                else self._normalize_model_limits_map(model_limits)
            )

            new_enabled = bool(row["enabled"]) if enabled is None else bool(enabled)
            new_is_default = bool(row["is_default"]) if is_default is None else bool(is_default)
            if not new_enabled:
                new_is_default = False
            if new_is_default:
                conn.execute("UPDATE llm_providers SET is_default = 0 WHERE id != ?", (provider_id,))

            now = _utc_now()
            conn.execute(
                """
                UPDATE llm_providers
                SET name = ?, provider_type = ?, base_url = ?, completions_path = ?,
                    api_key_encrypted = ?, models_json = ?, model_limits_json = ?, default_model = ?,
                    enabled = ?, is_default = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_name,
                    new_type,
                    new_url,
                    new_path,
                    new_enc_key,
                    json.dumps(clean_models, ensure_ascii=False),
                    json.dumps(clean_limits, ensure_ascii=False),
                    clean_default_model,
                    1 if new_enabled else 0,
                    1 if new_is_default else 0,
                    now,
                    provider_id,
                ),
            )

            # Ensure another enabled provider becomes default if the current default was disabled/unset
            if not new_is_default:
                has_def = conn.execute(
                    "SELECT 1 FROM llm_providers WHERE is_default = 1 AND enabled = 1 LIMIT 1"
                ).fetchone()
                if not has_def:
                    nxt = conn.execute(
                        "SELECT id FROM llm_providers WHERE enabled = 1 ORDER BY created_at ASC LIMIT 1"
                    ).fetchone()
                    if nxt:
                        conn.execute("UPDATE llm_providers SET is_default = 1 WHERE id = ?", (nxt["id"],))

        updated = self.get_provider(provider_id)
        if updated:
            if origin_changed and old_url:
                self.sync_url_limits_to_registry(old_url)
            self.sync_url_limits_to_registry(updated["baseUrl"])
        return updated

    def update_provider_model_limits(
        self,
        provider_id: str,
        limits_updates: dict[str, Any],
        *,
        clear_models: list[str] | None = None,
        overwrite_user: bool = False,
        merge_partial: bool = False,
        default_source: str = "user_override",
        sync_to_registry: bool = True,
    ) -> dict[str, Any] | None:
        """Merge or clear per-model limits on a provider without clobbering user_override on auto-probe."""
        from forge_agent.core.model_limits import ModelLimits, merge_limits

        with self._connect(immediate=True) as conn:
            row = conn.execute("SELECT * FROM llm_providers WHERE id = ?", (provider_id,)).fetchone()
            if not row:
                return None
            try:
                existing = (
                    json.loads(row["model_limits_json"] or "{}")
                    if "model_limits_json" in row.keys()
                    else {}
                )
                if not isinstance(existing, dict):
                    existing = {}
            except (TypeError, json.JSONDecodeError):
                existing = {}

            for rm_mid in clear_models or []:
                rm_low = str(rm_mid).strip().lower()
                if not rm_low:
                    continue
                for k in [k for k in existing if str(k).strip().lower() == rm_low]:
                    existing.pop(k, None)

            normalized = self._normalize_model_limits_map(limits_updates, default_source=default_source)
            for mid, entry in normalized.items():
                # Match existing entry case-insensitively to avoid duplicate keys like `GPT-4o` vs `gpt-4o`
                existing_key = mid
                for k in existing:
                    if str(k).strip().lower() == mid.lower():
                        existing_key = k
                        break
                prev = existing.get(existing_key)
                new_lim = ModelLimits.from_dict(
                    entry, model=mid, default_source=default_source  # type: ignore[arg-type]
                )
                is_cap_only = new_lim is not None and not new_lim.has_numeric_limits()

                # Capability-only runtime observations merge booleans ONLY without altering numeric source!
                if is_cap_only and not overwrite_user:
                    if isinstance(prev, dict):
                        merged_dict = dict(prev)
                        for cap_k in ("supportsVision", "supportsReasoning", "supportsTools"):
                            if cap_k in entry:
                                if prev.get("source") == "user_override" and cap_k in prev:
                                    continue
                                merged_dict[cap_k] = entry[cap_k]
                        existing[existing_key] = merged_dict
                    else:
                        cap_entry = dict(entry)
                        cap_entry["source"] = "fallback_estimate"
                        existing[mid] = cap_entry
                    continue

                if (
                    not overwrite_user
                    and isinstance(prev, dict)
                    and prev.get("source") == "user_override"
                    and entry.get("source") != "user_override"
                ):
                    continue

                if overwrite_user and merge_partial and isinstance(prev, dict) and new_lim is not None:
                    prev_lim = ModelLimits.from_dict(prev, model=mid)
                    if prev_lim is not None:
                        merged = merge_limits(new_lim, prev_lim)
                        if merged is not None:
                            if existing_key != mid:
                                existing.pop(existing_key, None)
                            existing[mid] = merged.to_storage_dict()
                            continue

                if not overwrite_user and isinstance(prev, dict) and prev.get("source") != "user_override":
                    prev_lim = ModelLimits.from_dict(prev, model=mid)
                    if prev_lim is not None and new_lim is not None:
                        if not prev_lim.has_numeric_limits() and new_lim.has_numeric_limits():
                            # Existing entry was capability-only: new numeric probe/calibration sets source
                            # while retaining observed capability booleans where not explicitly superseded.
                            merged = merge_limits(new_lim, prev_lim)
                        elif new_lim.source == "api_probe" and prev_lim.source == "error_calibrated":
                            merged = merge_limits(prev_lim, new_lim)
                        else:
                            merged = merge_limits(new_lim, prev_lim)
                        if merged is not None:
                            if existing_key != mid:
                                existing.pop(existing_key, None)
                            existing[mid] = merged.to_storage_dict()
                            continue
                if existing_key != mid:
                    existing.pop(existing_key, None)
                existing[mid] = entry

            conn.execute(
                "UPDATE llm_providers SET model_limits_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(existing, ensure_ascii=False), _utc_now(), provider_id),
            )
        updated = self.get_provider(provider_id)
        if sync_to_registry and updated and updated["enabled"]:
            self.sync_url_limits_to_registry(updated["baseUrl"])
        return updated

    def delete_provider(self, provider_id: str) -> bool:
        deleted_url = ""
        with self._connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT is_default, base_url FROM llm_providers WHERE id = ?", (provider_id,)
            ).fetchone()
            if not row:
                return False
            was_default = bool(row["is_default"])
            deleted_url = str(row["base_url"] or "")
            conn.execute("DELETE FROM llm_providers WHERE id = ?", (provider_id,))
            if was_default:
                nxt = conn.execute(
                    "SELECT id FROM llm_providers WHERE enabled = 1 ORDER BY created_at ASC LIMIT 1"
                ).fetchone()
                if nxt:
                    conn.execute("UPDATE llm_providers SET is_default = 1 WHERE id = ?", (nxt["id"],))
        if deleted_url:
            from forge_agent.core.model_limits import get_model_limits_registry

            get_model_limits_registry().clear_provider_limits(deleted_url)
            self.sync_url_limits_to_registry(deleted_url)
        return True
