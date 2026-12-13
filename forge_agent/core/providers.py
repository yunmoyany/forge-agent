"""Multi-model provider presets, encrypted SQLite CRUD store, /models discovery, and live probing."""

from __future__ import annotations

import json
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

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


def resolve_completions_url(base_url: str, completions_path: str | None = DEFAULT_COMPLETIONS_PATH) -> str:
    """Safely join `baseUrl` and `completionsPath` without duplicating `/v1` or `/chat/completions`."""
    base = (base_url or "").strip().rstrip("/")
    if not base:
        return ""
    if base.endswith("/chat/completions"):
        return base
    path = normalize_completions_path(completions_path)
    if path.startswith("/v1/") and re.search(r"/v1$", base, re.IGNORECASE):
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
    if not clean_base or not clean_base.startswith(("http://", "https://")):
        return {
            "ok": False,
            "models": [],
            "triedUrls": [],
            "message": "请先填写有效的 API Base URL（以 http:// 或 https:// 开头）。",
        }

    candidates = build_models_candidate_urls(clean_base)
    headers: dict[str, str] = {"Accept": "application/json"}
    clean_key = (api_key or "").strip()
    if clean_key:
        headers["Authorization"] = f"Bearer {clean_key}"

    last_error = "未返回模型列表"
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        for url in candidates:
            try:
                resp = await client.get(url, headers=headers)
            except httpx.HTTPError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                continue

            if resp.status_code >= 400:
                detail = ""
                try:
                    body = resp.json()
                    if isinstance(body, dict):
                        err = body.get("error")
                        if isinstance(err, dict):
                            detail = str(err.get("message") or "")
                        elif isinstance(err, str):
                            detail = err
                except Exception:
                    detail = resp.text[:140]
                last_error = f"HTTP {resp.status_code}" + (f": {detail.strip()[:120]}" if detail.strip() else "")
                continue

            try:
                data = resp.json()
            except Exception:
                last_error = "返回内容不是有效的 JSON"
                continue

            model_ids = _extract_model_ids(data)
            if model_ids:
                return {
                    "ok": True,
                    "models": model_ids,
                    "count": len(model_ids),
                    "sourceUrl": url,
                    "triedUrls": candidates,
                    "message": f"成功拉取 {len(model_ids)} 个模型。",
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

    if not endpoint or not endpoint.startswith(("http://", "https://")):
        return {
            "ok": False,
            "model": chosen_model,
            "latencyMs": 0,
            "latency_ms": 0,
            "endpoint": endpoint,
            "error": "API Base URL 无效，请填写以 http:// 或 https:// 开头的网关地址。",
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
        "max_tokens": 16,
        "temperature": 0,
        "stream": False,
    }

    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.post(endpoint, headers=headers, json=payload)
            # Retry with max_completion_tokens for OpenAI reasoning models (o1/o3) that reject max_tokens
            if resp.status_code == 400 and "max_completion_tokens" in (resp.text or ""):
                retry_payload = {k: v for k, v in payload.items() if k != "max_tokens"}
                retry_payload["max_completion_tokens"] = 16
                resp = await client.post(endpoint, headers=headers, json=retry_payload)

        latency_ms = int((time.perf_counter() - start) * 1000)
        if resp.status_code >= 400:
            err_msg = f"HTTP {resp.status_code}"
            try:
                body = resp.json()
                if isinstance(body, dict):
                    err = body.get("error")
                    if isinstance(err, dict) and err.get("message"):
                        err_msg = f"HTTP {resp.status_code}: {err['message']}"
                    elif isinstance(err, str) and err:
                        err_msg = f"HTTP {resp.status_code}: {err}"
                    elif body.get("message"):
                        err_msg = f"HTTP {resp.status_code}: {body['message']}"
            except Exception:
                snippet = (resp.text or "").strip()[:180]
                if snippet:
                    err_msg = f"HTTP {resp.status_code}: {snippet}"
            return {
                "ok": False,
                "model": chosen_model,
                "latencyMs": latency_ms,
                "latency_ms": latency_ms,
                "endpoint": endpoint,
                "error": err_msg,
            }

        data = resp.json()
        actual_model = str(data.get("model") or chosen_model) if isinstance(data, dict) else chosen_model
        reply = ""
        if isinstance(data, dict) and isinstance(data.get("choices"), list) and data["choices"]:
            msg = data["choices"][0].get("message") or {}
            reply = str(msg.get("content") or msg.get("reasoning_content") or "").strip()
        return {
            "ok": True,
            "model": actual_model,
            "requestedModel": chosen_model,
            "latencyMs": latency_ms,
            "latency_ms": latency_ms,
            "reply": (reply or "OK")[:120],
            "endpoint": endpoint,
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
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000;")
        try:
            yield conn
            conn.commit()
        except Exception:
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

    def _decrypt_stored_key(self, encrypted_value: str) -> str:
        raw = (encrypted_value or "").strip()
        if not raw:
            return ""
        if is_encrypted_secret(raw):
            try:
                return self.cipher.decrypt(raw)
            except ValueError:
                return ""
        return ""

    def _row_to_dict(self, row: sqlite3.Row, *, include_secret: bool = False) -> dict[str, Any]:
        raw_enc = str(row["api_key_encrypted"] or "")
        decrypted_key = self._decrypt_stored_key(raw_enc)
        base_url = str(row["base_url"] or "")
        provider_type = str(row["provider_type"] or "custom")
        local = is_local_base_url(base_url, provider_type)
        try:
            models_raw = json.loads(row["models_json"] or "[]")
            if not isinstance(models_raw, list):
                models_raw = []
        except (TypeError, json.JSONDecodeError):
            models_raw = []
        models, default_model = normalize_models_list(models_raw, str(row["default_model"] or ""))
        item: dict[str, Any] = {
            "id": str(row["id"]),
            "name": str(row["name"]),
            "providerType": provider_type,
            "baseUrl": base_url,
            "completionsPath": normalize_completions_path(str(row["completions_path"] or "")),
            "apiKeyMasked": mask_api_key(decrypted_key),
            "hasApiKey": bool(decrypted_key),
            "requiresApiKey": not local,
            "isReady": bool(decrypted_key) or local,
            "models": models,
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
        for p in enabled:
            if p["isDefault"] and (p["defaultModel"] == target or target in p["models"]):
                return p
        for p in enabled:
            if p["defaultModel"] == target or target in p["models"]:
                return p
        return None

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
        if not clean_url or not clean_url.startswith(("http://", "https://")):
            raise ValueError("API Base URL 必须以 http:// 或 https:// 开头。")

        clean_models, clean_default_model = normalize_models_list(models, default_model)
        encrypted_key = self.cipher.encrypt(api_key) if (api_key or "").strip() else ""
        pid = f"prov_{uuid.uuid4().hex[:10]}"
        now = _utc_now()

        with self._connect() as conn:
            count_row = conn.execute("SELECT COUNT(*) AS cnt FROM llm_providers").fetchone()
            existing_count = int(count_row["cnt"]) if count_row else 0
            make_default = bool(is_default) if is_default is not None else (existing_count == 0 and enabled)
            if make_default:
                conn.execute("UPDATE llm_providers SET is_default = 0")
            conn.execute(
                """
                INSERT INTO llm_providers (
                    id, name, provider_type, base_url, completions_path,
                    api_key_encrypted, models_json, default_model,
                    enabled, is_default, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid,
                    clean_name,
                    clean_type,
                    clean_url,
                    clean_path,
                    encrypted_key,
                    json.dumps(clean_models, ensure_ascii=False),
                    clean_default_model,
                    1 if enabled else 0,
                    1 if make_default else 0,
                    now,
                    now,
                ),
            )
        return self.get_provider(pid)  # type: ignore[return-value]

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
        default_model: str | None = None,
        enabled: bool | None = None,
        is_default: bool | None = None,
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM llm_providers WHERE id = ?", (provider_id,)).fetchone()
            if not row:
                return None

            new_name = row["name"] if name is None else name.strip()
            if not new_name:
                raise ValueError("供应商名称不能为空。")

            new_type = row["provider_type"] if provider_type is None else (provider_type.strip().lower() or "custom")
            new_url = row["base_url"] if base_url is None else base_url.strip()
            if not new_url or not new_url.startswith(("http://", "https://")):
                raise ValueError("API Base URL 必须以 http:// 或 https:// 开头。")

            new_path = (
                row["completions_path"]
                if completions_path is None
                else normalize_completions_path(completions_path)
            )

            # Critical security/UX rule: blank apiKey during edit preserves existing encrypted key
            if clear_api_key:
                new_enc_key = ""
            elif api_key is not None and api_key.strip():
                new_enc_key = self.cipher.encrypt(api_key.strip())
            else:
                new_enc_key = str(row["api_key_encrypted"] or "")

            existing_models = json.loads(row["models_json"] or "[]")
            target_models = existing_models if models is None else models
            target_default = str(row["default_model"] or "") if default_model is None else default_model
            clean_models, clean_default_model = normalize_models_list(target_models, target_default)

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
                    api_key_encrypted = ?, models_json = ?, default_model = ?,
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

        return self.get_provider(provider_id)

    def delete_provider(self, provider_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT is_default FROM llm_providers WHERE id = ?", (provider_id,)).fetchone()
            if not row:
                return False
            was_default = bool(row["is_default"])
            conn.execute("DELETE FROM llm_providers WHERE id = ?", (provider_id,))
            if was_default:
                nxt = conn.execute(
                    "SELECT id FROM llm_providers WHERE enabled = 1 ORDER BY created_at ASC LIMIT 1"
                ).fetchone()
                if nxt:
                    conn.execute("UPDATE llm_providers SET is_default = 1 WHERE id = ?", (nxt["id"],))
            return True
