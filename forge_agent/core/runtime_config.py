"""Runtime LLM configuration manager with vendor presets and safe local persistence."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from forge_agent.config import Settings
from forge_agent.core.llm import LLMClient, MockLLMClient, OpenAICompatibleClient
from forge_agent.core.router import ModelRouterClient

VENDOR_PRESETS: list[dict[str, Any]] = [
    {
        "id": "deepseek",
        "label": "DeepSeek",
        "provider": "openai",
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "models": ["deepseek-chat", "deepseek-reasoner"],
        "needs_api_key": True,
    },
    {
        "id": "qwen",
        "label": "通义千问 (DashScope)",
        "provider": "openai",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen-plus",
        "models": ["qwen-plus", "qwen3-coder-plus", "qwen-max", "qwen-turbo"],
        "needs_api_key": True,
    },
    {
        "id": "openrouter",
        "label": "OpenRouter",
        "provider": "openai",
        "base_url": "https://openrouter.ai/api/v1",
        "model": "anthropic/claude-3.7-sonnet",
        "models": [
            "anthropic/claude-3.7-sonnet",
            "openai/gpt-4o",
            "google/gemini-2.5-pro",
            "deepseek/deepseek-chat",
        ],
        "needs_api_key": True,
    },
    {
        "id": "openai",
        "label": "OpenAI",
        "provider": "openai",
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o-mini",
        "models": ["gpt-4o-mini", "gpt-4o", "o3-mini"],
        "needs_api_key": True,
    },
    {
        "id": "zhipu",
        "label": "智谱 GLM",
        "provider": "openai",
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-4-plus",
        "models": ["glm-4-plus", "glm-4-air", "glm-4-flash"],
        "needs_api_key": True,
    },
    {
        "id": "kimi",
        "label": "Kimi (Moonshot)",
        "provider": "openai",
        "base_url": "https://api.moonshot.cn/v1",
        "model": "moonshot-v1-32k",
        "models": ["moonshot-v1-32k", "moonshot-v1-8k", "kimi-k2-0711-preview"],
        "needs_api_key": True,
    },
    {
        "id": "ollama",
        "label": "Ollama (本地免费)",
        "provider": "openai",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "qwen2.5-coder:7b",
        "models": ["qwen2.5-coder:7b", "deepseek-r1:8b", "llama3.1:8b"],
        "needs_api_key": False,
    },
    {
        "id": "mock",
        "label": "Mock (离线演示)",
        "provider": "mock",
        "base_url": "",
        "model": "mock-forge-v1",
        "models": ["mock-forge-v1"],
        "needs_api_key": False,
    },
]


def mask_api_key(key: str) -> str:
    if not key:
        return ""
    if len(key) <= 8:
        return "*" * len(key)
    return f"{key[:4]}****{key[-4:]}"


class RuntimeLLMConfig:
    """Stores active LLM settings in memory + `.forge/llm_config.json` (gitignored) without needing `.env` edits."""

    def __init__(self, settings: Settings, config_path: Path | None = None) -> None:
        self._settings = settings
        self.config_path = config_path or (settings.resolved_db_path().parent / "llm_config.json")
        self.provider: str = settings.forge_provider
        self.base_url: str = settings.openai_base_url
        self.model: str = settings.forge_model
        self.api_key: str = settings.openai_api_key
        self.temperature: float = settings.forge_temperature
        self.fallback_base_url: str = settings.forge_fallback_base_url
        self.fallback_model: str = settings.forge_fallback_model
        self.fallback_api_key: str = settings.forge_fallback_api_key
        self.default_workspace: str = "examples/buggy_calculator"
        self._load_override()

    def _load_override(self) -> None:
        if not self.config_path.exists():
            return
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            if data.get("provider") in {"openai", "mock"}:
                self.provider = str(data["provider"])
            if isinstance(data.get("base_url"), str):
                self.base_url = data["base_url"].strip()
            if isinstance(data.get("model"), str) and data["model"].strip():
                self.model = data["model"].strip()
            if isinstance(data.get("api_key"), str):
                self.api_key = data["api_key"].strip()
            if isinstance(data.get("temperature"), (int, float)):
                self.temperature = float(data["temperature"])
            if isinstance(data.get("fallback_base_url"), str):
                self.fallback_base_url = data["fallback_base_url"].strip()
            if isinstance(data.get("fallback_model"), str):
                self.fallback_model = data["fallback_model"].strip()
            if isinstance(data.get("fallback_api_key"), str):
                self.fallback_api_key = data["fallback_api_key"].strip()
            if isinstance(data.get("default_workspace"), str) and data["default_workspace"].strip():
                self.default_workspace = data["default_workspace"].strip()
            # Apply persisted runtime guardrails / governance settings onto Settings instance
            s = self._settings
            if data.get("sandbox_mode") in {"local", "docker"}:
                s.forge_sandbox_mode = data["sandbox_mode"]
            if data.get("permission_mode") in {"strict", "default", "auto", "turbo"}:
                s.forge_permission_mode = data["permission_mode"]
            if isinstance(data.get("docker_image"), str) and data["docker_image"].strip():
                s.forge_docker_image = data["docker_image"].strip()
            for key, attr in (
                ("max_steps", "forge_max_steps"),
                ("max_token_budget", "forge_max_token_budget"),
                ("compact_threshold_tokens", "forge_compact_threshold_tokens"),
                ("tool_output_max_chars", "forge_tool_output_max_chars"),
                ("doom_loop_threshold", "forge_doom_loop_threshold"),
                ("subagent_max_steps", "forge_subagent_max_steps"),
                ("tenant_rpm_limit", "forge_tenant_rpm_limit"),
                ("tenant_tpm_limit", "forge_tenant_tpm_limit"),
            ):
                if isinstance(data.get(key), int):
                    setattr(s, attr, data[key])
            if isinstance(data.get("max_cost_usd"), (int, float)):
                s.forge_max_cost_usd = max(0.0, min(100.0, float(data["max_cost_usd"])))
            if isinstance(data.get("otlp_endpoint"), str):
                s.forge_otlp_endpoint = data["otlp_endpoint"].strip()
        except (OSError, json.JSONDecodeError):
            pass

    def _save(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        s = self._settings
        payload = {
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "api_key": self.api_key,
            "temperature": self.temperature,
            "fallback_base_url": self.fallback_base_url,
            "fallback_model": self.fallback_model,
            "fallback_api_key": self.fallback_api_key,
            "default_workspace": self.default_workspace,
            "sandbox_mode": s.forge_sandbox_mode,
            "permission_mode": s.forge_permission_mode,
            "docker_image": s.forge_docker_image,
            "max_steps": s.forge_max_steps,
            "max_token_budget": s.forge_max_token_budget,
            "max_cost_usd": s.forge_max_cost_usd,
            "compact_threshold_tokens": s.forge_compact_threshold_tokens,
            "tool_output_max_chars": s.forge_tool_output_max_chars,
            "doom_loop_threshold": s.forge_doom_loop_threshold,
            "subagent_max_steps": s.forge_subagent_max_steps,
            "tenant_rpm_limit": s.forge_tenant_rpm_limit,
            "tenant_tpm_limit": s.forge_tenant_tpm_limit,
            "otlp_endpoint": s.forge_otlp_endpoint,
        }
        self.config_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    def to_full_settings_dict(self) -> dict[str, Any]:
        s = self._settings
        return {
            **self.to_public_dict(),
            "fallback_base_url": self.fallback_base_url,
            "fallback_model": self.fallback_model,
            "fallback_api_key_masked": mask_api_key(self.fallback_api_key),
            "has_fallback_api_key": bool(self.fallback_api_key),
            "default_workspace": self.default_workspace,
            "sandbox_mode": s.forge_sandbox_mode,
            "permission_mode": s.forge_permission_mode,
            "docker_image": s.forge_docker_image,
            "max_steps": s.forge_max_steps,
            "max_token_budget": s.forge_max_token_budget,
            "max_cost_usd": s.forge_max_cost_usd,
            "compact_threshold_tokens": s.forge_compact_threshold_tokens,
            "tool_output_max_chars": s.forge_tool_output_max_chars,
            "doom_loop_threshold": s.forge_doom_loop_threshold,
            "subagent_max_steps": s.forge_subagent_max_steps,
            "tenant_rpm_limit": s.forge_tenant_rpm_limit,
            "tenant_tpm_limit": s.forge_tenant_tpm_limit,
            "otlp_endpoint": s.forge_otlp_endpoint,
        }

    def update_full_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        s = self._settings
        if updates.get("provider") in {"openai", "mock"}:
            self.provider = str(updates["provider"])
        if isinstance(updates.get("base_url"), str):
            self.base_url = updates["base_url"].strip()
        if isinstance(updates.get("model"), str) and updates["model"].strip():
            self.model = updates["model"].strip()
        if updates.get("clear_api_key"):
            self.api_key = ""
        elif isinstance(updates.get("api_key"), str) and updates["api_key"].strip():
            self.api_key = updates["api_key"].strip()
        if isinstance(updates.get("temperature"), (int, float)):
            self.temperature = max(0.0, min(2.0, float(updates["temperature"])))

        if isinstance(updates.get("fallback_base_url"), str):
            self.fallback_base_url = updates["fallback_base_url"].strip()
        if isinstance(updates.get("fallback_model"), str):
            self.fallback_model = updates["fallback_model"].strip()
        if updates.get("clear_fallback_api_key"):
            self.fallback_api_key = ""
        elif isinstance(updates.get("fallback_api_key"), str) and updates["fallback_api_key"].strip():
            self.fallback_api_key = updates["fallback_api_key"].strip()

        if isinstance(updates.get("default_workspace"), str) and updates["default_workspace"].strip():
            self.default_workspace = updates["default_workspace"].strip()
        if updates.get("sandbox_mode") in {"local", "docker"}:
            s.forge_sandbox_mode = updates["sandbox_mode"]
        if updates.get("permission_mode") in {"strict", "default", "auto", "turbo"}:
            s.forge_permission_mode = updates["permission_mode"]
        if isinstance(updates.get("docker_image"), str) and updates["docker_image"].strip():
            s.forge_docker_image = updates["docker_image"].strip()

        bounds = {
            "max_steps": ("forge_max_steps", 1, 100),
            "max_token_budget": ("forge_max_token_budget", 2000, 1_000_000),
            "compact_threshold_tokens": ("forge_compact_threshold_tokens", 1000, 500_000),
            "tool_output_max_chars": ("forge_tool_output_max_chars", 500, 50_000),
            "doom_loop_threshold": ("forge_doom_loop_threshold", 2, 10),
            "subagent_max_steps": ("forge_subagent_max_steps", 1, 20),
            "tenant_rpm_limit": ("forge_tenant_rpm_limit", 1, 10_000),
            "tenant_tpm_limit": ("forge_tenant_tpm_limit", 1000, 10_000_000),
        }
        for key, (attr, lo, hi) in bounds.items():
            val = updates.get(key)
            if isinstance(val, int):
                setattr(s, attr, max(lo, min(hi, val)))

        if isinstance(updates.get("max_cost_usd"), (int, float)):
            s.forge_max_cost_usd = round(max(0.0, min(100.0, float(updates["max_cost_usd"]))), 4)
        if isinstance(updates.get("otlp_endpoint"), str):
            s.forge_otlp_endpoint = updates["otlp_endpoint"].strip()

        self._save()
        return self.to_full_settings_dict()

    def update(
        self,
        *,
        provider: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        clear_api_key: bool = False,
        temperature: float | None = None,
    ) -> dict[str, Any]:
        if provider in {"openai", "mock"}:
            self.provider = provider
        if base_url is not None:
            self.base_url = base_url.strip()
        if model is not None and model.strip():
            self.model = model.strip()
        if clear_api_key:
            self.api_key = ""
        elif api_key is not None and api_key.strip():
            self.api_key = api_key.strip()
        if temperature is not None:
            self.temperature = max(0.0, min(2.0, float(temperature)))
        self._save()
        return self.to_public_dict()

    def effective_api_key(self, base_url_override: str | None = None) -> str:
        """Ollama / local OpenAI-compatible servers accept any dummy token when api_key is blank."""
        if self.api_key:
            return self.api_key
        url = (base_url_override if base_url_override is not None else self.base_url).lower()
        if any(host in url for host in ("127.0.0.1", "localhost", "0.0.0.0")):
            return "ollama-local"
        return ""

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "temperature": self.temperature,
            "has_api_key": bool(self.effective_api_key()),
            "api_key_masked": mask_api_key(self.api_key),
            "presets": VENDOR_PRESETS,
        }

    def build_client(self, provider: str | None = None, model: str | None = None) -> LLMClient:
        chosen_provider = provider or self.provider
        if chosen_provider == "mock":
            return MockLLMClient(model=model or "mock-forge-v1")
        chosen_model = model or self.model
        primary = OpenAICompatibleClient(
            api_key=self.effective_api_key(),
            base_url=self.base_url,
            model=chosen_model,
            temperature=self.temperature,
        )
        fallbacks: list[LLMClient] = []
        if self.fallback_base_url and self.fallback_model:
            fb_key = self.fallback_api_key or self.effective_api_key(self.fallback_base_url)
            if fb_key:
                fallbacks.append(
                    OpenAICompatibleClient(
                        api_key=fb_key,
                        base_url=self.fallback_base_url,
                        model=self.fallback_model,
                        temperature=self.temperature,
                    )
                )
        return ModelRouterClient(primary=primary, fallbacks=fallbacks, max_retries_per_provider=1)

    async def test_connection(
        self,
        *,
        provider: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
    ) -> dict[str, Any]:
        chosen_provider = provider or self.provider
        chosen_model = (model or self.model).strip()
        chosen_url = (base_url if base_url is not None else self.base_url).strip()

        start = time.perf_counter()
        if chosen_provider == "mock":
            return {
                "ok": True,
                "provider": "mock",
                "model": chosen_model or "mock-forge-v1",
                "latency_ms": int((time.perf_counter() - start) * 1000) + 1,
                "reply": "Mock offline LLM is ready (0 cost).",
            }

        key_to_use = (api_key or "").strip() or self.effective_api_key(chosen_url)
        try:
            client = OpenAICompatibleClient(
                api_key=key_to_use,
                base_url=chosen_url,
                model=chosen_model,
                temperature=0.0,
            )
            resp = await client.complete(
                messages=[{"role": "user", "content": "Reply with exactly: OK"}],
                tools=[],
            )
            return {
                "ok": True,
                "provider": "openai",
                "base_url": chosen_url,
                "model": chosen_model,
                "latency_ms": resp.latency_ms,
                "reply": (resp.content or "OK")[:120],
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider": "openai",
                "base_url": chosen_url,
                "model": chosen_model,
                "latency_ms": int((time.perf_counter() - start) * 1000),
                "error": f"{type(exc).__name__}: {exc}",
            }
