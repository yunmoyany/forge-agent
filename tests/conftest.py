"""Shared pytest fixtures for ForgeAgent tests (including real cloud/local API E2E tests)."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any

import pytest

from forge_agent.config import Settings
from forge_agent.core.model_limits import get_model_limits_registry

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _reset_global_model_limits_registry() -> Any:
    """Guarantee order-independent pytest isolation for the global ModelLimitsRegistry."""
    reg = get_model_limits_registry()
    reg.reset()
    yield
    reg.reset()


@dataclass(frozen=True)
class LiveLLMConfig:
    """Live API credentials with `api_key` redacted from repr/tracebacks."""

    base_url: str
    model: str
    api_key: str = field(repr=False)


def _is_local_endpoint(url: str) -> bool:
    u = (url or "").lower()
    return "localhost" in u or "127.0.0.1" in u


def get_live_llm_config() -> LiveLLMConfig | None:
    """Resolve a real cloud or local OpenAI-compatible LLM configuration.

    Priority:
    1. Explicit process environment variables (`OPENAI_API_KEY`, `OPENAI_BASE_URL`, `FORGE_MODEL`).
    2. Project `.env` via `Settings()` (keeps live tests aligned with the user's active cloud gateway & model).
    3. Local gitignored runtime config `<repo>/.forge/llm_config.json` (saved via Web Console / CLI).
    """
    env_key = os.getenv("OPENAI_API_KEY", "").strip()
    env_base = os.getenv("OPENAI_BASE_URL", "").strip()
    env_model = os.getenv("FORGE_MODEL", "").strip()

    if env_key or _is_local_endpoint(env_base):
        base_url = env_base or "https://api.openai.com/v1"
        default_model = "deepseek-chat" if "deepseek" in base_url.lower() else "gpt-4o-mini"
        return LiveLLMConfig(
            api_key=env_key or "local-key",
            base_url=base_url,
            model=env_model or default_model,
        )

    try:
        s = Settings()
        s_key = (s.openai_api_key or "").strip()
        s_base = (s.openai_base_url or "").strip()
        s_model = (s.forge_model or "").strip()
        if s_key or _is_local_endpoint(s_base):
            base_url = s_base or "https://api.openai.com/v1"
            default_model = "deepseek-chat" if "deepseek" in base_url.lower() else "gpt-4o-mini"
            return LiveLLMConfig(
                api_key=s_key or "local-key",
                base_url=base_url,
                model=s_model or default_model,
            )
    except Exception:
        pass

    cfg_path = REPO_ROOT / ".forge" / "llm_config.json"
    if cfg_path.is_file():
        try:
            data: dict[str, Any] = json.loads(cfg_path.read_text(encoding="utf-8"))
            key = str(data.get("api_key", "")).strip()
            base = str(data.get("base_url", "")).strip() or "https://api.openai.com/v1"
            model = str(data.get("model", "")).strip() or "gpt-4o-mini"
            if key or _is_local_endpoint(base):
                return LiveLLMConfig(
                    api_key=key or "local-key",
                    base_url=base,
                    model=model,
                )
        except Exception:
            pass

    return None


@pytest.fixture
def live_llm_config() -> LiveLLMConfig:
    """Provide real LLM API credentials or skip live tests with an actionable message."""
    cfg = get_live_llm_config()
    if cfg is None:
        pytest.skip(
            "Live API tests require OPENAI_API_KEY (cloud) or a local OpenAI-compatible "
            "OPENAI_BASE_URL (e.g. http://localhost:11434/v1) or .forge/llm_config.json."
        )
    return cfg


def make_live_settings(live_cfg: LiveLLMConfig, db_path: Path, **overrides: Any) -> Settings:
    """Build an isolated Settings object wired to the live cloud/local API."""
    kwargs: dict[str, Any] = {
        "forge_provider": "openai",
        "openai_api_key": live_cfg.api_key,
        "openai_base_url": live_cfg.base_url,
        "forge_model": live_cfg.model,
        "forge_sandbox_mode": "local",
        "forge_db_path": str(db_path),
    }
    kwargs.update(overrides)
    return Settings(**kwargs)
