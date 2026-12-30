"""Centralized runtime configuration loaded from environment variables / .env."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from forge_agent.paths import get_app_data_dir, is_desktop_mode


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # LLM provider settings (no hardcoded vendor/model; resolved dynamically from configured providers or env)
    forge_provider: Literal["openai"] = Field(default="openai")
    openai_api_key: str = Field(default="", repr=False)
    openai_base_url: str = Field(default="")
    forge_model: str = Field(default="")
    forge_temperature: float = Field(default=0.1)
    forge_max_output_tokens: int | None = Field(default=None, ge=0)

    # Sandbox & permission settings
    forge_sandbox_mode: Literal["local", "docker"] = Field(default="local")
    forge_permission_mode: Literal["strict", "default", "auto", "turbo"] = Field(default="default")
    forge_docker_image: str = Field(default="python:3.12-slim")

    # Harness guardrails & context engineering (aligned with Claude Code / OpenCode / OpenHands)
    forge_max_steps: int = Field(default=50, ge=1, le=250)
    forge_max_token_budget: int = Field(default=5_000_000, ge=0)
    forge_max_cost_usd: float = Field(default=0.0, ge=0.0, le=100.0)
    forge_compact_threshold_tokens: int = Field(default=64000, ge=1000)
    forge_compact_threshold_ratio: float = Field(default=0.60, ge=0.20, le=0.90)
    forge_auto_compact_threshold: bool = Field(default=True)
    forge_tool_output_max_chars: int = Field(default=30_000, ge=500, le=150_000)
    forge_doom_loop_threshold: int = Field(default=3, ge=2, le=10)

    # Phase 2 extensions: Progressive Skills, MCP Client, Explorer Subagent
    forge_skills_dirs: str = Field(default="")
    forge_mcp_config: str = Field(default="")
    forge_enable_explorer_subagent: bool = Field(default=True)
    forge_subagent_max_steps: int = Field(default=15, ge=1, le=100)
    # >0 enables production Adaptive Complexity Gating (mount Skills/Explorer only when workspace files > threshold)
    forge_adaptive_gating_threshold: int = Field(default=0, ge=0, le=500)

    # Phase 4 enterprise governance: Fallback Router, Rate Limiter, OpenTelemetry, Optional API Auth
    forge_fallback_api_key: str = Field(default="", repr=False)
    forge_fallback_base_url: str = Field(default="")
    forge_fallback_model: str = Field(default="")
    # v0.61 Role-based multi-model routing (empty = inherit primary model)
    forge_explorer_model: str = Field(default="")
    forge_reviewer_model: str = Field(default="")
    forge_worker_model: str = Field(default="")
    forge_compactor_model: str = Field(default="")
    forge_tenant_rpm_limit: int = Field(default=30, ge=1, le=10000)
    forge_tenant_tpm_limit: int = Field(default=2_000_000, ge=1000)
    forge_otlp_endpoint: str = Field(default="")
    forge_api_token: str = Field(default="", repr=False)
    forge_tenant_daily_cost_usd: float = Field(default=0.0, ge=0.0)
    forge_allowed_hosts: str = Field(default="")

    # Persistence
    forge_db_path: str = Field(default=".forge/forge.db")

    def parsed_skills_dirs(self) -> list[str]:
        if not self.forge_skills_dirs.strip():
            return []
        return [p.strip() for p in self.forge_skills_dirs.split(",") if p.strip()]

    def resolved_db_path(self) -> Path:
        raw = self.forge_db_path.strip()
        has_data_dir = bool(os.environ.get("FORGE_DATA_DIR", "").strip())
        if (is_desktop_mode() or has_data_dir) and raw in {"", ".forge/forge.db", ".forge\\forge.db"}:
            path = get_app_data_dir() / "forge.db"
        else:
            path = Path(raw or ".forge/forge.db")
            if not path.is_absolute():
                path = Path.cwd() / path
        path.parent.mkdir(parents=True, exist_ok=True)
        return path


def get_settings() -> Settings:
    if is_desktop_mode():
        app_env = get_app_data_dir() / ".env"
        if app_env.is_file():
            return Settings(_env_file=app_env)
        # Never accidentally read an unrelated CWD `.env` (e.g. repo FORGE_API_TOKEN) in desktop mode
        return Settings(_env_file=None)
    return Settings()
