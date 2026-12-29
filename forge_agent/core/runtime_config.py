"""Runtime LLM configuration manager integrating encrypted multi-provider store and settings persistence."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from forge_agent.config import Settings
from forge_agent.core.crypto import is_encrypted_secret, mask_api_key
from forge_agent.core.llm import (
    LLMClient,
    OpenAICompatibleClient,
    describe_compact_threshold,
    resolve_session_compact_threshold,
)
from forge_agent.core.providers import (
    DEFAULT_COMPLETIONS_PATH,
    PROVIDER_PRESETS,
    ProviderStore,
    is_local_base_url,
    probe_provider_connection,
    same_origin,
    validate_provider_url,
)
from forge_agent.core.router import ModelRouterClient
from forge_agent.paths import get_default_workspace

# Backwards-compatible preset view derived from the 15 canonical PROVIDER_PRESETS
VENDOR_PRESETS: list[dict[str, Any]] = [
    {
        **p,
        "label": p["name"],
        "provider": "openai",
        "base_url": p["baseUrl"],
        "model": p["defaultModel"],
        "needs_api_key": p["requiresApiKey"],
    }
    for p in PROVIDER_PRESETS
]


# Role -> Settings attribute mapping for v0.61 multi-model routing
ROLE_MODEL_SETTINGS_MAP: dict[str, str] = {
    "main": "forge_model",
    "explorer": "forge_explorer_model",
    "reviewer": "forge_reviewer_model",
    "worker": "forge_worker_model",
    "compactor": "forge_compactor_model",
}


_PENDING_CLOSE_TASKS: set[asyncio.Task[Any]] = set()


async def close_llm_clients(clients: Iterable[Any]) -> None:
    """Idempotently close a collection of LLM clients without leaking HTTP pools."""
    seen: set[int] = set()
    for client in clients:
        if client is None:
            continue
        cid = id(client)
        if cid in seen:
            continue
        seen.add(cid)
        closer = getattr(client, "aclose", None)
        if callable(closer):
            try:
                await asyncio.wait_for(closer(), timeout=5.0)
            except BaseException:
                pass


def _schedule_or_close_llm_clients(clients: list[Any]) -> None:
    """Close already-created async LLM clients from a synchronous cleanup path."""
    if not clients:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        try:
            asyncio.run(close_llm_clients(list(clients)))
        except BaseException:
            pass
        return
    task = loop.create_task(close_llm_clients(list(clients)))
    _PENDING_CLOSE_TASKS.add(task)
    task.add_done_callback(_PENDING_CLOSE_TASKS.discard)


def _validate_resolved_credentials(creds: dict[str, str], *, role: str) -> None:
    """Ensure resolved credentials for `role` contain non-empty api_key, base_url, and model."""
    clean_url = str(creds.get("base_url") or "").strip()
    clean_model = str(creds.get("model") or "").strip()
    clean_key = str(creds.get("api_key") or "").strip()
    if not clean_key and is_local_base_url(clean_url, str(creds.get("provider_type") or "")):
        clean_key = "ollama-local"
    if not clean_key:
        raise ValueError(
            f"Role '{role}' is missing an API key. Configure a provider or OPENAI_API_KEY."
        )
    if not clean_url:
        raise ValueError(
            f"Role '{role}' is missing an API base URL. Configure a provider gateway URL."
        )
    if not clean_model:
        raise ValueError(
            f"Role '{role}' is missing a model name. Configure a default or role model."
        )


class RuntimeLLMConfig:
    """Stores runtime governance settings + connects dynamically to the SQLite encrypted `ProviderStore`.

    Strictly avoids hardcoding any default vendor or model name. When no model is explicitly specified,
    resolution follows the user's configured default enabled provider in `ProviderStore`.
    """

    def __init__(
        self,
        settings: Settings,
        config_path: Path | None = None,
        provider_store: ProviderStore | None = None,
    ) -> None:
        self._settings = settings
        db_path = settings.resolved_db_path()
        self.config_path = config_path or (db_path.parent / "llm_config.json")
        self.providers: ProviderStore = provider_store or ProviderStore(db_path)

        # Legacy single-config override fields (empty unless explicitly provided via env / legacy API)
        self.provider: str = settings.forge_provider
        self.base_url: str = (settings.openai_base_url or "").strip()
        self.model: str = (settings.forge_model or "").strip()
        self.api_key: str = (settings.openai_api_key or "").strip()
        self.temperature: float = settings.forge_temperature
        self.fallback_base_url: str = (settings.forge_fallback_base_url or "").strip()
        self.fallback_model: str = (settings.forge_fallback_model or "").strip()
        self.fallback_api_key: str = (settings.forge_fallback_api_key or "").strip()
        self.default_workspace = ""
        self._load_override()
        if not self.default_workspace:
            self.default_workspace = get_default_workspace()

    def _load_override(self) -> None:
        if not self.config_path.exists():
            return
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            if data.get("provider") == "openai":
                self.provider = "openai"
            if isinstance(data.get("base_url"), str):
                self.base_url = data["base_url"].strip()
            if isinstance(data.get("model"), str):
                self.model = data["model"].strip()
            if isinstance(data.get("api_key"), str):
                raw_k = data["api_key"].strip()
                if is_encrypted_secret(raw_k):
                    try:
                        self.api_key = self.providers.cipher.decrypt(raw_k)
                    except ValueError:
                        self.api_key = ""
                else:
                    self.api_key = raw_k
            if isinstance(data.get("temperature"), (int, float)) and not isinstance(data.get("temperature"), bool):
                self.temperature = float(data["temperature"])
            if isinstance(data.get("fallback_base_url"), str):
                self.fallback_base_url = data["fallback_base_url"].strip()
            if isinstance(data.get("fallback_model"), str):
                self.fallback_model = data["fallback_model"].strip()
            if isinstance(data.get("fallback_api_key"), str):
                raw_fk = data["fallback_api_key"].strip()
                if is_encrypted_secret(raw_fk):
                    try:
                        self.fallback_api_key = self.providers.cipher.decrypt(raw_fk)
                    except ValueError:
                        self.fallback_api_key = ""
                else:
                    self.fallback_api_key = raw_fk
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
                val = data.get(key)
                if isinstance(val, int) and not isinstance(val, bool):
                    setattr(s, attr, val)
            if "max_output_tokens" in data:
                raw_mot = data.get("max_output_tokens")
                if raw_mot is None:
                    s.forge_max_output_tokens = None
                elif isinstance(raw_mot, int) and not isinstance(raw_mot, bool):
                    s.forge_max_output_tokens = raw_mot if raw_mot > 0 else None
            if isinstance(data.get("compact_threshold_ratio"), (int, float)) and not isinstance(
                data.get("compact_threshold_ratio"), bool
            ):
                s.forge_compact_threshold_ratio = max(0.20, min(0.90, float(data["compact_threshold_ratio"])))
            if isinstance(data.get("auto_compact_threshold"), bool):
                s.forge_auto_compact_threshold = data["auto_compact_threshold"]
            elif isinstance(data.get("compact_threshold_tokens"), int) and not isinstance(
                data.get("compact_threshold_tokens"), bool
            ):
                # Legacy llm_config.json without `auto_compact_threshold`:
                # default 64000 preserves dynamic 60%/512k scaling; custom values stay manual.
                s.forge_auto_compact_threshold = data["compact_threshold_tokens"] == 64000
            if s.forge_auto_compact_threshold:
                s.model_fields_set.discard("forge_compact_threshold_tokens")
            if isinstance(data.get("max_cost_usd"), (int, float)) and not isinstance(data.get("max_cost_usd"), bool):
                s.forge_max_cost_usd = max(0.0, min(100.0, float(data["max_cost_usd"])))
            if isinstance(data.get("otlp_endpoint"), str):
                s.forge_otlp_endpoint = data["otlp_endpoint"].strip()
            for r_key, r_attr in (
                ("explorer_model", "forge_explorer_model"),
                ("reviewer_model", "forge_reviewer_model"),
                ("worker_model", "forge_worker_model"),
                ("compactor_model", "forge_compactor_model"),
            ):
                if isinstance(data.get(r_key), str):
                    setattr(s, r_attr, data[r_key].strip())
        except (OSError, json.JSONDecodeError):
            pass

    def _save(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        s = self._settings
        enc_api_key = self.providers.cipher.encrypt(self.api_key) if self.api_key else ""
        enc_fb_key = self.providers.cipher.encrypt(self.fallback_api_key) if self.fallback_api_key else ""
        payload = {
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "api_key": enc_api_key,
            "temperature": self.temperature,
            "fallback_base_url": self.fallback_base_url,
            "fallback_model": self.fallback_model,
            "fallback_api_key": enc_fb_key,
            "default_workspace": self.default_workspace,
            "sandbox_mode": s.forge_sandbox_mode,
            "permission_mode": s.forge_permission_mode,
            "docker_image": s.forge_docker_image,
            "max_steps": s.forge_max_steps,
            "max_token_budget": s.forge_max_token_budget,
            "max_cost_usd": s.forge_max_cost_usd,
            "max_output_tokens": s.forge_max_output_tokens,
            "compact_threshold_tokens": s.forge_compact_threshold_tokens,
            "auto_compact_threshold": s.forge_auto_compact_threshold,
            "compact_threshold_ratio": s.forge_compact_threshold_ratio,
            "tool_output_max_chars": s.forge_tool_output_max_chars,
            "doom_loop_threshold": s.forge_doom_loop_threshold,
            "subagent_max_steps": s.forge_subagent_max_steps,
            "tenant_rpm_limit": s.forge_tenant_rpm_limit,
            "tenant_tpm_limit": s.forge_tenant_tpm_limit,
            "otlp_endpoint": s.forge_otlp_endpoint,
            "explorer_model": s.forge_explorer_model,
            "reviewer_model": s.forge_reviewer_model,
            "worker_model": s.forge_worker_model,
            "compactor_model": s.forge_compactor_model,
        }
        self.config_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(self.config_path, 0o600)
        except OSError:
            pass

    def effective_default_provider(self, *, include_secret: bool = False) -> dict[str, Any] | None:
        return self.providers.get_default_provider(include_secret=include_secret)

    def effective_default_provider_id(self) -> str:
        dp = self.effective_default_provider()
        return str(dp["id"]) if dp else ""

    def effective_default_model(self) -> str:
        dp = self.effective_default_provider()
        if dp and (dp.get("defaultModel") or dp.get("models")):
            return str(dp.get("defaultModel") or dp["models"][0])
        return self.model

    def effective_base_url(self) -> str:
        dp = self.effective_default_provider()
        if dp and dp.get("baseUrl"):
            return str(dp["baseUrl"])
        return self.base_url

    def effective_api_key(self, base_url_override: str | None = None) -> str:
        """Return usable API key (supports local Ollama/vLLM endpoints with empty key)."""
        if base_url_override is None:
            dp = self.effective_default_provider(include_secret=True)
            if dp:
                key = str(dp.get("apiKey") or "").strip()
                if key:
                    return key
                if is_local_base_url(str(dp.get("baseUrl") or ""), str(dp.get("providerType") or "")):
                    return "ollama-local"
                return ""
        if self.api_key:
            return self.api_key
        url = (base_url_override if base_url_override is not None else self.base_url).strip()
        if is_local_base_url(url):
            return "ollama-local"
        return ""

    def has_available_llm(self) -> bool:
        """True if at least one enabled provider is ready OR explicit env/legacy config is ready."""
        if self.providers.has_available_provider():
            return True
        if self.base_url and self.model and self.effective_api_key(self.base_url):
            return True
        return False

    def resolve_credentials(
        self,
        *,
        provider_id: str | None = None,
        model: str | None = None,
    ) -> dict[str, str]:
        """Resolve `(api_key, base_url, completions_path, model, provider_id, provider_type)` dynamically."""
        chosen_pid = (provider_id or "").strip()
        chosen_model = (model or "").strip()

        prov: dict[str, Any] | None = None
        unready_fallback_prov: dict[str, Any] | None = None

        if chosen_pid:
            cand = self.providers.get_provider(chosen_pid, include_secret=True)
            if cand and cand.get("enabled"):
                if cand.get("isReady"):
                    prov = cand
                else:
                    unready_fallback_prov = cand
        if prov is None and chosen_model:
            cand = self.providers.find_provider_for_model(chosen_model, include_secret=True)
            if cand:
                if cand.get("isReady"):
                    prov = cand
                elif unready_fallback_prov is None:
                    unready_fallback_prov = cand
        if prov is None:
            cand = self.providers.get_default_provider(include_secret=True)
            if cand:
                if cand.get("isReady"):
                    prov = cand
                elif unready_fallback_prov is None:
                    unready_fallback_prov = cand

        fallback_url = self.base_url
        fallback_model = chosen_model or self.model
        fallback_key = self.api_key or ("ollama-local" if is_local_base_url(fallback_url) else "")
        env_ready = bool(fallback_url and fallback_key and fallback_model)

        # If no DB provider is ready (e.g. enabled DB provider has an empty key), fall through to
        # working .env / legacy credentials instead of returning an unusable empty-key DB provider.
        if prov is None and not env_ready:
            prov = unready_fallback_prov

        if prov is not None:
            p_url = str(prov.get("baseUrl") or "").strip()
            p_path = str(prov.get("completionsPath") or DEFAULT_COMPLETIONS_PATH).strip()
            p_type = str(prov.get("providerType") or "custom").strip()
            p_key = str(prov.get("apiKey") or "").strip()
            if not p_key and is_local_base_url(p_url, p_type):
                p_key = "ollama-local"
            p_model = chosen_model or str(prov.get("defaultModel") or "") or (
                str(prov["models"][0]) if prov.get("models") else ""
            )
            return {
                "provider_id": str(prov["id"]),
                "provider_type": p_type,
                "base_url": p_url,
                "completions_path": p_path,
                "api_key": p_key,
                "model": p_model,
            }

        # Fallback to explicit env / legacy single-config override
        return {
            "provider_id": "",
            "provider_type": "custom",
            "base_url": fallback_url,
            "completions_path": DEFAULT_COMPLETIONS_PATH,
            "api_key": fallback_key,
            "model": fallback_model,
        }

    def to_full_settings_dict(self) -> dict[str, Any]:
        s = self._settings
        creds = self.resolve_credentials()
        active_model = creds.get("model") or self.effective_default_model()
        active_url = creds.get("base_url") or ""
        effective_thresh = resolve_session_compact_threshold(
            s, active_model, base_url=active_url
        )
        fields_set = getattr(s, "model_fields_set", set()) or set()
        manual_compact_override = (
            "forge_compact_threshold_tokens" in fields_set
            and "forge_auto_compact_threshold" not in fields_set
        )
        use_auto_compact = bool(s.forge_auto_compact_threshold) and not manual_compact_override
        active_limits_info = (
            describe_compact_threshold(
                active_model,
                explicit_tokens=0 if use_auto_compact else effective_thresh,
                ratio=s.forge_compact_threshold_ratio,
                base_url=active_url,
            )
            if active_model
            else None
        )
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
            "max_output_tokens": s.forge_max_output_tokens,
            "compact_threshold_tokens": s.forge_compact_threshold_tokens,
            "auto_compact_threshold": s.forge_auto_compact_threshold,
            "compact_threshold_ratio": s.forge_compact_threshold_ratio,
            "effective_compact_threshold_tokens": effective_thresh,
            "active_model_limits": active_limits_info,
            "tool_output_max_chars": s.forge_tool_output_max_chars,
            "doom_loop_threshold": s.forge_doom_loop_threshold,
            "subagent_max_steps": s.forge_subagent_max_steps,
            "tenant_rpm_limit": s.forge_tenant_rpm_limit,
            "tenant_tpm_limit": s.forge_tenant_tpm_limit,
            "otlp_endpoint": s.forge_otlp_endpoint,
            "explorer_model": s.forge_explorer_model,
            "reviewer_model": s.forge_reviewer_model,
            "worker_model": s.forge_worker_model,
            "compactor_model": s.forge_compactor_model,
        }

    def update_full_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        # Pre-validate all URLs before mutating any in-memory settings attributes.
        for url_key in ("base_url", "fallback_base_url", "otlp_endpoint"):
            if isinstance(updates.get(url_key), str):
                cand_url = updates[url_key].strip()
                if cand_url:
                    ok_url, url_err = validate_provider_url(cand_url)
                    if not ok_url:
                        raise ValueError(url_err)
        if isinstance(updates.get("docker_image"), str) and updates["docker_image"].strip():
            from forge_agent.sandbox.docker_sandbox import validate_docker_image_ref

            validate_docker_image_ref(updates["docker_image"])
        s = self._settings
        if updates.get("provider") == "openai":
            self.provider = "openai"
        old_base_url = self.base_url
        if isinstance(updates.get("base_url"), str):
            new_base = updates["base_url"].strip()
            if new_base:
                ok_u, u_err = validate_provider_url(new_base)
                if not ok_u:
                    raise ValueError(u_err)
            self.base_url = new_base
        if isinstance(updates.get("model"), str) and updates["model"].strip():
            self.model = updates["model"].strip()
        if updates.get("clear_api_key"):
            self.api_key = ""
        elif isinstance(updates.get("api_key"), str) and updates["api_key"].strip():
            self.api_key = updates["api_key"].strip()
        elif old_base_url and self.base_url and not same_origin(old_base_url, self.base_url):
            # Never carry a previously stored API key across to a different origin
            self.api_key = ""
        if isinstance(updates.get("temperature"), (int, float)) and not isinstance(updates.get("temperature"), bool):
            self.temperature = max(0.0, min(2.0, float(updates["temperature"])))

        old_fb_url = self.fallback_base_url
        if isinstance(updates.get("fallback_base_url"), str):
            new_fb = updates["fallback_base_url"].strip()
            if new_fb:
                ok_fb, fb_err = validate_provider_url(new_fb)
                if not ok_fb:
                    raise ValueError(fb_err)
            self.fallback_base_url = new_fb
        if isinstance(updates.get("fallback_model"), str):
            self.fallback_model = updates["fallback_model"].strip()
        if updates.get("clear_fallback_api_key"):
            self.fallback_api_key = ""
        elif isinstance(updates.get("fallback_api_key"), str) and updates["fallback_api_key"].strip():
            self.fallback_api_key = updates["fallback_api_key"].strip()
        elif old_fb_url and self.fallback_base_url and not same_origin(old_fb_url, self.fallback_base_url):
            self.fallback_api_key = ""

        if isinstance(updates.get("default_workspace"), str) and updates["default_workspace"].strip():
            self.default_workspace = updates["default_workspace"].strip()
        if updates.get("sandbox_mode") in {"local", "docker"}:
            s.forge_sandbox_mode = updates["sandbox_mode"]
        if updates.get("permission_mode") in {"strict", "default", "auto", "turbo"}:
            s.forge_permission_mode = updates["permission_mode"]
        if isinstance(updates.get("docker_image"), str) and updates["docker_image"].strip():
            s.forge_docker_image = updates["docker_image"].strip()

        prev_compact_threshold = s.forge_compact_threshold_tokens
        bounds = {
            "max_steps": ("forge_max_steps", 1, 250),
            "max_token_budget": ("forge_max_token_budget", 0, 50_000_000),
            "compact_threshold_tokens": ("forge_compact_threshold_tokens", 1000, 1_000_000),
            "tool_output_max_chars": ("forge_tool_output_max_chars", 500, 150_000),
            "doom_loop_threshold": ("forge_doom_loop_threshold", 2, 10),
            "subagent_max_steps": ("forge_subagent_max_steps", 1, 100),
            "tenant_rpm_limit": ("forge_tenant_rpm_limit", 1, 10_000),
            "tenant_tpm_limit": ("forge_tenant_tpm_limit", 1000, 50_000_000),
        }
        for key, (attr, lo, hi) in bounds.items():
            val = updates.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                setattr(s, attr, max(lo, min(hi, val)))

        if "max_output_tokens" in updates:
            raw_mot = updates.get("max_output_tokens")
            if raw_mot is None or raw_mot == "":
                s.forge_max_output_tokens = None
            elif isinstance(raw_mot, int) and not isinstance(raw_mot, bool):
                s.forge_max_output_tokens = min(4_000_000, raw_mot) if raw_mot > 0 else None
        if isinstance(updates.get("compact_threshold_ratio"), (int, float)) and not isinstance(
            updates.get("compact_threshold_ratio"), bool
        ):
            s.forge_compact_threshold_ratio = round(
                max(0.20, min(0.90, float(updates["compact_threshold_ratio"]))), 2
            )
        if isinstance(updates.get("auto_compact_threshold"), bool):
            s.forge_auto_compact_threshold = updates["auto_compact_threshold"]
        elif (
            isinstance(updates.get("compact_threshold_tokens"), int)
            and not isinstance(updates.get("compact_threshold_tokens"), bool)
            and s.forge_compact_threshold_tokens != prev_compact_threshold
        ):
            s.forge_auto_compact_threshold = False
        if s.forge_auto_compact_threshold:
            s.model_fields_set.discard("forge_compact_threshold_tokens")

        if isinstance(updates.get("max_cost_usd"), (int, float)) and not isinstance(updates.get("max_cost_usd"), bool):
            s.forge_max_cost_usd = round(max(0.0, min(100.0, float(updates["max_cost_usd"]))), 4)
        if isinstance(updates.get("otlp_endpoint"), str):
            otlp_url = updates["otlp_endpoint"].strip()
            if otlp_url:
                ok_o, o_err = validate_provider_url(otlp_url)
                if not ok_o:
                    raise ValueError(o_err)
            s.forge_otlp_endpoint = otlp_url

        for r_key, r_attr in (
            ("explorer_model", "forge_explorer_model"),
            ("reviewer_model", "forge_reviewer_model"),
            ("worker_model", "forge_worker_model"),
            ("compactor_model", "forge_compactor_model"),
        ):
            if isinstance(updates.get(r_key), str):
                setattr(s, r_attr, updates[r_key].strip())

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
        provider_id: str | None = None,
    ) -> dict[str, Any]:
        if provider_id:
            target = self.providers.get_provider(provider_id)
            if target:
                self.providers.update_provider(
                    provider_id,
                    default_model=model.strip() if (model and model.strip()) else None,
                    is_default=True,
                )
        if provider == "openai":
            self.provider = "openai"
        old_base_url = self.base_url
        if base_url is not None:
            new_base = base_url.strip()
            if new_base:
                ok_u, u_err = validate_provider_url(new_base)
                if not ok_u:
                    raise ValueError(u_err)
            self.base_url = new_base
        if model is not None and model.strip():
            self.model = model.strip()
        if clear_api_key:
            self.api_key = ""
        elif api_key is not None and api_key.strip():
            self.api_key = api_key.strip()
        elif old_base_url and self.base_url and not same_origin(old_base_url, self.base_url):
            self.api_key = ""
        if temperature is not None:
            self.temperature = max(0.0, min(2.0, float(temperature)))
        self._save()
        return self.to_public_dict()

    def to_public_dict(self) -> dict[str, Any]:
        dp = self.effective_default_provider()
        enabled_providers = self.providers.list_providers(include_disabled=False)
        active_model = self.effective_default_model()
        active_url = self.effective_base_url()
        masked = dp["apiKeyMasked"] if dp else mask_api_key(self.api_key)
        has_key = self.has_available_llm()
        return {
            "provider": self.provider,
            "default_provider_id": str(dp["id"]) if dp else "",
            "default_provider_name": str(dp["name"]) if dp else "",
            "default_provider_type": str(dp["providerType"]) if dp else "",
            "base_url": active_url,
            "model": active_model,
            "temperature": self.temperature,
            "has_api_key": has_key,
            "has_available_provider": has_key,
            "api_key_masked": masked,
            "providers_count": len(enabled_providers),
            "presets": VENDOR_PRESETS,
        }

    def build_client(
        self,
        provider: str | None = None,
        model: str | None = None,
        provider_id: str | None = None,
    ) -> LLMClient:
        creds = self.resolve_credentials(provider_id=provider_id, model=model)
        primary = OpenAICompatibleClient(
            api_key=creds["api_key"],
            base_url=creds["base_url"],
            model=creds["model"],
            temperature=self.temperature,
            completions_path=creds["completions_path"],
            max_tokens=self._settings.forge_max_output_tokens,
            max_transient_retries=0,
        )
        fallbacks: list[LLMClient] = []
        if self.fallback_base_url and self.fallback_model:
            is_same_origin = same_origin(self.fallback_base_url, creds["base_url"])
            if self.fallback_api_key:
                fb_key = self.fallback_api_key
            elif is_local_base_url(self.fallback_base_url):
                fb_key = "ollama-local"
            elif is_same_origin:
                # Only reuse primary credential when fallback targets the exact same origin
                fb_key = creds["api_key"]
            else:
                fb_key = ""
            if fb_key:
                fb_completions_path = creds["completions_path"] if is_same_origin else None
                fallbacks.append(
                    OpenAICompatibleClient(
                        api_key=fb_key,
                        base_url=self.fallback_base_url,
                        model=self.fallback_model,
                        temperature=self.temperature,
                        completions_path=fb_completions_path,
                        max_tokens=self._settings.forge_max_output_tokens,
                        max_transient_retries=0,
                    )
                )
        retries = 1 if fallbacks else 2
        backoff = 0.4 if fallbacks else 0.8
        return ModelRouterClient(
            primary=primary,
            fallbacks=fallbacks,
            max_retries_per_provider=retries,
            base_backoff_sec=backoff,
        )

    def role_model_override(self, role: str) -> str:
        """Return explicit model override configured for a subagent/auxiliary role ('' if unset)."""
        clean_role = (role or "").strip().lower()
        if clean_role == "main":
            return ""
        attr = ROLE_MODEL_SETTINGS_MAP.get(clean_role)
        if not attr:
            raise ValueError(
                f"Unknown model routing role '{role}'. Expected one of: {', '.join(sorted(ROLE_MODEL_SETTINGS_MAP))}."
            )
        return str(getattr(self._settings, attr, "") or "").strip()

    def resolve_role_model(self, role: str, *, fallback_model: str | None = None) -> str:
        """Resolve effective model name for `role`, falling back to `fallback_model` or default model."""
        override = self.role_model_override(role)
        if override:
            return override
        fb = (fallback_model or "").strip()
        return fb or self.effective_default_model()

    def _resolve_role_provider_id(self, override: str, provider_id: str | None) -> str | None:
        matched_prov = self.providers.find_provider_for_model(override, include_secret=False)
        eff_pid = str(matched_prov["id"]) if matched_prov else provider_id
        if provider_id and eff_pid != provider_id:
            try:
                explicit_prov = self.providers.get_provider(provider_id, include_secret=False)
            except Exception:
                explicit_prov = None
            if explicit_prov and explicit_prov.get("enabled") and explicit_prov.get("isReady"):
                serves_override = (
                    explicit_prov.get("defaultModel") == override
                    or override in (explicit_prov.get("models") or [])
                )
                matched_ready = bool(matched_prov and matched_prov.get("isReady"))
                if serves_override or not matched_ready:
                    return provider_id
        return eff_pid

    def build_role_client(
        self,
        role: str,
        *,
        provider: str | None = None,
        provider_id: str | None = None,
        fallback_model: str | None = None,
    ) -> LLMClient:
        """Build an `LLMClient` routed to the configured model/provider for `role`.

        When a role overrides the model name, provider resolution first looks for a configured
        provider advertising that model, falling back to `provider_id` / default credentials.
        Callers must close returned clients via `aclose()` / `close_llm_clients(...)`.
        """
        override = self.role_model_override(role)
        if override:
            eff_pid = self._resolve_role_provider_id(override, provider_id)
            return self.build_client(provider=provider, model=override, provider_id=eff_pid)
        return self.build_client(provider=provider, model=fallback_model, provider_id=provider_id)

    def build_role_clients(
        self,
        *,
        main_llm: LLMClient | None = None,
        provider: str | None = None,
        provider_id: str | None = None,
        fallback_model: str | None = None,
    ) -> tuple[dict[str, LLMClient], list[LLMClient]]:
        """Build deduplicated per-role LLM clients `(clients_by_role, created_clients)`.

        Roles without an explicit override (or resolving to the exact same `(base_url, model)`)
        share the primary client instance to avoid redundant HTTP connection pools.
        """
        created: list[LLMClient] = []
        # Pre-resolve and validate credentials for every role BEFORE instantiating any client pool,
        # so credential resolution errors never leave partially created unreturned clients.
        main_creds = self.resolve_credentials(provider_id=provider_id, model=fallback_model)
        if main_llm is None:
            _validate_resolved_credentials(main_creds, role="main")

        role_plans: dict[str, tuple[tuple[str, str, str, str], str, str | None] | None] = {}
        for role in ("explorer", "reviewer", "worker", "compactor"):
            override = self.role_model_override(role)
            if not override:
                role_plans[role] = None
                continue
            eff_pid = self._resolve_role_provider_id(override, provider_id)
            rc = self.resolve_credentials(provider_id=eff_pid, model=override)
            _validate_resolved_credentials(rc, role=role)
            rkey = (
                str(rc.get("base_url") or "").strip().rstrip("/"),
                str(rc.get("completions_path") or "").strip(),
                str(rc.get("api_key") or ""),
                str(rc.get("model") or override).strip(),
            )
            role_plans[role] = (rkey, override, eff_pid)

        try:
            primary = main_llm
            if primary is None:
                primary = self.build_client(
                    provider=provider,
                    model=fallback_model,
                    provider_id=provider_id,
                )
                created.append(primary)

            main_url = (
                getattr(primary, "raw_base_url", "")
                or getattr(primary, "base_url", "")
                or main_creds["base_url"]
            )
            main_key = (
                str(main_url).strip().rstrip("/"),
                str(main_creds.get("completions_path") or "").strip(),
                str(main_creds.get("api_key") or ""),
                (getattr(primary, "model", "") or main_creds["model"]).strip(),
            )
            pool: dict[tuple[str, str, str, str], LLMClient] = {main_key: primary}
            by_role: dict[str, LLMClient] = {"main": primary}

            for role in ("explorer", "reviewer", "worker", "compactor"):
                plan = role_plans[role]
                if plan is None:
                    by_role[role] = primary
                    continue
                role_key, override, eff_pid = plan
                if role_key in pool:
                    by_role[role] = pool[role_key]
                else:
                    client = self.build_client(
                        provider=provider,
                        model=override,
                        provider_id=eff_pid,
                    )
                    pool[role_key] = client
                    created.append(client)
                    by_role[role] = client
        except BaseException:
            _schedule_or_close_llm_clients(created)
            raise

        return by_role, created

    async def test_connection(
        self,
        *,
        provider: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        completions_path: str | None = None,
        provider_id: str | None = None,
    ) -> dict[str, Any]:
        creds = self.resolve_credentials(provider_id=provider_id, model=model)
        chosen_model = (model or creds["model"]).strip()
        chosen_url = (base_url if base_url is not None else creds["base_url"]).strip()
        chosen_path = completions_path or creds["completions_path"]
        explicit_key = (api_key or "").strip()
        if explicit_key:
            key_to_use = explicit_key
        elif base_url is None or same_origin(chosen_url, creds["base_url"]):
            key_to_use = creds["api_key"]
        elif self.base_url and same_origin(chosen_url, self.base_url):
            key_to_use = self.api_key
        else:
            # Never exfiltrate stored API keys to an unrelated caller-supplied base_url
            key_to_use = ""
        res = await probe_provider_connection(
            base_url=chosen_url,
            completions_path=chosen_path,
            api_key=key_to_use,
            model=chosen_model,
            provider_type=creds["provider_type"],
        )
        return {
            **res,
            "provider": "openai",
            "base_url": chosen_url,
        }
