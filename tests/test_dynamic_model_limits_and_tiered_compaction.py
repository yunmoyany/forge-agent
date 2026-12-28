"""End-to-end tests for dynamic model capability discovery (context/input/output via API + error self-calibration + user overrides)
and the tiered compaction policy (>=512k ratio vs <512k high-watermark preservation).
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import (
    LLMResponse,
    describe_compact_threshold,
    infer_model_context_window,
    resolve_compact_threshold,
)
from forge_agent.core.loop import AgentHarness
from forge_agent.core.model_limits import (
    ModelLimits,
    calibrate_limits_from_error,
    ensure_model_limits,
    extract_limits_from_error_message,
    extract_limits_from_model_payload,
    extract_model_limits_map,
    get_model_limits_registry,
    observe_limits_from_usage,
    probe_model_limits,
    resolve_model_limits,
)
from forge_agent.core.providers import ProviderStore, fetch_remote_models
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry


@pytest.fixture(autouse=True)
def _clean_limits_registry():
    reg = get_model_limits_registry()
    reg.reset()
    yield
    reg.reset()


def test_payload_extraction_across_major_gateways():
    # 1. OpenRouter format
    or_lim = extract_limits_from_model_payload(
        {
            "id": "acme/my-custom-768k",
            "context_length": 786432,
            "top_provider": {"context_length": 786432, "max_completion_tokens": 32768},
        }
    )
    assert or_lim is not None
    assert or_lim.context_window == 786432
    assert or_lim.max_output_tokens == 32768

    # 2. vLLM / SGLang format
    vllm_lim = extract_limits_from_model_payload({"id": "internal-coder", "max_model_len": 163840, "max_output_tokens": 16384})
    assert vllm_lim is not None
    assert vllm_lim.context_window == 163840
    assert vllm_lim.max_output_tokens == 16384

    # 3. Gemini OpenAI-compat / Google format (separate input & output token limits)
    gem_lim = extract_limits_from_model_payload(
        {"name": "models/gemini-custom", "inputTokenLimit": 1048576, "outputTokenLimit": 65536}
    )
    assert gem_lim is not None
    assert gem_lim.model == "gemini-custom"
    assert gem_lim.max_input_tokens == 1048576
    assert gem_lim.max_output_tokens == 65536
    assert gem_lim.context_window == 1048576

    # 4. Local Ollama `/api/show` format (runtime `num_ctx` overrides architecture max)
    ol_lim = extract_limits_from_model_payload(
        {
            "model_info": {"qwen2.context_length": 131072},
            "parameters": "temperature 0.2\nnum_ctx 65536\n",
        },
        model="qwen2.5-coder:14b",
    )
    assert ol_lim is not None
    assert ol_lim.context_window == 65536

    # 5. LiteLLM `/model/info` batch map
    litellm_map = extract_model_limits_map(
        {
            "data": [
                {
                    "model_name": "corp-pro",
                    "model_info": {"max_input_tokens": 200000, "max_output_tokens": 32768},
                }
            ]
        }
    )
    assert "corp-pro" in litellm_map
    assert litellm_map["corp-pro"].max_input_tokens == 200000
    assert litellm_map["corp-pro"].max_output_tokens == 32768

    # 6. Alibaba Cloud MaaS `extra_info.default_envs` is a boilerplate generation preset
    #    (temperature/top_p/seed/num_beams + stale 131072/129024/8192 across 1M models) and MUST NOT
    #    be mistaken for authoritative model hardware limits!
    maas_lim = extract_limits_from_model_payload(
        {
            "id": "deepseek-v4.1-flash-1214",
            "object": "model",
            "extra_info": {
                "default_envs": {
                    "temperature": 1.0,
                    "top_p": 0.8,
                    "seed": 1234,
                    "num_beams": 1,
                    "max_tokens": 131072,
                    "max_input_tokens": 129024,
                    "max_output_tokens": 8192,
                }
            },
        }
    )
    assert maas_lim is None

    # Arbitrary nested sampling preset dict without explicit hardware capacity keys is also skipped
    preset_lim = extract_limits_from_model_payload(
        {
            "id": "deepseek-v4.1-flash",
            "extra_info": {
                "runtime_defaults": {
                    "temperature": 0.7,
                    "top_p": 0.9,
                    "max_tokens": 131072,
                    "max_input_tokens": 129024,
                    "max_output_tokens": 8192,
                }
            },
        }
    )
    assert preset_lim is None


def test_tiered_compaction_policy_above_and_below_512k():
    # >= 512k models strictly use configured ratio (e.g. 50% or 60%)
    lim_512k = ModelLimits(context_window=512_000, max_output_tokens=16_384, source="api_probe")
    d512_60 = describe_compact_threshold("custom-512k", ratio=0.60, limits=lim_512k)
    assert d512_60["policy"] == "ratio_large_context"
    assert d512_60["threshold_tokens"] == 307_200

    d512_50 = describe_compact_threshold("custom-512k", ratio=0.50, limits=lim_512k)
    assert d512_50["threshold_tokens"] == 256_000

    lim_1m = ModelLimits(context_window=1_000_000, max_output_tokens=64_000, source="api_probe")
    assert resolve_compact_threshold("custom-1m", ratio=0.50, limits=lim_1m) == 500_000
    assert resolve_compact_threshold("custom-1m", ratio=0.60, limits=lim_1m) == 600_000

    # < 512k models SKIP 50%-60% early compaction and use high-watermark (min(85%, input - output_reserve - margin))
    lim_128k = ModelLimits(context_window=128_000, max_output_tokens=8_192, source="api_probe")
    d128 = describe_compact_threshold("custom-128k", ratio=0.50, limits=lim_128k)
    assert d128["policy"] == "high_watermark_below_512k"
    assert d128["threshold_tokens"] == 108_800  # 85% (NOT 64,000!)

    # 32k model with 8k output limit reserves output headroom so it never hits HTTP 400!
    lim_32k_out = ModelLimits(context_window=32_000, max_output_tokens=8_192, source="api_probe")
    d32 = describe_compact_threshold("custom-32k", ratio=0.50, limits=lim_32k_out)
    assert d32["policy"] == "high_watermark_below_512k"
    # output_reserve = min(8192, 32000*0.25=8000) = 8000; safety = 1600; headroom = 22400 < 27200
    assert d32["threshold_tokens"] == 22_400

    # Separate input pool (256k total, 200k max_input, 64k max_output) -> 85% of 200k input pool = 170k
    lim_sep = ModelLimits(
        context_window=256_000, max_input_tokens=200_000, max_output_tokens=65_536, source="api_probe"
    )
    d_sep = describe_compact_threshold("custom-sep", ratio=0.60, limits=lim_sep)
    assert d_sep["policy"] == "high_watermark_below_512k"
    assert d_sep["threshold_tokens"] == 170_000

    # Explicit manual threshold overrides tiered policy
    assert resolve_compact_threshold("custom-128k", explicit_tokens=45_000, limits=lim_128k) == 45_000


def test_runtime_error_self_calibration_and_precedence(tmp_path: Path):
    base_url = "https://gw.example.com/v1"
    model = "mystery-model-x"

    # 1. Start with api_probe (128k)
    reg = get_model_limits_registry()
    reg.record_probe(
        base_url,
        model,
        ModelLimits(context_window=128_000, max_output_tokens=16_384, source="api_probe"),
    )
    assert infer_model_context_window(model, base_url=base_url) == 128_000

    # 2. Live error reveals true input limit (DashScope style) & output cap -> overrides api_probe!
    cal_in = calibrate_limits_from_error(
        RuntimeError("Range of input length should be [1, 258048]"),
        model=model,
        base_url=base_url,
    )
    assert cal_in is not None and cal_in.max_input_tokens == 258_048
    cal_out = extract_limits_from_error_message(
        RuntimeError("Invalid request: max_tokens must be <= 8192 for this model"),
        model=model,
        base_url=base_url,
    )
    assert cal_out is not None and cal_out.max_output_tokens == 8192
    reg.record_calibration(base_url, model, cal_out)
    known = reg.get_known_limits(model, base_url=base_url)
    assert known is not None
    assert known.source == "error_calibrated"
    assert known.max_input_tokens == 258_048
    assert known.max_output_tokens == 8192

    # 3. User override in ProviderStore wins over both api_probe and error_calibrated,
    #    and auto-probe merge NEVER clobbers user_override!
    pstore = ProviderStore(tmp_path / "providers.db")
    prov = pstore.create_provider(
        name="Gateway",
        base_url=base_url,
        api_key="sk-test-key",
        models=[model],
        model_limits={
            model: {"contextWindow": 600_000, "maxOutputTokens": 32_000, "source": "user_override"}
        },
        default_model=model,
    )
    assert infer_model_context_window(model, base_url=base_url) == 600_000
    assert resolve_compact_threshold(model, ratio=0.50, base_url=base_url) == 300_000

    # Auto-probe merge with overwrite_user=False must NOT overwrite user_override
    updated = pstore.update_provider_model_limits(
        prov["id"],
        {model: {"contextWindow": 64_000, "source": "api_probe"}},
        overwrite_user=False,
        default_source="api_probe",
    )
    assert updated is not None
    assert updated["modelLimits"][model]["contextWindow"] == 600_000
    assert updated["modelLimits"][model]["source"] == "user_override"


@pytest.mark.asyncio
async def test_live_api_probe_and_harness_auto_sync(tmp_path: Path):
    base_url = "https://mock-gateway.example/v1"
    model = "brand-new-unlisted-model-700k"

    async def _fake_safe_request(client, method, url, *, headers, json_body=None):
        assert headers.get("Authorization") == "Bearer sk-probe-secret"
        if url.endswith(f"/models/{model}"):
            payload = {
                "id": model,
                "context_length": 700_000,
                "max_input_tokens": 650_000,
                "max_output_tokens": 32_768,
            }
            return 200, json.dumps(payload).encode("utf-8"), url
        return 404, b"{}", url

    with (
        patch("forge_agent.core.providers.validate_provider_url_async", new=AsyncMock(return_value=(True, ""))),
        patch("forge_agent.core.providers._safe_provider_request", side_effect=_fake_safe_request),
    ):
        probed = await probe_model_limits(base_url, "sk-probe-secret", model)
        assert probed is not None
        assert probed.source == "api_probe"
        assert probed.context_window == 700_000
        assert probed.max_input_tokens == 650_000
        assert probed.max_output_tokens == 32_768
        # >=512k -> 60% of effective input 650,000 = 390,000!
        assert resolve_compact_threshold(model, ratio=0.60, base_url=base_url) == 390_000

    # Verify AgentHarness.run() runs ensure_model_limits before step 1 for an unprobed custom model
    get_model_limits_registry().reset()
    target_model = model

    class _HttpMockLLM:
        model = target_model
        base_url = "https://mock-gateway.example/v1"
        raw_base_url = "https://mock-gateway.example/v1"
        _api_key = "sk-probe-secret"

        async def complete(self, messages, tools, **kwargs):
            return LLMResponse("ok", model=self.model, prompt_tokens=100, completion_tokens=10)

    ws = tmp_path / "ws"
    ws.mkdir()
    store = SessionStore(tmp_path / "sess.db")
    sid = store.create_session(workspace=str(ws), model=model)["id"]
    hooks = HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="turbo")])
    harness = AgentHarness(_HttpMockLLM(), build_default_registry(), LocalSandbox(ws), store, hooks=hooks)
    harness.context.auto_compact_threshold = True
    harness.context.compact_threshold_ratio = 0.60
    harness.context.compact_threshold_tokens = 64_000

    with (
        patch("forge_agent.core.providers.validate_provider_url_async", new=AsyncMock(return_value=(True, ""))),
        patch("forge_agent.core.providers._safe_provider_request", side_effect=_fake_safe_request),
    ):
        res = await harness.run(sid, "hello")
        assert res.status == "completed"
    assert harness.context.compact_threshold_tokens == 390_000


def test_api_endpoints_probe_and_patch_model_limits(tmp_path: Path):
    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "api.db"))
    app = create_app(cfg)

    async def _fake_safe_request(client, method, url, *, headers, json_body=None):
        if url.endswith("/models"):
            payload = {
                "data": [
                    {"id": "gw-100k", "context_length": 100_000, "max_output_tokens": 16_384},
                    {"id": "gw-800k", "context_length": 800_000, "max_output_tokens": 32_768},
                ]
            }
            return 200, json.dumps(payload).encode("utf-8"), url
        return 404, b"{}", url

    with (
        patch("forge_agent.core.providers.validate_provider_url", return_value=(True, "")),
        patch("forge_agent.core.providers.validate_provider_url_async", new=AsyncMock(return_value=(True, ""))),
        patch("forge_agent.core.providers._safe_provider_request", side_effect=_fake_safe_request),
        TestClient(app, base_url="http://127.0.0.1:8000") as client,
    ):
        r_create = client.post(
            "/api/providers",
            json={
                "name": "DynamicGW",
                "baseUrl": "https://dyn.example/v1",
                "apiKey": "sk-dyn-123",
                "models": ["gw-100k"],
                "defaultModel": "gw-100k",
            },
        )
        assert r_create.status_code == 200
        pid = r_create.json()["provider"]["id"]

        # 1. fetch-models automatically detects & persists modelLimits
        r_fetch = client.post(
            "/api/providers/fetch-models",
            json={"baseUrl": "https://dyn.example/v1", "providerId": pid},
        )
        assert r_fetch.status_code == 200
        fdata = r_fetch.json()
        assert fdata["ok"] is True
        assert fdata["limitsDetectedCount"] == 2
        assert fdata["modelLimits"]["gw-100k"]["contextWindow"] == 100_000
        assert fdata["modelLimits"]["gw-800k"]["maxOutputTokens"] == 32_768

        # 2. probe-model-limits returns live limits + tiered compaction info (<512k high watermark!)
        r_probe = client.post(
            "/api/providers/probe-model-limits",
            json={"providerId": pid, "model": "gw-100k", "forceRefresh": True},
        )
        assert r_probe.status_code == 200
        pdata = r_probe.json()
        assert pdata["ok"] is True
        assert pdata["limits"]["source"] == "api_probe"
        assert pdata["compactThresholdInfo"]["policy"] == "high_watermark_below_512k"
        assert pdata["compactThresholdInfo"]["threshold_tokens"] == 79_520  # 100k - 16384 - 4096

        # 3. settings endpoint exposes active_model_limits
        r_set = client.get("/api/config/settings")
        assert r_set.status_code == 200
        sdata = r_set.json()
        assert sdata["active_model_limits"]["context_window"] == 100_000
        assert sdata["active_model_limits"]["source"] == "api_probe"

        # 4. PATCH manual override wins over api_probe, and clear=True removes override
        r_patch = client.patch(
            f"/api/providers/{pid}/model-limits",
            json={"model": "gw-100k", "contextWindow": 600_000, "maxOutputTokens": 64_000},
        )
        assert r_patch.status_code == 200
        assert r_patch.json()["provider"]["modelLimits"]["gw-100k"]["source"] == "user_override"
        r_set2 = client.get("/api/config/settings").json()
        assert r_set2["active_model_limits"]["context_window"] == 600_000
        assert r_set2["active_model_limits"]["policy"] == "ratio_large_context"
        assert r_set2["active_model_limits"]["threshold_tokens"] == 360_000  # 60% of 600k


@pytest.mark.asyncio
async def test_stale_default_envs_never_caps_1m_model_and_runtime_usage_self_heals():
    base_url = "https://maas.example.test/compatible-mode/v1"
    model = "deepseek-v4.1-flash-1214"

    # 1. Gateway returning only boilerplate `extra_info.default_envs` must NOT cap 1M model to 128k/8k
    async def _fake_maas_request(client, method, url, *, headers, json_body=None):
        if url.endswith(f"/models/{model}"):
            payload = {
                "id": model,
                "object": "model",
                "extra_info": {
                    "default_envs": {
                        "num_beams": 1,
                        "seed": 1234,
                        "temperature": 1.0,
                        "top_p": 0.8,
                        "max_tokens": 131072,
                        "max_input_tokens": 129024,
                        "max_output_tokens": 8192,
                    }
                },
            }
            return 200, json.dumps(payload).encode("utf-8"), url
        if url.endswith("/models"):
            return 200, json.dumps({"data": [{"id": model, "object": "model"}]}).encode("utf-8"), url
        return 404, b"{}", url

    with (
        patch("forge_agent.core.providers.validate_provider_url_async", new=AsyncMock(return_value=(True, ""))),
        patch("forge_agent.core.providers._safe_provider_request", side_effect=_fake_maas_request),
    ):
        lim = await ensure_model_limits(model, base_url=base_url, api_key="sk-test", force_refresh=True)
        assert lim.context_window == 1_000_000
        assert lim.max_output_tokens is None  # not falsely clamped to 8192
        info = describe_compact_threshold(model, ratio=0.60, base_url=base_url)
        assert info["policy"] == "ratio_large_context"
        assert info["threshold_tokens"] == 600_000

    # 2. If a stale api_probe (129024 / 8192) somehow exists, real usage exceeding it immediately self-heals!
    reg = get_model_limits_registry()
    reg.record_probe(
        base_url,
        model,
        ModelLimits(context_window=131_072, max_input_tokens=129_024, max_output_tokens=8_192, source="api_probe"),
    )
    assert resolve_model_limits(model, base_url=base_url).effective_input_limit() == 129_024

    notified: list[ModelLimits] = []
    reg.register_calibration_listener("test-listener", lambda u, m, l: notified.append(l))
    healed = observe_limits_from_usage(base_url, model, prompt_tokens=162_036, completion_tokens=12_000)
    assert healed is not None
    assert len(notified) == 1
    after = resolve_model_limits(model, base_url=base_url)
    assert after.context_window == 1_000_000
    assert after.max_output_tokens is None

    # 3. Comma-formatted error calibration + merge_limits must NOT inherit stale smaller max_input_tokens!
    reg.record_probe(
        base_url,
        "proxy-1m-model",
        ModelLimits(context_window=131_072, max_input_tokens=129_024, max_output_tokens=8_192, source="api_probe"),
    )
    cal = calibrate_limits_from_error(
        RuntimeError("maximum context length is 1,048,576 tokens"),
        model="proxy-1m-model",
        base_url=base_url,
    )
    assert cal is not None and cal.context_window == 1_048_576
    resolved_proxy = resolve_model_limits("proxy-1m-model", base_url=base_url)
    assert resolved_proxy.effective_input_limit() == 1_048_576  # NOT re-capped to 129,024!

    # 4. DashScope 1M error calibration parses exact 1,048,576 input limit
    cal_ds = calibrate_limits_from_error(
        RuntimeError("Range of input length should be [1, 1048576]"),
        model=model,
        base_url=base_url,
    )
    assert cal_ds is not None and cal_ds.max_input_tokens == 1_048_576
    assert describe_compact_threshold(model, ratio=0.60, base_url=base_url)["threshold_tokens"] == 629_145

    # 5. force_refresh=True clears stale _probed entry if endpoint no longer returns authoritative limits
    reg.reset()
    reg.record_probe(
        base_url,
        model,
        ModelLimits(context_window=131_072, max_input_tokens=129_024, max_output_tokens=8_192, source="api_probe"),
    )
    with (
        patch("forge_agent.core.providers.validate_provider_url_async", new=AsyncMock(return_value=(True, ""))),
        patch("forge_agent.core.providers._safe_provider_request", side_effect=_fake_maas_request),
    ):
        await probe_model_limits(base_url, "sk-test", model, force_refresh=True)
    assert resolve_model_limits(model, base_url=base_url).context_window == 1_000_000

