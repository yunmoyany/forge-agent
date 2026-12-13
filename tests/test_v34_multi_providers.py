"""Tests for multi-model provider management, AES-256-GCM key encryption, /models fetch, and live probing."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
import threading
import socket
import time
from fastapi import FastAPI, Header, Request

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.crypto import ENCRYPTED_PREFIX, SecretCipher, mask_api_key
from forge_agent.core.providers import (
    PROVIDER_PRESETS,
    ProviderStore,
    build_models_candidate_urls,
    resolve_completions_url,
    resolve_openai_sdk_base_url,
)


def _start_mock_openai_server() -> tuple[str, list[dict[str, Any]], uvicorn.Server]:
    """Start a lightweight local mock OpenAI-compatible HTTP server for end-to-end fetch-models & probe tests."""
    captured: list[dict[str, Any]] = []
    mock_app = FastAPI()

    @mock_app.get("/v1/models")
    async def list_v1_models(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        captured.append({"path": "/v1/models", "auth": authorization})
        return {
            "object": "list",
            "data": [
                {"id": "zeta-model"},
                {"id": "alpha-model"},
                {"id": "beta-model"},
                {"id": "alpha-model"},
            ],
        }

    @mock_app.get("/alt/models")
    async def list_alt_models(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        captured.append({"path": "/alt/models", "auth": authorization})
        return {"data": [{"id": "alt-chat-v1"}]}

    @mock_app.post("/v1/chat/completions")
    async def chat_completions(req: Request, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        body = await req.json()
        captured.append({"path": "/v1/chat/completions", "auth": authorization, "body": body})
        return {
            "id": "chatcmpl-test",
            "model": body.get("model", "mock-model"),
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}
            ],
        }

    @mock_app.post("/custom/chat")
    async def custom_chat(req: Request, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        body = await req.json()
        captured.append({"path": "/custom/chat", "auth": authorization, "body": body})
        return {
            "id": "chatcmpl-custom",
            "model": body.get("model", "custom-model"),
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": "CUSTOM_OK"}, "finish_reason": "stop"}
            ],
        }

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(mock_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.time() + 5.0
    while not server.started and time.time() < deadline:
        time.sleep(0.03)
    return f"http://127.0.0.1:{port}", captured, server


def test_aes256gcm_cipher_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    cipher = SecretCipher(tmp_path)
    secret = "sk-proj-super-secret-value-1234567890"
    enc1 = cipher.encrypt(secret)
    enc2 = cipher.encrypt(secret)

    assert enc1.startswith(ENCRYPTED_PREFIX)
    assert enc2.startswith(ENCRYPTED_PREFIX)
    # Distinct 96-bit random nonces must yield different ciphertexts
    assert enc1 != enc2
    assert secret not in enc1
    assert cipher.decrypt(enc1) == secret
    assert cipher.decrypt(enc2) == secret

    # Reload from persisted .secret.key file
    cipher2 = SecretCipher(tmp_path)
    assert cipher2.decrypt(enc1) == secret

    # Tampered ciphertext must fail authentication tag check
    tampered = enc1[:-4] + ("AAAA" if not enc1.endswith("AAAA") else "BBBB")
    with pytest.raises(ValueError):
        cipher2.decrypt(tampered)

    assert mask_api_key("sk-a1b2xyz999c3d4") == "sk-a****c3d4"
    assert mask_api_key("") == ""


def test_url_resolution_and_candidates() -> None:
    assert resolve_completions_url("https://api.deepseek.com", "/v1/chat/completions") == "https://api.deepseek.com/v1/chat/completions"
    # Deduplicate overlapping /v1
    assert resolve_completions_url("https://api.deepseek.com/v1", "/v1/chat/completions") == "https://api.deepseek.com/v1/chat/completions"
    assert resolve_completions_url("https://open.bigmodel.cn/api/paas/v4", "/chat/completions") == "https://open.bigmodel.cn/api/paas/v4/chat/completions"

    sdk_url, custom_url = resolve_openai_sdk_base_url("https://api.openai.com", "/v1/chat/completions")
    assert sdk_url == "https://api.openai.com/v1"
    assert custom_url is None

    sdk_url2, custom_url2 = resolve_openai_sdk_base_url("https://proxy.example.com", "/custom/chat")
    assert custom_url2 == "https://proxy.example.com/custom/chat"

    cands = build_models_candidate_urls("https://api.deepseek.com")
    assert cands == ["https://api.deepseek.com/v1/models", "https://api.deepseek.com/models"]
    local_cands = build_models_candidate_urls("http://127.0.0.1:11434")
    assert "http://127.0.0.1:11434/v1/models" in local_cands
    assert "http://127.0.0.1:11434/api/tags" in local_cands


def test_no_hardcoded_default_model_in_settings_and_empty_provider_store(tmp_path: Path) -> None:
    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "clean.db"))
    assert cfg.openai_base_url == ""
    assert cfg.forge_model == ""

    store = ProviderStore(tmp_path / "clean.db")
    # Strictly must NOT seed any placeholder vendor rows
    assert store.list_providers() == []
    assert store.has_available_provider() is False
    assert store.get_default_provider() is None


@pytest.mark.asyncio
async def test_providers_api_full_lifecycle_encryption_fetch_and_probe(tmp_path: Path) -> None:
    mock_base, captured, mock_server = _start_mock_openai_server()
    try:
        cfg = Settings(
            _env_file=None,
            forge_provider="openai",
            openai_api_key="",
            openai_base_url="",
            forge_model="",
            forge_sandbox_mode="local",
            forge_db_path=str(tmp_path / "providers.db"),
        )
        app = create_app(cfg)
        transport = httpx.ASGITransport(app=app)

        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Presets endpoint returns all 15 expected providers
            r_presets = await client.get("/api/providers/presets")
            assert r_presets.status_code == 200
            presets_payload = r_presets.json()
            presets = presets_payload["presets"]
            assert len(presets) == 15
            preset_types = {p["providerType"] for p in presets}
            assert preset_types == {
                "deepseek", "qwen", "kimi", "doubao", "zhipu", "minimax", "hunyuan", "qianfan",
                "openai", "gemini", "anthropic", "openrouter", "siliconflow", "ollama", "custom",
            }
            for p in presets:
                for k in ("name", "providerType", "category", "domain", "baseUrl", "completionsPath", "defaultModel", "models"):
                    assert k in p

            # 2. Initial state has zero providers and zero hardcoded default model
            r_list0 = await client.get("/api/providers")
            assert r_list0.status_code == 200
            list0 = r_list0.json()
            assert list0["providers"] == []
            assert list0["defaultModel"] == ""
            assert list0["hasAvailableProvider"] is False

            # 3. Create provider with secret API key -> AES-256-GCM encrypted in DB, masked in API
            raw_secret = "sk-live-alpha-99887766"
            r_create = await client.post(
                "/api/providers",
                json={
                    "name": "Local Mock Gateway",
                    "providerType": "custom",
                    "baseUrl": mock_base,
                    "completionsPath": "/v1/chat/completions",
                    "apiKey": raw_secret,
                    "models": ["alpha-model", "beta-model"],
                    "defaultModel": "beta-model",
                },
            )
            assert r_create.status_code == 200
            created_body = r_create.json()
            prov = created_body["provider"]
            pid = prov["id"]
            assert prov["isDefault"] is True
            assert prov["hasApiKey"] is True
            assert prov["apiKeyMasked"] == "sk-l****7766"
            assert prov["defaultModel"] == "beta-model"
            assert raw_secret not in json.dumps(created_body)

            # Verify DB ciphertext is genuinely AES-256-GCM encrypted (never plaintext)
            raw_db_enc = app.state.llm_config.providers.get_raw_encrypted_key(pid)
            assert raw_db_enc.startswith(ENCRYPTED_PREFIX)
            assert raw_secret not in raw_db_enc

            # 4. Update provider with blank apiKey -> preserves existing encrypted key
            r_upd = await client.put(
                f"/api/providers/{pid}",
                json={
                    "name": "Renamed Mock Gateway",
                    "apiKey": "",
                    "defaultModel": "alpha-model",
                },
            )
            assert r_upd.status_code == 200
            upd_prov = r_upd.json()["provider"]
            assert upd_prov["name"] == "Renamed Mock Gateway"
            assert upd_prov["apiKeyMasked"] == "sk-l****7766"
            assert upd_prov["defaultModel"] == "alpha-model"
            assert app.state.llm_config.providers.get_raw_encrypted_key(pid) == raw_db_enc

            # 5. Fetch /models via backend proxy (including server-side key reuse via providerId)
            r_fetch = await client.post(
                "/api/providers/fetch-models",
                json={"baseUrl": mock_base, "apiKey": "", "providerId": pid},
            )
            assert r_fetch.status_code == 200
            fetch_data = r_fetch.json()
            assert fetch_data["ok"] is True
            assert fetch_data["models"] == ["alpha-model", "beta-model", "zeta-model"]
            assert any(c["path"] == "/v1/models" and c["auth"] == f"Bearer {raw_secret}" for c in captured)

            # Fetch /models fallback to `/models` when `/v1/models` is 404
            r_fetch_alt = await client.post(
                "/api/providers/fetch-models",
                json={"baseUrl": f"{mock_base}/alt", "apiKey": "sk-alt"},
            )
            assert r_fetch_alt.status_code == 200
            assert r_fetch_alt.json()["ok"] is True
            assert r_fetch_alt.json()["models"] == ["alt-chat-v1"]

            # Fetch /models graceful error when unsupported
            r_fetch_fail = await client.post(
                "/api/providers/fetch-models",
                json={"baseUrl": f"{mock_base}/unsupported", "apiKey": "sk-x"},
            )
            assert r_fetch_fail.status_code == 200
            assert r_fetch_fail.json()["ok"] is False
            assert "手动输入" in r_fetch_fail.json()["message"]

            # 6. Probe connectivity using minimal max_tokens
            r_test = await client.post(f"/api/providers/{pid}/test", json={})
            assert r_test.status_code == 200
            test_data = r_test.json()
            assert test_data["ok"] is True
            assert test_data["model"] == "alpha-model"
            assert isinstance(test_data["latencyMs"], int) and test_data["latencyMs"] >= 0
            probe_req = [c for c in captured if c["path"] == "/v1/chat/completions"][-1]
            assert probe_req["body"]["max_tokens"] <= 16
            assert probe_req["auth"] == f"Bearer {raw_secret}"

            # 7. Session creation with no explicit model automatically follows configured default provider
            ws = tmp_path / "ws"
            ws.mkdir()
            r_sess = await client.post("/api/sessions", json={"workspace": str(ws)})
            assert r_sess.status_code == 200
            sess = r_sess.json()["session"]
            assert sess["provider_id"] == pid
            assert sess["model"] == "alpha-model"

            # 8. Add local Ollama provider with empty API key + custom completions path
            r_ollama = await client.post(
                "/api/providers",
                json={
                    "name": "Local Ollama",
                    "providerType": "ollama",
                    "baseUrl": mock_base,
                    "completionsPath": "/custom/chat",
                    "apiKey": "",
                    "models": ["qwen2.5-coder:7b"],
                    "defaultModel": "qwen2.5-coder:7b",
                },
            )
            assert r_ollama.status_code == 200
            ollama_prov = r_ollama.json()["provider"]
            assert ollama_prov["hasApiKey"] is False
            assert ollama_prov["isReady"] is True

            r_test_ollama = await client.post(f"/api/providers/{ollama_prov['id']}/test", json={})
            assert r_test_ollama.status_code == 200
            assert r_test_ollama.json()["ok"] is True
            assert r_test_ollama.json()["reply"] == "CUSTOM_OK"

            # 9. Delete default provider -> promotes remaining enabled provider to default
            r_del1 = await client.delete(f"/api/providers/{pid}")
            assert r_del1.status_code == 200
            after_del1 = r_del1.json()
            assert after_del1["defaultProviderId"] == ollama_prov["id"]
            assert after_del1["defaultModel"] == "qwen2.5-coder:7b"

            # 10. Delete last provider -> clean empty state again
            r_del2 = await client.delete(f"/api/providers/{ollama_prov['id']}")
            assert r_del2.status_code == 200
            assert r_del2.json()["providers"] == []
            assert r_del2.json()["hasAvailableProvider"] is False
    finally:
        mock_server.should_exit = True


def test_frontend_has_inline_provider_icons_and_no_hardcoded_default_model() -> None:
    repo = Path(__file__).resolve().parent.parent
    index_html = (repo / "forge_agent" / "web" / "index.html").read_text(encoding="utf-8")
    eval_html = (repo / "forge_agent" / "web" / "eval.html").read_text(encoding="utf-8")

    # Zero hardcoded deepseek-chat in UI pages
    assert "deepseek-chat" not in index_html
    assert "deepseek-chat" not in eval_html

    # Pure inline SVG brand icons for all 15 presets (zero external CDN img URLs)
    for preset in PROVIDER_PRESETS:
        pt = preset["providerType"]
        assert re.search(rf"\b{re.escape(pt)}\s*:\s*\{{", index_html), f"Missing inline SVG icon for {pt}"

    assert "function ProviderIcon(" in index_html
    assert "function detectProviderBrand(" in index_html
    assert "/api/providers/presets" in index_html
    assert "/api/providers/fetch-models" in index_html
    assert "noProviderBanner" in index_html
    assert "← 更换厂商" in index_html
    assert "自动拉取 /models" in index_html
