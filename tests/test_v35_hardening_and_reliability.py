"""v0.35.0 regression tests: security hardening, stale-read fix, reasoning persistence,
SQLite migrations, CLI crash fixes, process/stream safety, and API/Web/Eval resilience.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.cli import _ReplState, handle_repl_command
from forge_agent.config import Settings
from forge_agent.core.crypto import ENCRYPTED_PREFIX, SecretCipher
from forge_agent.core.diff_hunks import parse_diff_hunks, revert_single_hunk
from forge_agent.core.hooks import HookAction, SecurityPolicyHook, parse_shell_command
from forge_agent.core.llm import (
    LLMResponse,
    ToolCall,
    _prepare_wire_messages,
    estimate_llm_cost_usd,
)
from forge_agent.core.loop import AgentHarness
from forge_agent.core.permissions import derive_permission_rule, rule_matches
from forge_agent.core.providers import (
    ProviderStore,
    is_reasoning_only_temp_model,
    same_origin,
    validate_provider_url,
)
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import _edit_file, _parse_unified_diff, build_default_registry
from forge_agent.tools.registry import ToolContext
from forge_agent.tools.web_fetch import validate_public_url


class _ScriptedLLM:
    """Deterministic scripted LLM client for harness integration tests."""

    def __init__(self, responses: list[LLMResponse], model: str = "deepseek-reasoner") -> None:
        self._responses = list(responses)
        self.model = model
        self.calls: list[list[dict[str, Any]]] = []
        self.closed = False

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: Any = None,
        on_reasoning_delta: Any = None,
    ) -> LLMResponse:
        self.calls.append(messages)
        if not self._responses:
            return LLMResponse(content="Done.", prompt_tokens=10, completion_tokens=5, model=self.model)
        return self._responses.pop(0)

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_stale_read_guard_enforced_in_harness_parallel_read_and_edit(tmp_path: Path) -> None:
    """Verify loop.py passes run_file_fingerprints into both parallel read waves and sequential edits."""
    ws = tmp_path / "ws"
    ws.mkdir()
    a_file = ws / "a.py"
    b_file = ws / "b.py"
    a_file.write_text("x = 1\n", encoding="utf-8")
    b_file.write_text("y = 2\n", encoding="utf-8")

    store = SessionStore(tmp_path / "test.db")
    sess = store.create_session(workspace=str(ws), title="stale-read")

    # Step 1: parallel read_file wave on a.py and b.py
    # Step 2: before edit_file executes, test mutates a.py externally -> must fail with StaleReadError
    class _ExternalMutateLLM(_ScriptedLLM):
        async def complete(self, messages, tools, on_delta=None, on_reasoning_delta=None):
            if len(self.calls) == 1:
                # Mutate a.py externally after step 1's parallel read completed
                a_file.write_text("x = 999\n", encoding="utf-8")
            return await super().complete(messages, tools, on_delta, on_reasoning_delta)

    llm = _ExternalMutateLLM(
        [
            LLMResponse(
                content="",
                reasoning_content="Let me read both files in parallel first.",
                tool_calls=[
                    ToolCall(id="tc1", name="read_file", arguments={"path": "a.py"}),
                    ToolCall(id="tc2", name="read_file", arguments={"path": "b.py"}),
                ],
                prompt_tokens=100,
                completion_tokens=20,
                model="deepseek-reasoner",
            ),
            LLMResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="tc3",
                        name="edit_file",
                        arguments={"path": "a.py", "old_text": "x = 1", "new_text": "x = 2"},
                    )
                ],
                prompt_tokens=120,
                completion_tokens=20,
                model="deepseek-reasoner",
            ),
            LLMResponse(content="Detected stale file.", prompt_tokens=140, completion_tokens=10, model="deepseek-reasoner"),
        ]
    )

    from forge_agent.core.hooks import HookEngine

    harness = AgentHarness(
        llm=llm,
        tools=build_default_registry(),
        sandbox=LocalSandbox(ws),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(permission_mode="turbo")]),
        max_steps=5,
    )
    res = await harness.run(session_id=sess["id"], user_input="Update a.py")
    assert res.status == "completed"
    # File must NOT have been overwritten after external mutation
    assert a_file.read_text(encoding="utf-8") == "x = 999\n"

    msgs = store.get_messages(sess["id"])
    tool_msgs = [m for m in msgs if m["role"] == "tool" and m["name"] == "edit_file"]
    assert len(tool_msgs) == 1
    assert "StaleReadError" in tool_msgs[0]["content"]

    # Verify reasoning_content was persisted on assistant turn and survives fork_session
    asst_with_reason = [m for m in msgs if m["role"] == "assistant" and m.get("reasoning_content")]
    assert len(asst_with_reason) == 1
    assert "parallel" in asst_with_reason[0]["reasoning_content"]

    # Step 2 wire payload received reasoning_content on assistant tool-call turn
    step2_asst = [m for m in llm.calls[1] if m.get("role") == "assistant" and m.get("tool_calls")]
    assert step2_asst and step2_asst[0].get("reasoning_content") == "Let me read both files in parallel first."

    forked = store.fork_session(sess["id"], up_to_seq=asst_with_reason[0]["seq"])
    forked_msgs = store.get_messages(forked["id"])
    assert any("parallel" in m.get("reasoning_content", "") for m in forked_msgs)


def test_reasoning_wire_stripping_temp_and_pricing() -> None:
    msgs = [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "", "reasoning_content": "thought", "tool_calls": []},
    ]
    kept = _prepare_wire_messages(msgs, keep_reasoning_content=True)
    stripped = _prepare_wire_messages(msgs, keep_reasoning_content=False)
    assert kept[1]["reasoning_content"] == "thought"
    assert "reasoning_content" not in stripped[1]

    assert is_reasoning_only_temp_model("o3-mini") is True
    assert is_reasoning_only_temp_model("openai/o4-mini") is True
    assert is_reasoning_only_temp_model("gpt-4o") is False

    # Local Ollama models / endpoints must cost $0.0
    assert estimate_llm_cost_usd("qwen2.5-coder:7b", 10_000, 2_000) == 0.0
    assert estimate_llm_cost_usd("custom-model", 10_000, 2_000, base_url="http://127.0.0.1:11434") == 0.0
    assert estimate_llm_cost_usd("gemini-2.5-pro", 1_000_000, 0) == 1.25
    assert estimate_llm_cost_usd("gpt-4.1", 1_000_000, 0) == 2.0


def test_legacy_sqlite_schema_migration_and_chunked_compaction(tmp_path: Path) -> None:
    """Upgrading an older forge.db missing is_archived/is_pinned/reasoning_content must not crash."""
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            workspace TEXT NOT NULL,
            sandbox_mode TEXT NOT NULL DEFAULT 'local',
            provider TEXT NOT NULL DEFAULT 'openai',
            model TEXT NOT NULL DEFAULT '',
            parent_session_id TEXT,
            forked_from_seq INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL DEFAULT '',
            tool_calls_json TEXT,
            tool_call_id TEXT,
            name TEXT,
            is_compacted INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()

    # Must migrate cleanly without OperationalError: no such column: is_archived
    store = SessionStore(db_path)
    sess = store.create_session(workspace=str(tmp_path), title="migrated")
    store.append_message(sess["id"], "assistant", "hello", reasoning_content="chain")
    msgs = store.get_messages(sess["id"])
    assert msgs[0]["reasoning_content"] == "chain"

    # Chunked compaction across >500 seqs succeeds cleanly
    store.mark_messages_compacted(sess["id"], list(range(1, 1050)))
    assert store.get_messages(sess["id"], include_compacted=False) == []


def test_crypto_refuses_corrupt_key_overwrite_and_runtime_config_encrypts_keys(tmp_path: Path) -> None:
    key_dir = tmp_path / "corrupt"
    key_dir.mkdir()
    (key_dir / ".secret.key").write_text("not-a-valid-32-byte-key!", encoding="utf-8")
    with pytest.raises(RuntimeError, match="refusing to overwrite"):
        SecretCipher(key_dir)

    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "forge.db"))
    rt = RuntimeLLMConfig(cfg)
    rt.update_full_settings(
        {
            "base_url": "https://api.example.com/v1",
            "model": "test-model",
            "api_key": "sk-plaintext-secret-9999",
            "fallback_base_url": "https://backup.example.com/v1",
            "fallback_model": "fb-model",
            "fallback_api_key": "sk-fallback-secret-8888",
        }
    )
    raw_json = (tmp_path / "llm_config.json").read_text(encoding="utf-8")
    assert "sk-plaintext-secret-9999" not in raw_json
    assert "sk-fallback-secret-8888" not in raw_json
    saved = json.loads(raw_json)
    assert saved["api_key"].startswith(ENCRYPTED_PREFIX)
    assert saved["fallback_api_key"].startswith(ENCRYPTED_PREFIX)

    # Reloads decrypted keys seamlessly
    rt2 = RuntimeLLMConfig(cfg)
    assert rt2.api_key == "sk-plaintext-secret-9999"
    assert rt2.fallback_api_key == "sk-fallback-secret-8888"


def test_provider_store_default_promotion_decryption_error_and_ssrf(tmp_path: Path) -> None:
    ok_local, _ = validate_provider_url("http://127.0.0.1:11434")
    assert ok_local is True
    ok_meta, _ = validate_provider_url("http://169.254.169.254/latest/meta-data/")
    assert ok_meta is False
    ok_gcp, _ = validate_provider_url("http://metadata.google.internal/computeMetadata/v1/")
    assert ok_gcp is False
    assert same_origin("https://api.deepseek.com/v1", "https://api.deepseek.com:443/models") is True
    assert same_origin("https://api.deepseek.com", "https://evil.example.com") is False

    db = tmp_path / "prov.db"
    ps = ProviderStore(db, master_key="key-one")
    p1 = ps.create_provider(
        name="Disabled First",
        base_url="https://api.deepseek.com",
        api_key="sk-first-secret-1234",
        models=["deepseek-chat"],
        enabled=False,
    )
    assert p1["isDefault"] is False
    p2 = ps.create_provider(
        name="Enabled Second",
        base_url="https://api.openai.com",
        api_key="sk-second-secret-5678",
        models=["gpt-4o-mini"],
        enabled=True,
    )
    assert p2["isDefault"] is True

    # Reading with a different master key surfaces decryptionError=True
    ps_wrong = ProviderStore(db, master_key="key-two")
    loaded = ps_wrong.get_provider(p2["id"])
    assert loaded is not None
    assert loaded["decryptionError"] is True
    assert loaded["hasApiKey"] is False


def test_security_hooks_single_ampersand_trailing_space_and_git_ref_secret_block() -> None:
    # Single `&` command separator on Windows/POSIX must split clauses
    parsed = parse_shell_command("pytest & rm -rf src")
    assert len(parsed.clauses) == 2

    hook = SecurityPolicyHook(permission_mode="default")
    d_amp = hook.evaluate("run_bash", {"command": "pytest & rm -rf src"})
    assert d_amp.action == HookAction.REQUIRE_APPROVAL

    plan_hook = SecurityPolicyHook(plan_only=True)
    assert plan_hook.evaluate("run_bash", {"command": "pytest & rm -rf src"}).action == HookAction.DENY

    # Trailing space / trailing dot / internal secret files / git_inspect ref bypasses must all DENY
    assert hook.evaluate("read_file", {"path": ".env "}).action == HookAction.DENY
    assert hook.evaluate("read_file", {"path": "secret.key."}).action == HookAction.DENY
    assert hook.evaluate("read_file", {"path": ".forge/.secret.key"}).action == HookAction.DENY
    assert hook.evaluate("read_file", {"path": ".forge/llm_config.json"}).action == HookAction.DENY
    assert hook.evaluate("git_inspect", {"action": "show", "ref": "HEAD:.env"}).action == HookAction.DENY


def test_web_fetch_ssrf_cgnat_shorthand_ip_and_permission_host_boundary() -> None:
    # Alibaba Cloud IMDS / CGNAT 100.64.0.0/10 & IPv6-mapped IPv4
    assert validate_public_url("http://100.100.100.200/latest/meta-data/")[0] is False
    assert validate_public_url("http://[::ffff:127.0.0.1]/")[0] is False
    assert validate_public_url("http://[::ffff:169.254.169.254]/")[0] is False
    # Shorthand / decimal / hex IPv4 bypasses
    assert validate_public_url("http://2130706433/")[0] is False
    assert validate_public_url("http://0x7f000001/")[0] is False
    assert validate_public_url("http://127.1/")[0] is False
    # Fail-closed DNS resolution on nonexistent host
    assert validate_public_url("https://nonexistent.invalid.example.invalid/", resolve_dns=True)[0] is False

    rule = derive_permission_rule("web_fetch", {"url": "https://docs.python.org/3/library/ast.html"})
    assert rule == "web_fetch:docs.python.org*"
    assert rule_matches(rule, "web_fetch", {"url": "https://docs.python.org/3/index.html"}) is True
    assert rule_matches(rule, "web_fetch", {"url": "https://docs.python.org.evil.com/pwn"}) is False
    assert rule_matches("web_fetch:docs.python.org/*", "web_fetch", {"url": "https://docs.python.org/3/"}) is True
    assert rule_matches("web_fetch:docs.python.org/*", "web_fetch", {"url": "https://docs.python.org.evil.com/"}) is False


@pytest.mark.asyncio
async def test_local_sandbox_env_scrubbing_and_large_single_line_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("FORGE_ENCRYPTION_KEY", "super-master-secret-key")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-host-secret-key-12345")

    sb = LocalSandbox(tmp_path)
    seen: list[str] = []

    async def _on_out(chunk: str) -> None:
        seen.append(chunk)

    # 1. Host secret env vars must be scrubbed
    res_env = await sb.run_command(
        f'"{sys.executable}" -c "import os; print(os.environ.get(\'FORGE_ENCRYPTION_KEY\', \'MISSING\'), os.environ.get(\'OPENAI_API_KEY\', \'MISSING\'))"'
    )
    assert res_env.exit_code == 0
    assert "MISSING MISSING" in res_env.stdout
    assert "super-master-secret-key" not in res_env.stdout

    # 2. >70 KiB single line with streaming callback must NOT raise StreamReader LimitOverrunError
    res_big = await sb.run_command(
        f'"{sys.executable}" -c "print(\'A\' * 75000)"',
        timeout=15,
        on_output=_on_out,
    )
    assert res_big.exit_code == 0
    assert len(res_big.stdout.strip()) == 75000
    assert len("".join(seen).strip()) == 75000


def test_no_circular_import_on_tools_submodule() -> None:
    proc = subprocess.run(
        [sys.executable, "-c", "from forge_agent.tools.web_fetch import validate_public_url; print('OK')"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert "OK" in proc.stdout


@pytest.mark.asyncio
async def test_diff_hunks_sql_yaml_del_lines_and_lf_preservation(tmp_path: Path) -> None:
    # Deleting a line starting with `-- ` produces `--- ` inside a hunk body; parser must NOT truncate it!
    diff = (
        "--- a/query.sql\n"
        "+++ b/query.sql\n"
        "@@ -1,3 +1,3 @@\n"
        " SELECT 1;\n"
        "--- old comment\n"
        "+-- new comment\n"
        " SELECT 2;\n"
        "\n"
    )
    parsed = _parse_unified_diff(diff)
    assert len(parsed) == 1
    assert parsed[0]["hunks"][0]["lines"] == [" SELECT 1;", "--- old comment", "+-- new comment", " SELECT 2;"]

    hunks = parse_diff_hunks(diff)
    assert len(hunks) == 1
    reverted = revert_single_hunk("SELECT 1;\n-- new comment\nSELECT 2;\n", hunks[0])
    assert reverted == "SELECT 1;\n-- old comment\nSELECT 2;\n"

    # `_edit_file` must preserve exact LF line endings even on Windows
    lf_file = tmp_path / "script.sh"
    with lf_file.open("wb") as fh:
        fh.write(b"#!/bin/sh\necho old\n")
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1")
    edit_res = await _edit_file({"path": "script.sh", "old_text": "echo old", "new_text": "echo new"}, ctx)
    assert not edit_res.is_error
    assert b"\r\n" not in lf_file.read_bytes()
    assert lf_file.read_bytes() == b"#!/bin/sh\necho new\n"


@pytest.mark.asyncio
async def test_cli_repl_compact_command_works(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "cli.db")
    sess = store.create_session(workspace=str(tmp_path), title="repl")
    for i in range(10):
        store.append_message(sess["id"], "user" if i % 2 == 0 else "assistant", f"message {i} " * 20)
    state = _ReplState(session_id=sess["id"], mode="code", workspace=tmp_path)
    should_exit, msg = await handle_repl_command(
        "/compact keep summary",
        state=state,
        store=store,
        provider="openai",
        model="test-model",
        sandbox_mode="local",
        compact_threshold=100,
    )
    assert should_exit is False
    assert "Compacted" in msg


@pytest.mark.asyncio
async def test_api_markdown_export_redaction_and_cross_origin_fetch_guard(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,
        forge_db_path=str(tmp_path / "api.db"),
        openai_api_key="",
        openai_base_url="",
        forge_model="",
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Markdown export must redact secrets
        r_sess = await client.post("/api/sessions", json={"workspace": str(tmp_path), "title": "Secret Test"})
        assert r_sess.status_code == 200
        sid = r_sess.json()["session"]["id"]
        app.state.store.append_message(sid, "user", "Use key sk-live-supersecret1234567890abcdef")
        r_exp = await client.get(f"/api/sessions/{sid}/export?format=markdown")
        assert r_exp.status_code == 200
        md = r_exp.json()["markdown"]
        assert "sk-live-supersecret1234567890abcdef" not in md
        assert "[REDACTED:api_key]" in md

        # 2. Eval cancel route responds cleanly for unknown/finished eval_id
        r_can = await client.post("/api/eval/runs/eval_nonexistent/cancel")
        assert r_can.status_code == 200
        assert r_can.json()["status"] == "not_running"

        # 3. Verify UI pages contain v0.35 XSS/SSE/reasoning/eval hardening hooks
        idx_html = (await client.get("/")).text
        assert "&#39;" in idx_html
        assert "es.onerror" in idx_html
        assert "m.reasoning_content" in idx_html
        assert "--shadow-lg:" in (await client.get("/assets/workbench.css")).text

        eval_html = (await client.get("/eval")).text
        assert "bug-15-async-race-cache" in eval_html
        assert "bug-16-js-workflow-state" in eval_html
        assert "cancelEvalBtn" in eval_html
        assert "es.onerror" in eval_html


@pytest.mark.asyncio
async def test_fetch_models_blocks_cross_origin_key_exfiltration_and_concurrent_run_returns_409(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = Settings(
        _env_file=None,
        forge_db_path=str(tmp_path / "sec.db"),
        openai_api_key="",
        openai_base_url="",
        forge_model="",
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)

    seen_calls: list[tuple[str, str]] = []

    async def _fake_fetch(base_url: str, api_key: str = "", **kwargs: Any) -> dict[str, Any]:
        seen_calls.append((base_url, api_key))
        return {"ok": True, "models": ["m1"], "count": 1, "triedUrls": [base_url]}

    import forge_agent.api.server as server_mod

    monkeypatch.setattr(server_mod, "fetch_remote_models", _fake_fetch)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_p = await client.post(
            "/api/providers",
            json={
                "name": "DeepSeek",
                "providerType": "deepseek",
                "baseUrl": "https://api.deepseek.com",
                "apiKey": "sk-top-secret-key-999999",
                "models": ["deepseek-chat"],
            },
        )
        assert r_p.status_code == 200
        pid = r_p.json()["provider"]["id"]

        # Same-origin request reuses decrypted key
        await client.post(
            "/api/providers/fetch-models",
            json={"baseUrl": "https://api.deepseek.com/v1", "apiKey": "", "providerId": pid},
        )
        # Cross-origin request MUST NOT receive stored key!
        await client.post(
            "/api/providers/fetch-models",
            json={"baseUrl": "https://attacker.example.com", "apiKey": "", "providerId": pid},
        )

        assert seen_calls[0] == ("https://api.deepseek.com/v1", "sk-top-secret-key-999999")
        assert seen_calls[1] == ("https://attacker.example.com", "")

        # Concurrent run on same session must return 409 Conflict
        r_s = await client.post("/api/sessions", json={"workspace": str(tmp_path), "title": "Concurrency"})
        sid = r_s.json()["session"]["id"]

        gate = asyncio.Event()

        class _BlockingLLM:
            model = "deepseek-chat"

            async def complete(self, messages, tools, on_delta=None, on_reasoning_delta=None):
                await gate.wait()
                return LLMResponse(content="Done", prompt_tokens=10, completion_tokens=5, model="deepseek-chat")

            async def aclose(self) -> None:
                pass

        monkeypatch.setattr(app.state.llm_config, "build_client", lambda **kw: _BlockingLLM())
        r1 = await client.post(f"/api/sessions/{sid}/runs", json={"prompt": "first run"})
        assert r1.status_code == 200
        r2 = await client.post(f"/api/sessions/{sid}/runs", json={"prompt": "second overlapping run"})
        assert r2.status_code == 409

        # Cleanup active run cleanly
        gate.set()
        await client.post(f"/api/runs/{r1.json()['run_id']}/cancel")
        await asyncio.sleep(0.05)


def test_cli_help_includes_provider_id_and_no_stale_symbols() -> None:
    import re
    from typer.testing import CliRunner
    from forge_agent.cli import app as cli_app

    ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
    runner = CliRunner()
    for cmd in (["run", "--help"], ["chat", "--help"], ["recipe", "run", "--help"], ["eval", "run", "--help"]):
        res = runner.invoke(cli_app, cmd, env={"NO_COLOR": "1", "COLUMNS": "140"})
        assert res.exit_code == 0, res.output
        clean = ansi_re.sub("", res.output)
        assert "--provider-id" in clean

