"""ForgeAgent v0.30.0 tests:
- Zero-dependency Secret & Credential Redaction Engine across LLM context, SQLite, OTel spans, and HTML replay
- Extended secret-path DENY checks on grep_search / lsp_diagnostics / code_symbols / git_inspect
- Shell-free read-only `git_inspect` tool (`status`, `diff`, `log`, `show`, `branch`) with option/path injection guards
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import LLMClient, LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.redaction import redact_secrets
from forge_agent.core.replay_html import render_session_replay_html
from forge_agent.core.telemetry import OTelSpanExporter
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


def test_redact_secrets_covers_all_major_credential_types_and_is_idempotent() -> None:
    sample = "\n".join(
        [
            "OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456",
            "GH=ghp_1234567890abcdefghijklmnopqrstuvwx",
            "AWS=AKIAIOSFODNN7EXAMPLE",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
            "DATABASE_URL=postgres://admin:SuperSecretPass99@db.example.com:5432/app",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----",
            "normal_var=hello_world",
        ]
    )
    redacted, count = redact_secrets(sample)
    assert count >= 6
    assert "sk-proj-AbCdEf" not in redacted
    assert "ghp_1234567890" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "eyJhbGciOiJIUzI1NiIs" not in redacted
    assert "SuperSecretPass99" not in redacted
    assert "MIIEowIBAAKCAQEAtest" not in redacted
    # Benign values remain intact
    assert "normal_var=hello_world" in redacted
    assert "db.example.com:5432/app" in redacted
    # Idempotency check
    redacted2, count2 = redact_secrets(redacted)
    assert redacted2 == redacted
    assert count2 == 0


@pytest.mark.asyncio
async def test_harness_redacts_secrets_across_llm_sqlite_otel_and_html_replay(tmp_path: Path) -> None:
    fake_secret = "sk-proj-ZzYyXxWwVvUuTtSsRrQqPpOoNnMm123456"
    (tmp_path / "config_dump.txt").write_text(
        f"service=billing\nOPENAI_API_KEY={fake_secret}\n",
        encoding="utf-8",
    )

    class _ReadConfigLLM(LLMClient):
        model = "redact-stub"

        def __init__(self) -> None:
            self.step = 0
            self.seen_tool_outputs: list[str] = []

        async def complete(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
            on_delta: Any = None,
        ) -> LLMResponse:
            self.step += 1
            if self.step == 1:
                return LLMResponse(
                    content="Reading config_dump.txt",
                    tool_calls=[
                        ToolCall(id="tc_cfg_1", name="read_file", arguments={"path": "config_dump.txt"})
                    ],
                    prompt_tokens=60,
                    completion_tokens=20,
                    model=self.model,
                )
            self.seen_tool_outputs = [str(m.get("content") or "") for m in messages if m.get("role") == "tool"]
            return LLMResponse(content="Checked config safely.", tool_calls=[], prompt_tokens=90, completion_tokens=15, model=self.model)

    store = SessionStore(tmp_path / "redact.db")
    otel = OTelSpanExporter(jsonl_path=tmp_path / "otel.jsonl")
    sess = store.create_session(workspace=str(tmp_path), provider="openai", model="redact-stub")

    llm = _ReadConfigLLM()
    harness = AgentHarness(
        llm=llm,
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        telemetry_exporter=otel,
    )
    res = await harness.run(sess["id"], "Read config_dump.txt")
    assert res.status == "completed"

    # 1. LLM prompt never received raw secret, AND receives explicit redaction notice so it does not confuse placeholders for file content
    assert llm.seen_tool_outputs
    assert fake_secret not in llm.seen_tool_outputs[0]
    assert "[REDACTED:" in llm.seen_tool_outputs[0]
    assert "[Security Redaction Notice:" in llm.seen_tool_outputs[0]

    # edit_file returns explicit redaction anchor hint if model mistakenly passes [REDACTED:...] in old_text
    reg = build_default_registry()
    edit_ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1", step=1)
    await reg.execute("read_file", {"path": "config_dump.txt"}, edit_ctx)
    bad_edit = await reg.execute(
        "edit_file",
        {"path": "config_dump.txt", "old_text": "OPENAI_API_KEY=[REDACTED:api_key]", "new_text": "OPENAI_API_KEY=demo"},
        edit_ctx,
    )
    assert bad_edit.is_error is True
    assert "masked in transit by the security redactor" in bad_edit.output

    # 2. SQLite persisted messages never contain raw secret
    persisted = store.get_messages(sess["id"])
    assert all(fake_secret not in str(m.get("content") or "") for m in persisted)

    # 3. OTel span metadata never contains raw secret and records secrets_redacted count
    otel_raw = (tmp_path / "otel.jsonl").read_text(encoding="utf-8")
    assert fake_secret not in otel_raw
    assert '"forge.meta.secrets_redacted": 1' in otel_raw or '"forge.meta.secrets_redacted": 2' in otel_raw

    # 4. Standalone HTML replay also scrubs any residual secret even if injected directly
    html_out = render_session_replay_html(
        session=sess,
        messages=[{"role": "user", "seq": 1, "content": f"key is {fake_secret}"}],
        traces=[],
        stats=store.get_session_stats(sess["id"]),
    )
    assert fake_secret not in html_out
    assert "[REDACTED:api_key]" in html_out


def test_security_hook_blocks_secret_paths_on_inspection_tools() -> None:
    hook = SecurityPolicyHook(require_approval_for_edits=True, plan_only=True)
    for tool_name in ("grep_search", "lsp_diagnostics", "code_symbols", "git_inspect"):
        assert hook.evaluate(tool_name, {"path": ".env"}).action == HookAction.DENY
        assert hook.evaluate(tool_name, {"path": "certs/server.key"}).action == HookAction.DENY
    # Normal git_inspect works cleanly even in Plan-Only Mode!
    assert hook.evaluate("git_inspect", {"action": "status"}).action == HookAction.ALLOW
    assert hook.evaluate("git_inspect", {"action": "diff", "path": "app.py"}).action == HookAction.ALLOW


@pytest.mark.asyncio
async def test_git_inspect_actions_and_injection_guards(tmp_path: Path) -> None:
    repo = tmp_path / "git_ws"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeDev"], cwd=repo, check=True, capture_output=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial commit"], cwd=repo, check=True, capture_output=True)
    (repo / "app.py").write_text("x = 42\n", encoding="utf-8")

    reg = build_default_registry()
    ctx = ToolContext(workspace_root=repo, sandbox=LocalSandbox(repo), session_id="s1", run_id="r1", step=1)

    st = await reg.execute("git_inspect", {"action": "status"}, ctx)
    assert not st.is_error and "app.py" in st.output

    df = await reg.execute("git_inspect", {"action": "diff", "path": "app.py"}, ctx)
    assert not df.is_error and "+x = 42" in df.output

    lg = await reg.execute("git_inspect", {"action": "log", "max_count": 5}, ctx)
    assert not lg.is_error and "initial commit" in lg.output

    sh = await reg.execute("git_inspect", {"action": "show", "ref": "HEAD"}, ctx)
    assert not sh.is_error and "app.py" in sh.output

    br = await reg.execute("git_inspect", {"action": "branch"}, ctx)
    assert not br.is_error and "*" in br.output

    # Option injection via ref starting with '-' must be rejected
    bad_ref = await reg.execute("git_inspect", {"action": "log", "ref": "--exec=calc"}, ctx)
    assert bad_ref.is_error is True and "invalid or unsafe git ref" in bad_ref.output.lower()

    # Path traversal must be rejected
    bad_path = await reg.execute("git_inspect", {"action": "diff", "path": "../outside.py"}, ctx)
    assert bad_path.is_error is True
