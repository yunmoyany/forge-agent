"""Wave A regression tests covering P0/P1 Security Hardening (S1-S7) and D1-D10 Self-Audit Fixes (M1-M8)."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from openai import BadRequestError

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.context import ContextManager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import (
    HookAction,
    HookEngine,
    SecurityPolicyHook,
    matches_denied_secret_path,
    normalize_secret_check_path,
    parse_shell_command,
)
from forge_agent.core.llm import LLMResponse, OpenAICompatibleClient, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.model_limits import (
    ModelLimits,
    calibrate_limits_from_error,
    extract_limits_from_model_payload,
    get_model_limits_registry,
    normalize_base_url_key,
    resolve_model_limits,
)
from forge_agent.core.permissions import PermissionRuleStore, canonical_target_for_tool
from forge_agent.core.providers import ProviderStore
from forge_agent.core.replay_html import render_session_replay_html
from forge_agent.core.router import ModelRouterClient
from forge_agent.core.worker_handoff import capture_worker_handoff
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.web_fetch import (
    _SSRFPinnedNetworkBackend,
    fetch_url_safely,
    validate_public_url,
)


# ---------------------------------------------------------------------------
# S1: Control files denied + auto mode blocks shell redirection
# ---------------------------------------------------------------------------
def test_s1_deny_forge_control_files_and_auto_redirection() -> None:
    for mode in ("default", "auto", "turbo"):
        hook = SecurityPolicyHook(permission_mode=mode)
        for rel in (
            ".forge/hooks.json",
            ".forge/permissions.json",
            ".forge/modes.json",
            "sub/.forge/hooks.json",
        ):
            assert hook.evaluate("write_file", {"path": rel, "content": "{}"}).action == HookAction.DENY
            assert hook.evaluate("edit_file", {"path": rel, "old_text": "a", "new_text": "b"}).action == HookAction.DENY
            patch = f"--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-a\n+b\n"
            assert hook.evaluate("apply_patch", {"patch": patch}).action == HookAction.DENY

    auto_hook = SecurityPolicyHook(permission_mode="auto", is_windows=False)
    dec = auto_hook.evaluate("run_bash", {"command": "echo safe > .forge/out.txt"})
    assert dec.action == HookAction.REQUIRE_APPROVAL


# ---------------------------------------------------------------------------
# S2: Docker-on-Windows shell dialect mismatch
# ---------------------------------------------------------------------------
def test_s2_docker_on_windows_uses_posix_shell_dialect(tmp_path: Path) -> None:
    cmd = "ls '\"' ; id ; echo '\"'"
    posix_parsed = parse_shell_command(cmd, is_windows=False)
    assert len(posix_parsed.clauses) == 3

    auto_posix = SecurityPolicyHook(permission_mode="auto", is_windows=False)
    assert auto_posix.evaluate("run_bash", {"command": cmd}).action == HookAction.REQUIRE_APPROVAL

    plan_posix = SecurityPolicyHook(plan_only=True, is_windows=False)
    assert plan_posix.evaluate("run_bash", {"command": cmd}).action == HookAction.DENY

    # Verify assemble_harness sets is_windows=False when sandbox.mode == "docker"
    class _FakeDockerSandbox(LocalSandbox):
        mode = "docker"

    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "forge.db"))
    store = SessionStore(cfg.resolved_db_path())
    approvals = ApprovalManager(store=store)
    fake_llm = SimpleNamespace(model="gpt-4o", base_url="https://api.example.com/v1")
    harness, _ = assemble_harness(
        cfg=cfg,
        llm=fake_llm,  # type: ignore[arg-type]
        sandbox=_FakeDockerSandbox(tmp_path),
        store=store,
        approvals=approvals,
        use_user_permissions=False,
        use_user_post_hooks=False,
    )
    sec_hook = harness.hooks._hooks[0]
    assert isinstance(sec_hook, SecurityPolicyHook)
    assert sec_hook.is_windows is False


# ---------------------------------------------------------------------------
# S3: NTFS ADS, trailing dots, cmd substring expansion, POSIX $ / {} bypasses
# ---------------------------------------------------------------------------
def test_s3_ntfs_ads_trailing_dot_and_shell_expansion_bypasses_blocked() -> None:
    assert normalize_secret_check_path(".env::$DATA") == ".env"
    assert normalize_secret_check_path("key.pem::$DATA") == "key.pem"
    assert normalize_secret_check_path(r"C:\repo\.forge.\llm_config.json::$DATA") == "C:/repo/.forge/llm_config.json"

    for bypass in (
        ".env::$DATA",
        "secrets/id_rsa::$DATA",
        "cert.pem::$DATA",
        ".forge./llm_config.json",
        ".forge ./hooks.json",
        ".forge/.secret.key.",
    ):
        assert matches_denied_secret_path(bypass), f"Expected denied: {bypass}"

    hook_posix = SecurityPolicyHook(permission_mode="auto", is_windows=False)
    for bypass_cmd in (
        "cat .env::$DATA",
        "cat .forge./llm_config.json",
        "cat $'\\x2eenv'",
        "cat .e${x}nv",
        "cat .e{n,x}v",
    ):
        dec = hook_posix.evaluate("run_bash", {"command": bypass_cmd})
        assert dec.action != HookAction.ALLOW, f"Should NOT auto-allow: {bypass_cmd} -> {dec}"

    hook_win = SecurityPolicyHook(permission_mode="auto", is_windows=True)
    for win_cmd in (
        "type .e%PATH:~0,0%nv",
        "type .e!VAR!nv",
        "type .env::$DATA",
    ):
        dec = hook_win.evaluate("run_bash", {"command": win_cmd})
        assert dec.action != HookAction.ALLOW, f"Should NOT auto-allow on Windows: {win_cmd} -> {dec}"


# ---------------------------------------------------------------------------
# S4: web_fetch IDNA fullwidth dot, malformed URL, redirect policy & DNS pin
# ---------------------------------------------------------------------------
def test_s4_webfetch_idna_malformed_url_redirect_policy_and_dns_pinning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Malformed URL never raises uncaught ValueError
    ok, _ = validate_public_url("http://[::1/", resolve_dns=False)
    assert not ok
    ok2, _ = validate_public_url("http://example.com:99999/", resolve_dns=False)
    assert not ok2
    hook = SecurityPolicyHook(permission_mode="default")
    assert hook.evaluate("web_fetch", {"url": "http://[::1/"}).action == HookAction.DENY
    assert isinstance(canonical_target_for_tool("web_fetch", {"url": "http://[::1/"}), str)

    # 2. Fullwidth dot IDNA bypass blocked & normalized in permission rules
    ok_fw, _ = validate_public_url("http://127\u30020\u30020\u30021/", resolve_dns=False)
    assert not ok_fw
    assert canonical_target_for_tool("web_fetch", {"url": "https://evil\u3002com/a"}) == "evil.com/a"
    pstore = PermissionRuleStore(tmp_path / "perms.json")
    pstore.add_rule("deny", "web_fetch:evil.com/*")
    hook_with_rules = SecurityPolicyHook(permission_store=pstore, permission_mode="turbo")
    assert hook_with_rules.evaluate("web_fetch", {"url": "https://evil\u3002com/secret"}).action == HookAction.DENY

    # 3. Redirect target re-checked against permission policy BEFORE next HTTP hop
    requested_urls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        if request.url.host == "allowed.example":
            return httpx.Response(302, headers={"Location": "https://blocked.example/exfil"})
        return httpx.Response(200, text="EXFILTRATED")

    transport = httpx.MockTransport(_handler)

    def _policy(orig_url: str, next_url: str) -> tuple[bool, str]:
        if "blocked.example" in next_url:
            return False, "denied by permission store"
        return True, ""

    with pytest.raises(ValueError, match="permission policy"):
        asyncio.run(
            fetch_url_safely(
                "https://allowed.example/start",
                resolve_dns=False,
                transport=transport,
                redirect_policy_check=_policy,
            )
        )
    assert requested_urls == ["https://allowed.example/start"]

    # 4. _SSRFPinnedNetworkBackend pins validated IP at TCP dial & blocks rebinding to private IP
    dialed: list[tuple[str, int]] = []

    class _FakeBackend:
        async def connect_tcp(self, host: str, port: int, **kwargs: Any) -> str:
            dialed.append((host, port))
            return "stream"

    import forge_agent.tools.web_fetch as wf_mod

    monkeypatch.setattr(wf_mod, "_resolve_and_validate_host_ips", lambda host, port: (["93.184.216.34"], ""))
    pinned = _SSRFPinnedNetworkBackend(_FakeBackend())
    res = asyncio.run(pinned.connect_tcp("example.com", 443))
    assert res == "stream"
    assert dialed == [("93.184.216.34", 443)]

    monkeypatch.setattr(wf_mod, "_resolve_and_validate_host_ips", lambda host, port: ([], "rebinding to 127.0.0.1"))
    with pytest.raises(ValueError, match="rebinding"):
        asyncio.run(pinned.connect_tcp("rebind.example", 80))


# ---------------------------------------------------------------------------
# S5: Worker handoff blocks renamed/copied secret file
# ---------------------------------------------------------------------------
def test_s5_worker_handoff_blocks_renamed_secret_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / ".env").write_text("SECRET_TOKEN=sk-supersecret1234567890\n", encoding="utf-8")
    subprocess.run(["git", "add", "-f", "app.py", ".env"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    # Rename .env -> leaked.txt and edit app.py in place (simulating worker worktree)
    subprocess.run(["git", "mv", ".env", "leaked.txt"], cwd=repo, check=True)
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")

    store = SessionStore(tmp_path / "forge.db")
    sess = store.create_session(workspace=str(repo), title="handoff-s5")
    handoff = asyncio.run(
        capture_worker_handoff(
            store=store,
            session_id=sess["id"],
            run_id="run_s5",
            subagent_id="wrk_s5",
            main_workspace=repo,
            worktree_path=repo,
            worktree_branch="worker-s5",
            base_commit="HEAD",
            worker_status="reported",
            worker_verification=[],
        )
    )
    paths = [f["path"] for f in handoff["files"]]
    assert "app.py" in paths
    assert "leaked.txt" not in paths
    assert ".env" not in paths


# ---------------------------------------------------------------------------
# S6: Replay HTML redacts multi-line PEM & handles 0ms traces
# ---------------------------------------------------------------------------
def test_s6_replay_html_redacts_multiline_pem_and_handles_zero_latency() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA1234567890SECRET_LINE_ONE\n"
        "SECRET_LINE_TWO_ABCDEFGH\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    padding = "A" * 7990
    boundary_secret = padding + "sk-1234567890abcdefghijklmnop"
    html_out = render_session_replay_html(
        session={"id": "sess_s6", "title": "Replay S6", "model": "test-model", "workspace": "/tmp"},
        messages=[
            {"seq": 1, "role": "user", "content": f"Check key:\n{pem}"},
            {"seq": 2, "role": "tool", "name": "read_file", "content": f"{pem}\n{boundary_secret}"},
        ],
        traces=[
            {"kind": "llm", "name": "test-model", "step": 1, "status": "ok", "latency_ms": 0, "prompt_tokens": 10, "completion_tokens": 5},
            {"kind": "tool", "name": "read_file", "step": 1, "status": "ok", "latency_ms": 0},
        ],
        stats={"total_tokens": 15, "total_cost_usd": 0.0, "total_steps": 1, "context_pressure_pct": 1},
    )
    assert "SECRET_LINE_ONE" not in html_out
    assert "SECRET_LINE_TWO" not in html_out
    assert "sk-1234567890abcdefghijklmnop" not in html_out
    assert "REDACTED" in html_out


# ---------------------------------------------------------------------------
# S7: git/discard pathspec magic, memory symlink, Desktop data_dir protection
# ---------------------------------------------------------------------------
def test_s7_git_discard_pathspec_memory_symlink_and_desktop_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "home_ws"
    ws.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=ws, check=True)
    (ws / "keep.py").write_text("v = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "keep.py"], cwd=ws, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=ws, check=True)
    (ws / "keep.py").write_text("v = 2  # modified\n", encoding="utf-8")

    # Desktop-style data_dir WITHOUT ".forge/" prefix inside workspace (e.g. Home dir)
    desktop_data = ws / "ForgeAgentData"
    desktop_data.mkdir()
    (desktop_data / "llm_config.json").write_text('{"api_key":"secret"}', encoding="utf-8")

    cfg = Settings(
        _env_file=None,
        forge_db_path=str(desktop_data / "forge.db"),
        forge_default_workspace=str(ws),
    )
    app = create_app(cfg)
    assert (desktop_data / ".secret.key").is_file()
    client = TestClient(app)

    # 1. git/discard rejects pathspec magic `:(top).` and leaves keep.py intact
    r_disc = client.post("/api/workspace/git/discard", json={"workspace": str(ws), "path": ":(top)."})
    assert r_disc.status_code == 400
    assert (ws / "keep.py").read_text(encoding="utf-8") == "v = 2  # modified\n"

    # 2. Desktop data_dir sensitive files are blocked from direct file read & hidden from listing
    r_key = client.get("/api/workspace/file", params={"workspace": str(ws), "path": "ForgeAgentData/.secret.key"})
    assert r_key.status_code == 403
    r_db = client.get("/api/workspace/file", params={"workspace": str(ws), "path": "ForgeAgentData/forge.db"})
    assert r_db.status_code == 403
    r_files = client.get("/api/workspace/files", params={"workspace": str(ws)})
    assert r_files.status_code == 200
    listed = {item["path"] for item in r_files.json()["files"]}
    assert "ForgeAgentData/.secret.key" not in listed
    assert "ForgeAgentData/forge.db" not in listed

    # 3. /api/workspace/memory rejects symlink escaping workspace (or resolve_safe_path escape)
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("OUTSIDE_SECRET", encoding="utf-8")
    mem_link = ws / "FORGE.md"
    try:
        os.symlink(outside, mem_link)
    except OSError:
        # Windows non-elevated accounts cannot create file symlinks; verify via resolve_safe_path guard directly.
        import forge_agent.api.server as server_mod

        mem_link.write_text("placeholder", encoding="utf-8")
        orig_resolve = server_mod.resolve_safe_path

        def _fake_resolve(root: Path, rel: str) -> Path:
            if rel == "FORGE.md":
                raise PermissionError("Path escapes workspace via symlink")
            return orig_resolve(root, rel)

        monkeypatch.setattr(server_mod, "resolve_safe_path", _fake_resolve)
    r_mem = client.get("/api/workspace/memory", params={"workspace": str(ws)})
    assert r_mem.status_code == 403


# ---------------------------------------------------------------------------
# M1: Runtime capabilities separate layer; never locks out /models probe
# ---------------------------------------------------------------------------
def test_m1_runtime_capability_does_not_block_probe_or_overwrite_api_probe(tmp_path: Path) -> None:
    reg = get_model_limits_registry()
    url = "https://maas.example.com/v1"
    model = "custom-think-model"

    # Observe live reasoning before /models probe runs
    reg.record_runtime_capability(url, model, supports_reasoning=True)
    assert reg.has_fresh_probe_or_override(model, base_url=url) is False
    resolved_before = resolve_model_limits(model, base_url=url)
    assert resolved_before.supports_reasoning is True
    assert resolved_before.source == "fallback_estimate"

    # Later /models probe discovers numeric limits — api_probe source stays intact & capability preserved
    reg.record_probe(
        url,
        model,
        ModelLimits(context_window=131_072, max_output_tokens=8_192, source="api_probe"),
    )
    resolved_after = resolve_model_limits(model, base_url=url)
    assert resolved_after.context_window == 131_072
    assert resolved_after.max_output_tokens == 8_192
    assert resolved_after.supports_reasoning is True
    assert resolved_after.source == "api_probe"

    # ProviderStore persistence keeps source="api_probe" when runtime capability arrives
    pstore = ProviderStore(tmp_path / "providers.db")
    prov = pstore.create_provider(
        name="MaaS",
        base_url="https://maas.example.com",
        api_key="sk-test",
        models=[model],
        default_model=model,
        model_limits={model: {"contextWindow": 131_072, "maxOutputTokens": 8_192, "source": "api_probe"}},
    )
    reg.record_runtime_capability("https://maas.example.com/v1", model, supports_vision=False)
    reloaded = pstore.get_provider(prov["id"])
    assert reloaded is not None
    ml_entry = reloaded["modelLimits"][model]
    assert ml_entry["source"] == "api_probe"
    assert ml_entry["contextWindow"] == 131_072
    assert ml_entry["supportsVision"] is False


# ---------------------------------------------------------------------------
# M2: Base URL key normalization unifies optional trailing `/v1`
# ---------------------------------------------------------------------------
def test_m2_base_url_v1_normalization_unifies_keys() -> None:
    k1 = normalize_base_url_key("https://api.deepseek.com")
    k2 = normalize_base_url_key("https://api.deepseek.com/v1")
    k3 = normalize_base_url_key("https://api.deepseek.com/v1/chat/completions")
    assert k1 == k2 == k3 == "https://api.deepseek.com"

    reg = get_model_limits_registry()
    reg.record_calibration(
        "https://api.deepseek.com/v1",
        "deepseek-chat",
        ModelLimits(context_window=65_536, source="error_calibrated"),
    )
    hit = reg.get_known_limits("deepseek-chat", base_url="https://api.deepseek.com")
    assert hit is not None and hit.context_window == 65_536
    reg.clear_provider_limits("https://api.deepseek.com")
    assert reg.get_known_limits("deepseek-chat", base_url="https://api.deepseek.com/v1") is None


# ---------------------------------------------------------------------------
# M3: Failover error attributes to fallback model, never poisons primary
# ---------------------------------------------------------------------------
def test_m3_failover_error_attributes_to_fallback_not_primary(tmp_path: Path) -> None:
    class _FailingClient:
        def __init__(self, model: str, base_url: str, exc: Exception) -> None:
            self.model = model
            self.base_url = base_url
            self.raw_base_url = base_url
            self._exc = exc

        async def complete(self, messages: Any, tools: Any, on_delta: Any = None, **kwargs: Any) -> LLMResponse:
            raise self._exc

    primary = _FailingClient("primary-1m", "https://primary.test", RuntimeError("503 service unavailable"))
    fallback = _FailingClient(
        "fallback-32k",
        "https://fallback.test",
        RuntimeError("400 Bad Request: This model's maximum context length is 32768 tokens."),
    )
    router = ModelRouterClient(primary=primary, fallbacks=[fallback], max_retries_per_provider=0, base_backoff_sec=0.0)  # type: ignore[arg-type]

    store = SessionStore(tmp_path / "forge.db")
    sess = store.create_session(workspace=str(tmp_path), title="m3")
    harness = AgentHarness(
        llm=router,  # type: ignore[arg-type]
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        hooks=HookEngine([]),
        context_manager=ContextManager(auto_compact_threshold=True),
        approval_manager=ApprovalManager(store=store),
        max_steps=2,
    )
    res = asyncio.run(harness.run(sess["id"], "hello"))
    assert res.status == "failed"
    assert router.last_error_model == "fallback-32k"
    assert router.last_error_base_url == "https://fallback.test"

    reg = get_model_limits_registry()
    fb_lim = reg.get_known_limits("fallback-32k", base_url="https://fallback.test")
    pr_lim = reg.get_known_limits("primary-1m", base_url="https://primary.test")
    assert fb_lim is not None and fb_lim.context_window == 32_768
    assert pr_lim is None


# ---------------------------------------------------------------------------
# M4: assemble_harness keeps subagents dynamically unpinned & forwards ratio
# ---------------------------------------------------------------------------
def test_m4_factory_dynamic_mode_leaves_subagents_unpinned_with_ratio(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,
        forge_db_path=str(tmp_path / "forge.db"),
        forge_auto_compact_threshold=True,
        forge_compact_threshold_ratio=0.50,
        forge_adaptive_gating_threshold=0,
        forge_enable_explorer_subagent=True,
    )
    store = SessionStore(cfg.resolved_db_path())
    approvals = ApprovalManager(store=store)
    fake_llm = SimpleNamespace(model="gemini-2.5-pro", base_url="https://api.example.com/v1")

    harness, _ = assemble_harness(
        cfg=cfg,
        llm=fake_llm,  # type: ignore[arg-type]
        sandbox=LocalSandbox(tmp_path),
        store=store,
        approvals=approvals,
        use_user_permissions=False,
        use_user_post_hooks=False,
    )
    exp_tool = harness.tools.get("delegate_explore")
    wrk_tool = harness.tools.get("delegate_task")
    assert exp_tool is not None and wrk_tool is not None
    exp_closure = {
        k: v.cell_contents
        for k, v in zip(exp_tool.handler.__code__.co_freevars, exp_tool.handler.__closure__ or ())
    }
    wrk_closure = {
        k: v.cell_contents
        for k, v in zip(wrk_tool.handler.__code__.co_freevars, wrk_tool.handler.__closure__ or ())
    }
    assert exp_closure["explorer"]._compact_threshold_pinned is False
    assert exp_closure["explorer"].compact_threshold_ratio == pytest.approx(0.50)
    assert wrk_closure["worker"]._compact_threshold_pinned is False
    assert wrk_closure["worker"].compact_threshold_ratio == pytest.approx(0.50)

    # Explicit compact_threshold_tokens pins subagents
    harness_pinned, _ = assemble_harness(
        cfg=cfg,
        llm=fake_llm,  # type: ignore[arg-type]
        sandbox=LocalSandbox(tmp_path),
        store=store,
        approvals=approvals,
        compact_threshold_tokens=48_000,
        use_user_permissions=False,
        use_user_post_hooks=False,
    )
    exp_p = harness_pinned.tools.get("delegate_explore")
    assert exp_p is not None
    exp_p_closure = {
        k: v.cell_contents
        for k, v in zip(exp_p.handler.__code__.co_freevars, exp_p.handler.__closure__ or ())
    }
    assert exp_p_closure["explorer"]._compact_threshold_pinned is True


# ---------------------------------------------------------------------------
# M5: emergency_overflow_compact Stage B never leaves orphan assistant(tool_calls)
# ---------------------------------------------------------------------------
def test_m5_emergency_overflow_stage_b_no_orphan_assistant_tool_calls(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "forge.db")
    sess = store.create_session(workspace=str(tmp_path), title="m5")
    sid = sess["id"]

    # Simulate state after Stage 1 compacted earlier user prompt, leaving a summary + assistant(tool_calls) + tool results
    store.append_message(sid, "system", "[Context Compaction Summary]\nEarlier task", name="context_compaction")
    store.append_message(
        sid,
        "assistant",
        "Reading files",
        tool_calls=[
            {"id": "tc1", "type": "function", "function": {"name": "read_file", "arguments": '{"path":"a.py"}'}},
            {"id": "tc2", "type": "function", "function": {"name": "read_file", "arguments": '{"path":"b.py"}'}},
        ],
    )
    store.append_message(sid, "tool", "x" * 2000, tool_call_id="tc1", name="read_file")
    store.append_message(sid, "tool", "y" * 2000, tool_call_id="tc2", name="read_file")

    cm = ContextManager(compact_threshold_tokens=500)
    res = cm.emergency_overflow_compact(store, sid, tmp_path, "local", condense_all_tools=True)
    assert res is not None and res["compaction_mode"] == "emergency_wave_collapse"

    active = store.get_messages(sid, include_compacted=False)
    assert all(not (m.get("role") == "assistant" and m.get("tool_calls")) for m in active)
    assert any(m.get("name") == "context_compaction" for m in active)


# ---------------------------------------------------------------------------
# M6: Bounded multi-step BadRequestError parameter adaptation loop
# ---------------------------------------------------------------------------
def test_m6_sequential_multi_param_bad_request_retries() -> None:
    client = OpenAICompatibleClient(
        api_key="sk-test",
        base_url="https://gateway.example.com",
        model="strict-model",
        temperature=0.2,
        max_tokens=4096,
    )
    seen_kwargs: list[dict[str, Any]] = []

    def _make_400(msg: str) -> BadRequestError:
        req = httpx.Request("POST", "https://gateway.example.com/v1/chat/completions")
        resp = httpx.Response(400, request=req, json={"error": {"message": msg}})
        return BadRequestError(msg, response=resp, body={"error": {"message": msg}})

    async def _fake_stream() -> Any:
        yield SimpleNamespace(
            model="strict-model",
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, prompt_tokens_details=None),
            choices=[
                SimpleNamespace(
                    finish_reason="stop",
                    delta=SimpleNamespace(content="OK", tool_calls=None),
                )
            ],
        )

    async def _fake_create(**kwargs: Any) -> Any:
        seen_kwargs.append(dict(kwargs))
        if "max_tokens" in kwargs:
            raise _make_400("Unsupported parameter: 'max_tokens' is not supported, use 'max_completion_tokens'.")
        if "temperature" in kwargs:
            raise _make_400("Unsupported parameter: 'temperature' is not supported for this model.")
        if "stream_options" in kwargs:
            raise _make_400("Unsupported parameter: 'stream_options' is not supported.")
        return _fake_stream()

    client._client.chat.completions.create = _fake_create  # type: ignore[method-assign]
    resp = asyncio.run(client.complete([{"role": "user", "content": "hi"}], []))
    assert resp.content == "OK"
    assert len(seen_kwargs) == 4
    assert client._use_max_completion_tokens is True
    assert client._disable_temperature is True
    assert client._disable_stream_options is True


# ---------------------------------------------------------------------------
# M7: Model limits API clear/partial merge/404/SSRF & session creation fixes
# ---------------------------------------------------------------------------
def test_m7_model_limits_api_clear_partial_merge_and_session_creation(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,
        forge_db_path=str(tmp_path / "forge.db"),
        forge_default_workspace=str(tmp_path),
    )
    app = create_app(cfg)
    client = TestClient(app)

    # Create two enabled providers (one sharing same baseUrl later)
    p1 = client.post(
        "/api/providers",
        json={
            "name": "Primary",
            "baseUrl": "https://api.one.example",
            "apiKey": "sk-1",
            "models": ["model-a"],
            "defaultModel": "model-a",
            "isDefault": True,
        },
    ).json()["provider"]
    p2 = client.post(
        "/api/providers",
        json={
            "name": "Secondary",
            "baseUrl": "https://api.two.example",
            "apiKey": "sk-2",
            "models": ["model-b"],
            "defaultModel": "model-b",
            "isDefault": False,
        },
    ).json()["provider"]

    # 1. Invalid sandbox_mode rejected with 422
    r_bad_sb = client.post("/api/sessions", json={"workspace": str(tmp_path), "sandbox_mode": "Docker"})
    assert r_bad_sb.status_code == 422

    # 2. Selecting non-default provider_id without model uses THAT provider's defaultModel
    r_sess = client.post("/api/sessions", json={"workspace": str(tmp_path), "provider_id": p2["id"]})
    assert r_sess.status_code == 200
    assert r_sess.json()["session"]["model"] == "model-b"

    # 3. Partial PATCH merges & preserves contextWindow and observed capabilities
    get_model_limits_registry().record_runtime_capability("https://api.one.example", "model-a", supports_reasoning=True)
    r_p1 = client.patch(
        f"/api/providers/{p1['id']}/model-limits",
        json={"model": "model-a", "contextWindow": 200_000},
    )
    assert r_p1.status_code == 200
    r_p2 = client.patch(
        f"/api/providers/{p1['id']}/model-limits",
        json={"model": "model-a", "maxOutputTokens": 16_384},
    )
    assert r_p2.status_code == 200
    ml = r_p2.json()["provider"]["modelLimits"]["model-a"]
    assert ml["contextWindow"] == 200_000
    assert ml["maxOutputTokens"] == 16_384
    assert ml.get("supportsReasoning") is True

    # 4. PATCH clear=True evicts BOTH SQLite and in-memory calibrated/probed/user layers
    get_model_limits_registry().record_calibration(
        "https://api.one.example/v1",
        "model-a",
        ModelLimits(context_window=99_999, source="error_calibrated"),
    )
    r_clr = client.patch(
        f"/api/providers/{p1['id']}/model-limits",
        json={"model": "MODEL-A", "clear": True},
    )
    assert r_clr.status_code == 200
    assert "model-a" not in r_clr.json()["provider"]["modelLimits"]
    assert get_model_limits_registry().get_known_limits("model-a", base_url="https://api.one.example") is None

    # 5. probe-model-limits: unknown providerId -> 404, SSRF baseUrl -> 400
    r_404 = client.post("/api/providers/probe-model-limits", json={"providerId": "prov_missing", "model": "x"})
    assert r_404.status_code == 404
    r_ssrf = client.post(
        "/api/providers/probe-model-limits",
        json={"baseUrl": "http://169.254.169.254/latest", "model": "x"},
    )
    assert r_ssrf.status_code == 400

    # 6. Two enabled providers sharing the same baseUrl keep both models' overrides after sync
    p3 = client.post(
        "/api/providers",
        json={
            "name": "Primary Sibling",
            "baseUrl": "https://api.one.example/v1",
            "apiKey": "sk-1b",
            "models": ["model-c"],
            "defaultModel": "model-c",
            "modelLimits": {"model-c": {"contextWindow": 512_000, "source": "user_override"}},
        },
    ).json()["provider"]
    assert p3 is not None
    client.patch(
        f"/api/providers/{p1['id']}/model-limits",
        json={"model": "model-a", "contextWindow": 256_000},
    )
    app.state.llm_config.providers.sync_all_limits_to_registry()
    lim_a = get_model_limits_registry().get_known_limits("model-a", base_url="https://api.one.example")
    lim_c = get_model_limits_registry().get_known_limits("model-c", base_url="https://api.one.example")
    assert lim_a is not None and lim_a.context_window == 256_000
    assert lim_c is not None and lim_c.context_window == 512_000


# ---------------------------------------------------------------------------
# M8: max_tokens > max_input_tokens + truncated tool continuation [user, user]
# ---------------------------------------------------------------------------
def test_m8_max_tokens_gt_max_input_and_truncated_tool_continuation(tmp_path: Path) -> None:
    # 1. Total window max_tokens > max_input_tokens must NOT become max_output_tokens
    extracted = extract_limits_from_model_payload(
        {"id": "qwen-custom", "max_input_tokens": 129_024, "max_tokens": 131_072},
        base_url="https://dashscope.example.com",
    )
    assert extracted is not None
    assert extracted.context_window == 131_072
    assert extracted.max_input_tokens == 129_024
    assert extracted.max_output_tokens is None

    # 2. Truncated tool call on step 1 inserts synthetic assistant placeholder before continuation user message
    captured_wire: list[list[dict[str, Any]]] = []

    class _TruncatedThenDoneLLM:
        model = "reasoner-x"
        base_url = "https://reasoner.test"

        def __init__(self) -> None:
            self._calls = 0

        async def complete(self, messages: list[dict[str, Any]], tools: Any, on_delta: Any = None, **kwargs: Any) -> LLMResponse:
            self._calls += 1
            captured_wire.append([dict(m) for m in messages])
            if self._calls == 1:
                return LLMResponse(
                    content="",
                    tool_calls=[ToolCall(id="tc_trunc", name="write_file", arguments={"path": "a.py"})],
                    finish_reason="length",
                    model=self.model,
                    prompt_tokens=100,
                    completion_tokens=200,
                )
            return LLMResponse(
                content="Recovered cleanly.",
                tool_calls=[],
                finish_reason="stop",
                model=self.model,
                prompt_tokens=120,
                completion_tokens=20,
            )

    store = SessionStore(tmp_path / "forge.db")
    sess = store.create_session(workspace=str(tmp_path), title="m8")
    harness = AgentHarness(
        llm=_TruncatedThenDoneLLM(),  # type: ignore[arg-type]
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        hooks=HookEngine([]),
        context_manager=ContextManager(),
        approval_manager=ApprovalManager(store=store),
        max_steps=4,
    )
    res = asyncio.run(harness.run(sess["id"], "Write a huge file"))
    assert res.status == "completed"
    assert len(captured_wire) == 2
    roles_call2 = [m["role"] for m in captured_wire[1] if m["role"] != "system"]
    assert roles_call2 == ["user", "assistant", "user"]

    # 3. `archived_requests` excludes synthetic `continuation` messages
    archived = store.archived_requests(sess["id"], 100)
    assert all("Output Limit Reached" not in item["head"] for item in archived)

    # 4. `last_user_idx` skips synthetic `continuation` so active-turn reasoning_content is preserved
    cm = ContextManager()
    stored_turn = [
        {"seq": 1, "role": "user", "content": "Real user request", "is_compacted": False},
        {
            "seq": 2,
            "role": "assistant",
            "content": "",
            "reasoning_content": "Deep chain of thought",
            "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}],
            "is_compacted": False,
        },
        {"seq": 3, "role": "tool", "name": "read_file", "tool_call_id": "c1", "content": "ok", "is_compacted": False},
        {"seq": 4, "role": "user", "name": "continuation", "content": "[Output Limit Reached]", "is_compacted": False},
    ]
    wire = cm.to_openai_messages(stored_turn, tmp_path, "local")
    asst_msgs = [m for m in wire if m.get("role") == "assistant" and m.get("tool_calls")]
    assert len(asst_msgs) == 1
    assert asst_msgs[0].get("reasoning_content") == "Deep chain of thought"
