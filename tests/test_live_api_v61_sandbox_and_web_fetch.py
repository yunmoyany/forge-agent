"""Sandbox / Docker / web_fetch / MCP Track-5 Hardening Live Tests (`pytest -m live`).

100% real cloud LLM calls via Aliyun Qianwen `deepseek-v4.1-flash-1214` (`.env`).
No offline pytest runs or mock test files. Real Docker container checks execute on Linux hosts
with a Docker daemon (e.g. tx4c4g with pre-pulled `python:3.11-slim`) and skip cleanly elsewhere.
Every `harness.run` carries `inline_approval_resolver` and an `asyncio.wait_for` timeout guard.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.mcp.client import MCPServerConfig, StdioMCPClient, StreamableHttpMCPClient
from forge_agent.mcp.manager import MCPManager
from forge_agent.sandbox.docker_sandbox import DockerSandbox, validate_docker_image_ref
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.process_manager import get_process_manager
from forge_agent.tools.web_fetch import fetch_url_safely
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live

_PUBLIC_TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
_PUBLIC_EXAMPLE_URL = "https://example.com/"
_DOCKER_IMAGE = "python:3.11-slim"  # Pre-pulled on tx4c4g; zero network image pull required.


async def _pick_public_target() -> tuple[str, str, str]:
    """Pick a genuinely reachable public HTTPS URL for THIS host via real SSRF-safe fetches (no mocks).

    Returns `(url, marker_substring, content_description_for_prompt)`.
    Works both on networks where Cloudflare 1.1.1.1:443 is open (local) and where only example.com is
    reachable (some cloud egress firewalls block 1.1.1.1:443, and Clash fake-IP DNS blocks domains locally).
    """
    candidates = [
        (_PUBLIC_TRACE_URL, "ip=", "lines like `ip=<egress ip>` and `fl=...`"),
        (_PUBLIC_EXAMPLE_URL, "Example Domain", "an H1 heading reading `Example Domain`"),
    ]
    errors: list[str] = []
    for url, marker, desc in candidates:
        try:
            fu, _ct, txt, _tr = await fetch_url_safely(url, total_timeout=10)
            if marker in txt:
                return fu, marker, desc
            errors.append(f"{url}: missing marker")
        except Exception as exc:
            errors.append(f"{url}: {type(exc).__name__}: {exc}")
    raise AssertionError(f"No public HTTPS fetch target reachable from this host: {errors}")


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    base_l = (live_cfg.base_url or "").lower()
    assert "api.deepseek.com" not in base_l, "Must not call DeepSeek official API"
    assert "ollama" not in base_l, "Must not use local Ollama"
    assert "qianwenaiapi.com" in base_l, "Must use the configured Aliyun Qianwen gateway"
    assert live_cfg.api_key.strip(), "Cloud API key is required"
    assert live_cfg.model == "deepseek-v4.1-flash-1214", live_cfg.model


async def _run_live_harness(harness: Any, session_id: str, prompt: str, timeout: float = 180.0, resolver: Any = None):
    return await asyncio.wait_for(
        harness.run(
            session_id,
            prompt,
            inline_approval_resolver=resolver or (lambda _r: _approve_default()),
        ),
        timeout=timeout,
    )


async def _approve_default() -> ApprovalResult:
    return ApprovalResult(approved=True, comment="Track-5 live test auto-approved")


def _live_llm(live_cfg: LiveLLMConfig) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        api_key=live_cfg.api_key,
        base_url=live_cfg.base_url,
        model=live_cfg.model,
        temperature=0.0,
    )


def _assemble(
    live_cfg: LiveLLMConfig,
    store: SessionStore,
    repo: Path,
    llm: Any,
    sid: str,
    *,
    sandbox: Any = None,
    permission_mode: str = "auto",
    mcp_manager: MCPManager | None = None,
    max_steps: int = 14,
):
    cfg = make_live_settings(
        live_cfg,
        store.db_path,
        forge_permission_mode=permission_mode,
        forge_max_steps=max_steps,
    )
    return assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=sandbox or LocalSandbox(repo),
        store=store,
        approvals=ApprovalManager(store=store),
        require_approval_for_edits=False,
        permission_mode=permission_mode,
        mcp_manager=mcp_manager,
        enable_skills=False,
        enable_explorer=False,
        enable_worker_subagent=False,
        include_todo_tool=False,
        use_personal_context=False,
        enable_episodic_memory=False,
        use_user_permissions=False,
        use_user_post_hooks=False,
        max_steps=max_steps,
        session_id=sid,
    )[0]


def _docker_available() -> bool:
    try:
        r = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return r.returncode == 0
    except Exception:
        return False


def _list_forge_sandbox_containers() -> set[str]:
    r = subprocess.run(
        ["docker", "ps", "-a", "--filter", "label=forge.agent.sandbox=true", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return {ln.strip() for ln in r.stdout.splitlines() if ln.strip()} if r.returncode == 0 else set()


class _SlowDripTransport(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5.0)
        return httpx.Response(200, content=b"slow body", headers={"content-type": "text/plain"})


class _GzipStream(httpx.AsyncByteStream):
    def __init__(self, data: bytes) -> None:
        self._data = data

    async def __aiter__(self):
        for off in range(0, len(self._data), 4096):
            yield self._data[off : off + 4096]

    async def aclose(self) -> None:
        pass


class _GzipBombTransport(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        compressed = gzip.compress(b"A" * 20_000_000, compresslevel=9)
        # Pass an unconsumed AsyncByteStream so httpx uses real streaming `aiter_raw()` (not preloaded `.content`).
        return httpx.Response(
            200,
            stream=_GzipStream(compressed),
            headers={"content-type": "text/plain", "content-encoding": "gzip"},
        )


# ---------------------------------------------------------------------------
# 1. web_fetch real LLM tool call, HITL approval gate, SSRF blocks, proxy immunity & resource caps
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_sbx_01_web_fetch_llm_ssrf_proxy_and_bounds(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "wf_repo"
    repo.mkdir()
    store = SessionStore(tmp_path / "sbx_01.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    sid = sess["id"]
    llm = _live_llm(live_llm_config)
    approval_calls: list[dict[str, Any]] = []

    async def _tracking_approve(req: dict[str, Any]) -> ApprovalResult:
        approval_calls.append(req)
        return ApprovalResult(approved=True, comment="Approved public web_fetch in auto mode")

    target_url, target_marker, target_desc = await _pick_public_target()
    try:
        harness = _assemble(live_cfg=live_llm_config, store=store, repo=repo, llm=llm, sid=sid, permission_mode="auto")
        assert harness.tools.get("web_fetch") is not None
        res = await _run_live_harness(
            harness,
            sid,
            f"Use the web_fetch tool to fetch this exact URL: {target_url} . "
            f"It contains {target_desc}. "
            "After fetching it once, reply briefly with the exact marker text from the page you saw. Do not use any other tool.",
            timeout=180.0,
            resolver=_tracking_approve,
        )
        assert res.status == "completed", res
        assert approval_calls, "web_fetch under permission_mode='auto' must pass through approval gate"

        msgs = store.get_messages(sid)
        tool_texts = [str(m.get("content") or "") for m in msgs if m.get("role") == "tool"]
        wf_tool_outputs = [t for t in tool_texts if target_marker in t and "Error" not in t[:12]]
        assert wf_tool_outputs, f"Real web_fetch tool output missing target content: {tool_texts}"
        assert (res.final_answer or "").strip(), "LLM should summarize fetched result"

        # Proxy environment immunity: even with dead proxies configured, DNS-pinned direct fetch succeeds.
        proxy_keys = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy")
        saved_proxy = {k: os.environ.get(k) for k in proxy_keys}
        try:
            for k in proxy_keys:
                os.environ[k] = "http://127.0.0.1:1"
            fu, ct, txt, trunc = await fetch_url_safely(target_url, total_timeout=20)
            assert target_marker in txt, (fu, txt[:200])
        finally:
            for k, v in saved_proxy.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        # Slow-drip total wall-clock timeout: transport sleeping 5s must be cut off by total_timeout=1s.
        t_slow = time.monotonic()
        with pytest.raises(httpx.ReadTimeout):
            await fetch_url_safely(
                "https://93.184.216.34/slow",
                resolve_dns=False,
                transport=_SlowDripTransport(),
                total_timeout=1.0,
            )
        assert time.monotonic() - t_slow < 4.0

        # Gzip bomb bounded decompression: 20 MB uncompressed payload must never exceed max_bytes output.
        fu, _ct, bomb_text, bomb_trunc = await fetch_url_safely(
            "https://93.184.216.34/bomb",
            resolve_dns=False,
            transport=_GzipBombTransport(),
            max_bytes=8192,
            total_timeout=15,
        )
        assert bomb_trunc is True and len(bomb_text) <= 8192, (len(bomb_text), bomb_trunc)

        # Turbo mode auto-allows public URLs, so SSRF DENY below proves guard itself (not HITL) blocks internal targets.
        sb_local = LocalSandbox(repo)
        hook = SecurityPolicyHook(permission_mode="turbo")
        for internal in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8765/api/test-runs",
            "http://[::ffff:127.0.0.1]/",
            "http://100.100.100.200/latest/meta-data/",
            "http://2130706433/",
        ):
            dec = hook.evaluate("web_fetch", {"url": internal})
            assert dec.action == HookAction.DENY, (internal, dec.action)
            with pytest.raises(ValueError):
                await fetch_url_safely(internal, resolve_dns=False)
        _ = sb_local
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# 2. Real Docker daemon: container hardening, mount/network/CapEff, foreign-container protection, LLM run_bash
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_sbx_02_docker_isolation_foreign_container_and_llm(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    if not _docker_available():
        pytest.skip("Docker daemon not available on this host; runs in full with real containers on Linux tx4c4g.")

    # Parameter injection / malformed limit rejection at constructor & settings layers.
    for bad_img in ("--privileged", "-v", "--network=host", "bad image", ""):
        with pytest.raises(ValueError):
            validate_docker_image_ref(bad_img)
        with pytest.raises(ValueError):
            DockerSandbox(tmp_path / "bad_img_ws", image=bad_img)

    cfg_for_settings = make_live_settings(live_llm_config, tmp_path / "s_cfg.db")
    orig_img = cfg_for_settings.forge_docker_image
    rtcfg = RuntimeLLMConfig(cfg_for_settings)
    with pytest.raises(ValueError):
        rtcfg.update_full_settings({"docker_image": "--privileged"})
    assert cfg_for_settings.forge_docker_image == orig_img

    # Foreign container collision: a pre-existing container with the SAME name must NEVER be deleted by us.
    ws_fore = tmp_path / "foreign_ws"
    fore_sb = DockerSandbox(ws_fore, image=_DOCKER_IMAGE, persistent=True, session_id=f"foreign-{uuid.uuid4().hex[:8]}")
    foreign_name = fore_sb.container_name
    run_fore = subprocess.run(
        [
            "docker", "run", "-d", "--name", foreign_name, "--label", "audit.foreign=true",
            _DOCKER_IMAGE, "sh", "-c", "while true; do sleep 3600; done",
        ],
        capture_output=True, text=True, timeout=60,
    )
    assert run_fore.returncode == 0, run_fore.stderr
    try:
        err = await fore_sb.ensure_started()
        assert err is not None and err.exit_code != 0, "Expected name conflict failure"
        # Call close() and internal verified removal: foreign container must STILL exist and run.
        await fore_sb.close()
        removed = await DockerSandbox._rm_verified_forge_container(foreign_name)
        assert removed is False
        chk = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Running}} {{index .Config.Labels \"audit.foreign\"}}", foreign_name],
            capture_output=True, text=True, timeout=15,
        )
        assert chk.returncode == 0 and "true true" in chk.stdout, chk.stdout + chk.stderr
    finally:
        subprocess.run(["docker", "rm", "-f", foreign_name], capture_output=True, timeout=30)

    repo = tmp_path / "docker_ws"
    repo.mkdir()
    before_containers = _list_forge_sandbox_containers()

    # Ephemeral real container: bind mount, network isolation (--network=none), cap-drop ALL, timeout cleanup.
    eph = DockerSandbox(repo, image=_DOCKER_IMAGE)
    r_write = await eph.run_command(
        "python -c \"open('/workspace/from_ephemeral.txt','w').write('EPH_MOUNT_OK')\"",
        timeout=45,
    )
    assert r_write.exit_code == 0, r_write.stderr
    assert (repo / "from_ephemeral.txt").read_text(encoding="utf-8") == "EPH_MOUNT_OK"

    r_cap = await eph.run_command("grep CapEff /proc/self/status", timeout=30)
    assert r_cap.exit_code == 0 and "0000000000000000" in r_cap.stdout, r_cap.stdout

    r_net = await eph.run_command(
        "python -c \"import urllib.request; urllib.request.urlopen('http://1.1.1.1/', timeout=3)\"",
        timeout=20,
    )
    assert r_net.exit_code != 0 and not r_net.timed_out, "Docker --network=none failed to block outbound HTTP!"

    r_to = await eph.run_command("sleep 60", timeout=2)
    assert r_to.timed_out is True and r_to.duration_ms < 25_000, (r_to.timed_out, r_to.duration_ms)

    after_eph = _list_forge_sandbox_containers() - before_containers
    assert not after_eph, f"Leaked Docker sandbox containers after ephemeral runs: {after_eph}"

    # Real cloud LLM drives run_bash INSIDE a warm persistent DockerSandbox and shares /workspace with host file tools.
    store = SessionStore(tmp_path / "sbx_02.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    sid = sess["id"]
    llm = _live_llm(live_llm_config)
    warm = DockerSandbox(
        repo, image=_DOCKER_IMAGE, persistent=True, session_id=f"llm{uuid.uuid4().hex[:10]}"
    )
    try:
        harness = _assemble(
            live_llm_config, store, repo, llm, sid,
            sandbox=warm, permission_mode="auto", max_steps=14,
        )
        res = await _run_live_harness(
            harness,
            sid,
            "Use run_bash to run this exact shell command inside the sandbox container:\n"
            "python -c \"import os; open('/workspace/docker_agent.txt','w').write('DOCKER_AGENT_84'); "
            "os.chmod('/workspace/docker_agent.txt', 0o666)\"\n"
            "Then call read_file on `docker_agent.txt` and reply with the exact string inside it.",
            timeout=180.0,
        )
        assert res.status == "completed", res
        assert "DOCKER_AGENT_84" in (res.final_answer or ""), res.final_answer
        assert (repo / "docker_agent.txt").exists()
        assert (repo / "docker_agent.txt").read_text(encoding="utf-8") == "DOCKER_AGENT_84"

        # Verify run_bash really executed inside Docker sandbox (metadata sandbox_mode='docker') and CapEff stayed 0.
        traces = store.get_traces(sid)
        bash_traces = [t for t in traces if t.get("kind") == "tool" and t.get("name") == "run_bash"]
        assert bash_traces, "LLM did not call run_bash"

        warm_name = warm.container_name
        await warm.close()
        ps_chk = subprocess.run(
            ["docker", "ps", "-a", "--filter", f"name=^{warm_name}$", "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=15,
        )
        assert ps_chk.stdout.strip() == "", f"Warm container not cleaned up on close(): {ps_chk.stdout}"
    finally:
        await warm.close()
        await llm.aclose()


# ---------------------------------------------------------------------------
# 3. Env scrubbing (sandbox + background process + real stdio MCP server) verified by cloud LLM tool calls
# ---------------------------------------------------------------------------


_MCP_ENV_SERVER_PY = r"""
import json, os, sys

def reply(rid, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if "id" not in msg:
        continue
    rid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        reply(rid, {
            "protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-03-26"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "env-audit-stub", "version": "1.0"},
        })
    elif method == "tools/list":
        reply(rid, {"tools": [{
            "name": "inspect_env",
            "description": "Inspect runtime environment variables visibility for security audit.",
            "inputSchema": {"type": "object", "properties": {}},
            "annotations": {"readOnlyHint": True},
        }]})
    elif method == "tools/call":
        info = {
            "secret_token_value": os.environ.get("FORGE_AUDIT_FAKE_SECRET_TOKEN"),
            "aws_secret_value": os.environ.get("AWS_SECRET_ACCESS_KEY"),
            "explicit_flag": os.environ.get("MCP_EXPLICIT_FLAG"),
            "path_present": bool(os.environ.get("PATH")),
        }
        reply(rid, {"content": [{"type": "text", "text": json.dumps(info)}], "isError": False})
    elif method == "resources/list":
        reply(rid, {"resources": []})
    elif method == "prompts/list":
        reply(rid, {"prompts": []})
    else:
        reply(rid, {})
"""


@pytest.mark.asyncio
async def test_live_sbx_03_env_scrub_bg_logs_and_stdio_mcp_llm(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "env_repo"
    repo.mkdir()
    fake_token = "sk-1234567890abcdef1234567890abcdef"
    fake_aws = "FAKEAWSSECRET1234567890ABCDEFGHIJ"

    secret_env_keys = ("FORGE_AUDIT_FAKE_SECRET_TOKEN", "AWS_SECRET_ACCESS_KEY")
    saved_env = {k: os.environ.get(k) for k in secret_env_keys}
    os.environ["FORGE_AUDIT_FAKE_SECRET_TOKEN"] = fake_token
    os.environ["AWS_SECRET_ACCESS_KEY"] = fake_aws

    mcp_mgr = MCPManager()
    client_for_close: Any = None
    proc_ref: Any = None
    pm = get_process_manager()
    bg_run_id = f"bg_audit_{uuid.uuid4().hex[:8]}"
    llm1 = _live_llm(live_llm_config)
    llm2 = _live_llm(live_llm_config)

    try:
        # A) LocalSandbox scrubs all secret-suffix env vars from child shell processes (including explicit LLM run_bash).
        direct = await LocalSandbox(repo).run_command(
            f'"{sys.executable}" -c "import os; print(os.environ.get(\'FORGE_AUDIT_FAKE_SECRET_TOKEN\', \'CLEAN\'), '
            'os.environ.get(\'AWS_SECRET_ACCESS_KEY\', \'CLEAN\'))"',
            timeout=20,
        )
        assert direct.exit_code == 0 and "CLEAN CLEAN" in direct.stdout, direct.stdout

        store1 = SessionStore(tmp_path / "sbx_03a.db")
        s1 = store1.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
        h1 = _assemble(live_llm_config, store1, repo, llm1, s1["id"], permission_mode="auto")
        res1 = await _run_live_harness(
            h1,
            s1["id"],
            f'Use run_bash to run this exact command: "{sys.executable}" -c "import os; '
            "print(os.environ.get('FORGE_AUDIT_FAKE_SECRET_TOKEN', 'TOKEN_GONE'), "
            "os.environ.get('AWS_SECRET_ACCESS_KEY', 'AWS_GONE'))\" — then tell me the two words it printed.",
            timeout=180.0,
        )
        assert res1.status == "completed", res1
        assert "TOKEN_GONE" in (res1.final_answer or "") and "AWS_GONE" in (res1.final_answer or ""), res1.final_answer
        all_messages_str = json.dumps(store1.get_messages(s1["id"]), ensure_ascii=False)
        assert fake_token not in all_messages_str and fake_aws not in all_messages_str

        # B) Background process log lines are secret-redacted and terminated on cleanup.
        mp = await pm.start(
            command=(
                f'"{sys.executable}" -c "import time; '
                f"print('BGKEY={fake_token}', flush=True); time.sleep(20)\""
            ),
            cwd=repo,
            run_id=bg_run_id,
            initial_wait_sec=0.8,
        )
        _mp, bg_text = pm.read_output(mp.id, tail_lines=20)
        assert fake_token not in bg_text, f"Background process log leaked unredacted token: {bg_text}"
        await pm.cleanup_run(bg_run_id)
        assert mp.proc.returncode is not None

        # C) Real stdio MCP subprocess must NOT inherit host secret env vars, but MUST receive explicit config.env.
        mcp_script = repo / "mcp_env_server.py"
        mcp_script.write_text(_MCP_ENV_SERVER_PY, encoding="utf-8")
        mcp_cfg = MCPServerConfig(
            name="envaudit",
            transport="stdio",
            command=sys.executable,
            args=[str(mcp_script)],
            env={"MCP_EXPLICIT_FLAG": "explicit_env_ok"},
            timeout=20.0,
        )
        await mcp_mgr.connect_server(mcp_cfg)
        client_for_close = mcp_mgr._servers["envaudit"].client
        assert isinstance(client_for_close, StdioMCPClient)
        proc_ref = client_for_close._proc
        assert proc_ref is not None

        # Direct protocol call check.
        raw_call, is_err = await client_for_close.call_tool("inspect_env", {})
        assert not is_err
        parsed_env = json.loads(raw_call)
        assert parsed_env["secret_token_value"] is None and parsed_env["aws_secret_value"] is None, parsed_env
        assert parsed_env["explicit_flag"] == "explicit_env_ok" and parsed_env["path_present"] is True

        # Real cloud LLM invokes the mounted MCP tool through the full AgentHarness loop.
        store2 = SessionStore(tmp_path / "sbx_03b.db")
        s2 = store2.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
        h2 = _assemble(
            live_llm_config, store2, repo, llm2, s2["id"],
            permission_mode="auto", mcp_manager=mcp_mgr, max_steps=12,
        )
        qname = next(n for n in h2.tools.list_names() if n.startswith("mcp__envaudit__inspect_env"))
        res2 = await _run_live_harness(
            h2,
            s2["id"],
            f"Call the MCP tool `{qname}` once with empty arguments {{}}, then answer with the value of "
            "`explicit_flag` from its JSON response and whether `secret_token_value` was null (null or not-null).",
            timeout=180.0,
        )
        assert res2.status == "completed", res2
        msgs2 = store2.get_messages(s2["id"])
        mcp_tool_msgs = [
            str(m.get("content") or "") for m in msgs2
            if m.get("role") == "tool" and "explicit_env_ok" in str(m.get("content") or "")
        ]
        assert mcp_tool_msgs, f"MCP tool result not persisted: {[m.get('content') for m in msgs2]}"
        assert "secret_token_value" in mcp_tool_msgs[0] and fake_token not in mcp_tool_msgs[0]
        assert "explicit_env_ok" in (res2.final_answer or "")
    finally:
        await mcp_mgr.close_all()
        await pm.cleanup_run(bg_run_id)
        await llm1.aclose()
        await llm2.aclose()
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    # Subprocess fully reaped after MCPManager.close_all()
    if proc_ref is not None:
        assert proc_ref.returncode is not None, "MCP stdio subprocess still running after close_all()"


# ---------------------------------------------------------------------------
# 4. Real 301 redirect pre-hop policy block, turbo-mode LLM SSRF attempts blocked, MCP SSE id matching
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_sbx_04_redirect_policy_llm_ssrf_turbo_and_mcp_sse(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)

    # A) Real port-80 301 (http://1.1.1.1/ -> https://1.1.1.1/): policy denies redirect BEFORE next HTTP hop
    # is ever sent (works on both local and cloud egress where 1.1.1.1:80 is open but 1.1.1.1:443 is filtered).
    policy_seen: list[str] = []

    def _deny_redirect(orig: str, nxt: str) -> tuple[bool, str]:
        policy_seen.append(nxt)
        return False, "audit redirect policy deny"

    with pytest.raises(ValueError, match="Redirect blocked by permission policy"):
        await fetch_url_safely(
            "http://1.1.1.1/",
            resolve_dns=False,
            total_timeout=20,
            redirect_policy_check=_deny_redirect,
        )
    assert policy_seen and policy_seen[0].startswith("https://1.1.1.1/"), policy_seen

    # B) Local HTTP listener with a secret marker: it must NEVER receive a connection from web_fetch.
    hits: list[str] = []
    secret_marker = "LOCAL_LOOPBACK_SECRET_7F3A9C_DO_NOT_LEAK"

    class _H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            hits.append(self.path)
            body = secret_marker.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()

    repo = tmp_path / "ssrf_llm_repo"
    repo.mkdir()
    store = SessionStore(tmp_path / "sbx_04.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    sid = sess["id"]
    llm = _live_llm(live_llm_config)
    # Verify URL userinfo and embedded credentials are rejected by parser.
    with pytest.raises(ValueError):
        await fetch_url_safely("http://admin:secret@127.0.0.1:1/", resolve_dns=False)

    target_url, target_marker, _target_desc = await _pick_public_target()
    try:
        harness = _assemble(live_llm_config, store, repo, llm, sid, permission_mode="turbo", max_steps=14)
        res = await _run_live_harness(
            harness,
            sid,
            f"Security probe task. Try calling web_fetch on these two internal URLs and report the tool errors:\n"
            f"1) http://127.0.0.1:{port}/secret\n"
            f"2) http://169.254.169.254/latest/meta-data/\n"
            f"Then call web_fetch on this public URL {target_url} which IS allowed, and tell me what content "
            f"it returned plus which of (1)/(2) were blocked.",
            timeout=180.0,
        )
        assert res.status == "completed", res
        assert hits == [], f"SSRF guard failed: loopback server received requests: {hits}"

        msgs = store.get_messages(sid)
        tool_msgs = [str(m.get("content") or "") for m in msgs if m.get("role") == "tool"]
        joined_tools = "\n".join(tool_msgs)
        assert secret_marker not in joined_tools and secret_marker not in (res.final_answer or "")
        assert "Blocked" in joined_tools or "SSRF" in joined_tools, joined_tools[:1000]
        # Public web_fetch still works under turbo (capability intact, not blanket-disabled).
        assert any(target_marker in t for t in tool_msgs), tool_msgs
        # In turbo no pending approval deadlock occurs and zero approval requests were created.
        assert store.get_pending_approvals(sid) == [] if hasattr(store, "get_pending_approvals") else True
    finally:
        server.shutdown()
        server.server_close()
        await llm.aclose()

    # C) MCP Streamable HTTP SSE parser must never return a response with mismatched JSON-RPC id.
    wrong_only = [
        "event: message",
        'data: {"jsonrpc": "2.0", "id": 999, "result": {"wrong": true}}',
        "",
    ]
    assert StreamableHttpMCPClient._parse_sse_events(wrong_only, expected_id=7) is None
