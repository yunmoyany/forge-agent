"""v0.63.0 Live Acceptance Tests: Real LSP JSON-RPC 2.0 client, multi-language manager & semantic engine.

100% real cloud LLM calls via Aliyun Qianwen `deepseek-v4.1-flash-1214` (`pytest -m live` only).
A minimal standards-compliant local LSP server (Content-Length framing over stdio) is launched as a real
subprocess; no LLM mocks or offline stubs are used. Every live harness run receives `inline_approval_resolver`
and `asyncio.wait_for` timeout protection; temporary LLM clients and LSP subprocesses are cleaned up in `finally:`.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.diagnostics import run_fast_file_diagnostics
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.lsp.client import LSPServerSpec
from forge_agent.lsp.manager import LSPManager, LSPUnavailableError, get_lsp_manager, set_lsp_manager
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.registry import ToolContext
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    base_l = (live_cfg.base_url or "").lower()
    assert "api.deepseek.com" not in base_l, "Must not call DeepSeek official API"
    assert "ollama" not in base_l, "Must not use local Ollama"
    assert "qianwenaiapi.com" in base_l, "Must use the configured Aliyun Qianwen gateway"
    assert live_cfg.api_key.strip(), "Cloud API key is required"
    assert live_cfg.model == "deepseek-v4.1-flash-1214", live_cfg.model


def _live_llm(live_cfg: LiveLLMConfig) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        api_key=live_cfg.api_key,
        base_url=live_cfg.base_url,
        model=live_cfg.model,
        temperature=0.0,
    )


async def _auto_ok(_req: dict[str, Any]) -> ApprovalResult:
    return ApprovalResult(approved=True, comment="v63 live auto-approved")


def _read_events(state_file: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    if not state_file.is_file():
        return events
    for line in state_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == 259  # STILL_ACTIVE
            return False
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


FAKE_LSP_SERVER = r'''
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

STATE_FILE = sys.argv[1] if len(sys.argv) > 1 else ""
MODE = sys.argv[2] if len(sys.argv) > 2 else "full"
SECRET_TOKEN = ("sk-" + "ant-api03-V63FAKEsecretTOKEN1234567890abcd")


def log(obj):
    if not STATE_FILE:
        return
    try:
        with open(STATE_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, ensure_ascii=False) + "\n")
    except OSError:
        pass


def send(msg):
    data = json.dumps(msg, ensure_ascii=False).encode("utf-8")
    sys.stdout.buffer.write(("Content-Length: %d\r\n\r\n" % len(data)).encode("ascii") + data)
    sys.stdout.buffer.flush()


def read_msg():
    headers = {}
    line = b""
    while True:
        ch = sys.stdin.buffer.read(1)
        if not ch:
            return None
        line += ch
        if line.endswith(b"\r\n"):
            if line == b"\r\n":
                break
            k, _, v = line[:-2].partition(b":")
            headers[k.strip().lower()] = v.strip()
            line = b""
    length = int(headers.get(b"content-length", b"0") or b"0")
    if length <= 0:
        return None
    body = sys.stdin.buffer.read(length)
    if not body:
        return None
    return json.loads(body.decode("utf-8"))


def uri_to_path(uri):
    parsed = urlparse(uri)
    raw = unquote(parsed.path)
    if os.name == "nt" and raw.startswith("/") and len(raw) > 2 and raw[2] == ":":
        raw = raw[1:]
    return Path(url2pathname(raw))


ROOT = Path.cwd()
DOCS = {}
PENDING_HOVER = {}


def diagnostics_for(text):
    if MODE == "diagnostics" and "a - b" in text:
        return [{
            "range": {"start": {"line": 1, "character": 4}, "end": {"line": 1, "character": 17}},
            "severity": 1,
            "code": "LSP_TYPE_MISMATCH",
            "source": "v63-fake-lsp",
            "message": "Expected addition for add(), found subtraction",
        }]
    return []


def publish(uri, version, text):
    diags = diagnostics_for(text)
    send({"jsonrpc": "2.0", "method": "textDocument/publishDiagnostics",
          "params": {"uri": uri, "version": version, "diagnostics": diags}})
    log({"event": "published", "uri": uri, "version": version, "count": len(diags)})


def find_uri(name):
    for uri in DOCS:
        if uri.endswith("/" + name):
            return uri
    return (ROOT / name).resolve().as_uri()


log({"event": "started", "pid": os.getpid(), "mode": MODE})

while True:
    msg = read_msg()
    if msg is None:
        break
    if "method" not in msg:
        # Response from the client to our server-initiated request.
        log({"event": "client_response", "id": msg.get("id"), "result": msg.get("result"), "error": msg.get("error")})
        mid = msg.get("id")
        if mid in PENDING_HOVER:
            PENDING_HOVER.pop(mid, None)
            value = (
                "```python\n"
                "def compute_total(items: list[int], tax_rate: float = 0.1) -> float\n"
                "```\n"
                "Returns the grand total including tax.\n"
                "DEBUG_TOKEN=" + SECRET_TOKEN
            )
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "contents": {"kind": "markdown", "value": value},
                "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 13}},
            }})
        continue
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        root_uri = params.get("rootUri") or ""
        if root_uri:
            try:
                ROOT = uri_to_path(root_uri)
            except Exception:
                pass
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "capabilities": {
                "textDocumentSync": {"openClose": True, "change": 1, "save": True},
                "hoverProvider": True,
                "definitionProvider": True,
                "referencesProvider": True,
                "renameProvider": {"prepareProvider": True},
            },
            "serverInfo": {"name": "v63-fake-lsp", "version": "0.63.0"},
        }})
    elif method == "initialized":
        log({"event": "initialized"})
    elif method == "textDocument/didOpen":
        td = params.get("textDocument") or {}
        uri = td.get("uri", "")
        DOCS[uri] = td.get("text", "")
        log({"event": "didOpen", "uri": uri, "version": td.get("version")})
        publish(uri, td.get("version"), DOCS[uri])
    elif method == "textDocument/didChange":
        td = params.get("textDocument") or {}
        uri = td.get("uri", "")
        changes = params.get("contentChanges") or []
        text = changes[-1].get("text", "") if changes else DOCS.get(uri, "")
        DOCS[uri] = text
        log({"event": "didChange", "uri": uri, "version": td.get("version")})
        publish(uri, td.get("version"), text)
    elif method == "textDocument/didSave":
        td = params.get("textDocument") or {}
        log({"event": "didSave", "uri": td.get("uri", "")})
    elif method == "textDocument/hover":
        if MODE == "hang":
            log({"event": "hang", "method": method})
            time.sleep(3600)
            continue
        # Deliberately reuse the client's request id for a server-initiated request.
        # A correct client treats it as a request (because "method" is present) and never resolves the pending hover.
        PENDING_HOVER[mid] = params
        send({"jsonrpc": "2.0", "id": mid, "method": "workspace/configuration", "params": {"items": [{"section": "forge.lsp"}]}})
    elif method == "textDocument/definition":
        if MODE == "hang":
            log({"event": "hang", "method": method})
            time.sleep(3600)
            continue
        uri = find_uri("pricing.py")
        send({"jsonrpc": "2.0", "id": mid, "result": [{"uri": uri, "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 13}}}]})
    elif method == "textDocument/references":
        if MODE == "hang":
            time.sleep(3600)
            continue
        pricing = find_uri("pricing.py")
        checkout = find_uri("checkout.py")
        send({"jsonrpc": "2.0", "id": mid, "result": [
            {"uri": pricing, "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 13}}},
            {"uri": checkout, "range": {"start": {"line": 1, "character": 11}, "end": {"line": 1, "character": 24}}},
        ]})
    elif method == "textDocument/prepareRename":
        send({"jsonrpc": "2.0", "id": mid, "result": {"range": {"start": {"line": 0, "character": 4}, "end": {"line": 0, "character": 17}}, "placeholder": "compute_total"}})
    elif method == "textDocument/rename":
        new_name = params.get("newName", "renamed_symbol")
        pricing = find_uri("pricing.py")
        checkout = find_uri("checkout.py")
        send({"jsonrpc": "2.0", "id": mid, "result": {"changes": {
            pricing: [{"range": {"start": {"line": 0, "character": 4}, "end": {"line": 0, "character": 17}}, "newText": new_name}],
            checkout: [
                {"range": {"start": {"line": 0, "character": 19}, "end": {"line": 0, "character": 32}}, "newText": new_name},
                {"range": {"start": {"line": 1, "character": 11}, "end": {"line": 1, "character": 24}}, "newText": new_name},
            ],
        }}})
    else:
        if mid is not None:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found: " + str(method)}})
'''


def _write_fake_lsp_server(tmp_path: Path) -> Path:
    script = tmp_path / "fake_lsp_server_v63.py"
    script.write_text(FAKE_LSP_SERVER.strip() + "\n", encoding="utf-8")
    return script


def _spec(script: Path, state_file: Path, mode: str, *, timeout: float = 10.0) -> LSPServerSpec:
    return LSPServerSpec(
        language="python",
        command=sys.executable,
        args=[str(script), str(state_file), mode],
        extensions=(".py",),
        root_markers=("pricing.py", "calc.py"),
        timeout=timeout,
    )


def _assemble(live_cfg: LiveLLMConfig, cfg: Any, store: SessionStore, ws: Path, llm: Any, sid: str, *, max_steps: int = 12):
    return assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(ws),
        store=store,
        approvals=ApprovalManager(store=store),
        require_approval_for_edits=False,
        permission_mode="auto",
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


# ---------------------------------------------------------------------------
# 1. Stdio LSP protocol: hover / definition / references / rename_preview + live LLM
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v63_01_stdio_lsp_protocol_hover_definition_rename_preview_live(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    server_script = _write_fake_lsp_server(tmp_path)
    state_file = tmp_path / "lsp_state_01.jsonl"
    ws = tmp_path / "repo01"
    ws.mkdir()
    pricing_src = (
        "def compute_total(items: list[int], tax_rate: float = 0.1) -> float:\n"
        "    subtotal = sum(items)\n"
        "    return round(subtotal * (1.0 + tax_rate), 2)\n"
    )
    checkout_src = (
        "from pricing import compute_total\n"
        "\n"
        "def checkout(items: list[int]) -> float:\n"
        "    return compute_total(items, 0.08)\n"
    )
    (ws / "pricing.py").write_text(pricing_src, encoding="utf-8")
    (ws / "checkout.py").write_text(checkout_src, encoding="utf-8")
    (ws / ".env").write_text("OPENAI_API_KEY=" + "{" * 2 + "SECRET_7w6t2k9q" + "}" * 2 + "\n", encoding="utf-8")
    before_sha = hashlib.sha256((ws / "pricing.py").read_bytes()).hexdigest()

    mgr = LSPManager(
        specs=[_spec(server_script, state_file, "full")],
        idle_ttl_s=60.0,
        max_active_servers=3,
        breaker_threshold=3,
        breaker_cooldown_s=60.0,
    )
    set_lsp_manager(mgr)
    llm = _live_llm(live_llm_config)
    store = SessionStore(tmp_path / "v63_01.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    cfg = make_live_settings(live_llm_config, store.db_path, forge_permission_mode="auto", forge_max_steps=12)
    harness = _assemble(live_llm_config, cfg, store, ws, llm, sess["id"], max_steps=12)
    try:
        # 1a. Direct protocol: hover contains exact signature, redacts secret, and survives a server-initiated request reusing the same id.
        hover = await mgr.get_hover(ws, "pricing.py", 1, 5)
        assert hover is not None, "hover returned None"
        assert "list[int]" in hover["contents"] and "float" in hover["contents"] and "tax_rate" in hover["contents"]
        assert ("sk-" + "ant-api03-V63FAKEsecretTOKEN1234567890abcd") not in hover["contents"]
        assert hover.get("secrets_redacted", 0) >= 1
        assert "[REDACTED:api_key]" in hover["contents"]

        defs = await mgr.get_definition(ws, "pricing.py", 1, 5)
        assert defs, "definition returned no locations"
        assert defs[0]["path"] == "pricing.py" and defs[0]["line"] == 1

        refs = await mgr.get_references(ws, "pricing.py", 1, 5)
        assert {r["path"] for r in refs} >= {"pricing.py", "checkout.py"}

        preview = await mgr.preview_rename(ws, "pricing.py", 1, 5, "compute_grand_total")
        assert preview["applicable"] is True and preview["read_only"] is True
        assert preview["file_count"] == 2 and preview["edit_count"] == 3, preview
        assert set(preview["changes"]) == {"pricing.py", "checkout.py"}
        assert all(e["new_text"] == "compute_grand_total" for f in preview["files"] for e in f["edits"])
        assert hashlib.sha256((ws / "pricing.py").read_bytes()).hexdigest() == before_sha

        events = _read_events(state_file)
        assert any(e.get("event") == "client_response" and e.get("result") == [None] for e in events), events[-12:]

        # 1b. Real cloud LLM drives code_symbols(mode='hover') + code_symbols(mode='rename_preview').
        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "Use the `code_symbols` tool exactly twice before answering:\n"
                    "1) mode='hover', path='pricing.py', line=1, column=5, symbol='compute_total' — read the exact signature.\n"
                    "2) mode='rename_preview', path='pricing.py', line=1, column=5, new_name='compute_grand_total', symbol='compute_total' — read the read-only rename preview.\n"
                    "Then reply with the exact function signature line and the relative file paths included in the rename preview. "
                    "Do not edit any file."
                ),
                inline_approval_resolver=_auto_ok,
            ),
            timeout=180.0,
        )
        assert res.status == "completed", res
        answer = res.final_answer or ""
        assert "compute_total" in answer and "list[int]" in answer and "float" in answer, answer
        assert "pricing.py" in answer and "checkout.py" in answer, answer
        assert ("sk-" + "ant-api03-V63FAKEsecretTOKEN1234567890abcd") not in answer
        assert hashlib.sha256((ws / "pricing.py").read_bytes()).hexdigest() == before_sha

        tool_msgs = [
            str(m.get("content") or "")
            for m in store.get_messages(sess["id"])
            if m.get("role") == "tool" and m.get("name") == "code_symbols"
        ]
        assert len(tool_msgs) >= 2, tool_msgs
        joined = "\n".join(tool_msgs)
        assert "backend: lsp" in joined, joined
        assert "Read-only rename preview" in joined, joined
        assert ("sk-" + "ant-api03-V63FAKEsecretTOKEN1234567890abcd") not in joined
        assert "[REDACTED:api_key]" in joined
    finally:
        set_lsp_manager(None)
        await mgr.close_all()
        await llm.aclose()


# ---------------------------------------------------------------------------
# 2. Circuit breaker after 3 timeouts, millisecond AST fallback & zero orphan processes
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v63_02_lsp_circuit_breaker_and_ast_fallback_live(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    server_script = _write_fake_lsp_server(tmp_path)
    state_file = tmp_path / "lsp_state_02.jsonl"
    ws = tmp_path / "repo02"
    ws.mkdir()
    (ws / "calc.py").write_text(
        'def add(a: int, b: int) -> int:\n    """Add two integers."""\n    return a + b\n',
        encoding="utf-8",
    )

    mgr = LSPManager(
        specs=[_spec(server_script, state_file, "hang", timeout=0.6)],
        idle_ttl_s=60.0,
        max_active_servers=3,
        breaker_threshold=3,
        breaker_cooldown_s=60.0,
    )
    set_lsp_manager(mgr)
    llm = _live_llm(live_llm_config)
    store = SessionStore(tmp_path / "v63_02.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    cfg = make_live_settings(live_llm_config, store.db_path, forge_permission_mode="auto", forge_max_steps=12)
    harness = _assemble(live_llm_config, cfg, store, ws, llm, sess["id"], max_steps=12)
    try:
        for _ in range(3):
            with pytest.raises(asyncio.TimeoutError):
                await mgr.get_hover(ws, "calc.py", 1, 1)

        servers = {s["language"]: s for s in mgr.detect_servers()}
        assert servers["python"]["breaker_state"] == "open", servers["python"]
        assert servers["python"]["detected"] is True

        t0 = time.perf_counter()
        with pytest.raises(LSPUnavailableError):
            await mgr.get_hover(ws, "calc.py", 1, 1)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.25, f"Open circuit took too long ({elapsed:.3f}s)"

        # Direct tool call: hover falls back to AST and reports backend=ast_fallback.
        ctx = ToolContext(
            workspace_root=ws,
            sandbox=LocalSandbox(ws),
            session_id=sess["id"],
            run_id="v63_02_direct",
            post_edit_diagnostics=False,
        )
        fallback = await harness.tools.execute(
            "code_symbols",
            {"symbol": "add", "mode": "hover", "path": "calc.py", "line": 1, "column": 5},
            ctx,
        )
        assert not fallback.is_error, fallback.output
        assert fallback.metadata.get("backend") == "ast_fallback", fallback.metadata
        assert "def add(a: int, b: int) -> int:" in fallback.output, fallback.output

        # Main Agent still completes via real cloud LLM using AST fallback.
        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "You must call both tools: (1) `code_symbols` with mode='hover', path='calc.py', line=1, column=5, symbol='add'; "
                    "(2) `lsp_diagnostics` with path='calc.py'. The LSP backend may be circuit-open; rely on the returned fallback output. "
                    "Then reply with the exact signature of add and the number of error diagnostics reported."
                ),
                inline_approval_resolver=_auto_ok,
            ),
            timeout=180.0,
        )
        assert res.status == "completed", res
        answer = res.final_answer or ""
        assert "add" in answer and "int" in answer, answer
        assert "0" in answer or "zero" in answer.lower(), answer
        tool_names = [m.get("name") for m in store.get_messages(sess["id"]) if m.get("role") == "tool"]
        assert "code_symbols" in tool_names and "lsp_diagnostics" in tool_names, tool_names

        # Closing the manager must reap every spawned LSP process (including the hung ones).
        await mgr.close_all()
        pids = [int(e["pid"]) for e in _read_events(state_file) if e.get("event") == "started" and e.get("pid")]
        assert pids, "fake LSP server never started"
        deadline = time.time() + 6.0
        while time.time() < deadline and any(_pid_alive(p) for p in pids):
            await asyncio.sleep(0.1)
        assert not any(_pid_alive(p) for p in pids), f"orphan LSP processes remain: {pids}"
    finally:
        set_lsp_manager(None)
        await mgr.close_all()
        await llm.aclose()


# ---------------------------------------------------------------------------
# 3. Post-edit diagnostics sync, live auto-fix & secret/outside-workspace guards
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v63_03_lsp_post_edit_diagnostics_sync_and_secret_guard(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    server_script = _write_fake_lsp_server(tmp_path)
    state_file = tmp_path / "lsp_state_03.jsonl"
    ws = tmp_path / "repo03"
    ws.mkdir()
    calc = ws / "calc.py"
    calc.write_text("def add(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8")
    (ws / "test_calc.py").write_text(
        "from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n", encoding="utf-8"
    )
    (ws / ".env").write_text("OPENAI_API_KEY=" + "{" * 2 + "SECRET_p3x8m2qk" + "}" * 2 + "\n", encoding="utf-8")
    (tmp_path / "outside.py").write_text("def secret_outside():\n    return 1\n", encoding="utf-8")

    mgr = LSPManager(
        specs=[_spec(server_script, state_file, "diagnostics")],
        idle_ttl_s=60.0,
        max_active_servers=3,
        breaker_threshold=3,
        breaker_cooldown_s=60.0,
    )
    set_lsp_manager(mgr)
    llm = _live_llm(live_llm_config)
    store = SessionStore(tmp_path / "v63_03.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    cfg = make_live_settings(live_llm_config, store.db_path, forge_permission_mode="auto", forge_max_steps=14)
    harness = _assemble(live_llm_config, cfg, store, ws, llm, sess["id"], max_steps=14)
    try:
        # Pre-warm: start the server and receive the published type error.
        pre = await mgr.get_file_diagnostics(ws, "calc.py", wait_ms=2000)
        assert pre and pre[0]["code"] == "LSP_TYPE_MISMATCH", pre
        rep_before = await run_fast_file_diagnostics(ws, "calc.py")
        assert "lsp" in rep_before.providers_used, rep_before.to_dict()
        assert rep_before.error_count >= 1, rep_before.to_dict()

        # Manager-level secret and workspace-escape guards.
        with pytest.raises(PermissionError):
            await mgr.get_hover(ws, ".env", 1, 1)
        with pytest.raises(PermissionError):
            await mgr.get_hover(ws, "../outside.py", 1, 1)

        # REST 403 semantics for .env and workspace-outside paths.
        app = create_app(make_live_settings(live_llm_config, tmp_path / "api03" / "forge.db"))
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_env = await client.get(
                "/api/workspace/lsp/hover",
                params={"workspace": str(ws), "path": ".env", "line": 1, "column": 1},
            )
            assert r_env.status_code == 403, r_env.text
            r_out = await client.get(
                "/api/workspace/lsp/hover",
                params={"workspace": str(ws), "path": "../outside.py", "line": 1, "column": 1},
            )
            assert r_out.status_code == 403, r_out.text

        # Real cloud LLM reads LSP diagnostics, fixes the arithmetic bug, and re-checks.
        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "calc.py has an arithmetic/type bug reported by LSP diagnostics. "
                    "First call `lsp_diagnostics` with path='calc.py'. Then fix calc.py so add() returns a + b (not a - b). "
                    "Do not modify test_calc.py. After editing, call `lsp_diagnostics` with path='calc.py' again and confirm it is clean. "
                    "Reply with a one-line confirmation."
                ),
                inline_approval_resolver=_auto_ok,
            ),
            timeout=180.0,
        )
        assert res.status == "completed", res
        assert "a + b" in calc.read_text(encoding="utf-8"), calc.read_text(encoding="utf-8")

        events = _read_events(state_file)
        changes = [
            e for e in events if e.get("event") == "didChange" and str(e.get("uri", "")).endswith("calc.py")
        ]
        assert changes, events[-20:]
        assert max(int(e.get("version") or 0) for e in changes) >= 2, changes
        publishes = [
            e for e in events if e.get("event") == "published" and str(e.get("uri", "")).endswith("calc.py")
        ]
        assert any(int(e.get("count") or 0) == 0 for e in publishes), publishes

        rep_after = await run_fast_file_diagnostics(ws, "calc.py")
        assert "lsp" in rep_after.providers_used, rep_after.to_dict()
        assert rep_after.error_count == 0, rep_after.to_dict()

        tool_texts = [
            str(m.get("content") or "") for m in store.get_messages(sess["id"]) if m.get("role") == "tool"
        ]
        assert any("LSP_TYPE_MISMATCH" in t or "Expected addition" in t for t in tool_texts), tool_texts
        assert ("{" * 2 + "SECRET_p3x8m2qk" + "}" * 2) not in "\n".join(tool_texts)
    finally:
        set_lsp_manager(None)
        await mgr.close_all()
        await llm.aclose()


# ---------------------------------------------------------------------------
# 4. REST contract (/api/lsp/servers, hover, restart) + 403/404 + live review with probe
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v63_04_lsp_rest_endpoints_and_real_installed_server_probe(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    server_script = _write_fake_lsp_server(tmp_path)
    state_file = tmp_path / "lsp_state_04.jsonl"
    ws = tmp_path / "repo04"
    ws.mkdir()
    pricing_src = (
        "def compute_total(items: list[int], tax_rate: float = 0.1) -> float:\n"
        "    subtotal = sum(items)\n"
        "    return round(subtotal * (1.0 + tax_rate), 2)\n"
    )
    (ws / "pricing.py").write_text(pricing_src, encoding="utf-8")
    (ws / "checkout.py").write_text(
        "from pricing import compute_total\n\n\ndef checkout(items: list[int]) -> float:\n    return compute_total(items, 0.08)\n",
        encoding="utf-8",
    )
    (ws / ".env").write_text("OPENAI_API_KEY=" + "{" * 2 + "SECRET_z9k4m1wq" + "}" * 2 + "\n", encoding="utf-8")
    (tmp_path / "outside.py").write_text("def outside():\n    return 1\n", encoding="utf-8")

    mgr = LSPManager(
        specs=[_spec(server_script, state_file, "full")],
        idle_ttl_s=60.0,
        max_active_servers=3,
        breaker_threshold=3,
        breaker_cooldown_s=60.0,
    )
    set_lsp_manager(mgr)
    llm = _live_llm(live_llm_config)
    store = SessionStore(tmp_path / "v63_04.db")
    cfg = make_live_settings(live_llm_config, tmp_path / "api04" / "forge.db", forge_permission_mode="auto", forge_max_steps=10)
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_servers = await client.get("/api/lsp/servers", params={"workspace": str(ws)})
            assert r_servers.status_code == 200, r_servers.text
            data = r_servers.json()
            py = next(s for s in data["servers"] if s["language"] == "python")
            assert py["detected"] is True and py["state"] in {"idle", "running"}, py
            assert py["command"] == sys.executable, py

            r_hover = await client.get(
                "/api/workspace/lsp/hover",
                params={"workspace": str(ws), "path": "pricing.py", "line": 1, "column": 5},
            )
            assert r_hover.status_code == 200, r_hover.text
            hd = r_hover.json()
            assert hd["backend"] == "lsp" and hd["available"] is True, hd
            assert "list[int]" in hd["hover"]["contents"] and "float" in hd["hover"]["contents"]

            r_missing = await client.get(
                "/api/workspace/lsp/hover",
                params={"workspace": str(ws), "path": "missing.py", "line": 1, "column": 1},
            )
            assert r_missing.status_code == 404, r_missing.text
            r_env = await client.get(
                "/api/workspace/lsp/hover",
                params={"workspace": str(ws), "path": ".env", "line": 1, "column": 1},
            )
            assert r_env.status_code == 403, r_env.text
            r_out = await client.get(
                "/api/workspace/lsp/hover",
                params={"workspace": str(ws), "path": "../outside.py", "line": 1, "column": 1},
            )
            assert r_out.status_code == 403, r_out.text
            r_bad = await client.get(
                "/api/workspace/lsp/hover",
                params={"workspace": str(ws), "path": "pricing.py", "line": 0, "column": 1},
            )
            assert r_bad.status_code == 400, r_bad.text

            r_servers2 = await client.get("/api/lsp/servers", params={"workspace": str(ws)})
            py2 = next(s for s in r_servers2.json()["servers"] if s["language"] == "python")
            assert py2["state"] == "running" and py2["running_servers"] >= 1, py2
            assert r_servers2.json()["active_servers"] >= 1, r_servers2.json()

            r_restart = await client.post("/api/lsp/restart", json={"workspace": str(ws), "language": "python"})
            assert r_restart.status_code == 200, r_restart.text
            rd = r_restart.json()
            assert rd["restarted"] >= 1, rd
            py3 = next(s for s in rd["servers"] if s["language"] == "python")
            assert py3["breaker_state"] == "closed" and py3["state"] in {"idle", "running"}, py3

            r_hover2 = await client.get(
                "/api/workspace/lsp/hover",
                params={"workspace": str(ws), "path": "pricing.py", "line": 1, "column": 5},
            )
            assert r_hover2.status_code == 200 and r_hover2.json()["backend"] == "lsp", r_hover2.text

            r_diag = await client.get(
                "/api/workspace/diagnostics",
                params={"workspace": str(ws), "path": ".env"},
            )
            assert r_diag.status_code in (200, 403), r_diag.text
            assert "z9k4m1wq" not in r_diag.text, r_diag.text[:300]

        # Real cloud LLM must discover the signature through its own tool calls (no answer pasted in prompt).
        sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
        harness = _assemble(live_llm_config, cfg, store, ws, llm, sess["id"], max_steps=10)
        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "Inspect this workspace's Python code using your tools (do not guess). "
                    "You MUST call `code_symbols` with mode='hover', path='pricing.py', line=1, column=5 "
                    "to query live LSP hover, and may also call `code_symbols` or read_file to understand usage. "
                    "Then answer concisely: (1) the exact function signature of compute_total including parameter "
                    "types, (2) whether tax_rate is used in the return calculation."
                ),
                inline_approval_resolver=_auto_ok,
            ),
            timeout=180.0,
        )
        assert res.status == "completed", res
        traces = store.get_traces(sess["id"])
        tool_names = [str(t.get("name") or "") for t in traces if t.get("kind") == "tool"]
        assert "code_symbols" in tool_names, f"model must really invoke code_symbols, got tools={tool_names}"
        tool_outputs = [
            str(m.get("content") or "")
            for m in store.get_messages(sess["id"])
            if m.get("role") == "tool"
        ]
        assert any("list[int]" in t and "float" in t for t in tool_outputs), tool_outputs[:3]
        ans = res.final_answer or ""
        assert "compute_total" in ans and "list[int]" in ans and "float" in ans and "tax_rate" in ans, ans
        assert ("sk-" + "ant-api03-V63FAKEsecretTOKEN1234567890abcd") not in ans
    finally:
        set_lsp_manager(None)
        await mgr.close_all()
        await llm.aclose()
