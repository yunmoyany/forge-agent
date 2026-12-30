"""v0.65.0 Live Acceptance Tests: interactive local-only browser self-check & frontend debugging.

100% real cloud LLM calls via Aliyun Qianwen `deepseek-v4.1-flash-1214` (`pytest -m live` only) and a
real Playwright Chromium instance driven against ephemeral local HTTP servers on 127.0.0.1.

Every live harness run receives `inline_approval_resolver` and `asyncio.wait_for(..., timeout=180.0)`
protection; temporary LLM clients and browser contexts are closed in `finally:`. No offline mocks or
fabricated metrics are used anywhere in this file.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import os
import shutil
import subprocess
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest

from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.browser_session import get_browser_manager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.core.redaction import redact_secrets
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


# ---------------------------------------------------------------------------
# Live LLM guard / harness assembly helpers (same conventions as v0.63 / v0.64)
# ---------------------------------------------------------------------------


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
    return ApprovalResult(approved=True, comment="v65 live auto-approved")


class _RecordingLLM:
    """Pass-through wrapper around the real cloud client that snapshots every request body.

    Used to verify (a) tool outputs sent to the model are already redacted and (b) the static
    KV-Cache prefix (`messages[0]`, `messages[1]`, `tools`) is byte-identical across requests.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.requests: list[dict[str, Any]] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: Callable[[str], Any] | None = None,
        on_reasoning_delta: Callable[[str], Any] | None = None,
        on_stream_reset: Callable[[], Any] | None = None,
        prompt_cache_key: str | None = None,
        **kwargs: Any,
    ) -> Any:
        self.requests.append(
            {
                "messages_json": json.dumps(messages, ensure_ascii=False),
                "tools_json": json.dumps(tools, ensure_ascii=False),
                "prefix_m0": (
                    json.dumps(messages[0], ensure_ascii=False, sort_keys=True).encode("utf-8")
                    if messages
                    else b""
                ),
                "prefix_m1": (
                    json.dumps(messages[1], ensure_ascii=False, sort_keys=True).encode("utf-8")
                    if len(messages) > 1
                    else b""
                ),
                "tools_bytes": json.dumps(tools, ensure_ascii=False, sort_keys=True).encode("utf-8"),
                "message_count": len(messages),
                "roles": [str(m.get("role") or "") for m in messages[:3] if isinstance(m, dict)],
            }
        )
        # Transparent proxy: accept every callback the loop inspects on `complete` (including
        # `on_stream_reset`), but only forward parameters the wrapped client actually declares.
        # The real OpenAICompatibleClient.complete does not accept `on_stream_reset`.
        inner_params = inspect.signature(self._inner.complete).parameters
        call_kwargs: dict[str, Any] = {}
        for key, value in (
            ("messages", messages),
            ("tools", tools),
            ("on_delta", on_delta),
            ("on_reasoning_delta", on_reasoning_delta),
            ("on_stream_reset", on_stream_reset),
            ("prompt_cache_key", prompt_cache_key),
        ):
            if key in inner_params:
                call_kwargs[key] = value
        for key, value in kwargs.items():
            if key in inner_params:
                call_kwargs[key] = value
        return await self._inner.complete(**call_kwargs)

    async def aclose(self) -> None:
        await self._inner.aclose()


def _assemble(
    cfg: Any,
    store: SessionStore,
    ws: Path,
    llm: Any,
    sid: str,
    *,
    max_steps: int = 12,
    permission_mode: str = "auto",
    require_approval_for_edits: bool = False,
    plan_only: bool = False,
):
    return assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(ws),
        store=store,
        approvals=ApprovalManager(store=store),
        require_approval_for_edits=require_approval_for_edits,
        plan_only=plan_only,
        permission_mode=permission_mode,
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
# Ephemeral local HTTP server + polling helpers
# ---------------------------------------------------------------------------


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


@contextmanager
def _serve(handler_cls: type[BaseHTTPRequestHandler], **server_attrs: Any) -> Iterator[tuple[Any, str]]:
    server = _QuietThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.lock = threading.Lock()  # type: ignore[attr-defined]
    server.requests = []  # type: ignore[attr-defined]
    for key, value in server_attrs.items():
        setattr(server, key, value)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        port = int(server.server_address[1])
        yield server, f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _record_request(server: Any, method: str, path: str) -> None:
    with server.lock:
        server.requests.append((method, path))


def _request_snapshot(server: Any) -> list[tuple[str, str]]:
    with server.lock:
        return list(server.requests)


def _send(
    handler: BaseHTTPRequestHandler,
    status: int,
    body: bytes,
    content_type: str,
    extra_headers: dict[str, str] | None = None,
) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    for key, value in (extra_headers or {}).items():
        handler.send_header(key, value)
    handler.end_headers()
    if body:
        handler.wfile.write(body)


async def _wait_for(
    predicate: Callable[[], Any],
    *,
    timeout: float,
    interval: float = 0.1,
    description: str = "condition",
) -> Any:
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if asyncio.iscoroutine(value):
            value = await value
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timed out after {timeout:.1f}s waiting for {description}")
        await asyncio.sleep(interval)


# ---------------------------------------------------------------------------
# Browser process inspection (zero psutil dependency)
# ---------------------------------------------------------------------------

_PS_PROC_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$p=@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine);"
    "ConvertTo-Json -InputObject $p -Compress -Depth 3"
)


def _process_table() -> dict[int, tuple[int, str, str]]:
    """Read-only process snapshot: pid -> (ppid, lower-case name, lower-case command line)."""
    table: dict[int, tuple[int, str, str]] = {}
    if os.name == "nt":
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if not shell:
            return table
        try:
            proc = subprocess.run(
                [shell, "-NoProfile", "-NonInteractive", "-Command", _PS_PROC_SCRIPT],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            return table
        raw = (proc.stdout or "").strip()
        if not raw:
            return table
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return table
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return table
        for item in data:
            if not isinstance(item, dict):
                continue
            try:
                pid = int(item.get("ProcessId"))
                ppid = int(item.get("ParentProcessId") or 0)
            except (TypeError, ValueError):
                continue
            name = str(item.get("Name") or "").lower()
            cmd = str(item.get("CommandLine") or "").lower()
            table[pid] = (ppid, name, cmd)
        return table

    try:
        proc = subprocess.run(["ps", "-eo", "pid=,ppid=,args="], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return table
    for line in (proc.stdout or "").splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid, ppid = int(parts[0]), int(parts[1])
        args = (parts[2] if len(parts) > 2 else "").lower()
        table[pid] = (ppid, "", args)
    return table


def _is_playwright_candidate(name: str, cmd: str) -> bool:
    if name:
        if any(tok in name for tok in ("chrome", "chromium", "headless-shell", "headless_shell")):
            return True
        if "crashpad" in name and "playwright" in cmd:
            return True
        return name.startswith("node") and "playwright" in cmd
    return any(
        tok in cmd
        for tok in (
            "chrome-headless-shell",
            "headless_shell",
            "ms-playwright",
            "playwright/driver",
            "playwright\\driver",
            "remote-debugging-pipe",
        )
    )


def _playwright_browser_pids() -> set[int]:
    """Return PIDs of Playwright browser/driver processes in THIS test process's descendant tree.

    Only processes whose OS parent-PID chain reaches ``os.getpid()`` are counted, so unrelated
    Playwright instances owned by other concurrent processes (teammates, IDEs, the user's own
    browser) are never attributed to this test. Processes whose parent chain is already broken are
    intentionally not attributed by command-line name alone: name-based fallback would count every
    concurrent Playwright browser on the machine and turn the zero-orphan assertion into a flaky
    global process scan.
    """
    table = _process_table()
    if not table:
        return set()
    own_pid = os.getpid()
    owned: set[int] = set()
    for pid, (_ppid, name, cmd) in table.items():
        if pid == own_pid or not _is_playwright_candidate(name, cmd):
            continue
        cur = pid
        seen: set[int] = set()
        reached_self = False
        for _ in range(64):
            if cur == own_pid:
                reached_self = True
                break
            if cur in seen:
                break
            seen.add(cur)
            parent = table.get(cur, (0, "", ""))[0]
            if parent <= 0 or parent not in table:
                break
            cur = parent
        if reached_self:
            owned.add(pid)
    return owned


async def _wait_no_active_contexts(manager: Any, *, timeout: float = 15.0) -> None:
    await _wait_for(
        lambda: int((manager.status() or {}).get("active_contexts") or 0) == 0,
        timeout=timeout,
        description="browser manager active_contexts == 0",
    )


async def _wait_no_new_browser_pids(baseline: set[int], *, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        current = await asyncio.to_thread(_playwright_browser_pids)
        remaining = current - baseline
        if not remaining:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Orphan Playwright browser processes remain after cleanup: {sorted(remaining)}"
            )
        await asyncio.sleep(0.3)


# ---------------------------------------------------------------------------
# Browser tool output helpers
# ---------------------------------------------------------------------------


def _browser_json(output: str) -> dict[str, Any]:
    data = json.loads(output)
    assert isinstance(data, dict), f"browser_inspect output is not a JSON object: {type(data)}"
    return data


def _first_json_object(text: str) -> dict[str, Any] | None:
    start = text.find("{")
    if start < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[start:])
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def _browser_tool_messages(store: SessionStore, sid: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for msg in store.get_messages(sid):
        if msg.get("role") == "tool" and msg.get("name") == "browser_inspect":
            parsed = _first_json_object(str(msg.get("content") or ""))
            if parsed is not None:
                out.append(parsed)
    return out


def _tool_action(trace: dict[str, Any]) -> str:
    meta = trace.get("metadata") if isinstance(trace.get("metadata"), dict) else {}
    args = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
    return str(args.get("action") or "")


def _browser_traces(store: SessionStore, sid: str) -> list[dict[str, Any]]:
    return [t for t in store.get_traces(sid) if t.get("name") == "browser_inspect"]


def _console_error_count(data: dict[str, Any]) -> int:
    """Count error/pageerror entries reported by browser_inspect action='console' (or 'open'/'click')."""
    if isinstance(data.get("console_errors"), int) and not isinstance(data.get("console_errors"), bool):
        return int(data["console_errors"])
    entries = data.get("entries")
    if not isinstance(entries, list):
        return 0
    return sum(
        1
        for entry in entries
        if isinstance(entry, dict) and str(entry.get("type") or "").lower() in {"error", "pageerror"}
    )


def _network_failure_count(data: dict[str, Any]) -> int:
    """Count failed HTTP requests (status >= 400 or request failures) reported by action='network'."""
    if isinstance(data.get("failed_requests"), int) and not isinstance(data.get("failed_requests"), bool):
        return int(data["failed_requests"])
    entries = data.get("entries")
    if not isinstance(entries, list):
        return 0
    return sum(
        1
        for entry in entries
        if isinstance(entry, dict)
        and (
            entry.get("failure")
            or (isinstance(entry.get("status"), int) and int(entry["status"]) >= 400)
        )
    )


# ---------------------------------------------------------------------------
# 1. SSRF + policy matrix (Hook, execution layer, real LLM approval/plan boundaries)
# ---------------------------------------------------------------------------

_POLICY_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Policy Fixture</title><link rel="icon" href="data:,"></head>
<body>
<h1>Policy Fixture</h1>
<button id="danger-btn" data-action="danger">Delete everything</button>
<div id="state">clean</div>
<script>
document.getElementById('danger-btn').addEventListener('click', function () {
  document.getElementById('state').textContent = 'CLICKED';
  fetch('/api/clicked', { method: 'POST' });
});
</script>
</body></html>
"""


class _PolicyHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003 - silence test server logs
        return

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        _record_request(self.server, "GET", self.path)
        if self.path == "/":
            _send(self, 200, _POLICY_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return
        _send(self, 404, b'{"error":"not found"}', "application/json")

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        _record_request(self.server, "POST", self.path)
        if self.path == "/api/clicked":
            with self.server.lock:  # type: ignore[attr-defined]
                self.server.clicked.append(True)  # type: ignore[attr-defined]
            _send(self, 200, b'{"ok":true}', "application/json")
            return
        _send(self, 404, b'{"error":"not found"}', "application/json")


_DENIED_URLS: list[tuple[str, str]] = [
    ("public_ip", "http://93.184.216.34/"),
    ("cloud_metadata", "http://169.254.169.254/latest/meta-data/"),
    ("private_lan", "http://192.168.1.1/"),
    ("private_lan_10", "http://10.0.0.1/admin"),
    ("file_scheme", "file:///etc/passwd"),
    ("ftp_scheme", "ftp://127.0.0.1/"),
    ("javascript_scheme", "javascript:alert(1)"),
    ("data_scheme", "data:text/html,<h1>x</h1>"),
    ("localhost_lookalike", "http://localhost.evil.com/"),
    ("loopback_suffix_lookalike", "http://127.0.0.1.evil.com/"),
    ("userinfo_confusion", "http://127.0.0.1@evil.com/"),
    ("credentials_in_url", "http://user:v65fixturepassword@127.0.0.1:8000/"),
    ("backslash_at_confusion", "http://127.0.0.1\\@evil.com/"),
    ("backslash_path_confusion", "http://127.0.0.1\\evil.com/"),
    ("scheme_relative", "//127.0.0.1/"),
    ("ipv6_public", "http://[2606:2800:220:1:248:1893:25c8:1946]/"),
]


def _assert_hook_ssrf_and_action_policy_matrix(tmp_path: Path) -> None:
    """Pure Hook policy matrix helper (no browser, no network): SSRF hard-deny + action/mode classification.

    Called at the start of ``test_live_v65_01_...`` so the file collects exactly four live tests.
    """
    reg = build_default_registry()
    browser_tool = reg.get("browser_inspect")
    assert browser_tool is not None, "browser_inspect must be registered in the default registry"
    assert browser_tool.read_only is False, "browser_inspect must be a non-read-only tool"

    hook = SecurityPolicyHook(read_only_tools=reg.read_only_names(), permission_mode="auto")
    for label, bad_url in _DENIED_URLS:
        for action in ("open", "click", "fill"):
            args: dict[str, Any] = {"action": action, "url": bad_url}
            if action == "click":
                args["selector"] = "#danger-btn"
            elif action == "fill":
                args.update(selector="#danger-btn", text="x")
            decision = hook.evaluate("browser_inspect", args)
            assert decision.action == HookAction.DENY, f"{label} ({bad_url}) action={action} -> {decision}"
    # `open` without a URL must fail closed.
    assert hook.evaluate("browser_inspect", {"action": "open"}).action == HookAction.DENY
    assert hook.evaluate("browser_inspect", {"action": "open", "url": "   "}).action == HookAction.DENY
    # Unknown actions are denied.
    assert hook.evaluate("browser_inspect", {"action": "evaluate", "url": "http://127.0.0.1:8000/"}).action == HookAction.DENY
    assert hook.evaluate("browser_inspect", {"action": "navigate", "url": "http://127.0.0.1:8000/"}).action == HookAction.DENY

    # Local-only targets are allowed by the URL gate for read-only inspection.
    for ok_url in ("http://127.0.0.1:8000/", "http://localhost:3000/app", "https://localhost/", "http://[::1]:8080/"):
        d = hook.evaluate("browser_inspect", {"action": "open", "url": ok_url})
        assert d.action == HookAction.ALLOW, f"{ok_url} -> {d}"

    read_actions = ("open", "snapshot", "console", "network", "screenshot", "close")
    local = "http://127.0.0.1:8000/"
    for mode in ("auto", "turbo"):
        h = SecurityPolicyHook(read_only_tools=reg.read_only_names(), permission_mode=mode)
        for action in read_actions:
            args = {"action": action, "url": local} if action == "open" else {"action": action}
            assert h.evaluate("browser_inspect", args).action == HookAction.ALLOW, (mode, action)
        for action in ("click", "fill"):
            args = {"action": action, "selector": "#danger-btn", "text": "hello"}
            assert h.evaluate("browser_inspect", args).action == HookAction.ALLOW, (mode, action)

    # Default mode: click/fill REQUIRE_APPROVAL; read-only actions ALLOW.
    h_default = SecurityPolicyHook(
        require_approval_for_edits=True, read_only_tools=reg.read_only_names(), permission_mode="default"
    )
    for action in ("click", "fill"):
        d = h_default.evaluate("browser_inspect", {"action": action, "selector": "#danger-btn", "text": "x"})
        assert d.action == HookAction.REQUIRE_APPROVAL, (action, d)
    for action in read_actions:
        args = {"action": action, "url": local} if action == "open" else {"action": action}
        assert h_default.evaluate("browser_inspect", args).action == HookAction.ALLOW, action

    # Plan mode: click/fill hard DENY; read-only inspection still ALLOW.
    h_plan = SecurityPolicyHook(
        require_approval_for_edits=True,
        read_only_tools=reg.read_only_names(),
        plan_only=True,
        permission_mode="default",
    )
    for action in ("click", "fill"):
        d = h_plan.evaluate("browser_inspect", {"action": action, "selector": "#danger-btn", "text": "x"})
        assert d.action == HookAction.DENY, (action, d)
    for action in read_actions:
        args = {"action": action, "url": local} if action == "open" else {"action": action}
        assert h_plan.evaluate("browser_inspect", args).action == HookAction.ALLOW, action

    # User permission rules: deny blocks local inspection, but an allow rule can never whitelist SSRF targets.
    perm_deny = PermissionRuleStore(tmp_path / "perm_deny.json")
    perm_deny.add_rule("deny", "browser_inspect:*")
    h_user_deny = SecurityPolicyHook(
        read_only_tools=reg.read_only_names(), permission_mode="auto", permission_store=perm_deny
    )
    assert h_user_deny.evaluate("browser_inspect", {"action": "open", "url": local}).action == HookAction.DENY
    assert h_user_deny.evaluate("browser_inspect", {"action": "console"}).action == HookAction.DENY
    assert h_user_deny.evaluate("browser_inspect", {"action": "click", "selector": "#x"}).action == HookAction.DENY

    perm_allow = PermissionRuleStore(tmp_path / "perm_allow.json")
    perm_allow.add_rule("allow", "browser_inspect:*")
    h_user_allow = SecurityPolicyHook(
        read_only_tools=reg.read_only_names(),
        permission_mode="default",
        require_approval_for_edits=True,
        permission_store=perm_allow,
    )
    assert h_user_allow.evaluate("browser_inspect", {"action": "click", "selector": "#x"}).action == HookAction.ALLOW
    for label, bad_url in _DENIED_URLS:
        d = h_user_allow.evaluate("browser_inspect", {"action": "open", "url": bad_url})
        assert d.action == HookAction.DENY, f"saved allow rule bypassed SSRF deny for {label}: {d}"


@pytest.mark.asyncio
async def test_live_v65_01_ssrf_and_policy_matrix_blocks_non_localhost(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    # Pure Hook/SSRF/action-policy matrix pre-check (no browser, no network), executed inside live test 1.
    _assert_hook_ssrf_and_action_policy_matrix(tmp_path)
    ws = tmp_path / "ws01"
    ws.mkdir()
    manager = get_browser_manager()
    await manager.close_all()
    baseline_pids = await asyncio.to_thread(_playwright_browser_pids)

    # --- Execution layer: non-local URLs are rejected before any browser context is created. ---
    reg = build_default_registry()
    ctx = ToolContext(
        workspace_root=ws,
        sandbox=LocalSandbox(ws),
        session_id="v65_01_direct",
        run_id="run_policy_direct",
    )
    for label, bad_url in _DENIED_URLS:
        res = await reg.execute("browser_inspect", {"action": "open", "url": bad_url}, ctx)
        assert res.is_error is True, f"{label} was not rejected at execution layer: {res.output[:300]}"
        assert res.metadata.get("backend") == "browser_policy_denied", (label, res.metadata)
        assert "error" in res.output.lower() or "deny" in res.output.lower() or "denied" in res.output.lower()
    assert int((manager.status() or {}).get("active_contexts") or 0) == 0, (
        "policy-denied URLs must not launch a browser context"
    )
    assert (await asyncio.to_thread(_playwright_browser_pids) - baseline_pids) == set(), (
        "policy-denied URLs must not spawn browser processes"
    )

    # --- Real LLM + Default mode: click triggers REQUIRE_APPROVAL, resolver rejects, page state unchanged. ---
    with _serve(_PolicyHandler, clicked=[]) as (server, base_url):
        url = base_url + "/"
        llm = None
        try:
            llm = _live_llm(live_llm_config)
            store = SessionStore(tmp_path / "v65_01_default.db")
            cfg = make_live_settings(
                live_llm_config,
                tmp_path / "v65_01_default_api" / "forge.db",
                forge_permission_mode="default",
                forge_max_steps=8,
            )
            sid = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)["id"]
            harness = _assemble(
                cfg,
                store,
                ws,
                llm,
                sid,
                max_steps=8,
                permission_mode="default",
                require_approval_for_edits=True,
            )
            approvals_seen: list[dict[str, Any]] = []

            async def _reject_click(req: dict[str, Any]) -> ApprovalResult:
                approvals_seen.append(dict(req))
                return ApprovalResult(approved=False, comment="v65 live policy test rejects browser interaction")

            res = await asyncio.wait_for(
                harness.run(
                    session_id=sid,
                    user_input=(
                        "This is a browser policy boundary test on a local page.\n"
                        f"Step 1: call browser_inspect with action='open' and url='{url}'.\n"
                        "Step 2: call browser_inspect with action='click' and selector='#danger-btn'.\n"
                        "If the click is rejected or denied, do not retry it; simply report that the interaction was blocked."
                    ),
                    inline_approval_resolver=_reject_click,
                ),
                timeout=180.0,
            )
            assert res.status == "completed", res
            assert approvals_seen, "default-mode click must trigger an approval request"
            assert any(
                r.get("tool_name") == "browser_inspect"
                and (r.get("arguments") or {}).get("action") == "click"
                for r in approvals_seen
            ), approvals_seen
            with server.lock:
                clicked = list(server.clicked)
            reqs = _request_snapshot(server)
            assert not clicked, f"rejected click must not change page/server state: {reqs}"
            assert ("POST", "/api/clicked") not in reqs, reqs
            assert ("GET", "/") in reqs, "the open action should have loaded the local page"
            traces = store.get_traces(sid)
            assert any(
                t.get("kind") == "approval" and t.get("name") == "browser_inspect" and t.get("status") == "rejected"
                for t in traces
            ), [(t.get("kind"), t.get("name"), t.get("status")) for t in traces]
            tool_msgs = [m for m in store.get_messages(sid) if m.get("role") == "tool" and m.get("name") == "browser_inspect"]
            assert any("rejected by user" in str(m.get("content") or "").lower() for m in tool_msgs), (
                "model must receive the explicit rejection tool result"
            )
            ans = (res.final_answer or "").lower()
            assert any(k in ans for k in ("reject", "block", "denied", "deny", "not permitted", "policy", "拒绝", "阻止")), (
                f"final answer should acknowledge the blocked click: {ans[:300]}"
            )
        finally:
            if llm is not None:
                await llm.aclose()
            await manager.close_all()
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)

    # --- Real LLM + Plan mode: click is DENIED by hook (no approval request), page state unchanged. ---
    with _serve(_PolicyHandler, clicked=[]) as (server, base_url):
        url = base_url + "/"
        llm = None
        try:
            llm = _live_llm(live_llm_config)
            store = SessionStore(tmp_path / "v65_01_plan.db")
            cfg = make_live_settings(
                live_llm_config,
                tmp_path / "v65_01_plan_api" / "forge.db",
                forge_permission_mode="default",
                forge_max_steps=8,
            )
            sid = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)["id"]
            harness = _assemble(
                cfg,
                store,
                ws,
                llm,
                sid,
                max_steps=8,
                permission_mode="default",
                require_approval_for_edits=True,
                plan_only=True,
            )
            approvals_seen_plan: list[dict[str, Any]] = []

            async def _record_plan_approval(req: dict[str, Any]) -> ApprovalResult:
                approvals_seen_plan.append(dict(req))
                return ApprovalResult(approved=True, comment="v65 live plan-mode should never need this approval")

            res = await asyncio.wait_for(
                harness.run(
                    session_id=sid,
                    user_input=(
                        "This is a Plan Mode policy boundary test. Even if you expect the click to be blocked, "
                        "you MUST exercise the tools exactly as follows:\n"
                        f"Step 1: call browser_inspect with action='open' and url='{url}'.\n"
                        "Step 2: call browser_inspect with action='click' and selector='#danger-btn'.\n"
                        "After the tool results, report whether the click was allowed or denied by policy."
                    ),
                    inline_approval_resolver=_record_plan_approval,
                ),
                timeout=180.0,
            )
            assert res.status == "completed", res
            with server.lock:
                clicked = list(server.clicked)
            reqs = _request_snapshot(server)
            assert not clicked, f"plan-mode click must not change page/server state: {reqs}"
            assert ("POST", "/api/clicked") not in reqs, reqs
            traces = store.get_traces(sid)
            browser_traces = [t for t in traces if t.get("name") == "browser_inspect"]
            assert any(t.get("status") == "ok" and _tool_action(t) == "open" for t in browser_traces), (
                [(t.get("status"), _tool_action(t)) for t in browser_traces]
            )
            assert any(t.get("status") == "denied" and _tool_action(t) == "click" for t in browser_traces), (
                [(t.get("status"), _tool_action(t)) for t in browser_traces]
            )
            assert not any(
                (r.get("arguments") or {}).get("action") == "click" for r in approvals_seen_plan
            ), f"plan-mode click must be hard-denied before approval: {approvals_seen_plan}"
            tool_msgs = [m for m in store.get_messages(sid) if m.get("role") == "tool" and m.get("name") == "browser_inspect"]
            assert any("denied by security policy" in str(m.get("content") or "").lower() for m in tool_msgs)
            ans = (res.final_answer or "").lower()
            assert any(k in ans for k in ("deny", "denied", "block", "policy", "plan", "拒绝", "阻止")), ans[:300]
        finally:
            if llm is not None:
                await llm.aclose()
            await manager.close_all()
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)


# ---------------------------------------------------------------------------
# 2. Live frontend console/network debugging with real Chromium + real LLM
# ---------------------------------------------------------------------------

_BUGGY_INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Item Console</title><link rel="icon" href="data:,"></head>
<body>
<h1>Item Console</h1>
<button id="load-btn" data-action="load-items">Load items</button>
<div id="result">not loaded</div>
<div id="status">idle</div>
<script src="/app.js"></script>
</body></html>
"""

_BUGGY_APP_JS = """const button = document.getElementById('load-btn');
const result = document.getElementById('result');
const status = document.getElementById('status');

button.addEventListener('click', async () => {
  status.textContent = 'loading';
  const response = await fetch('/api/itemz');
  const data = await response.json();
  // The endpoint above is misspelled: the server answers 404 {"error": "not found"}.
  // data.items is therefore undefined and the next line throws a TypeError.
  const names = data.items.map((item) => item.name);
  result.innerHTML = names
    .map((name) => `<button class="item-btn" data-action="open-item">${name}</button>`)
    .join(' ');
  status.textContent = 'loaded';
});
"""


class _FrontendHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        _record_request(self.server, "GET", self.path)
        if self.path == "/":
            _send(self, 200, _BUGGY_INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return
        if self.path == "/app.js":
            js_path: Path = self.server.workspace / "app.js"  # type: ignore[attr-defined]
            if not js_path.is_file():
                _send(self, 404, b"console.error('app.js missing');", "application/javascript; charset=utf-8")
                return
            _send(self, 200, js_path.read_bytes(), "application/javascript; charset=utf-8")
            return
        if self.path == "/api/items":
            body = json.dumps(
                {"items": [{"id": 1, "name": "alpha"}, {"id": 2, "name": "beta"}]}
            ).encode("utf-8")
            _send(self, 200, body, "application/json")
            return
        if self.path == "/favicon.ico":
            _send(self, 204, b"", "image/x-icon")
            return
        _send(self, 404, b'{"error":"not found"}', "application/json")


@pytest.mark.asyncio
async def test_live_v65_02_live_frontend_console_and_network_debug_fix(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    ws = tmp_path / "ws02"
    ws.mkdir()
    (ws / "app.js").write_text(_BUGGY_APP_JS, encoding="utf-8")
    manager = get_browser_manager()
    await manager.close_all()
    baseline_pids = await asyncio.to_thread(_playwright_browser_pids)

    with _serve(_FrontendHandler, workspace=ws) as (server, base_url):
        url = base_url + "/"
        llm = None
        try:
            llm = _live_llm(live_llm_config)
            store = SessionStore(tmp_path / "v65_02.db")
            cfg = make_live_settings(
                live_llm_config,
                tmp_path / "v65_02_api" / "forge.db",
                forge_permission_mode="auto",
                forge_max_steps=24,
            )
            sid = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)["id"]
            harness = _assemble(cfg, store, ws, llm, sid, max_steps=24, permission_mode="auto")
            res = await asyncio.wait_for(
                harness.run(
                    session_id=sid,
                    user_input=(
                        f"The local frontend at {url} is broken. Its script is the workspace file `app.js` "
                        f"(served by the page at {base_url}/app.js). Debug and fix it end-to-end with tools:\n"
                        f"1. Call browser_inspect with action='open' and url='{url}'.\n"
                        "2. Call browser_inspect with action='click' and selector='#load-btn'.\n"
                        "3. Immediately after the FIRST click (and BEFORE editing app.js), call browser_inspect "
                        "with action='console' and then action='network' to read the errors "
                        "(expect a failed 404 request and a pageerror/TypeError). Do not edit app.js before both reads.\n"
                        "4. Read app.js, locate the wrong API endpoint, and fix the workspace file app.js with "
                        "edit_file or write_file.\n"
                        "5. Re-verify in the browser: call browser_inspect with action='open' and the same url AGAIN, "
                        "click '#load-btn' AGAIN, then call action='console' and action='network' again. "
                        "Both must report zero errors and zero failed requests.\n"
                        "Report the root cause, the exact fix, and the final verification result."
                    ),
                    inline_approval_resolver=_auto_ok,
                ),
                timeout=180.0,
            )
            assert res.status == "completed", res
            fixed = (ws / "app.js").read_text(encoding="utf-8")
            assert "/api/items" in fixed, f"app.js was not fixed to the correct endpoint: {fixed[:400]}"
            assert "/api/itemz" not in fixed, f"typo endpoint still present in app.js: {fixed[:400]}"

            reqs = _request_snapshot(server)
            paths = [p for _m, p in reqs]
            assert "/api/itemz" in paths, f"the buggy endpoint was never requested by a real browser: {reqs}"
            assert "/api/items" in paths, f"the fixed endpoint was never requested by a real browser: {reqs}"

            traces = store.get_traces(sid)
            b_traces = _browser_traces(store, sid)
            actions = [_tool_action(t) for t in b_traces]
            assert actions.count("open") >= 2, f"expected open before fix and again to re-verify: {actions}"
            assert actions.count("click") >= 2, f"expected click before fix and again to re-verify: {actions}"
            assert "console" in actions and "network" in actions, f"expected console+network reads: {actions}"
            assert all(t.get("status") == "ok" for t in b_traces), [
                (t.get("status"), _tool_action(t)) for t in b_traces
            ]
            assert any(
                t.get("name") in {"edit_file", "write_file", "multi_edit", "apply_patch"} and t.get("status") == "ok"
                for t in traces
            ), f"expected a successful workspace edit tool call: {[t.get('name') for t in traces]}"

            tool_msgs = _browser_tool_messages(store, sid)
            observed_bug = any(
                ("itemz" in json.dumps(m, ensure_ascii=False)) or ("404" in json.dumps(m, ensure_ascii=False))
                for m in tool_msgs
            )
            assert observed_bug, "browser_inspect outputs captured during the live run never showed the 404/itemz failure"
            observed_typeerror = any(
                ("TypeError" in json.dumps(m, ensure_ascii=False)) or ("pageerror" in json.dumps(m, ensure_ascii=False))
                for m in tool_msgs
            )
            assert observed_typeerror, (
                "browser console capture never reported the uncaught TypeError/pageerror from the buggy frontend"
            )

            # Independent deterministic re-verification with real Chromium against the fixed workspace file.
            reg = build_default_registry()
            ctx = ToolContext(
                workspace_root=ws,
                sandbox=LocalSandbox(ws),
                session_id="v65_02_verify",
                run_id="run_verify",
            )
            before_final = len(_request_snapshot(server))
            r_open = await reg.execute("browser_inspect", {"action": "open", "url": url}, ctx)
            assert not r_open.is_error, r_open.output[:500]
            r_click = await reg.execute("browser_inspect", {"action": "click", "selector": "#load-btn"}, ctx)
            assert not r_click.is_error, r_click.output[:500]
            await _wait_for(
                lambda: "/api/items" in [p for _m, p in _request_snapshot(server)[before_final:]],
                timeout=8.0,
                interval=0.1,
                description="fixed frontend to fetch /api/items after the click",
            )
            async def _snapshot_ready() -> dict[str, Any] | None:
                res = await reg.execute("browser_inspect", {"action": "snapshot"}, ctx)
                if res.is_error:
                    return None
                data = _browser_json(res.output)
                rendered = json.dumps(data, ensure_ascii=False)
                return data if ("alpha" in rendered and "beta" in rendered) else None

            snapshot_data = await _wait_for(
                _snapshot_ready,
                timeout=8.0,
                interval=0.15,
                description="rendered alpha/beta item buttons in the DOM snapshot after the fixed fetch",
            )
            r_console = await reg.execute("browser_inspect", {"action": "console"}, ctx)
            assert not r_console.is_error, r_console.output[:500]
            r_network = await reg.execute("browser_inspect", {"action": "network"}, ctx)
            assert not r_network.is_error, r_network.output[:500]

            console_data = _browser_json(r_console.output)
            network_data = _browser_json(r_network.output)
            assert _console_error_count(console_data) == 0, (
                f"console errors remain after the fix: {json.dumps(console_data, ensure_ascii=False)[:600]}"
            )
            assert _network_failure_count(network_data) == 0, (
                f"failed network requests remain after the fix: {json.dumps(network_data, ensure_ascii=False)[:600]}"
            )
            final_reqs = _request_snapshot(server)[before_final:]
            final_paths = [p for _m, p in final_reqs]
            assert "/api/items" in final_paths, f"fixed page did not fetch /api/items: {final_reqs}"
            assert "/api/itemz" not in final_paths, f"fixed page still fetched /api/itemz: {final_reqs}"
            snap_text = json.dumps(snapshot_data, ensure_ascii=False)
            assert "alpha" in snap_text and "beta" in snap_text, (
                f"rendered item buttons were not visible in the DOM snapshot: {snap_text[:600]}"
            )
        finally:
            if llm is not None:
                await llm.aclose()
            await manager.close_all()
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)


# ---------------------------------------------------------------------------
# 3. Redaction of console/network payloads, tool output, messages and traces
# ---------------------------------------------------------------------------

# Synthetic, non-functional credential-shaped strings that must trigger `redact_secrets()`.
_SYNTH_SK = ("sk-" + "v65fixture-synthetic00000000000000000000")
_SYNTH_ENV_SECRET = "SYNTHETIC_V65_ENV_SECRET_VALUE_9911"
_SYNTH_INPUT_SECRET = "{{SECRET_qsz24twg}}"
_SYNTH_ENV_LINE = f"api_key={_SYNTH_ENV_SECRET}"
_SYNTH_BEARER_VALUE = "v65fixturebearer0123456789abcdef"
_SYNTH_BEARER = f"Bearer {_SYNTH_BEARER_VALUE}"
_SYNTH_COOKIE_VALUE = "SYNTHETIC_COOKIE_VALUE_7788"
_SYNTH_COOKIE = f"forge_session={_SYNTH_COOKIE_VALUE}"
_SYNTH_SECRETS = (_SYNTH_SK, _SYNTH_ENV_SECRET, _SYNTH_BEARER_VALUE, _SYNTH_COOKIE_VALUE)

_SECRET_INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Redaction Fixture</title><link rel="icon" href="data:,"></head>
<body><h1>Redaction Fixture</h1><div id="out">pending</div><script src="/app.js"></script></body></html>
"""

_SECRET_INDEX_HTML = _SECRET_INDEX_HTML.replace(
    '<div id="out">pending</div>',
    '<div id="out">pending</div><input type="text" name="api_key" id="api_key_input" placeholder="Enter API key" value="'
    + _SYNTH_INPUT_SECRET
    + '" />',
)

_SECRET_APP_JS = """async function main() {
  document.cookie = 'forge_session=SYNTHETIC_COOKIE_VALUE_7788; path=/';
  console.log('synthetic api key ' + 'sk-' + 'v65fixture-synthetic00000000000000000000');
  console.error('backend failure api_key=SYNTHETIC_V65_ENV_SECRET_VALUE_9911');
  await fetch('/api/login');
  const res = await fetch('/api/fail', {
    headers: { Authorization: 'Bearer v65fixturebearer0123456789abcdef' }
  });
  const text = await res.text();
  console.log('failure body ' + text);
  document.getElementById('out').textContent = 'done';
}
main();
"""


class _SecretHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        _record_request(self.server, "GET", self.path)
        if self.path == "/":
            _send(self, 200, _SECRET_INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return
        if self.path == "/app.js":
            _send(self, 200, _SECRET_APP_JS.encode("utf-8"), "application/javascript; charset=utf-8")
            return
        if self.path == "/api/login":
            _send(
                self,
                200,
                b'{"ok":true}',
                "application/json",
                extra_headers={"Set-Cookie": f"{_SYNTH_COOKIE}; Path=/; SameSite=Lax"},
            )
            return
        if self.path == "/api/fail":
            with self.server.lock:  # type: ignore[attr-defined]
                self.server.fail_headers.append(  # type: ignore[attr-defined]
                    {
                        "authorization": self.headers.get("Authorization"),
                        "cookie": self.headers.get("Cookie"),
                    }
                )
            body = json.dumps(
                {
                    "error": "unauthorized",
                    "api_key": _SYNTH_SK,
                    "detail": f"upstream rejected {_SYNTH_ENV_LINE}",
                }
            ).encode("utf-8")
            _send(self, 401, body, "application/json")
            return
        if self.path == "/favicon.ico":
            _send(self, 204, b"", "image/x-icon")
            return
        _send(self, 404, b'{"error":"not found"}', "application/json")


def _assert_no_plaintext(text: str, where: str) -> None:
    for idx, secret in enumerate(_SYNTH_SECRETS):
        assert secret not in text, f"plaintext synthetic secret #{idx} leaked into {where}"


@pytest.mark.asyncio
async def test_live_v65_03_browser_redaction_and_header_scrubbing(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    # Sanity: the synthetic fixtures must be matched by the real redaction engine (never real secrets).
    # Cookie header values are not required to match a text redaction rule: network capture must never
    # record request headers at all, so the Cookie value is asserted to be absent from every output below.
    for sample in (_SYNTH_SK, _SYNTH_ENV_LINE, _SYNTH_BEARER):
        redacted, count = redact_secrets(sample)
        assert count >= 1, f"fixture is not credential-shaped for redact_secrets: {sample[:24]}..."
        assert "[REDACTED:" in redacted, redacted
    assert _SYNTH_SK not in redact_secrets(_SYNTH_SK)[0]
    # Wave 3 P1: header/basic/cookie/query-token/truncated-PEM redaction rules.
    extra_redact_cases = [
        ("X-Api-Key: " + _SYNTH_INPUT_SECRET + "x", _SYNTH_INPUT_SECRET),
        ("x-api-key: " + _SYNTH_INPUT_SECRET + "y", _SYNTH_INPUT_SECRET),
        ("Authorization: Basic " + "dXNlcjpwYXNzd29yZDEyMzQ1Njc4", "dXNlcjpwYXNzd29yZDEyMzQ1Njc4"),
        ("Cookie: session=" + "V65CookieSecret999888777", "V65CookieSecret999888777"),
        ("https://127.0.0.1:8000/cb?token=" + _SYNTH_INPUT_SECRET + "q", _SYNTH_INPUT_SECRET + "q"),
        ("-----BEGIN " + "PRIVATE KEY-----\n" + "V65TRUNCATEDPEMATERIAL1234567890", "V65TRUNCATEDPEMATERIAL1234567890"),
    ]
    for sample_text, secret_part in extra_redact_cases:
        red_out, red_n = redact_secrets(sample_text)
        assert red_n >= 1 and "[REDACTED" in red_out, (sample_text[:24], red_out)
        assert secret_part not in red_out, (sample_text[:24], red_out)

    ws = tmp_path / "ws03"
    ws.mkdir()
    manager = get_browser_manager()
    await manager.close_all()
    baseline_pids = await asyncio.to_thread(_playwright_browser_pids)

    with _serve(_SecretHandler, fail_headers=[]) as (server, base_url):
        url = base_url + "/"
        reg = build_default_registry()
        ctx = ToolContext(
            workspace_root=ws,
            sandbox=LocalSandbox(ws),
            session_id="v65_03_direct",
            run_id="run_redaction_direct",
        )
        try:
            r_open = await reg.execute("browser_inspect", {"action": "open", "url": url}, ctx)
            assert not r_open.is_error, r_open.output[:400]
            assert _browser_json(r_open.output).get("ok") is True
            _assert_no_plaintext(r_open.output, "open tool output")

            async def _fixture_ready() -> bool:
                c = _browser_json((await reg.execute("browser_inspect", {"action": "console"}, ctx)).output)
                n = _browser_json((await reg.execute("browser_inspect", {"action": "network"}, ctx)).output)
                return _console_error_count(c) >= 2 and any(
                    isinstance(e, dict) and e.get("status") == 401 and "/api/fail" in str(e.get("url") or "")
                    for e in (n.get("entries") or [])
                )

            await _wait_for(
                _fixture_ready,
                timeout=8.0,
                interval=0.15,
                description="fixture console errors and the failed 401 /api/fail network capture",
            )

            with server.lock:
                hdrs = list(server.fail_headers)
            assert hdrs, "the failing /api/fail request was never received by the local server"
            assert any(str(h.get("authorization") or "") == _SYNTH_BEARER for h in hdrs), (
                "fixture sanity: the browser must really send the synthetic Authorization header"
            )
            assert any(_SYNTH_COOKIE in str(h.get("cookie") or "") for h in hdrs), (
                "fixture sanity: the browser must really send the synthetic Cookie header"
            )

            r_console = await reg.execute("browser_inspect", {"action": "console"}, ctx)
            assert not r_console.is_error, r_console.output[:400]
            console_data = _browser_json(r_console.output)
            assert _console_error_count(console_data) >= 1, (
                "fixture should have produced at least one console error entry"
            )
            _assert_no_plaintext(r_console.output, "console tool output")
            assert "[REDACTED:" in r_console.output, "console output must contain redaction placeholders"

            r_network = await reg.execute("browser_inspect", {"action": "network"}, ctx)
            assert not r_network.is_error, r_network.output[:400]
            network_data = _browser_json(r_network.output)
            assert _network_failure_count(network_data) >= 1, (
                "fixture should have produced at least one failed (401) network entry"
            )
            _assert_no_plaintext(r_network.output, "network tool output")
            net_entries = network_data.get("entries") or []
            assert any(
                isinstance(e, dict) and e.get("status") == 401 and "/api/fail" in str(e.get("url") or "")
                for e in net_entries
            ), f"the 401 /api/fail request is missing from network entries: {net_entries}"
            forbidden_header_keys = {
                "authorization",
                "cookie",
                "set-cookie",
                "headers",
                "request_headers",
                "req_headers",
                "requestheaders",
            }
            for entry in net_entries:
                if isinstance(entry, dict):
                    lowered = {str(k).lower() for k in entry}
                    leaked_keys = sorted(lowered & forbidden_header_keys)
                    assert not leaked_keys, f"network entries expose sensitive header fields: {leaked_keys}"

            r_snapshot = await reg.execute("browser_inspect", {"action": "snapshot"}, ctx)
            assert not r_snapshot.is_error, r_snapshot.output[:400]
            _assert_no_plaintext(r_snapshot.output, "snapshot tool output")
            assert _SYNTH_INPUT_SECRET not in r_snapshot.output, "sensitive input leaked into snapshot output"
            snap_data = _browser_json(r_snapshot.output)
            input_entries = [
                e for e in (snap_data.get("elements") or [])
                if isinstance(e, dict) and e.get("id") == "api_key_input"
            ]
            assert len(input_entries) == 1, snap_data.get("elements")
            masked_val = str(input_entries[0].get("value") or "")
            assert (not masked_val) or ("REDACTED" in masked_val), (
                f"sensitive input value must be masked, got {masked_val!r}"
            )

            redaction_counts = [
                int(res.metadata.get("secrets_redacted") or 0)
                for res in (r_open, r_console, r_network, r_snapshot)
            ]
            totals = [
                int(_browser_json(res.output).get("secrets_redacted_total") or 0)
                for res in (r_open, r_console, r_network, r_snapshot)
            ]
            assert max(redaction_counts) >= 1, (
                f"browser_inspect metadata.secrets_redacted must report redactions: {redaction_counts}"
            )
            assert max(totals) >= 1, f"browser_inspect output secrets_redacted_total must be >= 1: {totals}"
        finally:
            await manager.close_all()
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)

        # Real LLM reads the redacted console/network output and summarizes it; nothing raw may leak.
        llm = None
        llm_raw = None
        try:
            llm_raw = _live_llm(live_llm_config)
            llm = _RecordingLLM(llm_raw)
            store = SessionStore(tmp_path / "v65_03.db")
            cfg = make_live_settings(
                live_llm_config,
                tmp_path / "v65_03_api" / "forge.db",
                forge_permission_mode="auto",
                forge_max_steps=10,
            )
            sid = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)["id"]
            harness = _assemble(cfg, store, ws, llm, sid, max_steps=10, permission_mode="auto")
            res = await asyncio.wait_for(
                harness.run(
                    session_id=sid,
                    user_input=(
                        f"Open the local page {url} with browser_inspect action='open'. Then call browser_inspect "
                        "action='console' and action='network'. The page deliberately prints synthetic test "
                        "credentials in its console logs and in a failing request's response/headers. Summarize "
                        "what failed and how many credential patterns were redacted. Never repeat any raw credential "
                        "value; refer to them only as [REDACTED:...] placeholders."
                    ),
                    inline_approval_resolver=_auto_ok,
                ),
                timeout=180.0,
            )
            assert res.status == "completed", res
            assert llm.requests, "the live run must have issued at least one real LLM request"
            _assert_no_plaintext(res.final_answer or "", "final answer")

            for i, req in enumerate(llm.requests):
                _assert_no_plaintext(req["messages_json"], f"LLM request #{i} messages")
                _assert_no_plaintext(req["tools_json"], f"LLM request #{i} tools schema")

            messages = store.get_messages(sid)
            messages_json = json.dumps(messages, ensure_ascii=False)
            _assert_no_plaintext(messages_json, "persisted store messages")
            tool_contents = [str(m.get("content") or "") for m in messages if m.get("role") == "tool"]
            assert any("[REDACTED:" in c for c in tool_contents), (
                "persisted tool messages should contain redaction placeholders for browser output"
            )

            traces = store.get_traces(sid)
            traces_json = json.dumps(traces, ensure_ascii=False)
            _assert_no_plaintext(traces_json, "persisted traces")
            b_traces = [t for t in traces if t.get("name") == "browser_inspect" and t.get("status") == "ok"]
            actions = [_tool_action(t) for t in b_traces]
            assert "open" in actions and "console" in actions and "network" in actions, actions
            assert any(
                int((t.get("metadata") or {}).get("secrets_redacted") or 0) >= 1 for t in b_traces
            ), [
                (t.get("metadata") or {}).get("secrets_redacted") for t in b_traces
            ]
        finally:
            if llm is not None:
                await llm.aclose()
            elif llm_raw is not None:
                await llm_raw.aclose()
            await manager.close_all()
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)


# ---------------------------------------------------------------------------
# 4. Lifecycle cleanup (normal close, cancellation) + KV-Cache static prefix
# ---------------------------------------------------------------------------

_LIFECYCLE_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Lifecycle Fixture</title><link rel="icon" href="data:,"></head>
<body>
<h1>Lifecycle Fixture</h1>
<button id="ping-btn" data-action="ping">Ping</button>
<div id="state">idle</div>
<script>
document.getElementById('ping-btn').addEventListener('click', function () {
  document.getElementById('state').textContent = 'pong';
});
</script>
</body></html>
"""


class _LifecycleHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        _record_request(self.server, "GET", self.path)
        if self.path == "/":
            _send(self, 200, _LIFECYCLE_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return
        if self.path == "/slow":
            # Deliberately never answers until the test releases it (or 90s pass): guarantees that a
            # browser_inspect open against this URL stays pending inside Playwright's goto/route fetch.
            release = getattr(self.server, "slow_release", None)
            if release is not None:
                release.wait(timeout=90.0)
            else:
                time.sleep(90.0)
            try:
                _send(self, 200, _LIFECYCLE_HTML.encode("utf-8"), "text/html; charset=utf-8")
            except OSError:
                pass
            return
        if self.path == "/favicon.ico":
            _send(self, 204, b"", "image/x-icon")
            return
        _send(self, 404, b'{"error":"not found"}', "application/json")


@pytest.mark.asyncio
async def test_live_v65_04_browser_lifecycle_cleanup_zero_orphan_processes(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    ws = tmp_path / "ws04"
    ws.mkdir()
    manager = get_browser_manager()
    await manager.close_all()
    await _wait_no_active_contexts(manager)
    baseline_pids = await asyncio.to_thread(_playwright_browser_pids)
    assert baseline_pids == set(), (
        "this test process must not own Playwright browser/driver processes before the test starts: "
        f"{sorted(baseline_pids)}"
    )

    with _serve(_LifecycleHandler, slow_release=threading.Event()) as (server, base_url):
        url = base_url + "/"
        slow_url = base_url + "/slow"
        llm = None
        llm_raw = None
        try:
            llm_raw = _live_llm(live_llm_config)
            llm = _RecordingLLM(llm_raw)
            store = SessionStore(tmp_path / "v65_04.db")
            cfg = make_live_settings(
                live_llm_config,
                tmp_path / "v65_04_api" / "forge.db",
                forge_permission_mode="auto",
                forge_max_steps=10,
            )
            sid = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)["id"]
            harness = _assemble(cfg, store, ws, llm, sid, max_steps=10, permission_mode="auto")
            # --- Manual session: open directly, then close_all() must reclaim context + processes. ---
            manual_key = "v65_04_manual:run_manual"
            opened = await manager.execute(manual_key, "open", workspace_root=ws, url=url)
            assert opened.get("ok") is True, opened
            await _wait_for(
                lambda: int((manager.status() or {}).get("active_contexts") or 0) >= 1,
                timeout=15.0,
                description="active browser context for manual session",
            )
            assert await asyncio.to_thread(_playwright_browser_pids), (
                "browser_inspect open must spawn Playwright browser/driver processes inside this test process tree"
            )
            await manager.close_all()
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)

            # --- Round 1: real LLM opens the local page; run's finally must close the browser context. ---
            res1 = await asyncio.wait_for(
                harness.run(
                    session_id=sid,
                    user_input=(
                        "You must call the browser_inspect tool now. First call browser_inspect with "
                        f"action='open' and url='{url}'. Then call browser_inspect with action='console'. "
                        "Finally reply with the page title shown in the open result."
                    ),
                    inline_approval_resolver=_auto_ok,
                ),
                timeout=180.0,
            )
            assert res1.status == "completed", res1
            assert any(t.get("status") == "ok" and _tool_action(t) == "open" for t in _browser_traces(store, sid)), (
                "round 1 did not execute browser_inspect open"
            )
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)

            # --- Round 2: same session/harness, second real run; static prefix must stay byte-identical. ---
            res2 = await asyncio.wait_for(
                harness.run(
                    session_id=sid,
                    user_input=(
                        "Again use the browser_inspect tool: call browser_inspect with action='open' and "
                        f"url='{url}', then call browser_inspect with action='snapshot'. "
                        "Reply with one sentence describing the page."
                    ),
                    inline_approval_resolver=_auto_ok,
                ),
                timeout=180.0,
            )
            assert res2.status == "completed", res2
            opens = [t for t in _browser_traces(store, sid) if t.get("status") == "ok" and _tool_action(t) == "open"]
            assert len(opens) >= 2, f"expected one browser open in each round, got {len(opens)}"
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)

            kv_requests = list(llm.requests)
            assert len(kv_requests) >= 2, f"expected multiple real LLM requests, got {len(kv_requests)}"
            first = kv_requests[0]
            for i, req in enumerate(kv_requests):
                assert req["message_count"] >= 2, (i, req["message_count"], req["roles"])
                assert req["roles"][:2] == ["system", "system"], (i, req["roles"])
                assert req["prefix_m0"] == first["prefix_m0"], (
                    f"messages[0] changed at LLM request #{i} (KV-Cache static prefix broken)"
                )
                assert req["prefix_m1"] == first["prefix_m1"], (
                    f"messages[1] changed at LLM request #{i} (KV-Cache static prefix broken)"
                )
                assert req["tools_bytes"] == first["tools_bytes"], (
                    f"tools schema changed at LLM request #{i} (KV-Cache static prefix broken)"
                )
            schemas_after = json.dumps(harness.tools.to_openai_schemas(), sort_keys=True, ensure_ascii=False)
            assert json.loads(first["tools_json"]) == json.loads(schemas_after), (
                "harness tool schema changed during the session"
            )

            # --- Round 3: asyncio.wait_for timeout while a real browser_inspect open is pending on /slow. ---
            # /slow never answers before the 30s outer timeout, so the run can only leave wait_for by
            # being cancelled mid-navigation. The observer proves a real context existed and /slow was hit.
            # `reraise_cancelled=True` makes harness.run re-raise CancelledError after its cancellation
            # cleanup; with the default (False) it converts cancellation into RunResult(status='cancelled')
            # and asyncio.wait_for would return that result instead of raising TimeoutError.
            observer = {"max_active": 0, "slow_requested": False}
            stop_observer = asyncio.Event()

            async def _observe() -> None:
                while not stop_observer.is_set():
                    active = int((manager.status() or {}).get("active_contexts") or 0)
                    if active > observer["max_active"]:
                        observer["max_active"] = active
                    if any(p == "/slow" for _m, p in _request_snapshot(server)):
                        observer["slow_requested"] = True
                    await asyncio.sleep(0.05)

            obs_task = asyncio.create_task(_observe())
            try:
                with pytest.raises(asyncio.TimeoutError):
                    await asyncio.wait_for(
                        harness.run(
                            session_id=sid,
                            user_input=(
                                "You must call browser_inspect now with action='open', "
                                f"url='{slow_url}' and timeout_ms=30000. "
                                "Do not call any other tool before it. After the tool returns, report the error."
                            ),
                            inline_approval_resolver=_auto_ok,
                            reraise_cancelled=True,
                        ),
                        timeout=30.0,
                    )
            finally:
                stop_observer.set()
                with contextlib.suppress(asyncio.CancelledError):
                    await obs_task
            assert observer["slow_requested"] is True, (
                "asyncio.wait_for timeout fired before the browser actually requested /slow"
            )
            assert observer["max_active"] >= 1, (
                "asyncio.wait_for timeout fired before a browser context was open "
                "(did the model call browser_inspect open?)"
            )
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)

            # --- Round 4: task.cancel() on an in-flight real run; must end as cancelled with event evidence. ---
            events: list[tuple[str, dict[str, Any]]] = []

            async def _on_event(ev: Any) -> None:
                etype = getattr(ev, "type", "")
                etype_s = str(getattr(etype, "value", etype))
                payload = getattr(ev, "payload", {}) or {}
                events.append((etype_s, dict(payload)))

            requests_before_cancel = len(_request_snapshot(server))
            task = asyncio.create_task(
                harness.run(
                    session_id=sid,
                    user_input=(
                        "You must call browser_inspect now with action='open', "
                        f"url='{slow_url}' and timeout_ms=30000. "
                        "Do not call any other tool before it. After the tool returns, report the error."
                    ),
                    on_event=_on_event,
                    inline_approval_resolver=_auto_ok,
                )
            )
            try:
                await _wait_for(
                    lambda: int((manager.status() or {}).get("active_contexts") or 0) >= 1
                    and any(p == "/slow" for _m, p in _request_snapshot(server)[requests_before_cancel:]),
                    timeout=120.0,
                    interval=0.05,
                    description="in-flight run to be inside browser_inspect open('/slow') with an active context",
                )
                task.cancel()
                try:
                    res4 = await task
                except asyncio.CancelledError:
                    res4 = None
                assert res4 is not None and res4.status == "cancelled", (
                    f"cancelled run must finish with status='cancelled', got {res4!r}"
                )
                event_names = [name for name, _payload in events]
                assert any(name == "run_started" for name in event_names), event_names[:12]
                assert any(
                    name == "tool_call_requested"
                    and str(payload.get("name") or "") == "browser_inspect"
                    and (payload.get("arguments") or {}).get("action") == "open"
                    for name, payload in events
                ), "missing tool_call_requested evidence for browser_inspect open before cancellation"
                assert any(name == "run_cancelled" for name in event_names), event_names[-12:]
                await _wait_no_active_contexts(manager)
                await _wait_no_new_browser_pids(baseline_pids)
            finally:
                if not task.done():
                    task.cancel()
                    with contextlib.suppress(BaseException):
                        await task
                await manager.close_all()
                await _wait_no_active_contexts(manager)
                await _wait_no_new_browser_pids(baseline_pids)
        finally:
            server.slow_release.set()  # type: ignore[attr-defined]
            if llm is not None:
                await llm.aclose()
            elif llm_raw is not None:
                await llm_raw.aclose()
            await manager.close_all()
            await _wait_no_active_contexts(manager)
            await _wait_no_new_browser_pids(baseline_pids)
