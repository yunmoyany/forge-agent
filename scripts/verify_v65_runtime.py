#!/usr/bin/env python3
"""v0.65.0 independent Playwright / browser_session runtime verification.

Uses the shared project venv, real local Chromium, and ephemeral local HTTP servers only.
Never calls a real LLM and never contacts an external network endpoint.

Run:
    D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe scripts\verify_v65_runtime.py
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_SYNTHETIC_KEY = "sk-" + "proj-" + "v65RedactionProbe" + "0123456789ABCDEF"
_SYNTHETIC_TOKEN = "v65ProbeBearerToken" + "0123456789ABCDEF"
_SYNTHETIC_COOKIE = "v65ProbeCookie" + "0123456789ABCDEF"

_PNG_1X1 = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\xcf"
    b"\xc0\xf0\x1f\x00\x05\x00\x01\xff\x89\x99=\x1d\x00\x00\x00\x00IEND\xaeB`\x82"
)


class Probe:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def add(self, name: str, ok: bool, detail: str = "", *, warn: bool = False) -> bool:
        status = "WARN" if warn and not ok else ("PASS" if ok else "FAIL")
        row = {"name": name, "status": status, "detail": detail}
        self.rows.append(row)
        print(f"[{status}] {name}: {detail}", flush=True)
        return ok

    def fail(self, name: str, detail: str) -> None:
        self.add(name, False, detail)

    @property
    def failures(self) -> list[dict[str, Any]]:
        return [r for r in self.rows if r["status"] == "FAIL"]


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:  # noqa: ARG002
        return


class _State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.hits: Counter[str] = Counter()
        self.requests: list[tuple[str, str]] = []

    def hit(self, server_name: str, path: str) -> None:
        with self.lock:
            self.hits[f"{server_name}:{path}"] += 1
            self.requests.append((server_name, path))

    def count(self, server_name: str) -> int:
        with self.lock:
            return sum(n for k, n in self.hits.items() if k.startswith(server_name + ":"))


def _make_handler(state: _State, server_name: str, other_port_box: list[int]):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # silence test server logs
            return

        def _send(self, status: int, body: bytes, content_type: str, headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            state.hit(server_name, path)
            if server_name == "other":
                if path == "/pixel.png":
                    self._send(200, _PNG_1X1, "image/png")
                else:
                    self._send(200, b"<html><body>outside</body></html>", "text/html; charset=utf-8")
                return

            if path == "/":
                other_port = other_port_box[0]
                html = f"""<!doctype html>
<html><head><title>V65 Probe Page</title></head><body>
<h1>V65 Probe</h1>
<input id="name" name="name" placeholder="name">
<button id="btn" data-action="go" role="button">Go</button>
<div id="status" role="status">idle</div>
<img id="ext" src="http://127.0.0.1:{other_port}/pixel.png" alt="ext">
<script>
document.getElementById('btn').addEventListener('click', () => {{
  console.log('probe-click-log');
  console.warn('probe-click-warn');
  document.getElementById('status').textContent = 'clicked:' + document.getElementById('name').value;
  fetch('/api/missing?from=btn').then(r => console.error('probe-http-status:' + r.status));
  setTimeout(() => {{ throw new TypeError('probe-type-error'); }}, 0);
}});
</script></body></html>"""
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/secret":
                secret_headers = json.dumps(
                    {
                        "Authorization": "Bearer " + _SYNTHETIC_TOKEN,
                        "Cookie": _SYNTHETIC_COOKIE
                    }
                )
                html = f"""<!doctype html>
<html><head><title>V65 Secret Probe</title></head><body>
<div id="secret">{_SYNTHETIC_KEY}</div>
<script>
console.error('leak {_SYNTHETIC_KEY}');
fetch('/api/fail', {{method: 'GET', headers: {secret_headers}}});
</script></body></html>"""
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/slow":
                time.sleep(3.5)
                self._send(200, b"<html><head><title>Slow</title></head><body>slow</body></html>", "text/html; charset=utf-8")
                return
            if path == "/api/missing":
                self._send(404, b'{"error":"missing"}', "application/json")
                return
            if path == "/api/fail":
                self._send(500, b'{"error":"fail"}', "application/json")
                return
            if path == "/redirect":
                other_port = other_port_box[0]
                self._send(
                    302,
                    b"",
                    "text/plain",
                    {"Location": f"http://127.0.0.1:{other_port}/outside"},
                )
                return
            self._send(404, b"not found", "text/plain")

    return Handler


def _start_servers(state: _State) -> tuple[_Server, _Server, int, int, list[threading.Thread]]:
    other_port_box: list[int] = [0]
    other = _Server(("127.0.0.1", 0), _make_handler(state, "other", other_port_box))
    other_port = other.server_address[1]
    other_port_box[0] = other_port
    main = _Server(("127.0.0.1", 0), _make_handler(state, "main", other_port_box))
    main_port = main.server_address[1]
    threads = []
    for srv in (other, main):
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        threads.append(t)
    return main, other, main_port, other_port, threads


def _png_info(data: bytes) -> tuple[int, int]:
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ValueError("not a PNG with IHDR")
    width, height = struct.unpack(">II", data[16:24])
    return int(width), int(height)


def _list_processes() -> list[dict[str, Any]]:
    if sys.platform == "win32":
        ps = (
            "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine "
            "| ConvertTo-Json -Compress"
        )
        try:
            proc = subprocess.run(
                ["pwsh", "-NoProfile", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=20,
                encoding="utf-8",
                errors="replace",
            )
            raw = (proc.stdout or "").strip()
            if not raw:
                return []
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = [parsed]
            out = []
            for row in parsed:
                out.append(
                    {
                        "pid": int(row.get("ProcessId") or 0),
                        "ppid": int(row.get("ParentProcessId") or 0),
                        "name": str(row.get("Name") or ""),
                        "cmd": str(row.get("CommandLine") or ""),
                    }
                )
            return out
        except Exception:
            return []
    try:
        proc = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,comm=,args="],
            capture_output=True,
            text=True,
            timeout=10,
            encoding="utf-8",
            errors="replace",
        )
        out = []
        for line in proc.stdout.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) >= 3 and parts[0].isdigit():
                out.append(
                    {
                        "pid": int(parts[0]),
                        "ppid": int(parts[1]),
                        "name": parts[2],
                        "cmd": parts[3] if len(parts) > 3 else "",
                    }
                )
        return out
    except Exception:
        return []


def _is_browser_proc(p: dict[str, Any]) -> bool:
    name = (p.get("name") or "").lower()
    cmd = (p.get("cmd") or "").lower()
    if any(k in name for k in ("chrome", "chromium", "headless_shell", "headless-shell")):
        return True
    if "node" in name and "playwright" in cmd:
        return True
    return False


def _descendants(procs: list[dict[str, Any]], root_pid: int) -> list[dict[str, Any]]:
    by_parent: dict[int, list[dict[str, Any]]] = {}
    for p in procs:
        by_parent.setdefault(p["ppid"], []).append(p)
    found: list[dict[str, Any]] = []
    stack = [root_pid]
    seen: set[int] = {root_pid}
    while stack:
        cur = stack.pop()
        for child in by_parent.get(cur, []):
            if child["pid"] not in seen:
                seen.add(child["pid"])
                found.append(child)
                stack.append(child["pid"])
    return found


def _owned_browser_procs(baseline_pids: set[int]) -> list[dict[str, Any]]:
    procs = _list_processes()
    desc = _descendants(procs, os.getpid())
    # Strictly attribute processes by ancestry from this probe process. This avoids
    # false positives from unrelated Playwright sessions running in parallel on the host.
    return [p for p in desc if _is_browser_proc(p)]


async def _wait_until(predicate, timeout: float = 5.0, interval: float = 0.2) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(interval)
    return bool(predicate())


def _proc_summary(procs: list[dict[str, Any]]) -> str:
    if not procs:
        return "none"
    return ", ".join(f"{p['name']}#{p['pid']}" for p in procs[:8])


def _find_session_map(manager: Any) -> tuple[str | None, dict[str, Any] | None]:
    for name in ("_sessions", "sessions", "_contexts", "contexts", "_browser_sessions"):
        val = getattr(manager, name, None)
        if isinstance(val, dict):
            return name, val
    try:
        attrs = vars(manager)
    except TypeError:
        attrs = {}
    for name, val in attrs.items():
        if isinstance(val, dict) and ("session" in name.lower() or "context" in name.lower()):
            return name, val
    return None, None


def _session_keys(manager: Any) -> list[str] | None:
    _name, mapping = _find_session_map(manager)
    if mapping is None:
        return None
    return sorted(str(k) for k in mapping.keys())


def _json(result: Any) -> str:
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except Exception:
        return str(result)


async def _execute(manager: Any, key: str, action: str, ws: Path, **kwargs: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "workspace_root": ws,
        "url": kwargs.pop("url", ""),
        "selector": kwargs.pop("selector", ""),
        "text": kwargs.pop("text", ""),
        "timeout_ms": kwargs.pop("timeout_ms", 5000),
        "full_page": kwargs.pop("full_page", False),
    }
    payload.update(kwargs)
    return await manager.execute(key, action, **payload)


async def _check_playwright_direct(probe: Probe, baseline_pids: set[int]) -> None:
    try:
        from playwright.async_api import async_playwright
    except Exception as exc:
        probe.fail("playwright_import", f"{type(exc).__name__}: {exc}")
        return
    pw = None
    browser = None
    try:
        pw = await async_playwright().start()
        browser = await pw.chromium.launch(headless=True, args=["--disable-dev-shm-usage"])
        page = await browser.new_page()
        await page.set_content(
            "<title>Direct</title><button id='b' onclick=\"this.textContent='ok'\">go</button>"
        )
        await page.click("#b")
        text = (await page.text_content("#b")) or ""
        version = browser.version
        probe.add("playwright_launch", text == "ok", f"chromium={version}")
    except Exception as exc:
        probe.fail("playwright_launch", f"{type(exc).__name__}: {exc}")
    finally:
        if browser is not None:
            try:
                await browser.close()
            except Exception:
                pass
        if pw is not None:
            try:
                await pw.stop()
            except Exception:
                pass
    await asyncio.sleep(0.4)
    left = [p for p in _owned_browser_procs(baseline_pids) if p["pid"] not in baseline_pids]
    probe.add("playwright_direct_cleanup", not left, f"remaining={_proc_summary(left)}")


async def _check_degradation(probe: Probe, ws: Path, base_url: str) -> None:
    code = r"""
import asyncio, json, sys
repo, ws, url = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, repo)
class BlockPlaywright:
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "playwright" or fullname.startswith("playwright."):
            raise ImportError("simulated missing playwright for degradation probe")
sys.meta_path.insert(0, BlockPlaywright())
try:
    from forge_agent.core import browser_session as bs
except Exception as exc:
    print(json.dumps({"stage": "import", "ok": False, "error": type(exc).__name__ + ": " + str(exc)}))
    raise SystemExit(0)
async def main():
    mgr = bs.get_browser_manager()
    try:
        try:
            res = await mgr.execute("degrade", "open", workspace_root=ws, url=url, timeout_ms=2000)
            print(json.dumps({"stage": "execute", "ok": True, "result": res}, ensure_ascii=False, default=str))
        except Exception as exc:
            print(json.dumps({
                "stage": "execute",
                "ok": False,
                "error": type(exc).__name__ + ": " + str(exc),
                "is_unavailable": isinstance(exc, getattr(bs, "BrowserUnavailableError", ())),
            }, ensure_ascii=False, default=str))
    finally:
        try:
            await mgr.close_all()
        except Exception:
            pass
asyncio.run(main())
"""
    try:
        proc = subprocess.run(
            [sys.executable, "-c", code, str(REPO_ROOT), str(ws), base_url + "/"],
            capture_output=True,
            text=True,
            timeout=30,
            encoding="utf-8",
            errors="replace",
        )
        lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
        payload = json.loads(lines[-1]) if lines else {}
        if payload.get("stage") == "import":
            probe.fail("graceful_degradation", f"module import crashed: {payload.get('error')}")
            return
        if payload.get("ok") is True:
            res = payload.get("result") or {}
            ok = res.get("ok") is False and any(
                k in _json(res).lower() for k in ("playwright", "install", "unavailable")
            )
            probe.add("graceful_degradation", ok, f"execute returned: {_json(res)[:240]}")
            return
        err = str(payload.get("error") or "")
        ok = bool(payload.get("is_unavailable")) and any(
            k in err.lower() for k in ("playwright", "install", "unavailable")
        )
        probe.add(
            "graceful_degradation",
            ok,
            f"stage={payload.get('stage')} error={err[:240]}",
        )
    except Exception as exc:
        probe.fail("graceful_degradation", f"probe failed: {type(exc).__name__}: {exc}")


async def _check_manager(probe: Probe, ws: Path, base_url: str, other_base: str, state: _State, baseline_pids: set[int]) -> None:
    try:
        from forge_agent.core import browser_session as bs
    except Exception as exc:
        probe.fail("browser_session_import", f"{type(exc).__name__}: {exc}")
        return

    manager = bs.get_browser_manager()
    try:
        await manager.close_all()
    except Exception:
        pass
    await asyncio.sleep(0.2)

    # ---- basic 8-action workflow ----
    try:
        opened = await _execute(manager, "main", "open", ws, url=base_url + "/", timeout_ms=10000)
    except Exception as exc:
        probe.fail("browser_open", f"{type(exc).__name__}: {exc}")
        return
    ok_open = isinstance(opened, dict) and opened.get("ok") is True
    probe.add("browser_open", ok_open, f"title={opened.get('title')!r} keys={sorted(opened.keys())}")
    if not ok_open:
        return
    blocked = int(opened.get("blocked_requests") or 0)
    ext_hits = state.count("other")
    probe.add(
        "same_origin_route_blocks_cross_port_image",
        blocked >= 1 and ext_hits == 0,
        f"blocked_requests={blocked} external_server_hits={ext_hits}",
    )

    snap = await _execute(manager, "main", "snapshot", ws, timeout_ms=5000)
    snap_text = _json(snap)
    snap_payload = snap.get("snapshot") if isinstance(snap, dict) else None
    snap_len = len(snap_payload) if isinstance(snap_payload, str) else len(snap_text)
    probe.add(
        "browser_snapshot",
        bool(snap.get("ok")) and "V65 Probe" in snap_text and "btn" in snap_text and snap_len <= 8000,
        f"chars={snap_len} keys={sorted(snap.keys()) if isinstance(snap, dict) else 'n/a'}",
    )

    filled = await _execute(manager, "main", "fill", ws, selector="#name", text="小码酱", timeout_ms=5000)
    probe.add("browser_fill", bool(filled.get("ok")), _json(filled)[:220])

    clicked = await _execute(manager, "main", "click", ws, selector="#btn", timeout_ms=5000)
    await asyncio.sleep(0.5)
    snap2 = await _execute(manager, "main", "snapshot", ws, timeout_ms=5000)
    snap2_text = _json(snap2)
    probe.add(
        "browser_click_mutates_dom",
        bool(clicked.get("ok")) and "clicked:小码酱" in snap2_text,
        f"click_ok={clicked.get('ok')} state_visible={'clicked:小码酱' in snap2_text}",
    )

    console = await _execute(manager, "main", "console", ws, timeout_ms=5000)
    console_text = _json(console)
    probe.add(
        "browser_console_capture",
        bool(console.get("ok"))
        and "probe-click-log" in console_text
        and "probe-click-warn" in console_text
        and ("probe-http-status:404" in console_text or "probe-type-error" in console_text),
        f"has_log={'probe-click-log' in console_text} has_warn={'probe-click-warn' in console_text} "
        f"has_error={('probe-http-status:404' in console_text or 'probe-type-error' in console_text)}",
    )

    network = await _execute(manager, "main", "network", ws, timeout_ms=5000)
    network_text = _json(network)
    probe.add(
        "browser_network_failed_request_capture",
        bool(network.get("ok")) and "/api/missing" in network_text and "404" in network_text,
        f"has_missing={'/api/missing' in network_text} has_404={'404' in network_text}",
    )

    shot = await _execute(manager, "main", "screenshot", ws, timeout_ms=10000, full_page=True)
    shot_path_raw = None
    if isinstance(shot, dict):
        for key in ("path", "relative_path", "file", "screenshot"):
            val = shot.get(key)
            if isinstance(val, str) and val:
                shot_path_raw = val
                break
            if isinstance(val, dict):
                for k2 in ("path", "relative_path"):
                    if isinstance(val.get(k2), str):
                        shot_path_raw = val[k2]
                        break
    shot_ok = False
    shot_detail = _json(shot)[:300]
    if bool(shot.get("ok")) and shot_path_raw:
        shot_path = Path(shot_path_raw)
        if not shot_path.is_absolute():
            shot_path = ws / shot_path
        try:
            data = shot_path.read_bytes()
            w, h = _png_info(data)
            digest = hashlib.sha256(data).hexdigest()
            reported_hash = shot.get("sha256") or shot.get("sha_256") or (
                shot.get("screenshot", {}).get("sha256") if isinstance(shot.get("screenshot"), dict) else None
            )
            reported_w = shot.get("width")
            reported_h = shot.get("height")
            inside = shot_path.resolve().is_relative_to((ws / ".forge" / "browser_shots").resolve())
            relative_ok = not Path(shot_path_raw).is_absolute()
            shot_ok = (
                inside
                and relative_ok
                and w > 0
                and h > 0
                and str(reported_hash) == digest
                and int(reported_w or 0) == w
                and int(reported_h or 0) == h
            )
            shot_detail = (
                f"path={shot_path_raw} size={w}x{h} reported={reported_w}x{reported_h} "
                f"sha256_match={str(reported_hash) == digest} inside_shots_dir={inside} relative={relative_ok}"
            )
        except Exception as exc:
            shot_detail = f"file verification failed: {type(exc).__name__}: {exc}; raw={_json(shot)[:220]}"
    probe.add("browser_screenshot_png_dimensions_sha256", shot_ok, shot_detail)

    # capture processes owned by this test before closing
    owned_before_close = _owned_browser_procs(baseline_pids)
    probe.add(
        "browser_processes_present_while_open",
        bool(owned_before_close),
        f"owned={_proc_summary(owned_before_close)}",
    )

    closed = await _execute(manager, "main", "close", ws, timeout_ms=5000)
    keys_after_close = _session_keys(manager)
    active_after_close = int((manager.status() or {}).get("active_contexts") or 0)
    probe.add(
        "browser_close_removes_session",
        bool(closed.get("ok"))
        and active_after_close == 0
        and (keys_after_close is None or "main" not in keys_after_close),
        f"keys_after_close={keys_after_close} active_contexts={active_after_close}",
    )
    no_residual_after_close = await _wait_until(
        lambda: not _owned_browser_procs(baseline_pids), timeout=5.0
    )
    after_close = _owned_browser_procs(baseline_pids)
    chrome_after_close = [p for p in after_close if "node" not in p["name"].lower()]
    driver_after_close = [p for p in after_close if "node" in p["name"].lower()]
    probe.add(
        "browser_close_no_residual_processes",
        no_residual_after_close,
        f"chromium={_proc_summary(chrome_after_close)} driver={_proc_summary(driver_after_close)}",
    )

    await manager.close_all()
    gone = await _wait_until(lambda: not _owned_browser_procs(baseline_pids), timeout=6.0)
    final_left = _owned_browser_procs(baseline_pids)
    probe.add("close_all_no_residual_processes", gone, f"remaining={_proc_summary(final_left)}")

    # ---- non-local navigation guard & cross-origin redirect guard ----
    ext_before = state.count("other")
    nav_blocked = True
    nav_detail = ""
    for bad_url in ("http://169.254.169.254/latest/meta-data/", "file:///etc/passwd", "http://example.com/"):
        one_blocked = False
        try:
            bad = await _execute(manager, "guard", "open", ws, url=bad_url, timeout_ms=5000)
            nav_detail += f"{bad_url}:returned {_json(bad)[:120]};"
            one_blocked = isinstance(bad, dict) and bad.get("ok") is False
        except Exception as exc:
            nav_detail += f"{bad_url}:raised {type(exc).__name__};"
            one_blocked = type(exc).__name__ in {"BrowserPolicyError", "ValueError"}
        nav_blocked = nav_blocked and one_blocked
    active_after_guard = int((manager.status() or {}).get("active_contexts") or 0)
    procs_after_guard = _owned_browser_procs(baseline_pids)
    probe.add(
        "non_local_navigation_blocked",
        nav_blocked and active_after_guard == 0 and not procs_after_guard and state.count("other") == ext_before,
        f"{nav_detail} active_contexts={active_after_guard} spawned={_proc_summary(procs_after_guard)} "
        f"external_hits_delta={state.count('other') - ext_before}",
    )
    try:
        await manager.close_all()
    except Exception:
        pass

    ext_before = state.count("other")
    redir_blocked = False
    redir_detail = ""
    try:
        red = await _execute(manager, "redirect_guard", "open", ws, url=base_url + "/redirect", timeout_ms=5000)
        redir_detail = f"returned {_json(red)[:220]}"
        redir_blocked = isinstance(red, dict) and red.get("ok") is False
    except Exception as exc:
        redir_detail = f"raised {type(exc).__name__}: {str(exc)[:180]}"
        redir_blocked = type(exc).__name__ in {"BrowserPolicyError", "ValueError"}
    probe.add(
        "cross_origin_redirect_blocked",
        redir_blocked and state.count("other") == ext_before,
        f"{redir_detail}; external_hits_delta={state.count('other') - ext_before}",
    )
    try:
        await manager.close_all()
    except Exception:
        pass
    await asyncio.sleep(0.3)

    # ---- redaction + header scrubbing ----
    try:
        sec_open = await _execute(manager, "secret", "open", ws, url=base_url + "/secret", timeout_ms=10000)
        await asyncio.sleep(0.5)
        sec_console = await _execute(manager, "secret", "console", ws, timeout_ms=5000)
        sec_network = await _execute(manager, "secret", "network", ws, timeout_ms=5000)
        combined = _json(sec_open) + _json(sec_console) + _json(sec_network)
        redacted_count = sum(
            int(r.get("secrets_redacted") or 0)
            for r in (sec_open, sec_console, sec_network)
            if isinstance(r, dict)
        )
        no_secret = _SYNTHETIC_KEY not in combined and _SYNTHETIC_TOKEN not in combined and _SYNTHETIC_COOKIE not in combined
        has_placeholder = "[REDACTED:" in combined
        probe.add(
            "browser_redaction_and_header_scrub",
            no_secret and redacted_count >= 1 and has_placeholder,
            f"secrets_redacted={redacted_count} no_raw_secret={no_secret} placeholder={has_placeholder}",
        )
    except Exception as exc:
        probe.fail("browser_redaction_and_header_scrub", f"{type(exc).__name__}: {exc}")
    finally:
        try:
            await manager.close_all()
        except Exception:
            pass
    await asyncio.sleep(0.3)

    # ---- cancellation / timeout cleanup ----
    async def _cancel_case(case_name: str, use_wait_for: bool) -> None:
        key = "cancel_" + case_name
        try:
            warm = await _execute(manager, key, "open", ws, url=base_url + "/", timeout_ms=10000)
            if not warm.get("ok"):
                probe.fail(case_name + "_warm_open", _json(warm)[:220])
                return
            procs_before = _owned_browser_procs(baseline_pids)
            if use_wait_for:
                timed_out = False
                try:
                    await asyncio.wait_for(
                        _execute(manager, key, "open", ws, url=base_url + "/slow", timeout_ms=15000),
                        timeout=0.35,
                    )
                except asyncio.TimeoutError:
                    timed_out = True
                except Exception as exc:
                    probe.fail(case_name, f"unexpected {type(exc).__name__}: {exc}")
                    return
                probe.add(case_name + "_raised_timeout", timed_out, f"timed_out={timed_out}")
            else:
                task = asyncio.create_task(
                    _execute(manager, key, "open", ws, url=base_url + "/slow", timeout_ms=15000)
                )
                await asyncio.sleep(0.4)
                task.cancel()
                cancelled = False
                try:
                    await task
                except asyncio.CancelledError:
                    cancelled = True
                except Exception as exc:
                    probe.fail(case_name, f"unexpected {type(exc).__name__}: {exc}")
                    return
                probe.add(case_name + "_propagated_cancelled", cancelled, f"cancelled={cancelled}")
        finally:
            pass
        # Cleanup window: context/session should be dropped and its chromium process tree gone.
        keys = _session_keys(manager)
        session_gone = keys is None or key not in keys
        await asyncio.sleep(0.5)

        def _residual_browser() -> list[dict[str, Any]]:
            return _owned_browser_procs(baseline_pids)

        gone = await _wait_until(lambda: not _residual_browser(), timeout=5.0)
        left = _residual_browser()
        probe.add(
            case_name + "_cleanup",
            session_gone and not left,
            f"session_gone={session_gone} keys={keys} residual_browser_or_driver={_proc_summary(left)}",
        )
        try:
            await manager.close_all()
        except Exception:
            pass
        await _wait_until(lambda: not _owned_browser_procs(baseline_pids), timeout=5.0)

    await _cancel_case("wait_for_timeout", use_wait_for=True)
    await _cancel_case("task_cancel", use_wait_for=False)

    # ---- max_browser_contexts=2 eviction ----
    max_attr = None
    for name in ("max_browser_contexts", "_max_browser_contexts", "max_contexts", "_max_contexts", "MAX_CONTEXTS"):
        val = getattr(manager, name, None)
        if isinstance(val, int) and not isinstance(val, bool):
            max_attr = (name, val)
            break
    probe.add(
        "max_browser_contexts_is_2",
        bool(max_attr and max_attr[1] == 2),
        f"found={max_attr}",
    )
    eviction_ok = False
    evict_detail = ""
    try:
        for key in ("evict_1", "evict_2", "evict_3"):
            r = await _execute(manager, key, "open", ws, url=base_url + "/", timeout_ms=10000)
            if not r.get("ok"):
                evict_detail += f"{key}_open_failed:{_json(r)[:100]};"
        keys = _session_keys(manager)
        if keys is not None:
            eviction_ok = len(keys) <= 2 and "evict_1" not in keys and "evict_2" in keys and "evict_3" in keys
            evict_detail = f"keys={keys}"
        else:
            # Fallback: snapshot oldest should no longer be available as an existing session.
            old_snap = await _execute(manager, "evict_1", "snapshot", ws, timeout_ms=3000)
            eviction_ok = bool(old_snap.get("ok") is False)
            evict_detail = f"session_map unavailable; evict_1 snapshot after eviction={_json(old_snap)[:180]}"
    except Exception as exc:
        evict_detail = f"{type(exc).__name__}: {exc}"
    probe.add("oldest_context_eviction", eviction_ok, evict_detail)
    try:
        await manager.close_all()
    except Exception:
        pass
    await _wait_until(lambda: not _owned_browser_procs(baseline_pids), timeout=5.0)

    # ---- idle reaping ----
    await _check_idle_reap(probe, manager, bs, ws, base_url, baseline_pids)

    await _check_degradation(probe, ws, base_url)


async def _check_idle_reap(
    probe: Probe,
    manager: Any,
    bs: Any,
    ws: Path,
    base_url: str,
    baseline_pids: set[int],
) -> None:
    # Find a configurable idle TTL (attribute on manager or module constant) and a reaper callable.
    ttl_owner: Any = None
    ttl_attr: str | None = None
    for owner in (manager, bs):
        try:
            items = vars(owner).items()
        except TypeError:
            items = []
        for name, val in items:
            lname = name.lower()
            if ("idle" in lname or "ttl" in lname) and isinstance(val, (int, float)) and not isinstance(val, bool):
                ttl_owner, ttl_attr = owner, name
                break
        if ttl_attr:
            break
    reap_fn = None
    reap_name = ""
    for candidate in ("reap_idle", "cleanup_idle", "_reap_idle"):
        fn = getattr(manager, candidate, None)
        if callable(fn):
            reap_fn, reap_name = fn, candidate
            break
    if reap_fn is None:
        for name in dir(manager):
            lname = name.lower()
            if ("reap" in lname or "idle" in lname or "cleanup" in lname) and callable(getattr(manager, name, None)):
                if lname.startswith("__") or any(bad in lname for bad in ("loop", "task", "start", "worker", "ensure")):
                    continue
                reap_fn = getattr(manager, name)
                reap_name = name
                break
    if ttl_attr is None:
        probe.add("idle_reap_logic", False, "no configurable idle TTL attribute found on manager/module")
        return
    old_val = getattr(ttl_owner, ttl_attr)
    try:
        setattr(ttl_owner, ttl_attr, 0.25)
        opened = await _execute(manager, "idle_probe", "open", ws, url=base_url + "/", timeout_ms=10000)
        if not opened.get("ok"):
            probe.add("idle_reap_logic", False, f"open failed: {_json(opened)[:200]}")
            return
        await asyncio.sleep(0.5)
        reaped_via = "background"
        if reap_fn is not None:
            try:
                res = reap_fn()
                if asyncio.iscoroutine(res):
                    await res
                reaped_via = f"explicit:{reap_name}"
            except TypeError:
                try:
                    res = reap_fn(time.time())
                    if asyncio.iscoroutine(res):
                        await res
                    reaped_via = f"explicit:{reap_name}(now)"
                except Exception as exc:
                    reaped_via = f"explicit:{reap_name} failed {type(exc).__name__}"
            except Exception as exc:
                reaped_via = f"explicit:{reap_name} failed {type(exc).__name__}"
        if reap_fn is None:
            # Trigger lazy reap by touching another action or waiting for background loop.
            await asyncio.sleep(1.2)
        keys = _session_keys(manager)
        session_gone = keys is None or "idle_probe" not in keys
        active_ctx = int((manager.status() or {}).get("active_contexts") or 0)
        probe.add(
            "idle_reap_logic",
            session_gone and active_ctx == 0,
            f"ttl_attr={ttl_attr} set=0.25 via={reaped_via} session_gone={session_gone} keys={keys} "
            f"active_contexts={active_ctx} (shared browser is shut down by close_all)",
        )
    except Exception as exc:
        probe.fail("idle_reap_logic", f"{type(exc).__name__}: {exc}")
    finally:
        try:
            setattr(ttl_owner, ttl_attr, old_val)
        except Exception:
            pass
        try:
            await manager.close_all()
        except Exception:
            pass
        await _wait_until(lambda: not _owned_browser_procs(baseline_pids), timeout=5.0)


async def _amain(args: argparse.Namespace) -> int:
    probe = Probe()
    temp_dir = Path(tempfile.mkdtemp(prefix="forge_v65_runtime_"))
    ws = temp_dir / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    state = _State()
    servers: list[_Server] = []
    threads: list[threading.Thread] = []
    baseline_procs = _list_processes()
    baseline_pids = {p["pid"] for p in baseline_procs}
    baseline_browser = [p for p in baseline_procs if _is_browser_proc(p)]
    print(
        f"probe temp={temp_dir} pid={os.getpid()} "
        f"baseline_browser_procs={_proc_summary(baseline_browser)}",
        flush=True,
    )
    try:
        main, other, main_port, other_port, threads = _start_servers(state)
        servers = [main, other]
        base_url = f"http://127.0.0.1:{main_port}"
        other_base = f"http://127.0.0.1:{other_port}"
        print(f"local_fixture main={base_url} other={other_base}", flush=True)

        await _check_playwright_direct(probe, baseline_pids)
        await _check_manager(probe, ws, base_url, other_base, state, baseline_pids)
    except Exception as exc:
        probe.fail("unhandled_probe_error", f"{type(exc).__name__}: {exc}")
    finally:
        try:
            from forge_agent.core.browser_session import get_browser_manager

            await asyncio.wait_for(get_browser_manager().close_all(), timeout=15.0)
        except BaseException:
            pass
        for srv in servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        for t in threads:
            t.join(timeout=1.0)
        # Last-resort cleanup for processes spawned by this probe only.
        left = [p for p in _owned_browser_procs(baseline_pids) if p["pid"] not in baseline_pids]
        if left:
            print(f"[WARN] probe ending with residual processes: {_proc_summary(left)}", flush=True)
        if args.keep_temp:
            print(f"kept_temp={temp_dir}", flush=True)
        else:
            shutil.rmtree(temp_dir, ignore_errors=True)

    failures = probe.failures
    print(
        json.dumps(
            {
                "checks": len(probe.rows),
                "failures": len(failures),
                "passed": sum(1 for r in probe.rows if r["status"] == "PASS"),
                "warnings": sum(1 for r in probe.rows if r["status"] == "WARN"),
                "failed_checks": [r["name"] for r in failures],
                "rows": probe.rows,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify v0.65 browser runtime with real local Chromium")
    parser.add_argument("--keep-temp", action="store_true", help="keep temporary workspace for inspection")
    args = parser.parse_args()
    if sys.version_info < (3, 10):
        print("Python 3.10+ is required", file=sys.stderr)
        return 2
    return asyncio.run(_amain(args))


if __name__ == "__main__":
    raise SystemExit(main())
