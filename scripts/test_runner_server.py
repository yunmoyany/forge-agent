"""ForgeAgent Remote Test Runner & Structured Log Query API.

Runs pytest suites (`live`, `offline`, `all`, or targeted tests), persists structured
JSON run metadata + redacted streaming logs under `.forge/test_runs/`, and exposes
REST + SSE + minimal Web Dashboard endpoints to inspect run records and live logs.

Usage:
  # Start HTTP log viewer & trigger service (e.g. on Tencent Cloud tx4c4g):
  uv run python scripts/test_runner_server.py serve --host 0.0.0.0 --port 8765

  # Execute a suite directly from CLI while recording into the same log store:
  uv run python scripts/test_runner_server.py run --suite live
"""

from __future__ import annotations

import argparse
import asyncio
import hmac
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from forge_agent.config import get_settings
from forge_agent.core.redaction import redact_text

RUNS_DIR = REPO_ROOT / ".forge" / "test_runs"
_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_SAFE_TARGET_RE = re.compile(r"^tests/[A-Za-z0-9_./-]+\.py(?:::[A-Za-z0-9_\[\]-]+)?$")
_SAFE_K_RE = re.compile(r"^[A-Za-z0-9_ \-\.\[\]\(\)]+$")
_PYTEST_SUMMARY_RE = re.compile(
    r"(?:(?P<failed>\d+)\s+failed)?"
    r"(?:,?\s*(?P<passed>\d+)\s+passed)?"
    r"(?:,?\s*(?P<skipped>\d+)\s+skipped)?"
    r"(?:,?\s*(?P<deselected>\d+)\s+deselected)?"
    r"(?:,?\s*(?P<errors>\d+)\s+errors?)?",
    re.IGNORECASE,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _git_info() -> tuple[str, str]:
    commit, branch = "", ""
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(REPO_ROOT),
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).strip()
    except Exception:
        pass
    try:
        branch = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(REPO_ROOT),
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).strip()
    except Exception:
        pass
    return commit, branch


def _active_model_info() -> tuple[str, str]:
    try:
        cfg = get_settings()
        host = urlparse(cfg.openai_base_url or "").netloc
        return (cfg.forge_model or "").strip(), host
    except Exception:
        return "", ""


def _parse_pytest_counts(text: str) -> tuple[str, dict[str, int]]:
    counts = {"passed": 0, "failed": 0, "skipped": 0, "deselected": 0, "errors": 0}
    summary_line = ""
    for line in reversed(text.splitlines()):
        s = line.strip().strip("=").strip()
        if any(tok in s for tok in (" passed", " failed", " error", " skipped")) and " in " in s:
            summary_line = s
            for key in ("passed", "failed", "skipped", "deselected", "error"):
                m = re.search(rf"(\d+)\s+{key}s?\b", s)
                if m:
                    dest = "errors" if key == "error" else key
                    counts[dest] = int(m.group(1))
            break
    return summary_line, counts


def _meta_path(run_id: str) -> Path:
    if not _SAFE_RUN_ID_RE.fullmatch(run_id):
        raise ValueError("Invalid run_id")
    return RUNS_DIR / f"{run_id}.meta.json"


def _log_path(run_id: str) -> Path:
    if not _SAFE_RUN_ID_RE.fullmatch(run_id):
        raise ValueError("Invalid run_id")
    return RUNS_DIR / f"{run_id}.log"


def _save_meta(meta: dict[str, Any]) -> None:
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    p = _meta_path(meta["run_id"])
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(p)


def _load_meta(run_id: str) -> dict[str, Any] | None:
    try:
        p = _meta_path(run_id)
    except ValueError:
        return None
    if not p.is_file():
        return None
    try:
        meta = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    lp = _log_path(run_id)
    meta["log_bytes"] = lp.stat().st_size if lp.is_file() else 0
    return meta


def list_run_records(
    *, limit: int = 30, suite: str = "", status: str = ""
) -> list[dict[str, Any]]:
    if not RUNS_DIR.is_dir():
        return []
    records: list[dict[str, Any]] = []
    for p in RUNS_DIR.glob("*.meta.json"):
        try:
            meta = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if suite and meta.get("suite") != suite:
            continue
        if status and meta.get("status") != status:
            continue
        lp = RUNS_DIR / f"{meta.get('run_id', '')}.log"
        meta["log_bytes"] = lp.stat().st_size if lp.is_file() else 0
        records.append(meta)
    records.sort(key=lambda r: str(r.get("started_at") or ""), reverse=True)
    return records[: max(1, min(200, limit))]


def _build_pytest_cmd(suite: str, target: str = "", k: str = "") -> list[str]:
    base = [sys.executable, "-m", "pytest", "-v", "--tb=short"]
    targets = [t.strip() for t in target.split(",") if t.strip()] if target else []
    for t in targets:
        if not _SAFE_TARGET_RE.fullmatch(t):
            raise ValueError(f"Invalid pytest target path: {t}")
    if suite == "live":
        base += ["-m", "live", *targets]
    elif suite == "offline":
        base += ["-m", "not live", *targets]
    elif suite == "all":
        base += targets
    elif suite == "custom":
        if not targets:
            raise ValueError("suite='custom' requires target (e.g. 'tests/test_live_api_e2e.py')")
        base += targets
    else:
        raise ValueError("suite must be one of: live, offline, all, custom")
    if k:
        if len(k) > 200 or not _SAFE_K_RE.fullmatch(k):
            raise ValueError("Invalid pytest -k expression")
        base += ["-k", k]
    return base


class RunManager:
    """Manages async execution of one test run at a time with live redacted log persistence."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._active_run_id: str | None = None
        self._active_proc: asyncio.subprocess.Process | None = None
        self._active_task: asyncio.Task[None] | None = None

    @property
    def active_run_id(self) -> str | None:
        return self._active_run_id

    async def start_run(
        self,
        *,
        suite: str = "live",
        target: str = "",
        k: str = "",
        git_pull: bool = False,
        timeout_s: int = 2400,
    ) -> dict[str, Any]:
        cmd = _build_pytest_cmd(suite, target=target, k=k)
        timeout_s = max(60, min(7200, int(timeout_s or 2400)))
        async with self._lock:
            if self._active_run_id is not None:
                raise RuntimeError(f"Another test run is already active: {self._active_run_id}")
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            run_id = f"tr_{stamp}_{uuid.uuid4().hex[:6]}"
            commit, branch = _git_info()
            model, gw_host = _active_model_info()
            RUNS_DIR.mkdir(parents=True, exist_ok=True)
            lp = _log_path(run_id)
            lp.write_text("", encoding="utf-8")
            meta: dict[str, Any] = {
                "run_id": run_id,
                "suite": suite,
                "target": target or "tests/",
                "k": k,
                "timeout_s": timeout_s,
                "status": "running",
                "started_at": _utc_now(),
                "finished_at": None,
                "duration_s": None,
                "exit_code": None,
                "host": socket.gethostname(),
                "git_commit": commit,
                "git_branch": branch,
                "model": model,
                "gateway_host": gw_host,
                "command": " ".join(cmd),
                "summary": "",
                "counts": {"passed": 0, "failed": 0, "skipped": 0, "deselected": 0, "errors": 0},
                "log_bytes": 0,
            }
            _save_meta(meta)
            self._active_run_id = run_id
            self._active_task = asyncio.create_task(
                self._execute(run_id, cmd, meta, git_pull=git_pull, timeout_s=timeout_s)
            )
            return meta

    async def _execute(
        self,
        run_id: str,
        cmd: list[str],
        meta: dict[str, Any],
        *,
        git_pull: bool = False,
        timeout_s: int = 2400,
    ) -> None:
        t0 = time.monotonic()
        lp = _log_path(run_id)
        cancelled = False
        timed_out = False
        rc = -1
        try:
            with lp.open("a", encoding="utf-8", errors="replace") as log_fh:
                log_fh.write(f"=== ForgeAgent Test Run {run_id} ===\n")
                log_fh.write(f"host={meta['host']} commit={meta['git_commit']} model={meta['model']} suite={meta['suite']} timeout_s={timeout_s}\n")
                log_fh.flush()

                if git_pull:
                    log_fh.write(">>> git pull --ff-only origin main\n")
                    log_fh.flush()
                    pull_proc = await asyncio.create_subprocess_exec(
                        "git",
                        "pull",
                        "--ff-only",
                        "origin",
                        "main",
                        cwd=str(REPO_ROOT),
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.STDOUT,
                    )
                    out_p, _ = await pull_proc.communicate()
                    log_fh.write(redact_text(out_p.decode("utf-8", errors="replace")))
                    log_fh.flush()
                    commit, branch = _git_info()
                    meta["git_commit"] = commit
                    meta["git_branch"] = branch
                    _save_meta(meta)

                log_fh.write(f">>> {meta['command']}\n\n")
                log_fh.flush()

                env = os.environ.copy()
                env["PYTHONUNBUFFERED"] = "1"
                env["PYTHONIOENCODING"] = "utf-8"

                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=str(REPO_ROOT),
                    env=env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    start_new_session=(os.name != "nt"),
                )
                self._active_proc = proc
                assert proc.stdout is not None
                deadline = t0 + timeout_s
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        log_fh.write(f"\n[watchdog timeout] exceeded {timeout_s}s, terminating process group...\n")
                        log_fh.flush()
                        try:
                            if os.name != "nt":
                                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                            else:
                                proc.kill()
                        except ProcessLookupError:
                            pass
                        break
                    try:
                        chunk = await asyncio.wait_for(proc.stdout.read(4096), timeout=min(5.0, remaining))
                    except asyncio.TimeoutError:
                        continue
                    if not chunk:
                        break
                    text = redact_text(chunk.decode("utf-8", errors="replace"))
                    log_fh.write(text)
                    log_fh.flush()
                rc = await proc.wait()
        except asyncio.CancelledError:
            cancelled = True
            raise
        except Exception as exc:
            with lp.open("a", encoding="utf-8", errors="replace") as log_fh:
                log_fh.write(f"\n[runner error] {redact_text(str(exc))}\n")
        finally:
            dur = round(time.monotonic() - t0, 2)
            full_log = lp.read_text(encoding="utf-8", errors="replace") if lp.is_file() else ""
            summary, counts = _parse_pytest_counts(full_log)
            meta["finished_at"] = _utc_now()
            meta["duration_s"] = dur
            meta["exit_code"] = rc
            meta["summary"] = (f"TIMED OUT after {timeout_s}s; " + summary).strip("; ") if timed_out else summary
            meta["counts"] = counts
            meta["log_bytes"] = lp.stat().st_size if lp.is_file() else 0
            if timed_out:
                meta["status"] = "failed"
            elif cancelled or rc in (-15, -9, 130, 143):
                meta["status"] = "cancelled"
            else:
                meta["status"] = "passed" if rc == 0 else "failed"
            _save_meta(meta)
            self._active_proc = None
            if self._active_run_id == run_id:
                self._active_run_id = None

    async def cancel(self, run_id: str) -> dict[str, Any]:
        if self._active_run_id != run_id or self._active_proc is None:
            raise KeyError(f"Run '{run_id}' is not currently running.")
        proc = self._active_proc
        try:
            if os.name != "nt":
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            else:
                proc.terminate()
        except ProcessLookupError:
            pass
        return {"run_id": run_id, "status": "cancelling"}


class TriggerRunRequest(BaseModel):
    suite: str = Field(default="live", description="live | offline | all | custom")
    target: str = Field(default="", description="Optional pytest target(s), comma-separated under tests/")
    k: str = Field(default="", description="Optional pytest -k filter expression")
    git_pull: bool = Field(default=False, description="Run git pull --ff-only before pytest")
    timeout_s: int = Field(default=2400, ge=60, le=7200, description="Watchdog timeout in seconds")


_DASHBOARD_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>ForgeAgent Cloud Test Runner & Logs</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --ok:#3fb950; --err:#f85149; --run:#d29922; --accent:#58a6ff; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); }
  header { padding:14px 20px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; background:var(--card); }
  h1 { margin:0; font-size:16px; }
  .meta { font-size:12px; color:var(--muted); }
  .layout { display:grid; grid-template-columns:360px 1fr; height:calc(100vh - 53px); }
  .sidebar { border-right:1px solid var(--border); overflow:auto; padding:12px; }
  .main { display:flex; flex-direction:column; overflow:hidden; }
  .run-card { border:1px solid var(--border); background:var(--card); border-radius:8px; padding:10px 12px; margin-bottom:10px; cursor:pointer; }
  .run-card.active { border-color:var(--accent); }
  .row { display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .badge { font-size:11px; padding:2px 7px; border-radius:999px; font-weight:600; text-transform:uppercase; }
  .badge.passed { background:#1b4721; color:var(--ok); }
  .badge.failed { background:#490202; color:var(--err); }
  .badge.running { background:#4b2900; color:var(--run); }
  .badge.cancelled { background:#30363d; color:var(--muted); }
  .toolbar { padding:10px 16px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; background:var(--card); gap:10px; flex-wrap:wrap; }
  button { background:#21262d; color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:5px 10px; cursor:pointer; font-size:12px; }
  button:hover { border-color:var(--accent); }
  pre { margin:0; padding:16px; overflow:auto; flex:1; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12.5px; line-height:1.5; white-space:pre-wrap; word-break:break-word; }
  @media (max-width: 820px) { .layout { grid-template-columns:1fr; height:auto; } .sidebar { max-height:40vh; border-right:0; border-bottom:1px solid var(--border); } pre { min-height:55vh; } }
</style>
</head>
<body>
<header>
  <div>
    <h1>ForgeAgent 云端测试运行记录</h1>
    <div class="meta" id="hostMeta">加载中…</div>
  </div>
  <div><button onclick="loadRuns()">刷新列表</button></div>
</header>
<div class="layout">
  <div class="sidebar" id="runList"></div>
  <div class="main">
    <div class="toolbar">
      <div id="selectedMeta" class="meta">选择左侧任意一次运行查看完整日志</div>
      <div>
        <button onclick="refreshLog()">刷新日志</button>
        <button onclick="openRawLog()">打开纯文本日志</button>
      </div>
    </div>
    <pre id="logView">等待选择运行记录…</pre>
  </div>
</div>
<script>
const params = new URLSearchParams(location.search);
const token = params.get('token') || '';
const authHeaders = token ? { 'Authorization': 'Bearer ' + token } : {};
const withToken = (url) => token ? (url + (url.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(token)) : url;
let selectedId = null;
let es = null;

async function api(url) {
  const r = await fetch(withToken(url), { headers: authHeaders });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return r.json();
}

async function loadHealth() {
  try {
    const h = await api('/health');
    document.getElementById('hostMeta').textContent =
      `主机: ${h.host} · 提交: ${h.git_commit || '-'} · 模型: ${h.model || '-'} · 活跃任务: ${h.active_run_id || '无'}`;
  } catch (e) {
    document.getElementById('hostMeta').textContent = '无法读取状态: ' + e.message;
  }
}

async function loadRuns() {
  await loadHealth();
  const data = await api('/api/test-runs?limit=50');
  const box = document.getElementById('runList');
  box.innerHTML = '';
  for (const r of data.runs || []) {
    const div = document.createElement('div');
    div.className = 'run-card' + (r.run_id === selectedId ? ' active' : '');
    const c = r.counts || {};
    div.innerHTML = `
      <div class="row">
        <strong style="font-size:12.5px;">${r.run_id}</strong>
        <span class="badge ${r.status}">${r.status}</span>
      </div>
      <div class="meta" style="margin-top:6px;">
        suite=${r.suite} · commit=${r.git_commit || '-'} · ${r.duration_s != null ? r.duration_s + 's' : '运行中…'}
      </div>
      <div class="meta" style="margin-top:3px;">
        ✓ ${c.passed || 0} passed · ✕ ${c.failed || 0} failed · ↷ ${c.skipped || 0} skipped
      </div>
      <div class="meta" style="margin-top:3px;">${(r.started_at || '').replace('T', ' ').slice(0, 19)} UTC</div>
    `;
    div.onclick = () => selectRun(r);
    box.appendChild(div);
  }
  if (!selectedId && (data.runs || []).length) {
    selectRun(data.runs[0]);
  }
}

async function selectRun(r) {
  selectedId = r.run_id;
  if (es) { es.close(); es = null; }
  document.getElementById('selectedMeta').textContent =
    `${r.run_id} · ${r.status} · ${r.model || '-'} · ${r.summary || r.command}`;
  await refreshLog();
  if (r.status === 'running') {
    es = new EventSource(withToken(`/api/test-runs/${encodeURIComponent(r.run_id)}/stream`));
    const pre = document.getElementById('logView');
    pre.textContent = '';
    es.addEventListener('log', (ev) => {
      pre.textContent += JSON.parse(ev.data).chunk || '';
      pre.scrollTop = pre.scrollHeight;
    });
    es.addEventListener('done', () => { es.close(); es = null; loadRuns(); });
  }
  document.querySelectorAll('.run-card').forEach(el => {
    el.classList.toggle('active', el.textContent.includes(selectedId));
  });
}

async function refreshLog() {
  if (!selectedId) return;
  const r = await fetch(withToken(`/api/test-runs/${encodeURIComponent(selectedId)}/log?tail=1000`), { headers: authHeaders });
  const pre = document.getElementById('logView');
  pre.textContent = await r.text();
  pre.scrollTop = pre.scrollHeight;
}

function openRawLog() {
  if (!selectedId) return;
  window.open(withToken(`/api/test-runs/${encodeURIComponent(selectedId)}/log`), '_blank');
}

loadRuns();
setInterval(loadHealth, 10000);
</script>
</body>
</html>
"""


def create_runner_app(*, require_write_token: str = "", require_read_token: bool = False) -> FastAPI:
    app = FastAPI(title="ForgeAgent Test Runner & Log API")
    mgr = RunManager()

    def _check_auth(request: Request, authorization: str | None, x_forge_token: str | None, *, is_write: bool) -> None:
        if not require_write_token:
            return
        if not is_write and not require_read_token:
            return
        provided = ""
        if authorization and authorization.lower().startswith("bearer "):
            provided = authorization[7:].strip()
        elif x_forge_token:
            provided = x_forge_token.strip()
        else:
            provided = (request.query_params.get("token") or "").strip()
        if not provided or not hmac.compare_digest(provided, require_write_token):
            raise HTTPException(status_code=401, detail="Invalid or missing runner token.")

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(
        request: Request,
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> HTMLResponse:
        _check_auth(request, authorization, x_forge_token, is_write=False)
        return HTMLResponse(_DASHBOARD_HTML)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        commit, branch = _git_info()
        model, gw_host = _active_model_info()
        return {
            "status": "ok",
            "host": socket.gethostname(),
            "git_commit": commit,
            "git_branch": branch,
            "model": model,
            "gateway_host": gw_host,
            "active_run_id": mgr.active_run_id,
            "runs_dir": str(RUNS_DIR),
        }

    @app.get("/api/test-runs")
    async def api_list_runs(
        request: Request,
        limit: int = Query(default=30, ge=1, le=200),
        suite: str = Query(default=""),
        status: str = Query(default=""),
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(request, authorization, x_forge_token, is_write=False)
        runs = list_run_records(limit=limit, suite=suite.strip(), status=status.strip())
        return {
            "host": socket.gethostname(),
            "active_run_id": mgr.active_run_id,
            "total": len(runs),
            "runs": runs,
        }

    @app.get("/api/test-runs/latest")
    async def api_latest_run(
        request: Request,
        tail: int = Query(default=120, ge=1, le=5000),
        suite: str = Query(default=""),
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(request, authorization, x_forge_token, is_write=False)
        runs = list_run_records(limit=1, suite=suite.strip())
        if not runs:
            raise HTTPException(status_code=404, detail="No test runs recorded yet.")
        latest = runs[0]
        lp = _log_path(latest["run_id"])
        tail_text = ""
        if lp.is_file():
            lines = lp.read_text(encoding="utf-8", errors="replace").splitlines()
            tail_text = "\n".join(lines[-tail:])
        return {"run": latest, "log_tail": tail_text}

    @app.get("/api/test-runs/{run_id}")
    async def api_get_run(
        run_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(request, authorization, x_forge_token, is_write=False)
        meta = _load_meta(run_id)
        if meta is None:
            raise HTTPException(status_code=404, detail=f"Test run '{run_id}' not found.")
        return {"run": meta}

    @app.get("/api/test-runs/{run_id}/log", response_model=None)
    async def api_get_run_log(
        run_id: str,
        request: Request,
        tail: int | None = Query(default=None, ge=1, le=20000),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=262144, ge=1, le=2_000_000),
        format: str = Query(default="text"),
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> Any:
        _check_auth(request, authorization, x_forge_token, is_write=False)
        meta = _load_meta(run_id)
        if meta is None:
            raise HTTPException(status_code=404, detail=f"Test run '{run_id}' not found.")
        lp = _log_path(run_id)
        if not lp.is_file():
            content = ""
            total_bytes = 0
            next_offset = 0
        elif tail is not None:
            raw = lp.read_text(encoding="utf-8", errors="replace")
            lines = raw.splitlines(keepends=True)
            content = "".join(lines[-tail:])
            total_bytes = lp.stat().st_size
            next_offset = total_bytes
        else:
            total_bytes = lp.stat().st_size
            with lp.open("rb") as fh:
                fh.seek(min(offset, total_bytes))
                chunk = fh.read(limit)
            next_offset = min(offset, total_bytes) + len(chunk)
            content = chunk.decode("utf-8", errors="replace")
        if format.lower() == "json":
            return {
                "run_id": run_id,
                "status": meta.get("status"),
                "offset": offset,
                "next_offset": next_offset,
                "total_bytes": total_bytes,
                "content": content,
            }
        return PlainTextResponse(content)

    @app.get("/api/test-runs/{run_id}/stream")
    async def api_stream_run_log(
        run_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> StreamingResponse:
        _check_auth(request, authorization, x_forge_token, is_write=False)
        meta = _load_meta(run_id)
        if meta is None:
            raise HTTPException(status_code=404, detail=f"Test run '{run_id}' not found.")

        async def _gen():
            pos = 0
            lp = _log_path(run_id)
            while True:
                if await request.is_disconnected():
                    break
                if lp.is_file():
                    size = lp.stat().st_size
                    if size > pos:
                        with lp.open("rb") as fh:
                            fh.seek(pos)
                            chunk = fh.read(min(65536, size - pos))
                        pos += len(chunk)
                        payload = json.dumps(
                            {"offset": pos, "chunk": chunk.decode("utf-8", errors="replace")},
                            ensure_ascii=False,
                        )
                        yield f"event: log\ndata: {payload}\n\n"
                        continue
                cur = _load_meta(run_id)
                if cur and cur.get("status") != "running":
                    yield f"event: done\ndata: {json.dumps(cur, ensure_ascii=False)}\n\n"
                    break
                yield ": keepalive\n\n"
                await asyncio.sleep(0.6)

        return StreamingResponse(_gen(), media_type="text/event-stream")

    @app.post("/api/test-runs")
    async def api_trigger_run(
        req: TriggerRunRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(request, authorization, x_forge_token, is_write=True)
        try:
            meta = await mgr.start_run(
                suite=req.suite,
                target=req.target,
                k=req.k,
                git_pull=req.git_pull,
                timeout_s=req.timeout_s,
            )
            return {"run": meta}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/api/test-runs/{run_id}/cancel")
    async def api_cancel_run(
        run_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(request, authorization, x_forge_token, is_write=True)
        try:
            return await mgr.cancel(run_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="ForgeAgent Remote Test Runner & Log API")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run the HTTP log query & trigger server")
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument(
        "--require-read-token",
        action="store_true",
        help="Also require FORGE_TEST_RUNNER_TOKEN for read-only GET endpoints",
    )

    p_run = sub.add_parser("run", help="Execute a pytest suite and persist structured log")
    p_run.add_argument("--suite", default="live", choices=["live", "offline", "all", "custom"])
    p_run.add_argument("--target", default="")
    p_run.add_argument("-k", dest="k", default="")
    p_run.add_argument("--git-pull", action="store_true")

    args = parser.parse_args()
    if args.cmd == "serve":
        import uvicorn

        token = os.getenv("FORGE_TEST_RUNNER_TOKEN", "").strip()
        if not token and args.host not in {"127.0.0.1", "localhost", "::1"}:
            # Generate an ephemeral write token if exposed externally without an explicit env token
            token = uuid.uuid4().hex
            print(
                "[test_runner_server] FORGE_TEST_RUNNER_TOKEN not set; POST trigger endpoints require token.",
                flush=True,
            )
        app = create_runner_app(
            require_write_token=token,
            require_read_token=bool(args.require_read_token),
        )
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    else:
        async def _cli_exec() -> int:
            mgr = RunManager()
            meta = await mgr.start_run(
                suite=args.suite,
                target=args.target,
                k=args.k,
                git_pull=bool(args.git_pull),
            )
            print(f"Started run_id={meta['run_id']} log={_log_path(meta['run_id'])}", flush=True)
            assert mgr._active_task is not None
            await mgr._active_task
            done = _load_meta(meta["run_id"]) or meta
            print(
                f"Finished run_id={done['run_id']} status={done['status']} "
                f"duration={done['duration_s']}s summary={done['summary']}",
                flush=True,
            )
            return int(done.get("exit_code") or 0)

        raise SystemExit(asyncio.run(_cli_exec()))


if __name__ == "__main__":
    main()
