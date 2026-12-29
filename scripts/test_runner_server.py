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
import codecs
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
_SAFE_TARGET_RE = re.compile(r"^tests/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.py(?:::[A-Za-z0-9_.\[\]-]+)*$")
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


def _runs_base(runs_dir: Path | None) -> Path:
    return Path(runs_dir) if runs_dir is not None else RUNS_DIR


def _meta_path(run_id: str, runs_dir: Path | None = None) -> Path:
    if not _SAFE_RUN_ID_RE.fullmatch(run_id):
        raise ValueError("Invalid run_id")
    return _runs_base(runs_dir) / f"{run_id}.meta.json"


def _log_path(run_id: str, runs_dir: Path | None = None) -> Path:
    if not _SAFE_RUN_ID_RE.fullmatch(run_id):
        raise ValueError("Invalid run_id")
    return _runs_base(runs_dir) / f"{run_id}.log"


def _save_meta(meta: dict[str, Any], runs_dir: Path | None = None) -> None:
    base = _runs_base(runs_dir)
    base.mkdir(parents=True, exist_ok=True)
    p = _meta_path(meta["run_id"], base)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(p)


def _load_meta(run_id: str, runs_dir: Path | None = None) -> dict[str, Any] | None:
    base = _runs_base(runs_dir)
    try:
        p = _meta_path(run_id, base)
    except ValueError:
        return None
    if not p.is_file():
        return None
    try:
        meta = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    lp = _log_path(run_id, base)
    meta["log_bytes"] = lp.stat().st_size if lp.is_file() else 0
    return meta


def list_run_records(
    *, limit: int = 30, suite: str = "", status: str = "", runs_dir: Path | None = None
) -> list[dict[str, Any]]:
    base = _runs_base(runs_dir)
    if not base.is_dir():
        return []
    records: list[dict[str, Any]] = []
    for p in base.glob("*.meta.json"):
        try:
            meta = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if suite and meta.get("suite") != suite:
            continue
        if status and meta.get("status") != status:
            continue
        lp = base / f"{meta.get('run_id', '')}.log"
        meta["log_bytes"] = lp.stat().st_size if lp.is_file() else 0
        records.append(meta)
    records.sort(key=lambda r: str(r.get("started_at") or ""), reverse=True)
    return records[: max(1, min(200, limit))]


_PYTEST_CASE_LINE_RES = (
    re.compile(
        r"^(?P<node>\S+\.py::.+?)\s+(?P<status>PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)(?:\s+\([^)]*\))?(?=\s+\[|\s*$)"
    ),
    re.compile(
        r"^(?P<status>PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\s+(?P<node>\S+\.py::.+?)(?:\s+-\s+.*|\s*$)"
    ),
)


def _parse_pytest_case_outcomes(log_text: str) -> dict[str, str]:
    """Extract per-test outcomes from `pytest -v` logs (last status wins, POSIX paths)."""
    outcomes: dict[str, str] = {}
    status_map = {
        "passed": "passed",
        "failed": "failed",
        "error": "error",
        "skipped": "skipped",
    }
    for raw_line in (log_text or "").splitlines():
        line = raw_line.strip()
        if "::" not in line:
            continue
        for pattern in _PYTEST_CASE_LINE_RES:
            m = pattern.match(line)
            if not m:
                continue
            raw_status = m.group("status").upper()
            mapped = status_map.get(raw_status.lower())
            if not mapped:
                break  # Ignore XFAIL / XPASS from pass/fail comparison sets.
            node = m.group("node").strip().replace("\\", "/")
            while node.startswith("./"):
                node = node[2:]
            if "::" in node and node.split("::", 1)[0]:
                outcomes[node] = mapped
            break
    return outcomes


def _rate_and_rate_tuple(cases: dict[str, str]) -> tuple[int, int, float]:
    passed = sum(1 for v in cases.values() if v == "passed")
    failed_or_err = sum(1 for v in cases.values() if v in {"failed", "error"})
    denom = passed + failed_or_err
    rate = (passed / denom) if denom > 0 else 0.0
    return passed, failed_or_err, rate


def _run_summary_dict(meta: dict[str, Any], cases: dict[str, str]) -> dict[str, Any]:
    _, _, rate = _rate_and_rate_tuple(cases)
    counts = meta.get("counts")
    if not isinstance(counts, dict):
        counts = {}
    return {
        "run_id": str(meta.get("run_id") or ""),
        "status": meta.get("status"),
        "git_commit": meta.get("git_commit") or "",
        "model": meta.get("model") or "",
        "duration_s": meta.get("duration_s"),
        "summary": meta.get("summary") or "",
        "counts": counts,
        "pass_rate": rate,
    }


def compare_run_records(
    base_id: str,
    head_id: str,
    *,
    runs_dir: Path | None = None,
) -> dict[str, Any]:
    """Compare two recorded pytest runs per test case and return regression deltas."""
    base_dir = _runs_base(runs_dir)
    metas: dict[str, dict[str, Any]] = {}
    cases_map: dict[str, dict[str, str]] = {}
    for key, rid in (("base", str(base_id or "")), ("head", str(head_id or ""))):
        if not _SAFE_RUN_ID_RE.fullmatch(rid):
            raise KeyError(f"Invalid run_id '{rid}'.")
        mp = base_dir / f"{rid}.meta.json"
        if not mp.is_file():
            raise KeyError(f"Test run '{rid}' not found.")
        try:
            meta = json.loads(mp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Corrupted run metadata for '{rid}'.") from exc
        if not isinstance(meta, dict):
            raise ValueError(f"Corrupted run metadata for '{rid}'.")
        lp = base_dir / f"{rid}.log"
        log_text = lp.read_text(encoding="utf-8", errors="replace") if lp.is_file() else ""
        metas[key] = meta
        cases_map[key] = _parse_pytest_case_outcomes(log_text)

    base_cases = cases_map["base"]
    head_cases = cases_map["head"]
    base_passed = {k for k, v in base_cases.items() if v == "passed"}
    base_failed = {k for k, v in base_cases.items() if v in {"failed", "error"}}
    head_passed = {k for k, v in head_cases.items() if v == "passed"}
    head_failed = {k for k, v in head_cases.items() if v in {"failed", "error"}}
    base_all = set(base_cases.keys())
    head_all = set(head_cases.keys())

    _, _, base_rate = _rate_and_rate_tuple(base_cases)
    _, _, head_rate = _rate_and_rate_tuple(head_cases)
    base_dur = metas["base"].get("duration_s")
    head_dur = metas["head"].get("duration_s")
    duration_delta: float | None = None
    if base_dur is not None and head_dur is not None:
        duration_delta = round(float(head_dur) - float(base_dur), 2)

    return {
        "base_run": _run_summary_dict(metas["base"], base_cases),
        "head_run": _run_summary_dict(metas["head"], head_cases),
        "newly_failed": sorted(head_failed & base_passed),
        "newly_fixed": sorted(head_passed & base_failed),
        "still_failed": sorted(head_failed & base_failed),
        "still_passed_count": len(head_passed & base_passed),
        "added_cases": sorted(head_all - base_all),
        "removed_cases": sorted(base_all - head_all),
        "duration_delta_s": duration_delta,
        "pass_rate_delta": round(head_rate - base_rate, 4),
    }


def _build_pytest_cmd(suite: str, target: str = "", k: str = "") -> list[str]:
    base = [sys.executable, "-m", "pytest", "-v", "--tb=short"]
    targets = [t.strip() for t in target.split(",") if t.strip()] if target else []
    tests_root = (REPO_ROOT / "tests").resolve()
    for t in targets:
        if not _SAFE_TARGET_RE.fullmatch(t):
            raise ValueError(f"Invalid pytest target path: {t}")
        file_part = t.split("::", 1)[0].replace("\\", "/")
        if ".." in file_part.split("/"):
            raise ValueError(f"Path traversal is not allowed in pytest target: {t}")
        resolved_file = (REPO_ROOT / file_part).resolve()
        if not resolved_file.is_relative_to(tests_root):
            raise ValueError(f"Pytest target must stay under tests/: {t}")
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

    def __init__(self, runs_dir: Path | None = None) -> None:
        self.runs_dir = Path(runs_dir) if runs_dir is not None else RUNS_DIR
        self._lock = asyncio.Lock()
        self._active_run_id: str | None = None
        self._active_proc: asyncio.subprocess.Process | None = None
        self._active_task: asyncio.Task[None] | None = None
        self._cancel_requested_run_id: str | None = None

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
            self.runs_dir.mkdir(parents=True, exist_ok=True)
            lp = _log_path(run_id, self.runs_dir)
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
            _save_meta(meta, self.runs_dir)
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
        lp = _log_path(run_id, self.runs_dir)
        cancelled = False
        timed_out = False
        rc = -1
        active_proc: asyncio.subprocess.Process | None = None

        def _terminate_proc_tree(target: asyncio.subprocess.Process | None) -> None:
            if target is None or target.returncode is not None:
                return
            try:
                if os.name != "nt":
                    os.killpg(os.getpgid(target.pid), signal.SIGKILL)
                else:
                    target.kill()
            except (ProcessLookupError, OSError):
                pass

        try:
            with lp.open("a", encoding="utf-8", errors="replace") as log_fh:
                log_fh.write(f"=== ForgeAgent Test Run {run_id} ===\n")
                log_fh.write(f"host={meta['host']} commit={meta['git_commit']} model={meta['model']} suite={meta['suite']} timeout_s={timeout_s}\n")
                log_fh.flush()

                if git_pull:
                    if self._cancel_requested_run_id == run_id:
                        cancelled = True
                        return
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
                        start_new_session=(os.name != "nt"),
                    )
                    active_proc = pull_proc
                    self._active_proc = pull_proc
                    try:
                        out_p, _ = await asyncio.wait_for(pull_proc.communicate(), timeout=120.0)
                    except asyncio.TimeoutError:
                        _terminate_proc_tree(pull_proc)
                        raise TimeoutError("git pull --ff-only timed out after 120s") from None
                    finally:
                        if active_proc is pull_proc:
                            self._active_proc = None
                            active_proc = None
                    log_fh.write(redact_text(out_p.decode("utf-8", errors="replace")))
                    log_fh.flush()
                    if self._cancel_requested_run_id == run_id:
                        cancelled = True
                        return
                    if pull_proc.returncode != 0:
                        raise RuntimeError(f"git pull --ff-only failed with exit code {pull_proc.returncode}")
                    commit, branch = _git_info()
                    meta["git_commit"] = commit
                    meta["git_branch"] = branch
                    _save_meta(meta, self.runs_dir)

                if self._cancel_requested_run_id == run_id:
                    cancelled = True
                    return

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
                active_proc = proc
                self._active_proc = proc
                assert proc.stdout is not None
                deadline = t0 + timeout_s
                decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                line_buf = ""

                def _flush_complete_lines(final: bool = False) -> None:
                    nonlocal line_buf
                    while True:
                        nl = line_buf.find("\n")
                        if nl < 0:
                            break
                        piece = line_buf[: nl + 1]
                        line_buf = line_buf[nl + 1 :]
                        log_fh.write(redact_text(piece))
                    if final and line_buf:
                        log_fh.write(redact_text(line_buf))
                        line_buf = ""
                    elif len(line_buf) >= 65536:
                        log_fh.write(redact_text(line_buf))
                        line_buf = ""
                    log_fh.flush()

                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        log_fh.write(f"\n[watchdog timeout] exceeded {timeout_s}s, terminating process group...\n")
                        log_fh.flush()
                        _terminate_proc_tree(proc)
                        break
                    try:
                        chunk = await asyncio.wait_for(proc.stdout.read(4096), timeout=min(5.0, remaining))
                    except asyncio.TimeoutError:
                        continue
                    if not chunk:
                        line_buf += decoder.decode(b"", final=True)
                        _flush_complete_lines(final=True)
                        break
                    line_buf += decoder.decode(chunk)
                    _flush_complete_lines()
                _flush_complete_lines(final=True)
                rc = await asyncio.wait_for(proc.wait(), timeout=15.0)
                active_proc = None
        except asyncio.CancelledError:
            cancelled = True
            _terminate_proc_tree(active_proc)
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
            if cancelled or self._cancel_requested_run_id == run_id:
                meta["status"] = "cancelled"
            elif timed_out:
                meta["status"] = "failed"
            elif rc in (-15, -9, 130, 143):
                meta["status"] = "cancelled"
            else:
                meta["status"] = "passed" if rc == 0 else "failed"
            _save_meta(meta, self.runs_dir)
            self._active_proc = None
            if self._cancel_requested_run_id == run_id:
                self._cancel_requested_run_id = None
            if self._active_run_id == run_id:
                self._active_run_id = None

    async def cancel(self, run_id: str) -> dict[str, Any]:
        if self._active_run_id != run_id:
            raise KeyError(f"Run '{run_id}' is not currently running.")
        self._cancel_requested_run_id = run_id
        proc = self._active_proc
        if proc is not None and proc.returncode is None:
            try:
                if os.name != "nt":
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                else:
                    proc.terminate()
            except (ProcessLookupError, OSError):
                pass
        elif self._active_task is not None and not self._active_task.done():
            self._active_task.cancel()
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
  select { background:#0d1117; color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:4px 6px; font-size:12px; max-width:260px; }
  .cmp-bar { padding:8px 16px; border-bottom:1px solid var(--border); background:#10151c; display:flex; align-items:center; gap:8px; flex-wrap:wrap; font-size:12px; }
  .cmp-box { display:none; padding:10px 16px; border-bottom:1px solid var(--border); background:#0f141b; max-height:32vh; overflow:auto; font-size:12px; }
  .cmp-pill { display:inline-block; padding:1px 6px; border-radius:4px; margin:2px 4px 2px 0; font-size:11px; }
  .cmp-pill.err { background:#490202; color:var(--err); }
  .cmp-pill.ok { background:#1b4721; color:var(--ok); }
  .cmp-pill.mut { background:#21262d; color:var(--muted); }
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
  <div><button id="reloadRunsBtn" type="button">刷新列表</button></div>
</header>
<div class="layout">
  <div class="sidebar" id="runList"></div>
  <div class="main">
    <div class="cmp-bar" id="cmpCompareBar">
      <span class="meta">版本对比</span>
      <select id="cmpBaseSelect" title="基准运行 (base)"></select>
      <span class="meta">→</span>
      <select id="cmpHeadSelect" title="目标运行 (head)"></select>
      <button id="cmpRunBtn" type="button">对比两版</button>
      <span id="cmpSummaryLine" class="meta"></span>
    </div>
    <div id="cmpResultBox" class="cmp-box"></div>
    <div class="toolbar">
      <div id="selectedMeta" class="meta">选择左侧任意一次运行查看完整日志</div>
      <div>
        <button id="refreshLogBtn" type="button">刷新日志</button>
        <button id="openRawLogBtn" type="button">打开纯文本日志</button>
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

function escHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function api(url) {
  const r = await fetch(url, { headers: authHeaders });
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

function fillCompareSelects(runs) {
  const baseSel = document.getElementById('cmpBaseSelect');
  const headSel = document.getElementById('cmpHeadSelect');
  const prevBase = baseSel.value;
  const prevHead = headSel.value;
  baseSel.textContent = '';
  headSel.textContent = '';
  for (const r of runs) {
    const label = `${r.run_id} (${r.status}${r.git_commit ? ' ' + String(r.git_commit).slice(0, 8) : ''})`;
    const o1 = document.createElement('option');
    o1.value = r.run_id;
    o1.textContent = label;
    baseSel.appendChild(o1);
    const o2 = document.createElement('option');
    o2.value = r.run_id;
    o2.textContent = label;
    headSel.appendChild(o2);
  }
  if (prevBase && runs.some(r => r.run_id === prevBase)) baseSel.value = prevBase;
  else if (runs.length > 1) baseSel.value = runs[1].run_id;
  if (prevHead && runs.some(r => r.run_id === prevHead)) headSel.value = prevHead;
  else if (runs.length) headSel.value = runs[0].run_id;
}

async function loadRuns() {
  await loadHealth();
  const data = await api('/api/test-runs?limit=50');
  const runs = data.runs || [];
  fillCompareSelects(runs);
  const box = document.getElementById('runList');
  box.textContent = '';
  for (const r of runs) {
    const div = document.createElement('div');
    div.className = 'run-card' + (r.run_id === selectedId ? ' active' : '');
    const c = r.counts || {};
    const row1 = document.createElement('div');
    row1.className = 'row';
    const strong = document.createElement('strong');
    strong.style.fontSize = '12.5px';
    strong.textContent = r.run_id;
    const badge = document.createElement('span');
    badge.className = 'badge ' + String(r.status || '');
    badge.textContent = r.status || '';
    row1.appendChild(strong);
    row1.appendChild(badge);
    div.appendChild(row1);
    const m1 = document.createElement('div');
    m1.className = 'meta';
    m1.style.marginTop = '6px';
    m1.textContent = `suite=${r.suite} · commit=${r.git_commit || '-'} · ${r.duration_s != null ? r.duration_s + 's' : '运行中…'}`;
    div.appendChild(m1);
    const m2 = document.createElement('div');
    m2.className = 'meta';
    m2.style.marginTop = '3px';
    m2.textContent = `✓ ${c.passed || 0} passed · ✕ ${c.failed || 0} failed · ↷ ${c.skipped || 0} skipped`;
    div.appendChild(m2);
    const m3 = document.createElement('div');
    m3.className = 'meta';
    m3.style.marginTop = '3px';
    m3.textContent = `${(r.started_at || '').replace('T', ' ').slice(0, 19)} UTC`;
    div.appendChild(m3);
    div.addEventListener('click', () => selectRun(r));
    box.appendChild(div);
  }
  if (!selectedId && runs.length) {
    selectRun(runs[0]);
  }
}

function appendCmpGroup(titleText, items, cls) {
  const box = document.getElementById('cmpResultBox');
  const wrap = document.createElement('div');
  wrap.style.marginTop = '6px';
  const label = document.createElement('strong');
  label.textContent = `${titleText} (${items.length})：`;
  wrap.appendChild(label);
  if (!items.length) {
    const none = document.createElement('span');
    none.className = 'meta';
    none.textContent = ' 无';
    wrap.appendChild(none);
  } else {
    for (const it of items) {
      const pill = document.createElement('span');
      pill.className = 'cmp-pill ' + cls;
      pill.textContent = it;
      wrap.appendChild(pill);
    }
  }
  box.appendChild(wrap);
}

async function runCompare() {
  const baseId = document.getElementById('cmpBaseSelect').value;
  const headId = document.getElementById('cmpHeadSelect').value;
  const summaryEl = document.getElementById('cmpSummaryLine');
  const box = document.getElementById('cmpResultBox');
  box.textContent = '';
  if (!baseId || !headId) {
    summaryEl.textContent = '请先选择基准与目标运行记录';
    return;
  }
  summaryEl.textContent = '对比中…';
  try {
    const d = await api(`/api/test-runs/compare?base=${encodeURIComponent(baseId)}&head=${encodeURIComponent(headId)}`);
    const rateDelta = ((d.pass_rate_delta || 0) * 100).toFixed(2);
    const durDelta = d.duration_delta_s != null ? (d.duration_delta_s > 0 ? '+' : '') + d.duration_delta_s + 's' : '-';
    summaryEl.textContent = `通过率变化 ${d.pass_rate_delta >= 0 ? '+' : ''}${rateDelta}% · 耗时变化 ${durDelta} · 共同通过 ${d.still_passed_count}`;
    appendCmpGroup('新增失败 (newly_failed)', d.newly_failed || [], 'err');
    appendCmpGroup('修复回归 (newly_fixed)', d.newly_fixed || [], 'ok');
    appendCmpGroup('持续失败 (still_failed)', d.still_failed || [], 'mut');
    box.style.display = 'block';
  } catch (e) {
    summaryEl.textContent = '对比失败: ' + e.message;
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
  const r = await fetch(`/api/test-runs/${encodeURIComponent(selectedId)}/log?tail=1000`, { headers: authHeaders });
  const pre = document.getElementById('logView');
  pre.textContent = await r.text();
  pre.scrollTop = pre.scrollHeight;
}

function openRawLog() {
  if (!selectedId) return;
  window.open(withToken(`/api/test-runs/${encodeURIComponent(selectedId)}/log`), '_blank');
}

document.getElementById('reloadRunsBtn').addEventListener('click', () => loadRuns());
document.getElementById('refreshLogBtn').addEventListener('click', () => refreshLog());
document.getElementById('openRawLogBtn').addEventListener('click', () => openRawLog());
document.getElementById('cmpRunBtn').addEventListener('click', () => runCompare());
loadRuns();
setInterval(loadHealth, 10000);
</script>
</body>
</html>
"""


def create_runner_app(
    *,
    require_write_token: str = "",
    require_read_token: bool = False,
    runs_dir: Path | None = None,
) -> FastAPI:
    if require_read_token and not require_write_token:
        require_write_token = uuid.uuid4().hex
    active_runs_dir = Path(runs_dir) if runs_dir is not None else RUNS_DIR
    app = FastAPI(title="ForgeAgent Test Runner & Log API")
    mgr = RunManager(runs_dir=active_runs_dir)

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
    async def health(
        request: Request,
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(request, authorization, x_forge_token, is_write=False)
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
            "runs_dir": str(active_runs_dir),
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
        runs = list_run_records(limit=limit, suite=suite.strip(), status=status.strip(), runs_dir=active_runs_dir)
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
        runs = list_run_records(limit=1, suite=suite.strip(), runs_dir=active_runs_dir)
        if not runs:
            raise HTTPException(status_code=404, detail="No test runs recorded yet.")
        latest = runs[0]
        lp = _log_path(latest["run_id"], active_runs_dir)
        tail_text = ""
        if lp.is_file():
            lines = lp.read_text(encoding="utf-8", errors="replace").splitlines()
            tail_text = "\n".join(lines[-tail:])
        return {"run": latest, "log_tail": tail_text}

    @app.get("/api/test-runs/compare")
    async def api_compare_runs(
        request: Request,
        base: str = Query(..., min_length=4, max_length=64),
        head: str = Query(..., min_length=4, max_length=64),
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(request, authorization, x_forge_token, is_write=False)
        try:
            return compare_run_records(base, head, runs_dir=active_runs_dir)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/test-runs/{run_id}")
    async def api_get_run(
        run_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_forge_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(request, authorization, x_forge_token, is_write=False)
        meta = _load_meta(run_id, active_runs_dir)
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
        meta = _load_meta(run_id, active_runs_dir)
        if meta is None:
            raise HTTPException(status_code=404, detail=f"Test run '{run_id}' not found.")
        lp = _log_path(run_id, active_runs_dir)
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
        meta = _load_meta(run_id, active_runs_dir)
        if meta is None:
            raise HTTPException(status_code=404, detail=f"Test run '{run_id}' not found.")

        async def _gen():
            pos = 0
            lp = _log_path(run_id, active_runs_dir)
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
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
                        text = decoder.decode(chunk, final=False)
                        if text:
                            payload = json.dumps({"offset": pos, "chunk": text}, ensure_ascii=False)
                            yield f"event: log\ndata: {payload}\n\n"
                        continue
                cur = _load_meta(run_id, active_runs_dir)
                if cur is None or cur.get("status") != "running" or mgr.active_run_id != run_id:
                    while lp.is_file():
                        size = lp.stat().st_size
                        if size <= pos:
                            break
                        with lp.open("rb") as fh:
                            fh.seek(pos)
                            chunk = fh.read(min(65536, size - pos))
                        if not chunk:
                            break
                        pos += len(chunk)
                        text = decoder.decode(chunk, final=False)
                        if text:
                            payload = json.dumps({"offset": pos, "chunk": text}, ensure_ascii=False)
                            yield f"event: log\ndata: {payload}\n\n"
                    tail = decoder.decode(b"", final=True)
                    if tail:
                        payload = json.dumps({"offset": pos, "chunk": tail}, ensure_ascii=False)
                        yield f"event: log\ndata: {payload}\n\n"
                    done_meta = _load_meta(run_id, active_runs_dir) or cur or meta
                    yield f"event: done\ndata: {json.dumps(done_meta, ensure_ascii=False)}\n\n"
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
        if not token and (args.require_read_token or args.host not in {"127.0.0.1", "localhost", "::1"}):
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
