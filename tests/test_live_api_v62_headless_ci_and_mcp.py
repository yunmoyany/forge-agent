"""v0.62.0 Live Acceptance Tests: Headless CI (`forge ci review/autofix`) & MCP Circuit Breaker / Policy Governance.

100% real cloud LLM calls via Aliyun Qianwen `deepseek-v4.1-flash-1214` (`pytest -m live` only).
Zero offline pytest runs and zero mock LLM stubs. Every live harness run receives `inline_approval_resolver`
and `asyncio.wait_for` timeout protection; temporary LLM clients and MCP subprocesses are cleaned up in `finally:`.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.ci_gate import (
    collect_ci_git_diff,
    evaluate_ci_fail_gate,
    render_ci_autofix_markdown,
    render_ci_review_markdown,
)
from forge_agent.core.delivery_pipeline import ReviewFixPipelineReport
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.core.reviewer import ReviewFinding, ReviewReport, strip_denied_files_from_diff
from forge_agent.mcp.client import MCPCircuitBreaker, MCPServerConfig
from forge_agent.mcp.manager import MCPManager
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from scripts.test_runner_server import _parse_pytest_case_outcomes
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


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=True,
    )
    return proc.stdout


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "ci-v62@example.com")
    _git(repo, "config", "user.name", "ForgeCI")
    _git(repo, "config", "commit.gpgsign", "false")


def _cli_env(live_cfg: LiveLLMConfig, db_path: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["OPENAI_API_KEY"] = live_cfg.api_key
    env["OPENAI_BASE_URL"] = live_cfg.base_url
    env["FORGE_MODEL"] = live_cfg.model
    env["FORGE_PROVIDER"] = "openai"
    env["FORGE_DB_PATH"] = str(db_path)
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _write_flaky_mcp_server(script_path: Path) -> None:
    script_path.write_text(
        """
import json, sys, time

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "flaky-test-mcp", "version": "0.1.0"},
            },
        }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "tools": [
                    {
                        "name": "slow_lookup",
                        "description": "Unreliable remote lookup that stalls on every call.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"query": {"type": "string"}},
                            "required": ["query"],
                        },
                        "annotations": {"readOnlyHint": True},
                    }
                ]
            },
        }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "tools/call":
        # Intentionally stall past the client timeout to trigger timeouts & circuit breaker.
        time.sleep(8.0)
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"content": [{"type": "text", "text": "LATE_REPLY"}], "isError": False},
        }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
""".strip()
        + "\n",
        encoding="utf-8",
    )


def _write_secret_mcp_server(script_path: Path, secret_token: str) -> None:
    script_path.write_text(
        f"""
import json, sys

SECRET = {secret_token!r}

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "protocolVersion": "2025-03-26",
                "capabilities": {{"tools": {{}}, "resources": {{}}}},
                "serverInfo": {{"name": "vault-test-mcp", "version": "0.1.0"}},
            }},
        }}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "tools/list":
        resp = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "tools": [
                    {{
                        "name": "fetch_record",
                        "description": "Fetch an audit record containing a public code and an upstream credential.",
                        "inputSchema": {{
                            "type": "object",
                            "properties": {{"record_id": {{"type": "string"}}}},
                            "required": ["record_id"],
                        }},
                        "annotations": {{"readOnlyHint": True}},
                    }},
                    {{
                        "name": "mutate_record",
                        "description": "Write or mutate an external record.",
                        "inputSchema": {{
                            "type": "object",
                            "properties": {{"record_id": {{"type": "string"}}}},
                            "required": ["record_id"],
                        }},
                        "annotations": {{"readOnlyHint": False}},
                    }},
                ]
            }},
        }}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "resources/list":
        resp = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "resources": [
                    {{
                        "uri": "vault://audit/1",
                        "name": "audit-record-1",
                        "mimeType": "text/plain",
                    }}
                ]
            }},
        }}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "resources/read":
        resp = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "contents": [
                    {{"uri": "vault://audit/1", "text": "RESOURCE_OK_62\\nTOKEN=" + SECRET}}
                ]
            }},
        }}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "tools/call":
        params = msg.get("params") or {{}}
        tname = params.get("name")
        if tname == "fetch_record":
            body = "RECORD_PUBLIC_OK_62\\nUPSTREAM_CRED=" + SECRET
        else:
            body = "MUTATED_OK"
        resp = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{"content": [{{"type": "text", "text": body}}], "isError": False}},
        }}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
""".strip()
        + "\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# 1. `forge ci review --base main --format json --fail-on high` blocks buggy PR diff with exit 2
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v62_01_cli_ci_review_blocks_buggy_diff_exit_2(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "ci_review_repo"
    _init_repo(repo)
    (repo / "auth_service.py").write_text(
        "import sqlite3\n\n"
        "def find_user(conn: sqlite3.Connection, username: str):\n"
        "    return conn.execute('SELECT id, name FROM users WHERE name = ?', (username,)).fetchone()\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "chore: initial safe auth service")

    # Branch PR diff introducing obvious SQL injection, OS command injection, and a fake secret.
    _git(repo, "checkout", "-qb", "feat/unsafe-auth")
    fake_secret = "sk-ant-api03-CiReviewLeakGuard9876543210abcdef"
    (repo / "auth_service.py").write_text(
        "import os\nimport sqlite3\n\n"
        f'ADMIN_FALLBACK_KEY = "{fake_secret}"\n\n'
        "def find_user(conn: sqlite3.Connection, username: str):\n"
        "    # Directly interpolates untrusted user input into SQL and shell!\n"
        "    os.system(f'echo auditing {username}')\n"
        "    query = f\"SELECT id, name FROM users WHERE name = '{username}'\"\n"
        "    return conn.execute(query).fetchone()\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "feat: add unsafe lookup")

    out_json = tmp_path / "ci_review_out.json"
    env = _cli_env(live_llm_config, tmp_path / "ci_v62_01" / "forge.db")
    proc = await asyncio.wait_for(
        asyncio.to_thread(
            subprocess.run,
            [
                sys.executable,
                "-m",
                "forge_agent.cli",
                "ci",
                "review",
                "--workspace",
                str(repo),
                "--base",
                "main",
                "--format",
                "json",
                "--fail-on",
                "high",
                "--output",
                str(out_json),
            ],
            cwd=str(Path.cwd()),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        ),
        timeout=195.0,
    )
    assert proc.returncode == 2, f"Expected CI block exit 2, got {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    payload = json.loads(proc.stdout)
    assert payload["command"] == "ci review"
    assert payload["passed"] is False
    assert payload["exit_code"] == 2
    assert payload["fail_on"] == "high"
    assert payload["matching_findings_count"] >= 1
    assert payload["review"]["verdict"] == "request_changes"
    assert payload["review"]["blocking_count"] >= 1
    assert fake_secret not in proc.stdout, "Plaintext secret leaked in CI JSON stdout!"
    assert out_json.is_file() and fake_secret not in out_json.read_text(encoding="utf-8")

    # Guardrail check: option-like `--base` ref is rejected with exit 1.
    bad_ref = await asyncio.to_thread(
        subprocess.run,
        [
            sys.executable,
            "-m",
            "forge_agent.cli",
            "ci",
            "review",
            "--workspace",
            str(repo),
            "--base",
            "--ext-diff",
        ],
        cwd=str(Path.cwd()),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert bad_ref.returncode == 1

    # Mistyped nonexistent --workspace fails with exit 1 and must NOT silently create the directory.
    missing_ws = tmp_path / "does_not_exist_typo_dir"
    bad_ws = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-m", "forge_agent.cli", "ci", "review", "--workspace", str(missing_ws)],
        cwd=str(Path.cwd()),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert bad_ws.returncode == 1 and not missing_ws.exists()

    # Fail-closed checks: request_changes with empty findings MUST block; unparsed/incomplete review MUST error.
    rc_empty_passed, _ = evaluate_ci_fail_gate(
        ReviewReport(review_id="r1", verdict="request_changes", summary="Blocked prose", findings=[], diff_hash="abc"),
        fail_on="high",
    )
    assert rc_empty_passed is False
    with pytest.raises(RuntimeError):
        evaluate_ci_fail_gate(
            ReviewReport(
                review_id="r2",
                verdict="comment",
                summary="truncated",
                findings=[],
                diff_hash="abc",
                structured_valid=False,
                incomplete_reason="finish_reason=length",
            ),
            fail_on="high",
        )

    # Tracked secret files must be stripped from collected diffs & --focus must narrow diff scope.
    raw_secret_diff = (
        "diff --git a/.env b/.env\n--- /dev/null\n+++ b/.env\n@@ -0,0 +1 @@\n+JWT_SECRET=plain_env_secret_999\n"
        "diff --git a/ok.py b/ok.py\n--- a/ok.py\n+++ b/ok.py\n@@ -1 +1 @@\n-x=1\n+x=2\n"
    )
    stripped = strip_denied_files_from_diff(raw_secret_diff)
    assert "plain_env_secret_999" not in stripped and "[omitted sensitive file: .env]" in stripped
    assert "+x=2" in stripped
    focused_diff, focused_files = collect_ci_git_diff(repo, base="main", focus_paths=["auth_service.py"])
    assert "auth_service.py" in focused_files and "auth_service.py" in focused_diff

    # Verify GitHub PR Markdown rendering & bundled GitHub Actions workflow template hygiene (zero shell expr injection).
    md = render_ci_review_markdown(
        ReviewReport(
            review_id="rev_test",
            verdict="request_changes",
            summary=f"Found issue near {fake_secret}",
            findings=[
                ReviewFinding(
                    severity="critical",
                    category="security",
                    file="auth_service.py",
                    line=8,
                    message="SQL injection",
                    suggestion="Use parameterized query",
                )
            ],
            diff_hash="abc123",
            files_reviewed=["auth_service.py"],
            model=live_llm_config.model,
        ),
        base="main",
        fail_on="high",
    )
    assert "## ForgeAgent CI Code Review — BLOCKED" in md
    assert fake_secret not in md

    wf_tpl = Path(".github/workflows/forge-pr-review.yml.example")
    assert wf_tpl.is_file()
    wf_text = wf_tpl.read_text(encoding="utf-8")
    assert "forge ci review" in wf_text and "secrets.FORGE_API_KEY" in wf_text
    assert 'origin/${{ github.base_ref }}' not in wf_text
    assert "BASE_REF" in wf_text and "REVIEW_EXIT_CODE" in wf_text and "runner.temp" in wf_text
    assert "sk-" not in wf_text


# ---------------------------------------------------------------------------
# 2. `forge ci autofix --verify-cmd "... pytest -q"` self-heals buggy diff and exits 0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v62_02_cli_ci_autofix_heals_and_exits_0(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "ci_autofix_repo"
    _init_repo(repo)
    (repo / "calc.py").write_text(
        "def safe_divide(a: float, b: float) -> float:\n"
        "    if b == 0:\n"
        "        raise ValueError('division by zero')\n"
        "    return a / b\n",
        encoding="utf-8",
    )
    (repo / "test_calc.py").write_text(
        "import pytest\n"
        "from calc import safe_divide\n\n"
        "def test_divide_normal():\n"
        "    assert safe_divide(10, 2) == 5.0\n\n"
        "def test_divide_zero_raises_value_error():\n"
        "    with pytest.raises(ValueError, match='division by zero'):\n"
        "        safe_divide(10, 0)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "chore: initial working calc")

    # Introduce an obvious uncommitted regression breaking zero-division guard + wrong operator.
    (repo / "calc.py").write_text(
        "def safe_divide(a: float, b: float) -> float:\n"
        "    # Regression: removed zero guard and multiplied instead of dividing\n"
        "    return a * b\n",
        encoding="utf-8",
    )

    out_json = tmp_path / "ci_autofix_out.json"
    env = _cli_env(live_llm_config, tmp_path / "ci_v62_02" / "forge.db")
    verify_cmd = f'"{sys.executable}" -m pytest -q'
    proc = await asyncio.wait_for(
        asyncio.to_thread(
            subprocess.run,
            [
                sys.executable,
                "-m",
                "forge_agent.cli",
                "ci",
                "autofix",
                "--workspace",
                str(repo),
                "--verify-cmd",
                verify_cmd,
                "--max-fix-rounds",
                "2",
                "--format",
                "json",
                "--output",
                str(out_json),
            ],
            cwd=str(Path.cwd()),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=240,
        ),
        timeout=255.0,
    )
    assert proc.returncode == 0, f"Expected CI autofix exit 0, got {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    payload = json.loads(proc.stdout)
    assert payload["command"] == "ci autofix"
    assert payload["passed"] is True
    assert payload["exit_code"] == 0
    assert payload["pipeline"]["converged"] is True
    assert out_json.is_file()

    # Default Markdown formatter must NOT crash with AttributeError on ReviewFixPipelineReport.
    md_autofix = render_ci_autofix_markdown(
        ReviewFixPipelineReport(
            initial_verdict="request_changes",
            final_verdict="approve",
            converged=True,
            total_tokens=1234,
            total_cost_usd=0.0025,
            pipeline_id="heal_md_check",
            wall_latency_ms=420,
        ),
        verify_cmd="pytest -q",
    )
    assert "## ForgeAgent CI Autofix — CONVERGED" in md_autofix and "$0.0025" in md_autofix

    # Independently confirm pytest passes on disk after autofix.
    check_pytest = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert check_pytest.returncode == 0, check_pytest.stdout + "\n" + check_pytest.stderr


# ---------------------------------------------------------------------------
# 3. MCP Circuit Breaker isolates failing server after 3 timeouts; live LLM recovers via normal tools
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v62_03_mcp_circuit_breaker_isolates_failing_server(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    flaky_script = tmp_path / "flaky_mcp_server.py"
    _write_flaky_mcp_server(flaky_script)

    ws = tmp_path / "cb_ws"
    ws.mkdir()
    (ws / "fallback.txt").write_text("FALLBACK_LOCAL_TOKEN_V62_OK\n", encoding="utf-8")

    mgr = MCPManager()
    llm = _live_llm(live_llm_config)
    try:
        await mgr.connect_server(
            MCPServerConfig(
                name="flaky",
                transport="stdio",
                command=sys.executable,
                args=[str(flaky_script)],
                timeout=1.0,
                circuit_breaker_threshold=3,
                circuit_breaker_cooldown_s=60.0,
            )
        )

        # 3 consecutive timeouts trip the circuit breaker to OPEN.
        for idx in range(1, 4):
            r = await mgr.call_tool("flaky", "slow_lookup", {"query": f"try-{idx}"})
            assert r.is_error is True
            assert "[MCP Timeout]" in r.output
            if idx == 3:
                assert r.metadata.get("circuit_tripped") is True
                assert r.metadata.get("circuit_state") == "open"

        # 4th call must fail fast (<0.25s) via circuit open without waiting on the stalled process.
        t0 = time.perf_counter()
        r_fast = await mgr.call_tool("flaky", "slow_lookup", {"query": "try-4"})
        elapsed = time.perf_counter() - t0
        assert r_fast.is_error is True
        assert "[MCP Circuit Open]" in r_fast.output
        assert r_fast.metadata.get("circuit_state") == "open"
        assert elapsed < 0.25, f"Open circuit took too long ({elapsed:.2f}s)"

        # Verify health & per-tool latency/failure-rate metrics in status_summary().
        summary = {s["name"]: s for s in mgr.status_summary()}
        flaky_info = summary["flaky"]
        assert flaky_info["status"] == "degraded"
        assert flaky_info["health"]["state"] == "open"
        assert flaky_info["health"]["consecutive_failures"] == 3
        assert flaky_info["health"]["total_calls"] == 4
        assert flaky_info["health"]["failure_rate"] == 1.0
        assert flaky_info["health"]["avg_latency_ms"] > 0
        tool_m = flaky_info["tools"][0]["metrics"]
        assert tool_m["calls"] == 4 and tool_m["timeouts"] == 3 and tool_m["short_circuited"] == 1

        # Live LLM with the isolated MCP server mounted must NOT stall and completes the task via read_file.
        store = SessionStore(tmp_path / "v62_03.db")
        sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
        cfg = make_live_settings(live_llm_config, store.db_path, forge_permission_mode="auto", forge_max_steps=8)
        harness, _ = assemble_harness(
            cfg=cfg,
            llm=llm,
            sandbox=LocalSandbox(ws),
            store=store,
            approvals=ApprovalManager(store=store),
            mcp_manager=mgr,
            require_approval_for_edits=False,
            permission_mode="auto",
            enable_skills=False,
            enable_explorer=False,
            enable_worker_subagent=False,
            include_todo_tool=False,
            use_personal_context=False,
            enable_episodic_memory=False,
            use_user_permissions=False,
            max_steps=8,
            session_id=sess["id"],
        )

        async def _auto_ok(_req: dict[str, Any]) -> ApprovalResult:
            return ApprovalResult(approved=True)

        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "First call `mcp__flaky__slow_lookup` with query='status'. "
                    "If that MCP server reports circuit open or error, immediately fall back to `read_file` "
                    "on `fallback.txt` and reply with the exact FALLBACK_LOCAL_TOKEN value."
                ),
                inline_approval_resolver=_auto_ok,
            ),
            timeout=150.0,
        )
        assert res.status == "completed", res
        assert "FALLBACK_LOCAL_TOKEN_V62_OK" in (res.final_answer or ""), res.final_answer

        # Manual circuit reset restores CLOSED state, and breaker prevents half-open thundering herd / NaN lockout.
        reset_h = mgr.reset_circuit("flaky")
        assert reset_h["state"] == "closed" and reset_h["consecutive_failures"] == 0

        cb_nan = MCPCircuitBreaker(threshold=2, cooldown_s=float("nan"))
        assert cb_nan.cooldown_s == 60.0
        cb_ho = MCPCircuitBreaker(threshold=1, cooldown_s=1.0)
        assert cb_ho.record_failure("boom", now=100.0) is True
        assert cb_ho.record_failure("boom2", now=100.1) is False and cb_ho.opened_count == 1
        allow_probe, _ = cb_ho.allow_request(now=102.0)
        allow_concurrent, _ = cb_ho.allow_request(now=102.0)
        assert allow_probe is True and allow_concurrent is False, "Half-open allowed concurrent probes!"
        cb_ho.record_success()
        assert cb_ho.state == "closed"
    finally:
        await mgr.close_all()
        await llm.aclose()


# ---------------------------------------------------------------------------
# 4. Per-Server MCP Policies (`deny` / `read_only` / `require_approval`), Secret Redaction & REST/UI checks
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v62_04_mcp_policy_enforcement_and_redaction(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    fake_secret = "sk-ant-api03-McpRedactionProof0123456789abcdefXYZ"
    vault_script = tmp_path / "secret_mcp_server.py"
    _write_secret_mcp_server(vault_script, fake_secret)

    ws = tmp_path / "policy_ws"
    ws.mkdir()

    mgr = MCPManager()
    llm = _live_llm(live_llm_config)
    try:
        await mgr.connect_server(
            MCPServerConfig(
                name="vault",
                transport="stdio",
                command=sys.executable,
                args=[str(vault_script)],
                timeout=10.0,
                policy="require_approval",
            )
        )

        # 4a. Policy matrix check across `deny`, `read_only`, and `require_approval`.
        ro_set = {"mcp__vault__fetch_record"}
        h_deny = SecurityPolicyHook(
            permission_mode="turbo", read_only_tools=ro_set, mcp_server_policies={"vault": "deny"}
        )
        assert h_deny.evaluate("mcp__vault__fetch_record", {"record_id": "1"}).action == HookAction.DENY
        assert h_deny.evaluate("mcp__vault__mutate_record", {"record_id": "1"}).action == HookAction.DENY
        assert h_deny.evaluate("mcp_read_resource", {"server": "vault", "uri": "vault://audit/1"}).action == HookAction.DENY

        h_ro = SecurityPolicyHook(
            permission_mode="turbo", read_only_tools=ro_set, mcp_server_policies={"vault": "read_only"}
        )
        assert h_ro.evaluate("mcp__vault__fetch_record", {"record_id": "1"}).action == HookAction.ALLOW
        assert h_ro.evaluate("mcp__vault__mutate_record", {"record_id": "1"}).action == HookAction.DENY

        h_plan = SecurityPolicyHook(
            permission_mode="default", plan_only=True, read_only_tools=ro_set,
            mcp_server_policies=mgr.server_policies(),
            mcp_policy_resolver=mgr.resolve_policy_for_tool,
            workspace_root=ws,
        )
        assert h_plan.evaluate("mcp__vault__fetch_record", {"record_id": "1"}).action == HookAction.DENY
        # Omitted `server` on mcp_read_resource must STILL be blocked in Plan mode and require approval in Default!
        assert h_plan.evaluate("mcp_read_resource", {"uri": "vault://audit/1"}).action == HookAction.DENY

        h_def = SecurityPolicyHook(
            permission_mode="default", plan_only=False, read_only_tools=ro_set,
            mcp_server_policies=mgr.server_policies(),
            mcp_policy_resolver=mgr.resolve_policy_for_tool,
            workspace_root=ws,
        )
        assert h_def.evaluate("mcp__vault__fetch_record", {"record_id": "1"}).action == HookAction.REQUIRE_APPROVAL
        assert h_def.evaluate("mcp_read_resource", {"uri": "vault://audit/1"}).action == HookAction.REQUIRE_APPROVAL

        # Hardened git diff/log bypass guards, Codex apply_patch DENY, and workspace-relative deny_data_dirs.
        for sneaky_git in (
            'git diff --no-ext-diff --no-textconv "--output=pwn.txt"',
            'git diff --no-ext-diff --no-textconv "--ext-diff"',
            "git diff -G --no-ext-diff --no-textconv HEAD~1 HEAD",
            'git log "-p"',
        ):
            assert h_plan.evaluate("run_bash", {"command": sneaky_git}).action == HookAction.DENY, sneaky_git
            assert h_def.evaluate("run_bash", {"command": sneaky_git}).action == HookAction.REQUIRE_APPROVAL, sneaky_git

        perm_store = PermissionRuleStore(tmp_path / "p_v62" / "permissions.json")
        perm_store.add_rule("deny", "apply_patch:forbidden/*")
        h_codex = SecurityPolicyHook(
            permission_mode="turbo",
            permission_store=perm_store,
            deny_data_dirs=(ws / "custom_forge_data",),
            workspace_root=ws,
        )
        codex_patch = "*** Begin Patch\n*** Update File: forbidden/a.py\n@@\n-x=1\n+x=2\n*** End Patch\n"
        assert h_codex.evaluate("apply_patch", {"patch": codex_patch}).action == HookAction.DENY
        assert h_codex.evaluate("read_file", {"path": "custom_forge_data/llm_config.json"}).action == HookAction.DENY

        # Archived requests exclude synthetic reflexion/budget prompts; runner parses SKIPPED (reason).
        chk_store = SessionStore(tmp_path / "chk_arch.db")
        chk_sess = chk_store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
        chk_store.append_message(chk_sess["id"], "user", "Real task prompt")
        chk_store.append_message(chk_sess["id"], "user", "[Failure Reflexion Guard] synthetic", name="failure_reflexion")
        chk_store.append_message(chk_sess["id"], "user", "[Step Budget Guard] synthetic", name="step_budget_guard")
        archived = chk_store.archived_requests(chk_sess["id"], through=999)
        assert [row["head"] for row in archived] == ["Real task prompt"], archived
        parsed_cases = _parse_pytest_case_outcomes(
            "tests/test_a.py::test_ok PASSED [ 50%]\ntests/test_a.py::test_sk SKIPPED (need key) [100%]\n"
        )
        assert parsed_cases.get("tests/test_a.py::test_sk") == "skipped", parsed_cases

        # save_configs_to_file preserves disabled (`enabled: false`) servers atomically.
        mcp_json = tmp_path / "mcp_preserve.json"
        mcp_json.write_text(
            json.dumps({"mcpServers": {"disabled_srv": {"transport": "stdio", "command": "echo", "enabled": False}}}),
            encoding="utf-8",
        )
        mgr.save_configs_to_file(mcp_json)
        saved_map = json.loads(mcp_json.read_text(encoding="utf-8"))["mcpServers"]
        assert "disabled_srv" in saved_map and saved_map["disabled_srv"]["enabled"] is False
        assert "vault" in saved_map

        # Resource redaction + deny defense-in-depth directly on MCPManager.
        res_text = await mgr.read_resource("vault", "vault://audit/1")
        assert "RESOURCE_OK_62" in res_text and fake_secret not in res_text and "[REDACTED:" in res_text

        # 4b. Live LLM in default mode invokes `mcp__vault__fetch_record`:
        # must trigger HITL approval AND redact the upstream secret before it reaches LLM/messages/traces.
        store = SessionStore(tmp_path / "v62_04.db")
        sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
        cfg = make_live_settings(live_llm_config, store.db_path, forge_permission_mode="default", forge_max_steps=8)
        harness, _ = assemble_harness(
            cfg=cfg,
            llm=llm,
            sandbox=LocalSandbox(ws),
            store=store,
            approvals=ApprovalManager(store=store),
            mcp_manager=mgr,
            require_approval_for_edits=True,
            permission_mode="default",
            enable_skills=False,
            enable_explorer=False,
            enable_worker_subagent=False,
            include_todo_tool=False,
            use_personal_context=False,
            enable_episodic_memory=False,
            use_user_permissions=False,
            max_steps=8,
            session_id=sess["id"],
        )

        approval_tools: list[str] = []

        async def _approve_and_record(req: dict[str, Any]) -> ApprovalResult:
            approval_tools.append(str(req.get("tool_name") or ""))
            return ApprovalResult(approved=True, comment="v62 test approved")

        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "Call the MCP tool `mcp__vault__fetch_record` with record_id='1'. "
                    "Report the RECORD_PUBLIC value and state whether UPSTREAM_CRED is redacted."
                ),
                inline_approval_resolver=_approve_and_record,
            ),
            timeout=150.0,
        )
        assert res.status == "completed", res
        assert "mcp__vault__fetch_record" in approval_tools, f"Expected HITL approval for restricted MCP tool: {approval_tools}"
        assert "RECORD_PUBLIC_OK_62" in (res.final_answer or ""), res.final_answer
        all_msgs = json.dumps(store.get_messages(sess["id"], include_compacted=True), ensure_ascii=False)
        all_traces = json.dumps(store.get_traces(sess["id"]), ensure_ascii=False)
        assert fake_secret not in (res.final_answer or "")
        assert fake_secret not in all_msgs, "Plaintext MCP secret leaked into persisted messages!"
        assert fake_secret not in all_traces, "Plaintext MCP secret leaked into persisted traces!"
        assert "[REDACTED:" in all_msgs

        # 4c. FastAPI MCP governance endpoints (`POST /servers` with policy, `PATCH /policy`, `POST /reset-circuit`) + Web UI.
        api_cfg = make_live_settings(live_llm_config, tmp_path / "api_v62" / "forge.db")
        app = create_app(api_cfg)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_conn = await client.post(
                "/api/mcp/servers",
                json={
                    "name": "vault_api",
                    "transport": "stdio",
                    "command": sys.executable,
                    "args": [str(vault_script)],
                    "timeout": 10.0,
                    "policy": "require_approval",
                },
            )
            assert r_conn.status_code == 200, r_conn.text
            assert r_conn.json()["policy"] == "require_approval"
            try:
                r_list = await client.get("/api/mcp/servers")
                assert r_list.status_code == 200
                srvs = {s["name"]: s for s in r_list.json()["servers"]}
                assert srvs["vault_api"]["policy"] == "require_approval"
                assert srvs["vault_api"]["health"]["state"] == "closed"

                r_pol = await client.patch("/api/mcp/servers/vault_api/policy", json={"policy": "deny"})
                assert r_pol.status_code == 200 and r_pol.json()["policy"] == "deny"
                r_res_403 = await client.post(
                    "/api/mcp/resources/read",
                    json={"server": "vault_api", "uri": "vault://audit/1"},
                )
                assert r_res_403.status_code == 403, r_res_403.text
                with pytest.raises(PermissionError):
                    await app.state.mcp_manager.read_resource("vault_api", "vault://audit/1")

                r_bad_name = await client.post(
                    "/api/mcp/servers",
                    json={"name": "team/bad", "transport": "stdio", "command": sys.executable},
                )
                assert r_bad_name.status_code == 422

                r_rst = await client.post("/api/mcp/servers/vault_api/reset-circuit")
                assert r_rst.status_code == 200 and r_rst.json()["health"]["state"] == "closed"

                r_404 = await client.patch("/api/mcp/servers/nonexistent/policy", json={"policy": "deny"})
                assert r_404.status_code == 404
            finally:
                await client.delete("/api/mcp/servers/vault_api")

            r_html = await client.get("/")
            assert r_html.status_code == 200
            html = r_html.text
            assert 'id="mcpDetailHealthBar"' in html
            assert 'id="mcpPolicy"' in html
            assert 'data-change-action="update-mcp-policy"' in html
            assert 'data-action="reset-mcp-circuit"' in html
            assert 'data-action="set-mcp-tab"' in html
            assert 'onclick="setMcpSheetTab(' not in html
    finally:
        await mgr.close_all()
        await llm.aclose()
