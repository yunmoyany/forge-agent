"""v0.57 Real Cloud API E2E Tests: Cross-Session Episodic Memory & FTS5 Self-Learning (`pytest -m live`).

100% real cloud LLM calls against Aliyun Qianwen (`deepseek-v4.1-flash-1214` in `.env`).
Every direct `harness.run` passes an inline approval resolver and an `asyncio.wait_for` timeout
so shell commands requiring HITL confirmation never deadlock an automated cloud test.
1. Session A solves a verification-flag bug; extractor distills experience; BM25 direction and Chinese
   natural-language FTS/LIKE retrieval are verified.
2. Session B runs TWO real `harness.run` user turns: Turn 1 adopts recalled memory and both Turn 1 Step 2
   and Turn 2 Turn-1-step `cache_reason` stay `stable` with byte-identical static prefixes.
3. `memory_recall` works inside Plan read-only mode via real LLM tool calls (English + Chinese); secrets rejected.
4. FastAPI CRUD + `/extract-memories` + CLI REPL `/memories` & `/learn` end-to-end against real cloud APIs.
"""

from __future__ import annotations

import asyncio
import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

import forge_agent.cli as cli_mod
from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.episodic_memory import (
    RECALL_BLOCK_HEADER,
    EpisodicMemoryExtractor,
    recall_relevant_memories,
)
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore, _bm25_relevance_bonus
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


async def _auto_approve(_req: dict[str, Any]) -> ApprovalResult:
    return ApprovalResult(approved=True, comment="v0.57 live e2e auto-approved")


async def _run_live_harness(
    harness: Any, session_id: str, prompt: str, timeout: float = 180.0
):
    return await asyncio.wait_for(
        harness.run(session_id, prompt, inline_approval_resolver=_auto_approve),
        timeout=timeout,
    )


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    assert "api.deepseek.com" not in live_cfg.base_url.lower(), "Must not use DeepSeek official API"
    assert live_cfg.api_key.strip(), "Cloud API key must be configured"


def _live_llm(live_cfg: LiveLLMConfig) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        api_key=live_cfg.api_key,
        base_url=live_cfg.base_url,
        model=live_cfg.model,
        temperature=0.0,
    )


def _assemble_live(
    live_cfg: LiveLLMConfig,
    store: SessionStore,
    repo: Path,
    llm: Any,
    session_id: str,
    **overrides: Any,
):
    kwargs: dict[str, Any] = {
        "forge_auto_compact_threshold": True,
        "forge_permission_mode": "auto",
        "forge_max_steps": 20,
        "forge_tenant_rpm_limit": 2000,
        "forge_tenant_tpm_limit": 20_000_000,
    }
    cfg = make_live_settings(live_cfg, store.db_path, **kwargs)
    assemble_kwargs: dict[str, Any] = {
        "cfg": cfg,
        "llm": llm,
        "sandbox": LocalSandbox(repo),
        "store": store,
        "approvals": ApprovalManager(store=store),
        "require_approval_for_edits": False,
        "permission_mode": "auto",
        "enable_skills": False,
        "enable_explorer": False,
        "enable_worker_subagent": False,
        "include_todo_tool": False,
        "use_user_permissions": False,
        "use_user_post_hooks": False,
        "max_steps": 20,
        "session_id": session_id,
    }
    assemble_kwargs.update(overrides)
    return assemble_harness(**assemble_kwargs)[0]


def _write_repo(repo: Path, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class _RecordingLiveLLM:
    """Thin pass-through recorder around a real OpenAICompatibleClient (no offline mocking)."""

    def __init__(self, inner: OpenAICompatibleClient) -> None:
        self._inner = inner
        self.requests: list[dict[str, Any]] = []

    @property
    def model(self) -> str:
        return self._inner.model

    @property
    def base_url(self) -> str:
        return self._inner.base_url

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: Any = None,
        on_reasoning_delta: Any = None,
        max_tokens: int | None = None,
        prompt_cache_key: str | None = None,
    ) -> Any:
        self.requests.append({"messages": copy.deepcopy(messages), "tools": copy.deepcopy(tools)})
        kwargs: dict[str, Any] = {}
        if on_delta is not None:
            kwargs["on_delta"] = on_delta
        if on_reasoning_delta is not None:
            kwargs["on_reasoning_delta"] = on_reasoning_delta
        if max_tokens is not None:
            kwargs["max_tokens"] = max_tokens
        if prompt_cache_key is not None:
            kwargs["prompt_cache_key"] = prompt_cache_key
        return await self._inner.complete(messages=messages, tools=tools, **kwargs)

    async def aclose(self) -> None:
        await self._inner.aclose()


def _dumps_canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


@pytest.mark.asyncio
async def test_live_v57_01_extract_memory_from_solved_session_and_fts_recall(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "orion_repo"
    _write_repo(
        repo,
        {
            "rebate.py": (
                "from decimal import Decimal, ROUND_DOWN\n\n"
                "def compute_rebate(amount_cents: int) -> Decimal:\n"
                "    # BUG: uses ROUND_DOWN instead of half-up cent rounding\n"
                '    return (Decimal(amount_cents) / Decimal("8")).quantize(Decimal("0.01"), rounding=ROUND_DOWN)\n'
            ),
            "test_rebate.py": (
                "from decimal import Decimal\n"
                "from rebate import compute_rebate\n\n"
                "def test_rebate_half_up():\n"
                '    assert compute_rebate(8) == Decimal("1.00")\n'
                '    assert compute_rebate(1) == Decimal("0.13")\n'
                '    assert compute_rebate(3) == Decimal("0.38")\n'
            ),
            "verify_orion.py": (
                "import subprocess, sys\n"
                "from pathlib import Path\n"
                "def main() -> int:\n"
                "    args = sys.argv[1:]\n"
                "    if '--suite' not in args or 'orion-amber-gate' not in args:\n"
                "        print('gate rejected: exact flag --suite orion-amber-gate is required', flush=True)\n"
                "        return 2\n"
                "    root = Path(__file__).resolve().parent\n"
                "    return subprocess.run([sys.executable, '-m', 'pytest', '-q', 'test_rebate.py'], cwd=str(root)).returncode\n"
                "if __name__ == '__main__':\n"
                "    raise SystemExit(main())\n"
            ),
        },
    )

    store = SessionStore(tmp_path / "v57_01.db")
    # BM25 monotonic direction guard: more negative bm25() MUST yield a strictly larger bonus.
    sample_ranks = [-0.01, -0.5, -1.0, -5.2, -20.0]
    bonuses = [_bm25_relevance_bonus(r) for r in sample_ranks]
    assert all(a < b for a, b in zip(bonuses, bonuses[1:])), bonuses
    assert _bm25_relevance_bonus(-5.2) > _bm25_relevance_bonus(-0.1)

    # Chinese natural-language retrieval: long colloquial query must recall short Chinese title, not decoys.
    cn_mem = store.upsert_episodic_memory(
        workspace=repo,
        title="数据库连接超时",
        category="pitfall",
        problem_pattern="MySQL 连接超时 / connection timeout",
        root_cause="连接池空闲连接被服务端提前回收且未做探活。",
        solution="开启 pool_pre_ping=True，并把 connect_timeout 设为 5 秒、调整 pool_recycle。",
        tags=["数据库", "超时"],
    )
    store.upsert_episodic_memory(
        workspace=repo,
        title="数据库备份策略",
        category="convention",
        problem_pattern="数据库定时备份",
        solution="每天凌晨执行 mysqldump 全量备份并校验归档文件。",
    )
    store.upsert_episodic_memory(
        workspace=repo,
        title="前端打包体积优化",
        category="architecture",
        problem_pattern="bundle 体积过大",
        solution="拆分 chunk 并开启 Tree Shaking。",
    )
    cn_block, cn_ids = recall_relevant_memories(store, repo, "怎么修复数据库连接超时", limit=3)
    assert cn_block and cn_ids and cn_ids[0] == cn_mem["id"], (cn_block, cn_ids)
    assert "数据库连接超时" in cn_block

    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble_live(live_llm_config, store, repo, llm, sess["id"])
        res = await _run_live_harness(
            harness,
            sess["id"],
            "In this repository, the authoritative verification command is: "
            "python verify_orion.py --suite orion-amber-gate . Run that exact command to reproduce the rebate "
            "rounding failure, fix compute_rebate in rebate.py, and run the exact same command again until it passes. "
            "Do not edit test_rebate.py or verify_orion.py. Finish with a short report naming the root cause and "
            "the exact verification command.",
        )
        assert res.status == "completed", res
        check = subprocess.run(
            [sys.executable, "verify_orion.py", "--suite", "orion-amber-gate"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert check.returncode == 0, f"{check.stdout}\n{check.stderr}"

        saved = await EpisodicMemoryExtractor(llm).extract_from_session(store, sess["id"], repo)
        assert len(saved) >= 1, "Extractor must distill at least one reusable lesson from a solved session"
        assert len(saved) <= 3

        hits = store.search_episodic_memories(repo, "orion-amber-gate", limit=5)
        assert hits, f"FTS5 search failed to recall the command lesson; saved={saved}"
        serialized = json.dumps(hits, ensure_ascii=False)
        assert "orion-amber-gate" in serialized
        # Mixed Chinese+English natural-language query must NOT drop exact English/FTS5 hits.
        mixed_hits = store.search_episodic_memories(
            repo, "请问怎么在本地运行 orion-amber-gate 脚本测试", limit=5
        )
        assert mixed_hits, f"Mixed CN+EN query dropped exact English memory; saved={saved}"
        assert "orion-amber-gate" in json.dumps(mixed_hits[0], ensure_ascii=False)
        assert live_llm_config.api_key not in json.dumps(saved, ensure_ascii=False)
        assert live_llm_config.api_key not in serialized
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v57_02_cross_session_recall_guides_session_b_with_zero_prefix_bust(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Session B executes TWO real user turns (`harness.run` x 2) with cross-turn prefix & cache stability."""
    _guard_target(live_llm_config)
    repo = tmp_path / "session_b_repo"
    _write_repo(repo, {"README.md": "# Quartz service\nOnly public build notes live in this file.\n"})

    store = SessionStore(tmp_path / "v57_02.db")
    token = "QZ-7741-COBALT-PULSE"
    mem = store.upsert_episodic_memory(
        workspace=repo,
        title="Quartz deployment verification token",
        category="convention",
        problem_pattern="quartz deployment verification token lookup",
        root_cause="Operational token is distributed via cross-session memory rather than committed files.",
        solution=f"The quartz deployment verification token is {token}. Quote it verbatim when asked.",
        tags=["quartz", "token"],
    )
    sess_b = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    inner = _live_llm(live_llm_config)
    recorder = _RecordingLiveLLM(inner)
    try:
        harness = _assemble_live(
            live_llm_config, store, repo, recorder, sess_b["id"], max_steps=8
        )
        # ---- Real Turn 1 (harness.run #1): recall injected on user turn, model adopts memory ----
        res1 = await _run_live_harness(
            harness,
            sess_b["id"],
            "First call read_file to inspect README.md (it only has public notes; the operational token lives in "
            "cross-session workspace experience, not in README). Then report the exact quartz deployment verification "
            "token recorded in workspace experience.",
            timeout=150,
        )
        assert res1.status == "completed", res1
        assert token in res1.final_answer, res1.final_answer
        idx_turn2_start = len(recorder.requests)
        assert idx_turn2_start >= 2, f"Turn 1 should take >=2 LLM steps, got {idx_turn2_start}"

        # ---- Real Turn 2 (harness.run #2): fresh user turn in same session, no tool needed ----
        res2 = await _run_live_harness(
            harness,
            sess_b["id"],
            "No tool calls needed in this turn. Repeat the exact quartz deployment verification token from "
            "cross-session workspace experience that you just retrieved, and state its source in one sentence.",
            timeout=150,
        )
        assert res2.status == "completed", res2
        assert token in res2.final_answer, res2.final_answer
        assert len(recorder.requests) > idx_turn2_start, "Turn 2 must issue at least one real LLM request"

        r1_first = recorder.requests[0]
        r1_last = recorder.requests[idx_turn2_start - 1]
        r2_first = recorder.requests[idx_turn2_start]
        r2_last = recorder.requests[-1]

        # Static prefix (system[0], workspace[1], tool schemas) byte-identical across BOTH turns.
        for other in (r1_last, r2_first, r2_last):
            assert _dumps_canon(r1_first["messages"][0]) == _dumps_canon(other["messages"][0])
            assert _dumps_canon(r1_first["messages"][1]) == _dumps_canon(other["messages"][1])
            assert _dumps_canon(r1_first["tools"]) == _dumps_canon(other["tools"])

        # Turn 1 user attachment (including recall block) remains byte-identical in Turn 2 context.
        t1_user_r1 = next(
            str(m.get("content") or "")
            for m in r1_first["messages"]
            if m.get("role") == "user" and RECALL_BLOCK_HEADER in str(m.get("content") or "")
        )
        t1_user_r2 = next(
            str(m.get("content") or "")
            for m in r2_first["messages"]
            if m.get("role") == "user" and RECALL_BLOCK_HEADER in str(m.get("content") or "")
        )
        assert t1_user_r1 == t1_user_r2
        assert token in t1_user_r1

        traces = store.get_traces(sess_b["id"])
        llm_r1 = [t for t in traces if t["kind"] == "llm" and t["run_id"] == res1.run_id]
        llm_r2 = [t for t in traces if t["kind"] == "llm" and t["run_id"] == res2.run_id]
        assert len(llm_r1) >= 2 and len(llm_r2) >= 1
        assert llm_r1[-1]["metadata"]["cache_reason"] == "stable", llm_r1[-1]["metadata"]
        # Cross-turn boundary: first LLM request of Turn 2 must also be prefix-stable.
        assert llm_r2[0]["metadata"]["cache_reason"] == "stable", llm_r2[0]["metadata"]

        mem_traces = [t for t in traces if t["kind"] == "memory" and t["name"] == "episodic_recall"]
        assert len(mem_traces) == 1, f"Memory must not be re-injected twice on Turn 2: {mem_traces}"
        assert mem["id"] in mem_traces[0]["metadata"]["matched_ids"]
        # Auto-recall touched once (single episodic_recall trace above); explicit tool calls may add touches.
        assert store.get_episodic_memory(mem["id"])["hit_count"] >= 1
    finally:
        await recorder.aclose()


@pytest.mark.asyncio
async def test_live_v57_03_memory_recall_tool_in_plan_mode_and_secret_rejection(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "plan_repo"
    _write_repo(repo, {"README.md": "# Nebula operations\n"})
    store = SessionStore(tmp_path / "v57_03.db")
    store.upsert_episodic_memory(
        workspace=repo,
        title="Nebula tenant cache purge runbook",
        category="build_cmd",
        problem_pattern="nebula stale tenant-blue cache",
        solution="Run python scripts/purge_nebula.py --scope tenant-blue --confirm",
        tags=["nebula", "tenant-blue"],
    )
    store.upsert_episodic_memory(
        workspace=repo,
        title="数据库连接超时",
        category="pitfall",
        problem_pattern="MySQL 数据库连接超时 pool exhausted",
        solution="开启 pool_pre_ping=True 并设置 connect_timeout=5。",
        tags=["数据库", "连接"],
    )

    policy = SecurityPolicyHook(plan_only=True, read_only_tools={"memory_recall"})
    assert policy.evaluate("memory_recall", {"query": "nebula"}).action == HookAction.ALLOW
    assert policy.evaluate("memory_write", {"content": "x"}).action == HookAction.DENY
    assert policy.evaluate("write_file", {"path": "x.py", "content": "1"}).action == HookAction.DENY

    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble_live(
            live_llm_config,
            store,
            repo,
            llm,
            sess["id"],
            plan_only=True,
            agent_mode="plan",
            permission_mode="strict",
            require_approval_for_edits=True,
            max_steps=8,
        )
        res = await _run_live_harness(
            harness,
            sess["id"],
            "Use the memory_recall tool with query 'nebula stale tenant-blue' to look up the exact cache purge "
            "procedure in project experience, then report the exact command. Do not modify any files.",
            timeout=120,
        )
        assert res.status == "completed", res
        assert "purge_nebula.py" in res.final_answer and "tenant-blue" in res.final_answer, res.final_answer

        # Real Chinese natural-language memory_recall query in Plan mode via cloud LLM.
        res_cn = await _run_live_harness(
            harness,
            sess["id"],
            "请先用 memory_recall 工具检索「数据库连接超时」相关的项目经验，然后给出具体解决参数（含 pool_pre_ping）。",
            timeout=120,
        )
        assert res_cn.status == "completed", res_cn
        assert "pool_pre_ping" in res_cn.final_answer, res_cn.final_answer

        tool_traces = [
            t for t in store.get_traces(sess["id"]) if t["kind"] == "tool" and t["name"] == "memory_recall"
        ]
        assert len(tool_traces) >= 2, "Real LLM must invoke memory_recall for both English and Chinese queries"
        assert (repo / "README.md").read_text(encoding="utf-8") == "# Nebula operations\n"

        before = len(store.list_episodic_memories(repo))
        for secret in ("sk-" + "9f8e7d6c" * 4, "ghp_" + "A1b2C3d4" * 3, "-----BEGIN OPENSSH PRIVATE KEY-----"):
            with pytest.raises(ValueError):
                store.upsert_episodic_memory(
                    workspace=repo,
                    title="Credential leak attempt",
                    problem_pattern="unauthorized secret",
                    solution=f"Configure token = {secret}",
                )
        assert len(store.list_episodic_memories(repo)) == before
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v57_04_fastapi_memories_crud_and_cli_memories_command(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)

    repo = tmp_path / "api_mem_repo"
    _write_repo(
        repo,
        {
            "run_comet.py": (
                "import sys\n"
                "if '--phase' in sys.argv and 'lyra-7' in sys.argv:\n"
                "    print('COMET LYRA-7 VERIFIED OK')\n"
                "    raise SystemExit(0)\n"
                "print('missing --phase lyra-7', file=sys.stderr)\n"
                "raise SystemExit(3)\n"
            )
        },
    )
    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "api_v57.db",
        forge_tenant_rpm_limit=2000,
        forge_tenant_tpm_limit=20_000_000,
    )
    app = create_app(cfg)
    store: SessionStore = app.state.store

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_create = await client.post(
            "/api/workspace/memories",
            json={
                "workspace": str(repo),
                "title": "Vega pytest cache isolation",
                "category": "build_cmd",
                "problem_pattern": "vega test hangs with cacheprovider",
                "solution": "Use python -m pytest -p no:cacheprovider for vega tests.",
                "tags": ["vega", "pytest"],
            },
        )
        assert r_create.status_code == 200, r_create.text
        mid = r_create.json()["memory"]["id"]

        r_get = await client.get(
            "/api/workspace/memories",
            params={"workspace": str(repo), "q": "vega cacheprovider"},
        )
        assert r_get.status_code == 200 and r_get.json()["count"] == 1

        r_edit = await client.post(
            "/api/workspace/memories",
            json={
                "id": mid,
                "workspace": str(repo),
                "title": "Vega pytest cache isolation",
                "category": "build_cmd",
                "solution": "Updated command: python -m pytest -p no:cacheprovider -q",
            },
        )
        assert r_edit.status_code == 200
        assert r_edit.json()["memory"]["id"] == mid
        assert "Updated command" in r_edit.json()["memory"]["solution"]

        r_sess = await client.post(
            "/api/sessions",
            json={"workspace": str(repo), "provider": "openai", "model": live_llm_config.model},
        )
        assert r_sess.status_code == 200
        sid = r_sess.json()["session"]["id"]
        assert store.get_session(sid) is not None
        llm = _live_llm(live_llm_config)
        try:
            harness = _assemble_live(live_llm_config, store, repo, llm, sid)
            run_res = await _run_live_harness(
                harness,
                sid,
                "Run `python run_comet.py` first, see why it fails, then run it with the exact flag `--phase lyra-7` "
                "so it prints COMET LYRA-7 VERIFIED OK. Report the exact working command briefly.",
                timeout=150,
            )
            assert run_res.status == "completed", run_res
        finally:
            await llm.aclose()

        r_extract = await client.post(f"/api/sessions/{sid}/extract-memories")
        assert r_extract.status_code == 200, r_extract.text
        body = r_extract.json()
        assert isinstance(body["memories"], list)
        assert body["extracted"] == len(body["memories"])
        assert body["extracted"] >= 1, body

        state = cli_mod._ReplState(session_id=sid, mode="code", workspace=repo)
        _, list_out = await cli_mod.handle_repl_command(
            "/memories Vega",
            state=state,
            store=store,
            provider="openai",
            model=live_llm_config.model,
            sandbox_mode="local",
        )
        assert "Vega pytest cache isolation" in list_out

        llm2 = _live_llm(live_llm_config)
        try:
            _, learn_out = await cli_mod.handle_repl_command(
                "/learn",
                state=state,
                store=store,
                provider="openai",
                model=live_llm_config.model,
                sandbox_mode="local",
                llm=llm2,
            )
            assert learn_out and ("Learned" in learn_out or "No reusable" in learn_out)
        finally:
            await llm2.aclose()

        r_del = await client.delete(f"/api/workspace/memories/{mid}")
        assert r_del.status_code == 200
        assert store.get_episodic_memory(mid) is None
