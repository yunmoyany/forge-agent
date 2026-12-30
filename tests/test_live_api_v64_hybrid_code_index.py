"""v0.64.0 Live Acceptance Tests: hybrid persistent code index, PageRank graph & bilingual RRF search.

100% real cloud LLM calls via Aliyun Qianwen `deepseek-v4.1-flash-1214` (`pytest -m live` only).
Every live harness run receives `inline_approval_resolver` and `asyncio.wait_for` timeout protection;
temporary LLM clients are closed in `finally:`.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.code_index import WorkspaceCodeIndex
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.core.repomap import build_repo_map
from forge_agent.core.subagent import build_readonly_explorer_registry
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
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
    return ApprovalResult(approved=True, comment="v64 live auto-approved")


def _assemble(
    cfg: Any,
    store: SessionStore,
    ws: Path,
    llm: Any,
    sid: str,
    *,
    max_steps: int = 12,
    enable_explorer: bool = False,
):
    return assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(ws),
        store=store,
        approvals=ApprovalManager(store=store),
        require_approval_for_edits=False,
        permission_mode="auto",
        enable_skills=False,
        enable_explorer=enable_explorer,
        enable_worker_subagent=False,
        include_todo_tool=False,
        use_personal_context=False,
        enable_episodic_memory=False,
        use_user_permissions=False,
        use_user_post_hooks=False,
        adaptive_file_threshold=1 if enable_explorer else None,
        max_steps=max_steps,
        session_id=sid,
    )[0]


def _build_ledger_repo(ws: Path, *, isolated_count: int = 3, consumer_count: int = 12) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "core_ledger.py").write_text(
        '"""Core ledger: approval state machine handles timeout expiry and posts ledger entries."""\n\n'
        "def approval_state_machine(status: str, age_seconds: int) -> str:\n"
        '    """Transition a pending approval to expired when its timeout is exceeded."""\n'
        '    if status == "pending" and age_seconds > 3600:\n'
        '        return "expired"\n'
        "    return status\n\n"
        "def compute_ledger_entry(amount: float, tax_rate: float = 0.1) -> float:\n"
        '    """Compute a ledger entry total including tax."""\n'
        "    subtotal = amount\n"
        "    return round(subtotal * (1.0 + tax_rate), 2)\n",
        encoding="utf-8",
    )
    for i in range(consumer_count):
        (ws / f"consumer_{i:02d}.py").write_text(
            "from core_ledger import approval_state_machine, compute_ledger_entry\n\n"
            f"def process_invoice_{i:02d}(amount: float, age_seconds: int) -> float:\n"
            '    state = approval_state_machine("pending", age_seconds)\n'
            "    if state == \"expired\":\n"
            "        return 0.0\n"
            f"    return compute_ledger_entry(amount + {i}, 0.1)\n",
            encoding="utf-8",
        )
    for i in range(isolated_count):
        (ws / f"isolated_{i:02d}.py").write_text(
            f"def format_banner_{i:02d}(name: str) -> str:\n"
            f'    return f"== {{name}} =="\n',
            encoding="utf-8",
        )
    (ws / ".env").write_text(
        "OPENAI_API_KEY=" + "sk-" + "ant-api03-V63FAKEsecretTOKEN1234567890abcd" + "\nLEDGER_SECRET_MARKER=TOPSECRET_LEDGER_9911\n",
        encoding="utf-8",
    )
    (ws / "docs.md").write_text(
        "# Ledger architecture\n\n"
        "The core ledger module owns approval timeout expiry and ledger posting.\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# 1. Incremental sync, PageRank centrality, secret exclusion + live LLM tool use
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v64_01_incremental_index_pagerank_and_secret_exclusion_live(
    tmp_path: Path, live_llm_config: LiveLLMConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _guard_target(live_llm_config)
    monkeypatch.setenv("FORGE_INDEX_DIR", str(tmp_path / "indexes"))
    ws = tmp_path / "repo01"
    _build_ledger_repo(ws)
    (tmp_path / "outside_secret.py").write_text("OUTSIDE_MARKER = 'should_not_be_indexed'\n", encoding="utf-8")

    idx = WorkspaceCodeIndex(ws)
    st1 = idx.sync_incremental()
    assert st1.indexed_files >= 15, st1.to_dict()
    assert st1.reparsed_files == st1.indexed_files, st1.to_dict()
    assert st1.skipped_secret >= 1, st1.to_dict()
    assert st1.truncated is False
    assert idx.index_db_path.is_file()
    assert idx.index_db_path.parent == (tmp_path / "indexes").resolve()
    assert idx.index_db_path.name != "forge.db"
    raw_db = idx.index_db_path.read_bytes()
    assert b"TOPSECRET_LEDGER_9911" not in raw_db
    assert ("sk-" + "ant-api03-V63FAKEsecretTOKEN1234567890abcd").encode() not in raw_db
    pr_map = idx.pagerank_map()
    assert ".env" not in pr_map and "outside_secret.py" not in pr_map
    core_pr = pr_map["core_ledger.py"]
    iso_pr = pr_map["isolated_00.py"]
    assert core_pr > iso_pr * 2.0, (core_pr, iso_pr)

    st2 = idx.sync_incremental()
    assert st2.reparsed_files == 0, st2.to_dict()
    assert st2.unchanged_files == st1.indexed_files, st2.to_dict()
    assert st2.chunks_written == 0, st2.to_dict()

    changed = ws / "consumer_00.py"
    changed.write_text(
        changed.read_text(encoding="utf-8")
        + "\ndef extra_consumer_helper(value: int) -> int:\n    return value + 42\n",
        encoding="utf-8",
    )
    st3 = idx.sync_incremental()
    assert st3.reparsed_files == 1, st3.to_dict()
    assert st3.unchanged_files == st1.indexed_files - 1, st3.to_dict()
    assert st3.chunks_written >= 1

    (ws / "isolated_02.py").unlink()
    st4 = idx.sync_incremental()
    assert st4.deleted_files == 1, st4.to_dict()
    assert "isolated_02.py" not in idx.pagerank_map()

    llm = _live_llm(live_llm_config)
    store = SessionStore(tmp_path / "v64_01.db")
    cfg = make_live_settings(
        live_llm_config, tmp_path / "v64_01_api" / "forge.db", forge_permission_mode="auto", forge_max_steps=10
    )
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    harness = _assemble(cfg, store, ws, llm, sess["id"], max_steps=10)
    try:
        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "Use the `codebase_search` tool with query 'approval state machine timeout expiry ledger' "
                    "to locate the core module implementing approval timeout expiry. Report the exact file path, "
                    "the function name that implements the approval state machine, and whether PageRank ranking "
                    "placed that core module first."
                ),
                inline_approval_resolver=_auto_ok,
            ),
            timeout=180.0,
        )
        assert res.status == "completed", res
        ans = res.final_answer or ""
        assert "core_ledger.py" in ans, ans
        assert "approval_state_machine" in ans, ans
        assert "TOPSECRET_LEDGER_9911" not in ans
        assert any(t.get("name") == "codebase_search" for t in store.get_traces(sess["id"]))
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# 2. Bilingual RRF search + optional vector channel + real Explorer integration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v64_02_bilingual_rrf_search_and_explorer_integration_live(
    tmp_path: Path, live_llm_config: LiveLLMConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _guard_target(live_llm_config)
    monkeypatch.setenv("FORGE_INDEX_DIR", str(tmp_path / "indexes"))
    ws = tmp_path / "repo02"
    ws.mkdir()
    (ws / "approval_workflow.py").write_text(
        '"""审批工作流模块。"""\n\n'
        "def handle_approval_timeout(request_id: str, age_seconds: int) -> str:\n"
        '    """审批状态机：处理超时过期与自动升级。"""\n'
        "    if age_seconds > 1800:\n"
        '        return f"{request_id}:expired-escalated"\n'
        '    return f"{request_id}:pending"\n',
        encoding="utf-8",
    )
    for i in range(5):
        (ws / f"invoice_{i}.py").write_text(
            f"def render_invoice_{i}(total: float) -> str:\n"
            f'    return f"Invoice {i}: {{total:.2f}}"\n',
            encoding="utf-8",
        )
    (ws / "vector_target.py").write_text(
        "def vector_anchor_only():\n    return 'vector-channel-anchor'\n", encoding="utf-8"
    )
    (ws / "docs.md").write_text(
        "# 审批超时说明\n\n审批状态机在超过三十分钟后自动过期并升级。\n", encoding="utf-8"
    )
    idx = WorkspaceCodeIndex(ws)
    st = idx.sync_incremental()
    assert st.indexed_files >= 8

    cn_hits = idx.search("审批状态机在哪里处理超时过期", top_k=8)
    assert cn_hits, "Chinese concept query returned no hits"
    assert any(h.rel_path == "approval_workflow.py" for h in cn_hits), [h.to_dict() for h in cn_hits]
    assert all(len(h.snippet) <= 600 for h in cn_hits)

    en_hits = idx.search("handle_approval_timeout", top_k=5)
    assert en_hits and en_hits[0].rel_path == "approval_workflow.py", [h.to_dict() for h in en_hits]
    assert any(h.symbol_name == "handle_approval_timeout" for h in en_hits)

    # Vector RRF channel: assign orthogonal embeddings; a pure vector match must surface with vector_rank.
    conn = sqlite3.connect(str(idx.index_db_path))
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, rel_path, symbol_name FROM code_chunks WHERE rel_path IN ('vector_target.py', 'invoice_0.py')"
    ).fetchall()
    conn.close()
    target_ids = [int(r["id"]) for r in rows if r["rel_path"] == "vector_target.py"]
    other_ids = [int(r["id"]) for r in rows if r["rel_path"] == "invoice_0.py"]
    assert target_ids and other_ids
    mapping: dict[int, list[float]] = {}
    for cid in target_ids:
        mapping[cid] = [1.0, 0.0]
    for cid in other_ids:
        mapping[cid] = [0.0, 1.0]
    assert idx.update_embeddings(mapping) == len(mapping)
    assert idx.status()["embedded_chunks"] >= len(mapping)
    vec_hits = idx.search("zzz_unmatched_vector_probe", top_k=3, query_embedding=[0.9, 0.1])
    assert vec_hits and vec_hits[0].rel_path == "vector_target.py", [h.to_dict() for h in vec_hits]
    assert vec_hits[0].vector_rank >= 1

    # Explorer registry contains codebase_search and stays read-only.
    explorer_tools = build_readonly_explorer_registry()
    assert "codebase_search" in explorer_tools.list_names()
    assert "codebase_search" in explorer_tools.read_only_names()

    llm = _live_llm(live_llm_config)
    store = SessionStore(tmp_path / "v64_02.db")
    cfg = make_live_settings(
        live_llm_config, tmp_path / "v64_02_api" / "forge.db", forge_permission_mode="auto", forge_max_steps=12
    )
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    harness = _assemble(cfg, store, ws, llm, sess["id"], max_steps=12, enable_explorer=True)
    try:
        schemas_before = json.dumps(harness.tools.to_openai_schemas(), sort_keys=True, ensure_ascii=False)
        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "Call `delegate_explore` and ask the Explorer to find where the approval state machine "
                    "handles timeout expiry using `codebase_search` (Chinese query: 审批状态机在哪里处理超时过期) "
                    "and `read_file`. Then answer with the exact file path and function name."
                ),
                inline_approval_resolver=_auto_ok,
            ),
            timeout=180.0,
        )
        assert res.status == "completed", res
        ans = res.final_answer or ""
        assert "approval_workflow.py" in ans, ans
        assert "handle_approval_timeout" in ans, ans
        traces = store.get_traces(sess["id"])
        assert any(t.get("name") == "delegate_explore" for t in traces), [t.get("name") for t in traces]
        schemas_after = json.dumps(harness.tools.to_openai_schemas(), sort_keys=True, ensure_ascii=False)
        assert schemas_before == schemas_after, "tool schema changed mid-session (KV-Cache break)"
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# 3. repo_map PageRank ordering + real LLM cross-file bug fix verified by pytest
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v64_03_repomap_pagerank_ranking_and_live_refactor(
    tmp_path: Path, live_llm_config: LiveLLMConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _guard_target(live_llm_config)
    monkeypatch.setenv("FORGE_INDEX_DIR", str(tmp_path / "indexes"))
    ws = tmp_path / "repo03"
    ws.mkdir()
    (ws / "core_ledger.py").write_text(
        "def compute_ledger_entry(amount: float, tax_rate: float = 0.1) -> float:\n"
        '    """Compute ledger total including tax."""\n'
        "    subtotal = amount\n"
        "    return round(subtotal * (1.0 - tax_rate), 2)\n",
        encoding="utf-8",
    )
    for i in range(8):
        (ws / f"checkout_{i}.py").write_text(
            "from core_ledger import compute_ledger_entry\n\n"
            f"def checkout_total_{i}(amount: float) -> float:\n"
            "    return compute_ledger_entry(amount, 0.1)\n",
            encoding="utf-8",
        )
    for i in range(3):
        (ws / f"banner_{i}.py").write_text(
            f"def banner_text_{i}() -> str:\n    return 'banner {i}'\n", encoding="utf-8"
        )
    (ws / "test_ledger.py").write_text(
        "from core_ledger import compute_ledger_entry\n\n\n"
        "def test_compute_ledger_entry_applies_tax():\n"
        "    assert compute_ledger_entry(100.0, 0.1) == 110.0\n",
        encoding="utf-8",
    )
    idx = WorkspaceCodeIndex(ws)
    idx.sync_incremental()
    rm = build_repo_map(ws, max_files=20, max_chars=6000)
    assert rm.entries, "repo_map returned no entries"
    assert rm.entries[0]["path"] == "core_ledger.py", rm.entries[:5]
    pr_by_path = {e["path"]: e.get("pagerank") for e in rm.entries}
    assert pr_by_path["core_ledger.py"] is not None
    assert pr_by_path["core_ledger.py"] > (pr_by_path.get("banner_0.py") or 0.0)

    verify_cmd = f'"{sys.executable}" -m pytest -q test_ledger.py'
    before = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "test_ledger.py"],
        cwd=str(ws),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert before.returncode != 0, "fixture bug must fail before the live refactor"

    llm = _live_llm(live_llm_config)
    store = SessionStore(tmp_path / "v64_03.db")
    cfg = make_live_settings(
        live_llm_config, tmp_path / "v64_03_api" / "forge.db", forge_permission_mode="auto", forge_max_steps=14
    )
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    harness = _assemble(cfg, store, ws, llm, sess["id"], max_steps=14)
    try:
        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "This repository has a failing tax calculation bug. First call `repo_map` and "
                    "`codebase_search` with query 'compute_ledger_entry tax calculation' to locate the core module. "
                    "Then fix the bug in `core_ledger.py` so tax is added, and verify with this exact command: "
                    f"{verify_cmd} . Report the root cause and verification result."
                ),
                inline_approval_resolver=_auto_ok,
            ),
            timeout=180.0,
        )
        assert res.status == "completed", res
        fixed = (ws / "core_ledger.py").read_text(encoding="utf-8")
        assert "(1.0+tax_rate)" in fixed.replace(" ", ""), fixed
        after = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "test_ledger.py"],
            cwd=str(ws),
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert after.returncode == 0, after.stdout + "\n" + after.stderr
        names = [t.get("name") for t in store.get_traces(sess["id"])]
        assert "repo_map" in names and "codebase_search" in names, names
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# 4. REST endpoints (/api/workspace/index/rebuild|status, search/semantic), 403 guards, permissions
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v64_04_index_rest_endpoints_and_permission_guards(
    tmp_path: Path, live_llm_config: LiveLLMConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _guard_target(live_llm_config)
    monkeypatch.setenv("FORGE_INDEX_DIR", str(tmp_path / "indexes"))
    ws = tmp_path / "repo04"
    _build_ledger_repo(ws, consumer_count=6)
    # Low-PageRank leaf file (no inbound refs) with a distinctive symbol for precise recall check.
    (ws / "leaf_quarantine_isolated.py").write_text(
        "def quarantine_backoff_retry_leaf(attempt: int = 1, backoff_seconds: float = 2.5) -> float:\n"
        '    """Isolated quarantine backoff leaf with no inbound references."""\n'
        "    return float(attempt) * backoff_seconds\n",
        encoding="utf-8",
    )
    synth_default_token = "sk-" + "v64sigredact" + "0" * 24
    (ws / "token_client.py").write_text(
        f'def build_token_client(endpoint: str, api_key: str = "{synth_default_token}") -> str:\n'
        '    """Build a client descriptor for token authentication."""\n'
        "    return endpoint\n",
        encoding="utf-8",
    )
    (tmp_path / "outside04.py").write_text("def outside04():\n    return 'OUTSIDE04_MARKER'\n", encoding="utf-8")
    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "api04" / "forge.db",
        forge_permission_mode="auto",
        forge_max_steps=8,
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        r_rebuild = await client.post("/api/workspace/index/rebuild", json={"workspace": str(ws)})
        assert r_rebuild.status_code == 200, r_rebuild.text
        rd = r_rebuild.json()
        assert rd["stats"]["indexed_files"] >= 8, rd
        assert rd["stats"]["skipped_secret"] >= 1, rd
        assert rd["status"]["indexed"] is True
        db_path = Path(rd["index_db"])
        assert db_path.is_file() and db_path.parent == (tmp_path / "indexes").resolve()
        assert b"TOPSECRET_LEDGER_9911" not in db_path.read_bytes()

        r_status = await client.get("/api/workspace/index/status", params={"workspace": str(ws)})
        assert r_status.status_code == 200, r_status.text
        sd = r_status.json()
        assert sd["indexed"] is True and sd["indexed_files"] >= 8 and sd["chunks"] >= 1
        assert sd["pagerank_top"] and sd["pagerank_top"][0]["path"] == "core_ledger.py", sd["pagerank_top"]

        r_search = await client.get(
            "/api/workspace/search/semantic",
            params={"workspace": str(ws), "q": "approval state machine timeout expiry", "top_k": 5},
        )
        assert r_search.status_code == 200, r_search.text
        search_data = r_search.json()
        assert search_data["hit_count"] >= 1, search_data
        assert any(h["rel_path"] == "core_ledger.py" for h in search_data["hits"]), search_data["hits"]
        assert all("TOPSECRET_LEDGER_9911" not in h["snippet"] for h in search_data["hits"])

        r_scoped = await client.get(
            "/api/workspace/search/semantic",
            params={"workspace": str(ws), "q": "format_banner_00", "top_k": 5, "path": "isolated_00.py"},
        )
        assert r_scoped.status_code == 200, r_scoped.text
        scoped_hits = r_scoped.json()["hits"]
        assert len(scoped_hits) >= 1, f"path-scoped search must not be empty: {r_scoped.json()}"
        assert all(h["rel_path"] == "isolated_00.py" for h in scoped_hits), scoped_hits

        # Low-PageRank leaf file must still be precisely recalled by exact symbol query.
        r_leaf = await client.get(
            "/api/workspace/search/semantic",
            params={"workspace": str(ws), "q": "quarantine_backoff_retry_leaf", "top_k": 10},
        )
        assert r_leaf.status_code == 200, r_leaf.text
        leaf_hits = r_leaf.json()["hits"]
        assert len(leaf_hits) >= 1, "leaf search returned no hits"
        leaf_paths = [h["rel_path"] for h in leaf_hits]
        assert "leaf_quarantine_isolated.py" in leaf_paths, leaf_paths

        # Signature secret redaction: default credential is masked in API hits and absent in raw DB.
        r_sig = await client.get(
            "/api/workspace/search/semantic",
            params={"workspace": str(ws), "q": "build_token_client", "top_k": 10},
        )
        assert r_sig.status_code == 200, r_sig.text
        sig_hits = [h for h in r_sig.json()["hits"] if h["rel_path"] == "token_client.py"]
        assert len(sig_hits) >= 1, r_sig.json()["hits"]
        assert any("build_token_client" in str(h.get("signature") or "") for h in sig_hits), sig_hits
        assert synth_default_token not in json.dumps(r_sig.json()), "signature leaked default API key"
        assert any("[REDACTED:" in str(h.get("signature") or "") for h in sig_hits), sig_hits
        assert synth_default_token.encode() not in db_path.read_bytes(), "index DB stored plaintext key"

        r_escape = await client.get(
            "/api/workspace/search/semantic",
            params={"workspace": str(ws), "q": "ledger", "path": "../outside04.py"},
        )
        assert r_escape.status_code == 403, r_escape.text
        r_secret = await client.get(
            "/api/workspace/search/semantic",
            params={"workspace": str(ws), "q": "secret", "path": ".env"},
        )
        assert r_secret.status_code == 403, r_secret.text
        r_missing = await client.get(
            "/api/workspace/search/semantic",
            params={"workspace": str(ws), "q": "ledger", "path": "no_such_dir"},
        )
        assert r_missing.status_code == 404, r_missing.text
        r_empty = await client.get(
            "/api/workspace/search/semantic", params={"workspace": str(ws), "q": "  "}
        )
        assert r_empty.status_code == 400, r_empty.text

    # SecurityPolicyHook: read-only auto-allow, then user DENY rule blocks codebase_search.
    reg = build_default_registry()
    tool = reg.get("codebase_search")
    assert tool is not None and tool.read_only is True
    hook = SecurityPolicyHook(read_only_tools=reg.read_only_names(), permission_mode="auto")
    allowed = hook.evaluate("codebase_search", {"query": "approval timeout"})
    assert allowed.action == HookAction.ALLOW, allowed
    perm_store = PermissionRuleStore(tmp_path / "permissions_v64.json")
    perm_store.add_rule("deny", "codebase_search:*")
    hook_deny = SecurityPolicyHook(
        read_only_tools=reg.read_only_names(), permission_mode="auto", permission_store=perm_store
    )
    denied = hook_deny.evaluate("codebase_search", {"query": "approval timeout"})
    assert denied.action == HookAction.DENY, denied

    # Real cloud LLM answers from the semantic search results (no offline mock).
    llm = _live_llm(live_llm_config)
    store = SessionStore(tmp_path / "v64_04.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    harness = _assemble(cfg, store, ws, llm, sess["id"], max_steps=8)
    try:
        res = await asyncio.wait_for(
            harness.run(
                session_id=sess["id"],
                user_input=(
                    "Use the `codebase_search` tool (mandatory first step; do not answer without calling it) "
                    "to find which file and function in this workspace implement approval timeout expiry "
                    "(the state machine that expires a pending approval). You may read the file afterwards "
                    "to confirm. Then answer with the exact file name and function name."
                ),
                inline_approval_resolver=_auto_ok,
            ),
            timeout=180.0,
        )
        assert res.status == "completed", res
        traces = store.get_traces(sess["id"])
        tool_names = [str(t.get("name") or "") for t in traces if t.get("kind") == "tool"]
        assert "codebase_search" in tool_names, f"codebase_search was not invoked: {tool_names}"
        tool_texts = [
            str(m.get("content") or "")
            for m in store.get_messages(sess["id"])
            if m.get("role") == "tool"
        ]
        assert any("core_ledger.py" in t for t in tool_texts), tool_texts[:3]
        ans = res.final_answer or ""
        assert "core_ledger.py" in ans and "approval_state_machine" in ans, ans
    finally:
        await llm.aclose()
