"""v0.58 Real Cloud API E2E Tests: Post-Edit Diagnostics & Cross-File Impact (`pytest -m live`).

All verification in this module is part of `@pytest.mark.live` cloud API acceptance runs against
the Aliyun Qianwen `deepseek-v4.1-flash-1214` model — no offline test suites or offline Mock gates:
1. Python edit_file undefined-name diagnostics feedback + real LLM self-heal to green pytest.
2. `.mjs` (`node --check`) and `.json` write-time line diagnostics + real LLM repair + `node --test`.
3. 4-layer call chain: LLM calls `code_symbols(mode='impact')`, updates all callers, adds required param.
4. FastAPI `/api/workspace/symbols/impact` + real LLM targeted regression using endpoint analysis.
"""

from __future__ import annotations

import ast
import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
import forge_agent.core.symbols as sym_mod
from forge_agent.core.diagnostics import (
    DiagnosticItem,
    DiagnosticReport,
    _build_fast_tsc_args,
    run_fast_file_diagnostics,
)
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.symbols import find_callers, trace_symbol_impact
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


async def _auto_approve(_req: dict[str, Any]) -> ApprovalResult:
    return ApprovalResult(approved=True, comment="live e2e auto-approved")


async def _run_live_harness(harness: Any, session_id: str, prompt: str, timeout: float = 180.0):
    return await asyncio.wait_for(
        harness.run(session_id, prompt, inline_approval_resolver=_auto_approve),
        timeout=timeout,
    )


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    assert "api.deepseek.com" not in live_cfg.base_url.lower(), "Must not call DeepSeek official API"
    assert live_cfg.api_key.strip(), "Cloud API key is required"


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
    max_steps: int = 22,
):
    cfg = make_live_settings(
        live_cfg,
        store.db_path,
        forge_auto_compact_threshold=True,
        forge_permission_mode="auto",
        forge_max_steps=max_steps,
    )
    return assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(repo),
        store=store,
        approvals=ApprovalManager(store=store),
        require_approval_for_edits=False,
        permission_mode="auto",
        enable_skills=False,
        enable_explorer=False,
        enable_worker_subagent=False,
        include_todo_tool=False,
        use_personal_context=False,
        use_user_permissions=False,
        use_user_post_hooks=False,
        max_steps=max_steps,
        session_id=session_id,
    )[0]


def _write_files(root: Path, files: dict[str, str]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _run_pytest(repo: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=90,
    )


def _tool_ctx(root: Path, session_id: str = "s_live", run_id: str = "r_live", **kwargs: Any) -> ToolContext:
    return ToolContext(
        workspace_root=root,
        sandbox=LocalSandbox(root),
        session_id=session_id,
        run_id=run_id,
        **kwargs,
    )


def _tool_call_names_and_args(store: SessionStore, session_id: str) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    for m in store.get_messages(session_id, include_compacted=True):
        if m.get("role") != "assistant":
            continue
        for tc in m.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
            name = str(fn.get("name") or "")
            raw_args = fn.get("arguments") or {}
            if isinstance(raw_args, str):
                try:
                    parsed = json.loads(raw_args)
                    args = parsed if isinstance(parsed, dict) else {}
                except json.JSONDecodeError:
                    args = {}
            else:
                args = raw_args if isinstance(raw_args, dict) else {}
            out.append((name, args))
    return out


@pytest.mark.asyncio
async def test_live_v58_01_post_edit_diagnostics_catches_undefined_name_and_self_heals(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Python AST undefined-name diagnostics surface immediately on edit_file; real LLM self-heals to green."""
    _guard_target(live_llm_config)

    # A) Tool-level feedback contract inside the cloud test process (deterministic exact line/code checks).
    probe_root = tmp_path / "probe_tools"
    _write_files(
        probe_root,
        {
            "edit_me.py": "def val():\n    return 1\n",
            "clean.py": "def clean_ok(x):\n    return x + 1\n",
        },
    )
    bad_fast = await run_fast_file_diagnostics(probe_root, "edit_me.py")
    assert bad_fast.error_count == 0 and bad_fast.format_compact_feedback() == ""
    (probe_root / "undefined.py").write_text(
        "def f():\n    return ghost_a + ghost_b\n", encoding="utf-8"
    )
    undef_rep = await run_fast_file_diagnostics(probe_root, "undefined.py")
    assert undef_rep.error_count == 2
    assert all(d.code == "F821" for d in undef_rep.items)
    assert len(undef_rep.format_compact_feedback()) <= 1200
    assert undef_rep.latency_ms < 1500, f"Fast diagnostics too slow: {undef_rep.latency_ms}ms"

    # Many-item report must respect max_items and <=1200 char hard cap.
    big_report = DiagnosticReport(
        target="many.py",
        items=[
            DiagnosticItem("many.py", i, 1, "error", "F821", f"Undefined name 'variable_{i}' " + "x" * 80, "ast")
            for i in range(1, 30)
        ],
    )
    compact = big_report.format_compact_feedback(max_items=8)
    assert 0 < len(compact) <= 1200
    assert len(compact.splitlines()) <= 8

    reg = build_default_registry()
    ctx = _tool_ctx(probe_root)
    r_bad_edit = await reg.execute(
        "edit_file",
        {"path": "edit_me.py", "old_text": "return 1", "new_text": "return unbound_result_name"},
        ctx,
    )
    assert not r_bad_edit.is_error
    assert "[Post-Edit Diagnostics: 1 error(s) detected in 'edit_me.py']" in r_bad_edit.output
    assert "Undefined name 'unbound_result_name'" in r_bad_edit.output
    assert r_bad_edit.metadata.get("diagnostics"), r_bad_edit.metadata

    # Self-heal next edit returns concise output with ZERO diagnostic noise.
    r_heal_edit = await reg.execute(
        "edit_file",
        {"path": "edit_me.py", "old_text": "return unbound_result_name", "new_text": "return 42"},
        ctx,
    )
    assert not r_heal_edit.is_error and "[Post-Edit Diagnostics" not in r_heal_edit.output
    assert "diagnostics" not in r_heal_edit.metadata

    # Toggle off via ToolContext suppresses feedback even on broken writes.
    ctx_off = _tool_ctx(probe_root, post_edit_diagnostics=False)
    r_off = await reg.execute(
        "write_file",
        {"path": "off_mode.py", "content": "x = definitely_undefined_var\n"},
        ctx_off,
    )
    assert "[Post-Edit Diagnostics" not in r_off.output

    # Property getter/setter/deleter must NOT be flagged F811; genuine duplicate def IS flagged once.
    props_src = (
        "class Box:\n"
        "    def __init__(self):\n"
        "        self._w = 1\n"
        "    @property\n"
        "    def width(self):\n"
        "        return self._w\n"
        "    @width.setter\n"
        "    def width(self, value):\n"
        "        self._w = value\n"
        "    @width.deleter\n"
        "    def width(self):\n"
        "        del self._w\n\n"
        "def dup_fn(x):\n"
        "    return x\n\n"
        "def dup_fn(y):\n"
        "    return y\n"
    )
    (probe_root / "props.py").write_text(props_src, encoding="utf-8")
    props_rep = await run_fast_file_diagnostics(probe_root, "props.py")
    f811_lines = sorted(d.line for d in props_rep.items if d.code == "F811")
    expected_dup_line = props_src.splitlines().index("def dup_fn(y):") + 1
    assert f811_lines == [expected_dup_line], f"Unexpected F811 lines: {f811_lines}"

    # multi_edit & apply_patch broken edits also surface write-time diagnostics.
    (probe_root / "multi_me.py").write_text("a = 1\nb = 2\n", encoding="utf-8")
    (probe_root / "patch_me.py").write_text("value = 1\n", encoding="utf-8")
    r_multi_bad = await reg.execute(
        "multi_edit",
        {"path": "multi_me.py", "edits": [{"old_text": "b = 2", "new_text": "b = missing_from_multi_edit"}]},
        _tool_ctx(probe_root),
    )
    assert not r_multi_bad.is_error and "[Post-Edit Diagnostics:" in r_multi_bad.output
    r_patch_bad = await reg.execute(
        "apply_patch",
        {
            "patch": "--- a/patch_me.py\n+++ b/patch_me.py\n@@ -1 +1 @@\n-value = 1\n+value = missing_from_apply_patch\n"
        },
        _tool_ctx(probe_root),
    )
    assert not r_patch_bad.is_error and "[Post-Edit Diagnostics:" in r_patch_bad.output
    assert "diagnostics" in r_patch_bad.metadata

    # B) Real cloud LLM must repair an undefined-name module via edit_file and pass pytest.
    repo = tmp_path / "py_self_heal_repo"
    _write_files(
        repo,
        {
            "pricing.py": (
                "def calculate_invoice(subtotal_cents: int, tax_percent: int) -> int:\n"
                "    if tax_percent < 0:\n"
                "        raise ValueError('tax_percent must be non-negative')\n"
                "    # BUG: references undefined helper and wrong rounding logic\n"
                "    tax = compute_tax_cents(subtotal_cents, tax_percent, divisor=10)\n"
                "    return subtotal_cents + tax\n"
            ),
            "test_pricing.py": (
                "import pytest\n"
                "from pricing import calculate_invoice\n\n"
                "def test_invoice_math():\n"
                "    assert calculate_invoice(1000, 20) == 1200\n"
                "    assert calculate_invoice(1500, 8) == 1620\n\n"
                "def test_negative_tax_rejected():\n"
                "    with pytest.raises(ValueError):\n"
                "        calculate_invoice(1000, -1)\n"
            ),
        },
    )
    store = SessionStore(tmp_path / "v58_01.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble_live(live_llm_config, store, repo, llm, sess["id"], max_steps=20)
        res = await _run_live_harness(harness,
            sess["id"],
            "Fix the bug in pricing.py using edit_file (prefer edit_file over write_file). Define the missing "
            "`compute_tax_cents` helper in pricing.py so it computes integer half-up tax (round((subtotal * tax_percent + 50) // 100) "
            "or exact equivalent integer math) and remove the invalid `divisor` argument. Then run `python -m pytest -q` "
            "until all tests pass. Do not modify test_pricing.py.",
        )
        assert res.status == "completed", res
        assert live_llm_config.api_key not in res.final_answer
        p = _run_pytest(repo)
        assert p.returncode == 0, f"{p.stdout}\n{p.stderr}"
        calls = _tool_call_names_and_args(store, sess["id"])
        assert any(name in {"edit_file", "multi_edit", "apply_patch", "write_file"} for name, _ in calls), (
            f"LLM did not edit code: {[n for n, _ in calls]}"
        )
        assert (await run_fast_file_diagnostics(repo, "pricing.py")).error_count == 0
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v58_02_nodejs_esm_and_json_post_edit_syntax_feedback(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """`.mjs` (node --check) and `.json` write-time line errors feed real LLM repair to green `node --test`."""
    _guard_target(live_llm_config)

    probe = tmp_path / "js_json_probe"
    _write_files(
        probe,
        {
            "syntax_mod.mjs": "export function ok(a) {\n  return a * 2;\n}\n",
            "data.json": '{\n  "limit": 10\n}\n',
            "config.yaml": "name: forge\nenabled: true\n",
        },
    )

    # Inject syntax errors via real edit_file calls and verify exact-line feedback.
    reg = build_default_registry()
    ctx = _tool_ctx(probe)
    r_js_bad = await reg.execute(
        "edit_file",
        {"path": "syntax_mod.mjs", "old_text": "  return a * 2;", "new_text": "  const broken = (a + ;\n  return a * 2;"},
        ctx,
    )
    assert not r_js_bad.is_error and "[Post-Edit Diagnostics:" in r_js_bad.output, r_js_bad.output
    assert ":2:" in r_js_bad.output and "NODE_SYNTAX" in r_js_bad.output, r_js_bad.output

    r_json_bad = await reg.execute(
        "edit_file",
        {"path": "data.json", "old_text": '"limit": 10', "new_text": '"limit": 10,\n  "extra": ]'},
        ctx,
    )
    assert not r_json_bad.is_error and "[Post-Edit Diagnostics: 1 error(s) detected in 'data.json']" in r_json_bad.output
    assert ":3:" in r_json_bad.output and "JSON_PARSE" in r_json_bad.output, r_json_bad.output

    (probe / "bad_new.yaml").write_text("root:\n  item: [unclosed\n", encoding="utf-8")
    y_rep = await run_fast_file_diagnostics(probe, "bad_new.yaml")
    assert y_rep.error_count == 1 and y_rep.items[0].line in {2, 3} and y_rep.items[0].code == "YAML_PARSE"

    # tsc command contract: project tsconfig.json is respected (never pass file args that make tsc ignore it).
    tsc_args = _build_fast_tsc_args("/usr/local/bin/tsc")
    assert tsc_args[1:] and all(a.startswith("--") or a == "false" for a in tsc_args[1:]), tsc_args
    assert not any(a.endswith((".ts", ".tsx", ".js")) for a in tsc_args)

    # Real LLM session repairing pre-existing broken .mjs + .json and verifying with `node --test`.
    repo = tmp_path / "node_repo"
    _write_files(
        repo,
        {
            "calc.mjs": (
                "export function rebateCents(subtotal, tier) {\n"
                "  const rate = tier === 'vip' ? 0.15 : 0.05\n"
                "  const broken = Math.round(subtotal * rate;\n"
                "  return broken\n"
            ),
            "limits.json": '{\n  "vipCap": 5000,\n  "standardCap": 1000,\n}\n',
            "calc.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { readFileSync } from 'node:fs';\n"
                "import { rebateCents } from './calc.mjs';\n\n"
                "test('rebate math and json config', () => {\n"
                "  assert.equal(rebateCents(10000, 'vip'), 1500);\n"
                "  assert.equal(rebateCents(2000, 'standard'), 100);\n"
                "  const cfg = JSON.parse(readFileSync('limits.json', 'utf8'));\n"
                "  assert.equal(cfg.vipCap, 5000);\n"
                "  assert.equal(cfg.standardCap, 1000);\n"
                "});\n"
            ),
        },
    )
    store = SessionStore(tmp_path / "v58_02.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble_live(live_llm_config, store, repo, llm, sess["id"], max_steps=20)
        res = await _run_live_harness(harness,
            sess["id"],
            "Fix the JavaScript syntax error in calc.mjs and the JSON trailing-comma syntax error in limits.json "
            "using edit_file. Then run `node --test calc.test.mjs` with run_bash and iterate until it exits 0 with "
            "all tests passing. Do not modify calc.test.mjs.",
        )
        assert res.status == "completed", res
        p = subprocess.run(
            ["node", "--test", "calc.test.mjs"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert p.returncode == 0, f"{p.stdout}\n{p.stderr}"
        assert (await run_fast_file_diagnostics(repo, "calc.mjs")).error_count == 0
        assert (await run_fast_file_diagnostics(repo, "limits.json")).error_count == 0
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v58_03_cross_file_symbol_impact_refactor_chain(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Multi-hop test association, single disk scan, subpath filter, and real LLM required-param refactor."""
    _guard_target(live_llm_config)
    repo = tmp_path / "chain_repo"
    _write_files(
        repo,
        {
            "chain_pkg/conftest.py": (
                "import sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, str(Path(__file__).resolve().parent))\n"
            ),
            "chain_pkg/core.py": "def compute_base_fee(units):\n    return units * 4\n",
            "chain_pkg/service.py": (
                "from core import compute_base_fee\n\n"
                "def quote_service(units):\n"
                "    subtotal = compute_base_fee(units)\n"
                "    return subtotal + 1\n"
            ),
            "chain_pkg/handler.py": (
                "from service import quote_service\n\n"
                "def handle_checkout(units):\n"
                "    return quote_service(units)\n"
            ),
            "chain_pkg/extra.py": (
                "from core import compute_base_fee\n\n"
                "def bulk_fee(units):\n"
                "    return compute_base_fee(units) * 2\n"
            ),
            # test_handler.py ONLY mentions Hop 2 `handle_checkout` (NOT root or any Hop 1 symbol).
            "chain_pkg/test_handler.py": (
                "from handler import handle_checkout\n\n"
                "def test_checkout_chain():\n"
                "    assert handle_checkout(3) == 13\n\n"
                "def test_direct_handler_value():\n"
                "    assert handle_checkout(1) == 5\n"
            ),
            "chain_pkg/test_bulk.py": (
                "from extra import bulk_fee\n\n"
                "def test_bulk_value():\n"
                "    assert bulk_fee(2) == 16\n"
            ),
            # External caller outside chain_pkg used to prove `path` / `subpath` is honored.
            "legacy/legacy_caller.py": (
                "def legacy_caller(units):\n"
                "    return compute_base_fee(units)\n"
            ),
        },
    )

    # Full-graph impact: includes legacy_caller AND both test files (test_handler via Hop 2 token!).
    imp = trace_symbol_impact(repo, "compute_base_fee", depth=2)
    hop1_symbols = {n["symbol"] for n in imp["hops"]["1"]}
    hop2_symbols = {n["symbol"] for n in imp["hops"]["2"]}
    assert {"quote_service", "bulk_fee", "legacy_caller"} <= hop1_symbols, imp["hops"]["1"]
    assert "handle_checkout" in hop2_symbols, imp["hops"]["2"]
    assert "chain_pkg/test_handler.py" in imp["test_files"], imp["test_files"]
    assert "chain_pkg/test_bulk.py" in imp["test_files"], imp["test_files"]
    assert not (Path(repo / "chain_pkg/test_handler.py").read_text(encoding="utf-8").find("bulk_fee") >= 0)

    # Single workspace traversal for the entire BFS (including 3-hop expansion + test matching).
    scan_counter = {"count": 0}
    orig_iter = sym_mod.iter_workspace_files

    def _counting_iter(*args: Any, **kwargs: Any):
        scan_counter["count"] += 1
        return orig_iter(*args, **kwargs)

    sym_mod.iter_workspace_files = _counting_iter
    try:
        imp_deep = trace_symbol_impact(repo, "compute_base_fee", depth=3, max_nodes=80)
    finally:
        sym_mod.iter_workspace_files = orig_iter
    assert scan_counter["count"] == 1, f"Expected 1 workspace scan, got {scan_counter['count']}"
    assert len(imp_deep["nodes"]) > len(imp["nodes"]), "Depth=3 must discover deeper test callers"

    # subpath filtering: scoping to chain_pkg excludes legacy/ caller but keeps tests.
    scoped = trace_symbol_impact(repo, "compute_base_fee", depth=2, subpath="chain_pkg")
    assert "legacy_caller" not in {n["symbol"] for n in scoped["hops"]["1"]}
    assert "chain_pkg/test_handler.py" in scoped["test_files"]

    reg = build_default_registry()
    ctx = _tool_ctx(repo)
    t_callers_scoped = await reg.execute(
        "code_symbols", {"symbol": "compute_base_fee", "mode": "callers", "path": "chain_pkg"}, ctx
    )
    assert not t_callers_scoped.is_error and "legacy/legacy_caller.py" not in t_callers_scoped.output
    t_callers_legacy = await reg.execute(
        "code_symbols", {"symbol": "compute_base_fee", "mode": "callers", "path": "legacy"}, ctx
    )
    assert not t_callers_legacy.is_error and "legacy_caller" in t_callers_legacy.output
    t_imp = await reg.execute("code_symbols", {"symbol": "compute_base_fee", "mode": "impact"}, ctx)
    assert not t_imp.is_error and "Hop 2 callers" in t_imp.output and "test_handler.py" in t_imp.output
    t_legacy = await reg.execute("code_symbols", {"symbol": "compute_base_fee", "action": "definition"}, ctx)
    assert not t_legacy.is_error and "core.py" in t_legacy.output

    store = SessionStore(tmp_path / "v58_03.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble_live(live_llm_config, store, repo, llm, sess["id"], max_steps=30)
        res = await _run_live_harness(
            harness,
            sess["id"],
            "Refactor the fee chain located in `chain_pkg/` (also called by `legacy/legacy_caller.py`). "
            "First call code_symbols with symbol='compute_base_fee' and mode='impact' to inspect affected callers "
            "and related tests. Change `compute_base_fee(units)` in chain_pkg/core.py to "
            "`compute_base_fee(units, region)` (region REQUIRED, no default: 'eu' -> units*6, otherwise units*4). "
            "Propagate required `region` through `quote_service` and `handle_checkout` and update `bulk_fee`, "
            "`legacy/legacy_caller.py` and the calls in both test files to pass 'us' explicitly so all original "
            "numeric assertions still pass. Do not delete existing asserts. Run `python -m pytest -q` until green.",
        )
        assert res.status == "completed", res
        calls = _tool_call_names_and_args(store, sess["id"])
        impact_calls = [
            a for n, a in calls if n == "code_symbols" and str(a.get("mode") or "") == "impact"
        ]
        assert impact_calls, f"LLM did not call code_symbols(mode='impact'); tool calls={calls}"

        p = _run_pytest(repo)
        assert p.returncode == 0, f"{p.stdout}\n{p.stderr}"

        core_tree = ast.parse((repo / "chain_pkg" / "core.py").read_text(encoding="utf-8"))
        fn_defs = [n for n in ast.walk(core_tree) if isinstance(n, ast.FunctionDef) and n.name == "compute_base_fee"]
        assert fn_defs
        args_obj = fn_defs[0].args
        assert len(args_obj.posonlyargs + args_obj.args) >= 2
        assert not args_obj.defaults, "region must not have a default value"
        for py_file in repo.rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                cname = node.func.id if isinstance(node.func, ast.Name) else (
                    node.func.attr if isinstance(node.func, ast.Attribute) else ""
                )
                if cname == "compute_base_fee":
                    has_region = len(node.args) >= 2 or any(kw.arg == "region" for kw in node.keywords)
                    assert has_region, f"Unupdated caller in {py_file}:{node.lineno}"
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v58_04_fastapi_symbol_impact_endpoint_live_workspace(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """REST `/api/workspace/symbols/impact` feeds real LLM targeted regression on a multi-file workspace."""
    _guard_target(live_llm_config)
    repo = tmp_path / "impact_api_repo"
    _write_files(
        repo,
        {
            "sku.py": (
                "def normalize_sku(raw):\n"
                "    # BUG: lowercases instead of uppercasing\n"
                "    return raw.strip().lower()\n"
            ),
            "cart.py": (
                "from sku import normalize_sku\n\n"
                "def cart_line_key(raw):\n"
                "    return normalize_sku(raw) + '-line'\n"
            ),
            "audit.py": (
                "from sku import normalize_sku\n\n"
                "def audit_code(raw):\n"
                "    return 'AUD:' + normalize_sku(raw)\n"
            ),
            "test_sku.py": (
                "from cart import cart_line_key\n"
                "from audit import audit_code\n\n"
                "def test_normalized_keys():\n"
                "    assert cart_line_key(' Ab-12 ') == 'AB-12-line'\n"
                "    assert audit_code('xy-9') == 'AUD:XY-9'\n"
            ),
        },
    )

    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "api_impact.db",
        forge_tenant_rpm_limit=2000,
        forge_tenant_tpm_limit=20_000_000,
    )
    app = create_app(cfg)
    store: SessionStore = app.state.store

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_bad = await client.get("/api/workspace/symbols/impact", params={"workspace": str(repo)})
        assert r_bad.status_code == 400

        r_imp = await client.get(
            "/api/workspace/symbols/impact",
            params={"workspace": str(repo), "symbol": "normalize_sku", "depth": 2},
        )
        assert r_imp.status_code == 200, r_imp.text
        imp = r_imp.json()
        assert imp["symbol"] == "normalize_sku" and imp["depth"] == 2
        hop1_files = {n["file"] for n in imp["hops"]["1"]}
        assert {"cart.py", "audit.py"} <= hop1_files, imp["hops"]["1"]
        assert "test_sku.py" in imp["test_files"], imp["test_files"]
        assert "normalize_sku" in imp["text"] and isinstance(imp["edges"], list)

        # REST `path` parameter must scope impact results (cart.py only, not audit.py).
        r_scoped = await client.get(
            "/api/workspace/symbols/impact",
            params={"workspace": str(repo), "symbol": "normalize_sku", "depth": 2, "path": "cart.py"},
        )
        assert r_scoped.status_code == 200
        scoped_hop1_files = {n["file"] for n in r_scoped.json()["hops"]["1"]}
        assert scoped_hop1_files == {"cart.py"}, scoped_hop1_files

        # Path traversal attempt must return 403 Forbidden (never unhandled 500).
        r_escape = await client.get(
            "/api/workspace/symbols/impact",
            params={"workspace": str(repo), "symbol": "normalize_sku", "path": "../outside"},
        )
        assert r_escape.status_code == 403, r_escape.text

        r_sess = await client.post(
            "/api/sessions",
            json={"workspace": str(repo), "provider": "openai", "model": live_llm_config.model},
        )
        assert r_sess.status_code == 200
        sid = r_sess.json()["session"]["id"]

        llm = _live_llm(live_llm_config)
        try:
            harness = _assemble_live(live_llm_config, store, repo, llm, sid, max_steps=20)
            res = await _run_live_harness(harness,
                sid,
                "Below is the impact analysis from our live `GET /api/workspace/symbols/impact` endpoint for "
                "`normalize_sku`. Use it to scope your regression check and make sure every dependent caller "
                "listed works correctly:\n\n"
                + str(imp["text"])
                + "\n\nFix `normalize_sku` in sku.py so it strips surrounding whitespace and returns UPPERCASE "
                "SKU codes, then run `python -m pytest -q` until all tests pass. Do not modify test_sku.py.",
            )
            assert res.status == "completed", res
            assert live_llm_config.api_key not in res.final_answer
        finally:
            await llm.aclose()

        p = _run_pytest(repo)
        assert p.returncode == 0, f"{p.stdout}\n{p.stderr}"
        r_after = await client.get(
            "/api/workspace/symbols/impact",
            params={"workspace": str(repo), "symbol": "normalize_sku"},
        )
        assert r_after.status_code == 200
        after = r_after.json()
        assert any(d["file"] == "sku.py" for d in after["definitions"])
