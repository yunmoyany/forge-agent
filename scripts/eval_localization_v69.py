"""v0.69.0 targeted localization comparison: grep-only vs hybrid code index + repo map + LSP.

Both arms run the same native AgentHarness, the same frozen cloud model, the same
temperature (0.0), the same step budget and the same read-only workspace snapshot.
The only variable is the tool surface:

  * ``grep_only``   : ``grep_search`` + ``read_file``
  * ``code_intel``  : ``codebase_search`` + ``repo_map`` + ``code_symbols`` + ``read_file``

For every question the script records real API usage from the harness RunResult plus
event-derived first-turn localization hits. No offline/mock LLM path exists here.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from forge_agent.core.approval import ApprovalManager
from forge_agent.core.events import EventType
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.loop import AgentHarness
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from tests.conftest import LiveLLMConfig, get_live_llm_config, make_live_settings

ARMS: dict[str, tuple[str, ...]] = {
    "grep_only": ("grep_search", "read_file"),
    "code_intel": ("codebase_search", "repo_map", "code_symbols", "read_file"),
}

QUESTIONS: list[dict[str, str]] = [
    {
        "id": "q1_sanitize_value",
        "question": "Where is the function `_sanitize_value` defined? Report the relative file path and line number.",
        "file": "forge_agent/core/audit.py",
        "symbol": "_sanitize_value",
        "needle": "def _sanitize_value",
    },
    {
        "id": "q2_audit_append",
        "question": (
            "Which function atomically appends a new hash-chained audit row to SQLite inside a "
            "single write transaction? Report its relative file path, definition line, and function name."
        ),
        "file": "forge_agent/storage/store.py",
        "symbol": "append_audit_entry",
        "needle": "def append_audit_entry",
    },
    {
        "id": "q3_validate_remote_url",
        "question": "Where is `validate_remote_url` defined? Report the relative file path and line number.",
        "file": "forge_agent/core/remote_client.py",
        "symbol": "validate_remote_url",
        "needle": "def validate_remote_url",
    },
    {
        "id": "q4_cron_schedule",
        "question": (
            "Which class parses standard 5-field cron expressions and computes the next run time? "
            "Report the relative file path and the class name."
        ),
        "file": "forge_agent/core/scheduler.py",
        "symbol": "CronSchedule",
        "needle": "class CronSchedule",
    },
    {
        "id": "q5_codebase_search_handler",
        "question": (
            "Which tool handler implements the hybrid FTS5 + PageRank codebase search? "
            "Report its relative file path and the handler function name."
        ),
        "file": "forge_agent/tools/builtin.py",
        "symbol": "_codebase_search",
        "needle": "async def _codebase_search",
    },
    {
        "id": "q6_browser_manager",
        "question": (
            "Which class manages local interactive browser sessions, and in which file is it defined? "
            "Report the relative file path and the class name."
        ),
        "file": "forge_agent/core/browser_session.py",
        "symbol": "BrowserSessionManager",
        "needle": "class BrowserSessionManager",
    },
]


def _resolve_ground_truth(workspace: Path, question: dict[str, str]) -> int:
    target = workspace / question["file"]
    for idx, line in enumerate(target.read_text(encoding="utf-8").splitlines(), 1):
        if question["needle"] in line:
            return idx
    raise RuntimeError(f"Ground truth needle not found for {question['id']}")


def _canonical_path_hit(answer: str, expected_file: str) -> bool:
    """True only when the answer names the canonical repo-relative path.

    A bare basename such as ``audit.py`` is deliberately not enough: the repository
    contains same-named modules, so only the full relative path (optionally followed
    by ``:line`` / ``:line-line``) counts as a path hit. Windows separators in the
    answer are normalized to ``/``; a longer path that merely ends with the expected
    one (for example ``tests/forge_agent/core/audit.py``) does not count.
    """
    expected = (expected_file or "").strip().replace("\\", "/")
    if not expected:
        return False
    text = (answer or "").replace("\\", "/")
    pattern = re.compile(
        r"(?<![A-Za-z0-9_.\-/])(?:\./)?"
        + re.escape(expected)
        + r"(?![A-Za-z0-9_/]|\.[A-Za-z0-9_])"
    )
    return bool(pattern.search(text))


def _first_turn_tool_outputs(events: list[dict[str, Any]]) -> str:
    """Join successful step-1 TOOL_RESULT outputs (no arguments, no final answer).

    Only ``payload.output`` of non-error tool results emitted for step 1 is evidence.
    Tool-call arguments (the request itself), error echoes of rejected requests and the
    final answer are excluded; with no step-1 tool output the result is an empty string.
    """
    outputs: list[str] = []
    for e in events:
        if e.get("step") != 1 or e.get("type") != EventType.TOOL_RESULT.value:
            continue
        payload = e.get("payload") or {}
        if payload.get("is_error"):
            continue
        output = payload.get("output")
        if output:
            outputs.append(str(output))
    return "\n".join(outputs)


def _make_harness(
    *,
    llm: OpenAICompatibleClient,
    workspace: Path,
    store: SessionStore,
    arm: str,
) -> AgentHarness:
    registry = build_default_registry()
    allowed = set(ARMS[arm])
    for name in list(registry.list_names()):
        if name not in allowed:
            registry.unregister(name)
    hook = SecurityPolicyHook(
        require_approval_for_edits=False,
        read_only_tools=registry.read_only_names(),
        permission_mode="auto",
        workspace_root=workspace,
    )
    return AgentHarness(
        llm=llm,
        tools=registry,
        sandbox=LocalSandbox(workspace),
        store=store,
        hooks=HookEngine([hook]),
        approval_manager=ApprovalManager(store=store),
        max_steps=6,
        max_token_budget=0,
        enable_episodic_memory=False,
        enable_failure_reflexion=False,
        enable_step_budget_guard=False,
        post_edit_diagnostics=False,
    )


def _prompt_for(question: dict[str, str]) -> str:
    return (
        "You are localizing code in a repository snapshot. "
        "Use the available read-only tools to find the answer; do not modify any file. "
        f"Question: {question['question']} "
        "When you are confident, end with exactly one line in this format: "
        "ANSWER: <relative/path.py:line> <symbol>"
    )


async def _run_one(
    *,
    live_cfg: LiveLLMConfig,
    workspace: Path,
    store: SessionStore,
    arm: str,
    question: dict[str, str],
    expected_line: int,
    llm: OpenAICompatibleClient,
) -> dict[str, Any]:
    harness = _make_harness(llm=llm, workspace=workspace, store=store, arm=arm)
    session = store.create_session(workspace=str(workspace), title=f"v69 loc {arm} {question['id']}")
    events: list[dict[str, Any]] = []

    async def _collect(ev: Any) -> None:
        events.append(
            {
                "type": getattr(ev.type, "value", str(ev.type)),
                "step": int(ev.step),
                "payload": ev.payload,
            }
        )

    t0 = time.perf_counter()
    result = await asyncio.wait_for(
        harness.run(session["id"], _prompt_for(question), on_event=_collect),
        timeout=150.0,
    )
    elapsed = round(time.perf_counter() - t0, 2)
    answer = str(result.final_answer or "")
    path_hit = _canonical_path_hit(answer, question["file"])
    basename_mentioned = Path(question["file"]).name in answer
    symbol_hit = question["symbol"] in answer
    line_hit = str(expected_line) in answer
    tool_calls = [e for e in events if e["type"] == EventType.TOOL_CALL_REQUESTED.value]
    # First-turn localization hit is judged strictly on what the model saw back from its
    # step-1 tools (successful TOOL_RESULT payload.output values only); tool-call arguments,
    # error echoes and the final answer are excluded.
    first_turn_evidence = _first_turn_tool_outputs(events)
    first_turn_hit = bool(first_turn_evidence) and (
        question["symbol"] in first_turn_evidence
        or Path(question["file"]).name in first_turn_evidence
    )
    first_turn_tools = [
        str(e["payload"].get("name") or "")
        for e in events
        if e["step"] == 1 and e["type"] == EventType.TOOL_CALL_REQUESTED.value
    ]
    return {
        "arm": arm,
        "question_id": question["id"],
        "status": result.status,
        "correct": bool(path_hit and symbol_hit),
        "path_hit": bool(path_hit),
        "basename_mentioned": bool(basename_mentioned),
        "symbol_hit": bool(symbol_hit),
        "line_mentioned": bool(line_hit),
        "first_turn_hit": bool(first_turn_hit),
        "steps": int(result.steps),
        "tool_calls": len(tool_calls),
        "prompt_tokens": int(result.prompt_tokens),
        "completion_tokens": int(result.completion_tokens),
        "total_tokens": int(result.total_tokens),
        "estimated_cost_usd": float(result.estimated_cost_usd),
        "elapsed_s": elapsed,
        "expected_file": question["file"],
        "expected_symbol": question["symbol"],
        "expected_line": expected_line,
        "final_answer_excerpt": answer[:500],
        "tools_used": sorted({str(e["payload"].get("name") or "") for e in tool_calls if e["payload"].get("name")}),
        "first_turn_tools": first_turn_tools,
        "first_turn_evidence_excerpt": first_turn_evidence[:600],
        "run_id": result.run_id,
        "session_id": session["id"],
    }


def _aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    if not n:
        return {"runs": 0}

    def _avg(key: str) -> float:
        return round(sum(float(r[key]) for r in rows) / n, 3)

    return {
        "runs": n,
        "correct": sum(1 for r in rows if r["correct"]),
        "accuracy": round(sum(1 for r in rows if r["correct"]) / n, 4),
        "first_turn_hits": sum(1 for r in rows if r["first_turn_hit"]),
        "first_turn_hit_rate": round(sum(1 for r in rows if r["first_turn_hit"]) / n, 4),
        "avg_steps": _avg("steps"),
        "avg_tool_calls": _avg("tool_calls"),
        "avg_prompt_tokens": _avg("prompt_tokens"),
        "avg_completion_tokens": _avg("completion_tokens"),
        "avg_total_tokens": _avg("total_tokens"),
        "total_prompt_tokens": sum(int(r["prompt_tokens"]) for r in rows),
        "total_tokens": sum(int(r["total_tokens"]) for r in rows),
        "total_cost_usd": round(sum(float(r["estimated_cost_usd"]) for r in rows), 6),
        "avg_elapsed_s": _avg("elapsed_s"),
    }


def _render_markdown(payload: dict[str, Any]) -> str:
    meta = payload["meta"]
    lines = [
        "# v0.69.0 定向对比：grep-only vs codebase_search + repo_map + code_symbols（真实云端 API）",
        "",
        f"- 运行时间（UTC）：{meta['started_utc']} → {meta['finished_utc']}",
        f"- 模型：`{meta['model']}`（temperature=0.0，真实阿里云网关；不使用离线桩）",
        f"- 工具面：`grep_only` = {', '.join(meta['arms']['grep_only'])}；`code_intel` = {', '.join(meta['arms']['code_intel'])}",
        f"- 预算：max_steps={meta['max_steps']}，max_token_budget={meta['max_token_budget']}，每题独立会话，只读工作区快照（`forge_agent/` 临时副本）",
        "",
        "## 汇总",
        "",
        "| 指标 | grep_only | code_intel | Δ (code_intel − grep_only) |",
        "|---|---:|---:|---:|",
    ]
    a = payload["aggregate"]["grep_only"]
    b = payload["aggregate"]["code_intel"]
    rows = [
        ("正确题数 / 题数", f"{a['correct']}/{a['runs']}", f"{b['correct']}/{b['runs']}", f"{b['correct'] - a['correct']:+d}"),
        ("定位正确率", f"{a['accuracy'] * 100:.1f}%", f"{b['accuracy'] * 100:.1f}%", f"{(b['accuracy'] - a['accuracy']) * 100:+.1f}pp"),
        ("首轮定位命中率", f"{a['first_turn_hit_rate'] * 100:.1f}%", f"{b['first_turn_hit_rate'] * 100:.1f}%", f"{(b['first_turn_hit_rate'] - a['first_turn_hit_rate']) * 100:+.1f}pp"),
        ("平均步数", f"{a['avg_steps']:.2f}", f"{b['avg_steps']:.2f}", f"{b['avg_steps'] - a['avg_steps']:+.2f}"),
        ("平均工具调用数", f"{a['avg_tool_calls']:.2f}", f"{b['avg_tool_calls']:.2f}", f"{b['avg_tool_calls'] - a['avg_tool_calls']:+.2f}"),
        ("平均 Prompt Token", f"{a['avg_prompt_tokens']:.0f}", f"{b['avg_prompt_tokens']:.0f}", f"{b['avg_prompt_tokens'] - a['avg_prompt_tokens']:+.0f}"),
        ("Prompt Token 合计", str(a["total_prompt_tokens"]), str(b["total_prompt_tokens"]), f"{b['total_prompt_tokens'] - a['total_prompt_tokens']:+d}"),
        ("平均总 Token", f"{a['avg_total_tokens']:.0f}", f"{b['avg_total_tokens']:.0f}", f"{b['avg_total_tokens'] - a['avg_total_tokens']:+.0f}"),
        ("估算费用合计 (USD)", f"${a['total_cost_usd']:.6f}", f"${b['total_cost_usd']:.6f}", f"${b['total_cost_usd'] - a['total_cost_usd']:+.6f}"),
        ("平均耗时 (s)", f"{a['avg_elapsed_s']:.2f}", f"{b['avg_elapsed_s']:.2f}", f"{b['avg_elapsed_s'] - a['avg_elapsed_s']:+.2f}"),
    ]
    for r in rows:
        lines.append(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} |")
    lines += [
        "",
        "口径说明：",
        "- **正确** = 最终回答同时包含期望的规范相对路径（如 `forge_agent/core/audit.py`，可带 `:行号`）与期望符号名；仅出现裸文件名（`basename_mentioned=True`）不计为路径命中，`line_mentioned` 仅记录回答是否提到定义行号，二者均不计入正确率。",
        "- **首轮定位命中** = 仅检查第 1 步的工具输出（`TOOL_RESULT.payload.output`，不含工具调用参数/请求入参，也不含最终回答；错误回显不计）：其中是否已出现目标符号名或目标文件名；第 1 步没有工具输出则为 False。",
        "- **Prompt Token** 取自 harness `RunResult.prompt_tokens`（真实网关 usage 汇总），包含每步重发的上下文；不估算、不外推。",
        "- 每个 (题目, 工具面) 组合使用独立 session；两臂共享同一工作区副本与同一模型客户端配置。",
        "",
        "## 逐题明细",
        "",
        "| 题目 | 期望位置（符号@行） | grep_only 结果/步数/Prompt Tokens/首轮命中 | code_intel 结果/步数/Prompt Tokens/首轮命中 | code_intel 工具 |",
        "|---|---|---|---|---|",
    ]
    by_key = {(r["arm"], r["question_id"]): r for r in payload["runs"]}
    for q in meta["questions"]:
        ra = by_key.get(("grep_only", q["id"]), {})
        rb = by_key.get(("code_intel", q["id"]), {})
        exp = f"`{q['file']}:{q['line']}` `{q['symbol']}`"

        def _cell(r: dict[str, Any]) -> str:
            if not r:
                return "n/a"
            ok = "PASS" if r["correct"] else "MISS"
            ft = "Y" if r["first_turn_hit"] else "N"
            return f"{ok} / {r['steps']} / {r['prompt_tokens']} / {ft}"

        tools_b = ", ".join(rb.get("tools_used") or []) or "n/a"
        lines.append(f"| `{q['id']}` | {exp} | {_cell(ra)} | {_cell(rb)} | {tools_b} |")
    lines += [
        "",
        "## 边界与限制",
        "",
        "- 本题集仅 6 道定位题（3 道显式符号题 + 3 道概念/职责题），衡量的是**单仓库定位阶段**的步数、Prompt Token 与首轮命中，不代表完整任务成功率。",
        "- `code_symbols` 在本实验中主要走 AST definitions/callers 路径；未启用需要外部语言服务器进程的 hover/definition 模式。",
        "- `grep_only` 臂不含 `glob_files`、`repo_map`、`codebase_search`、`code_symbols`；`code_intel` 臂不含 `grep_search`。两臂均仅可读工具。",
        "- 结果来自单次运行（temperature=0.0），无多次重复采样；不将本表外推为统计显著结论。",
        "",
    ]
    return "\n".join(lines)


async def _amain(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    live_cfg = get_live_llm_config()
    if live_cfg is None:
        print("ERROR: no live LLM configuration found (OPENAI_API_KEY / .env).", file=sys.stderr)
        return 2
    base_l = (live_cfg.base_url or "").lower()
    if "api.deepseek.com" in base_l or "ollama" in base_l or "qianwenaiapi.com" not in base_l:
        print("ERROR: live gateway guard failed (must use configured Aliyun Qianwen gateway).", file=sys.stderr)
        return 2

    tmp_root = Path(tempfile.mkdtemp(prefix="forge-v69-loc-"))
    # Isolate the hybrid code index inside the per-run temp dir. WorkspaceCodeIndex reads
    # FORGE_INDEX_DIR at construction time; without this override the eval would leave
    # orphan indexes/<sha1(workspace)>.db files in the real AppData data_dir.
    index_dir = tmp_root / "indexes"
    index_dir.mkdir(parents=True, exist_ok=True)
    previous_index_dir = os.environ.get("FORGE_INDEX_DIR")
    os.environ["FORGE_INDEX_DIR"] = str(index_dir)
    workspace = tmp_root / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        ROOT / "forge_agent",
        workspace / "forge_agent",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    db_path = tmp_root / "eval.db"
    make_live_settings(live_cfg, db_path)
    store = SessionStore(str(db_path))
    llm = OpenAICompatibleClient(
        api_key=live_cfg.api_key,
        base_url=live_cfg.base_url,
        model=live_cfg.model,
        temperature=0.0,
    )
    questions = QUESTIONS[: args.limit] if args.limit > 0 else QUESTIONS
    truth = {q["id"]: _resolve_ground_truth(workspace, q) for q in questions}
    started = datetime.now(timezone.utc).isoformat()
    runs: list[dict[str, Any]] = []
    try:
        for q in questions:
            for arm in ("grep_only", "code_intel"):
                row = await _run_one(
                    live_cfg=live_cfg,
                    workspace=workspace,
                    store=store,
                    arm=arm,
                    question=q,
                    expected_line=truth[q["id"]],
                    llm=llm,
                )
                runs.append(row)
                print(
                    f"[v69-loc] {q['id']} arm={arm} correct={row['correct']} "
                    f"steps={row['steps']} prompt_tokens={row['prompt_tokens']} "
                    f"first_turn_hit={row['first_turn_hit']} tools={row['tools_used']}",
                    flush=True,
                )
    finally:
        await llm.aclose()
        shutil.rmtree(tmp_root, ignore_errors=True)
        if previous_index_dir is None:
            os.environ.pop("FORGE_INDEX_DIR", None)
        else:
            os.environ["FORGE_INDEX_DIR"] = previous_index_dir
    finished = datetime.now(timezone.utc).isoformat()
    payload = {
        "meta": {
            "started_utc": started,
            "finished_utc": finished,
            "model": live_cfg.model,
            "base_url_host": "maas.qianwenaiapi.com",
            "temperature": 0.0,
            "max_steps": 6,
            "max_token_budget": 0,
            "arms": {k: list(v) for k, v in ARMS.items()},
            "questions": [{**q, "line": truth[q["id"]]} for q in questions],
        },
        "aggregate": {
            arm: _aggregate([r for r in runs if r["arm"] == arm]) for arm in ARMS
        },
        "runs": runs,
    }
    out_json = Path(args.out_json) if args.out_json else ROOT / "docs" / "EVAL_V69_LOCALIZATION.json"
    out_md = Path(args.out_md) if args.out_md else ROOT / "docs" / "EVAL_V69_LOCALIZATION.md"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    out_md.write_text(_render_markdown(payload), encoding="utf-8")
    print(f"[v69-loc] wrote {out_json} and {out_md}", flush=True)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=0, help="Run only the first N questions (0 = all)")
    parser.add_argument("--out-json", default="")
    parser.add_argument("--out-md", default="")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(_amain(args)))


if __name__ == "__main__":
    main()
