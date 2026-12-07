"""CLI entrypoints: `forge serve`, `forge run`, `forge sessions`, and `forge skills`."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from forge_agent.config import get_settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.factory import assemble_harness
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.eval.report import format_markdown_report
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.eval.tasks import BENCHMARK_TASKS
from forge_agent.mcp.manager import MCPManager
from forge_agent.sandbox import create_sandbox
from forge_agent.skills.loader import SkillRegistry, default_skill_dirs
from forge_agent.storage.store import SessionStore

app = typer.Typer(help="ForgeAgent — Observable, Sandboxed, HITL-Safe AI Agent Harness")
eval_app = typer.Typer(help="Mini-SWE-Bench automated evaluation & A/B strategy benchmarking")
app.add_typer(eval_app, name="eval")
console = Console()


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind host"),
    port: int = typer.Option(8000, help="Bind port"),
) -> None:
    """Start the FastAPI backend and Observable Web Console."""
    console.print(f"[bold cyan]ForgeAgent Console[/bold cyan] running at http://{host}:{port}")
    uvicorn.run("forge_agent.api.server:create_app", factory=True, host=host, port=port, reload=False)


@app.command()
def run(
    prompt: str = typer.Argument(..., help="Task instruction for the agent"),
    workspace: str = typer.Option("examples/buggy_calculator", "--workspace", "-w"),
    provider: str | None = typer.Option(None, "--provider", "-p", help="openai | mock"),
    model: str | None = typer.Option(None, "--model", "-m"),
    sandbox: str | None = typer.Option(None, "--sandbox", "-s", help="local | docker"),
    mcp_config: str | None = typer.Option(None, "--mcp-config", help="Path to mcp_servers.json"),
    no_explorer: bool = typer.Option(False, "--no-explorer", help="Disable read-only Explorer Subagent"),
    auto_approve: bool = typer.Option(False, "--auto-approve", "-y", help="Auto-approve HITL prompts"),
) -> None:
    """Run an agent session interactively in the terminal."""
    asyncio.run(
        _run_async(prompt, workspace, provider, model, sandbox, mcp_config, not no_explorer, auto_approve)
    )


async def _run_async(
    prompt: str,
    workspace: str,
    provider: str | None,
    model: str | None,
    sandbox_mode: str | None,
    mcp_config: str | None,
    enable_explorer: bool,
    auto_approve: bool,
) -> None:
    cfg = get_settings()
    llm_cfg = RuntimeLLMConfig(cfg)
    chosen_provider = provider or llm_cfg.provider
    chosen_model = model or ("mock-forge-v1" if chosen_provider == "mock" else llm_cfg.model)
    chosen_sandbox = sandbox_mode or cfg.forge_sandbox_mode

    ws_path = Path(workspace).resolve()
    store = SessionStore(cfg.resolved_db_path())
    session = store.create_session(
        workspace=str(ws_path),
        title=f"CLI: {prompt[:36]}",
        sandbox_mode=chosen_sandbox,
        provider=chosen_provider,
        model=chosen_model,
    )

    llm = llm_cfg.build_client(provider=chosen_provider, model=chosen_model)

    mcp_manager = MCPManager()
    mcp_path_str = mcp_config or cfg.forge_mcp_config.strip()
    if mcp_path_str:
        mcp_path = Path(mcp_path_str).resolve()
        if mcp_path.exists():
            res = await mcp_manager.connect_from_file(mcp_path)
            if res["connected"]:
                console.print(f"[green]Connected MCP servers:[/green] {', '.join(res['connected'])}")
            for sname, err in res["errors"].items():
                console.print(f"[yellow]MCP server '{sname}' skipped:[/yellow] {err}")

    try:
        harness, skill_registry = assemble_harness(
            cfg=cfg,
            llm=llm,
            sandbox=create_sandbox(chosen_sandbox, str(ws_path), cfg.forge_docker_image),
            store=store,
            approvals=ApprovalManager(),
            require_approval_for_edits=not auto_approve,
            mcp_manager=mcp_manager,
            enable_explorer=enable_explorer,
        )
        console.print(
            f"[dim]Capabilities: skills={len(skill_registry.list_skills())} | "
            f"mcp_tools={len(mcp_manager.list_tools())} | explorer={enable_explorer}[/dim]"
        )

        async def on_event(ev: AgentEvent) -> None:
            if ev.type == EventType.STEP_STARTED:
                console.print(f"\n[bold cyan]── Step {ev.step} ──[/bold cyan]")
            elif ev.type == EventType.LLM_DELTA:
                console.print(ev.payload.get("delta", ""), end="")
            elif ev.type == EventType.LLM_COMPLETED:
                console.print()
            elif ev.type == EventType.TOOL_CALL_REQUESTED:
                args_str = json.dumps(ev.payload.get("arguments", {}), ensure_ascii=False)
                console.print(f"[magenta]▶ Tool:[/magenta] {ev.payload['name']}({args_str[:160]})")
            elif ev.type == EventType.SKILL_LOADED:
                console.print(
                    f"[bold green]📚 Skill Activated:[/bold green] {ev.payload.get('skill_name')} "
                    f"({ev.payload.get('skill_chars', 0)} chars)"
                )
            elif ev.type == EventType.SUBAGENT_STARTED:
                console.print(
                    f"[bold blue]🔍 Explorer Subagent Started[/bold blue] ({ev.payload.get('subagent_id')}): "
                    f"{ev.payload.get('task')}"
                )
            elif ev.type == EventType.SUBAGENT_COMPLETED:
                console.print(
                    f"[bold blue]✓ Explorer Subagent Done[/bold blue] "
                    f"(steps={ev.payload.get('steps')}, isolated_msgs={ev.payload.get('isolated_messages')}, "
                    f"tokens={ev.payload.get('total_tokens')})"
                )
            elif ev.type == EventType.TOOL_RESULT:
                status = ev.payload.get("status", "ok")
                color = "red" if ev.payload.get("is_error") else "green"
                preview = str(ev.payload.get("output", ""))[:600]
                console.print(Panel(preview, title=f"Tool Result [{status}]", border_style=color))
            elif ev.type == EventType.RUN_COMPLETED:
                console.print(
                    f"\n[bold green]Done[/bold green] status={ev.payload['status']} "
                    f"steps={ev.payload['steps']} total_tokens={ev.payload['total_tokens']}"
                )

        async def resolve_cli_approval(req: dict[str, Any]) -> ApprovalResult:
            if auto_approve:
                return ApprovalResult(approved=True, comment="auto-approved")
            console.print(
                Panel(
                    f"[bold yellow]Tool:[/bold yellow] {req['tool_name']}\n"
                    f"[bold yellow]Reason:[/bold yellow] {req['reason']}\n"
                    f"[bold yellow]Args:[/bold yellow] {json.dumps(req['arguments'], ensure_ascii=False, indent=2)}",
                    title="HITL Approval Required",
                    border_style="yellow",
                )
            )
            ans = typer.confirm("Approve this tool execution?", default=True)
            return ApprovalResult(approved=ans, comment="CLI interactive decision")

        await harness.run(
            session_id=session["id"],
            user_input=prompt,
            on_event=on_event,
            inline_approval_resolver=resolve_cli_approval,
        )
    finally:
        await mcp_manager.close_all()


@app.command()
def sessions() -> None:
    """List persisted ForgeAgent sessions."""
    cfg = get_settings()
    store = SessionStore(cfg.resolved_db_path())
    rows = store.list_sessions()
    table = Table(title="ForgeAgent Sessions")
    table.add_column("ID", style="cyan")
    table.add_column("Title")
    table.add_column("Provider / Model")
    table.add_column("Sandbox")
    table.add_column("Msgs", justify="right")
    table.add_column("Tokens", justify="right")
    for r in rows:
        table.add_row(
            r["id"],
            r["title"],
            f"{r['provider']}/{r['model']}",
            r["sandbox_mode"],
            str(r["message_count"]),
            str(r["total_tokens"]),
        )
    console.print(table)


@app.command()
def skills(
    workspace: str | None = typer.Option(None, "--workspace", "-w", help="Optional workspace to scan .forge/skills"),
) -> None:
    """List discovered SKILL.md manifests (Progressive Disclosure catalog)."""
    cfg = get_settings()
    ws_path = Path(workspace).resolve() if workspace else None
    reg = SkillRegistry(
        default_skill_dirs(
            workspace_root=ws_path,
            extra_dirs=cfg.parsed_skills_dirs(),
            user_skills_dir=cfg.resolved_db_path().parent / "skills",
        )
    )
    table = Table(title="ForgeAgent Progressive Skills")
    table.add_column("Name", style="green")
    table.add_column("Tags", style="cyan")
    table.add_column("Description")
    for s in reg.list_skills():
        table.add_row(s.name, ", ".join(s.tags), s.description)
    console.print(table)


@eval_app.command("list")
def eval_list() -> None:
    """List built-in Mini-SWE-Bench tasks and A/B evaluation strategies."""
    t_table = Table(title=f"Mini-SWE-Bench Tasks ({len(BENCHMARK_TASKS)})")
    t_table.add_column("ID", style="cyan")
    t_table.add_column("Difficulty")
    t_table.add_column("Category")
    t_table.add_column("Title")
    for t in BENCHMARK_TASKS:
        t_table.add_row(t.id, t.difficulty, t.category, t.title)
    console.print(t_table)

    s_table = Table(title="Available Evaluation Strategies")
    s_table.add_column("ID", style="green")
    s_table.add_column("Label")
    s_table.add_column("Skills")
    s_table.add_column("Explorer")
    s_table.add_column("Compact Threshold", justify="right")
    for s in EVAL_STRATEGIES.values():
        s_table.add_row(
            s.id,
            s.label,
            "ON" if s.enable_skills else "OFF",
            "ON" if s.enable_explorer else "OFF",
            str(s.compact_threshold_tokens),
        )
    console.print(s_table)


@eval_app.command("run")
def eval_run(
    strategies: str = typer.Option(
        "baseline_react,full_harness", "--strategies", help="Comma-separated strategy IDs"
    ),
    tasks: str | None = typer.Option(None, "--tasks", help="Optional comma-separated task IDs"),
    provider: str | None = typer.Option(None, "--provider", "-p", help="mock | openai"),
    model: str | None = typer.Option(None, "--model", "-m"),
    concurrency: int = typer.Option(3, "--concurrency", "-c", help="Parallel sandbox workers (1-8)"),
    output: str | None = typer.Option(None, "--output", "-o", help="Optional Markdown report path"),
) -> None:
    """Run Mini-SWE-Bench across strategies and print quantitative comparison table."""
    asyncio.run(_eval_run_async(strategies, tasks, provider, model, concurrency, output))


async def _eval_run_async(
    strategies_csv: str,
    tasks_csv: str | None,
    provider: str | None,
    model: str | None,
    concurrency: int,
    output_path: str | None,
) -> None:
    cfg = get_settings()
    runner = EvalRunner(cfg)
    strat_ids = [s.strip() for s in strategies_csv.split(",") if s.strip()]
    task_ids = [t.strip() for t in tasks_csv.split(",") if t.strip()] if tasks_csv else None

    async def on_progress(ev: str, payload: dict[str, Any]) -> None:
        if ev == "task_completed":
            o = payload["outcome"]
            badge = "[green]PASS[/green]" if o["passed"] else "[red]FAIL[/red]"
            kv_part = f", kv={o['cache_hit_rate']}%" if o.get("cache_hit_rate") else ""
            console.print(
                f"  [{payload['completed']}/{payload['total']}] {badge} "
                f"[cyan]{o['strategy_id']}[/cyan] · {o['task_id']} "
                f"(steps={o['steps']}, tokens={o['total_tokens']}{kv_part}, {o['latency_ms']}ms)"
            )

    summary = await runner.run_benchmark(
        strategy_ids=strat_ids,
        task_ids=task_ids,
        provider=provider,
        model=model,
        max_concurrency=concurrency,
        on_progress=on_progress,
    )

    table = Table(title=f"Mini-SWE-Bench Results ({summary.eval_id} · {summary.provider}/{summary.model})")
    table.add_column("Strategy", style="cyan")
    table.add_column("Pass@1", justify="right", style="bold")
    table.add_column("Solved", justify="right")
    table.add_column("Avg Steps", justify="right")
    table.add_column("Avg Tokens", justify="right")
    table.add_column("KV-Cache", justify="right", style="green")
    table.add_column("Cost ($)", justify="right")
    table.add_column("Avg Latency", justify="right")
    for a in summary.aggregates:
        table.add_row(
            f"{a.label} ({a.strategy_id})",
            f"{a.pass_at_1}%",
            f"{a.passed_tasks}/{a.total_tasks}",
            str(a.avg_steps),
            str(a.avg_tokens),
            f"{a.avg_cache_hit_rate:.1f}%",
            f"${a.total_cost_usd:.4f}",
            f"{a.avg_latency_ms} ms",
        )
    console.print(table)

    md = format_markdown_report(summary.to_dict())
    if output_path:
        Path(output_path).write_text(md, encoding="utf-8")
        console.print(f"[green]Markdown report saved to:[/green] {output_path}")
