"""CLI entrypoints: `forge serve`, `forge run`, `forge sessions`, and `forge skills`."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import platform
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, NoReturn

import click
import typer
import uvicorn
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from forge_agent import __version__
from forge_agent.config import get_settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.cache_metrics import rate
from forge_agent.core.commands import SlashCommandRegistry
from forge_agent.core.context import ContextManager
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import LLMClient, resolve_compact_threshold, resolve_session_compact_threshold
from forge_agent.core.model_limits import ensure_model_limits, resolve_model_limits
from forge_agent.core.modes import ModeRegistry
from forge_agent.core.permissions import PermissionRuleStore, derive_permission_rule
from forge_agent.core.post_hooks import PostHookStore
from forge_agent.core.redaction import redact_text
from forge_agent.core.remote_client import RemoteClientError, RemoteForgeClient
from forge_agent.paths import get_default_workspace
from forge_agent.core.recipes import RecipeRegistry, run_recipe
from forge_agent.core.repomap import build_repo_map
from forge_agent.core.replay_html import render_session_replay_html
from forge_agent.core.runtime_config import RuntimeLLMConfig, close_llm_clients
from forge_agent.eval.report import format_markdown_report
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.eval.tasks import BENCHMARK_TASKS, select_rotating_tasks
from forge_agent.mcp.manager import MCPManager
from forge_agent.sandbox import create_sandbox
from forge_agent.sandbox.worktree import create_worktree
from forge_agent.skills.loader import SkillRegistry, default_skill_dirs, load_disabled_skills
from forge_agent.storage.store import SessionStore

app = typer.Typer(help="ForgeAgent — Observable, Sandboxed, HITL-Safe AI Agent Harness")
eval_app = typer.Typer(help="Mini-SWE-Bench automated evaluation & A/B strategy benchmarking")
recipe_app = typer.Typer(help="Parameterized multi-stage YAML workflow recipes (`forge recipe run`)")
ci_app = typer.Typer(help="Headless CI / GitHub PR code review and self-healing gates (`forge ci review/autofix`)")
app.add_typer(eval_app, name="eval")
app.add_typer(recipe_app, name="recipe")
app.add_typer(ci_app, name="ci")
verify_app = typer.Typer(help="Run local browser checks or inspect a JUnit report")
app.add_typer(verify_app, name="verify")
plugin_app = typer.Typer(help="Forge plugin bundle management (`forge plugin list|install|verify|enable|disable|remove`)")
app.add_typer(plugin_app, name="plugin")
schedule_app = typer.Typer(help="Persistent cron scheduler (`forge schedule add|list|run-now|pause|resume|history|delete`)")
app.add_typer(schedule_app, name="schedule")
audit_app = typer.Typer(help="Tamper-evident hash-chain audit log (`forge audit verify|export`)")
app.add_typer(audit_app, name="audit")
def _configure_windows_console() -> None:
    """Reconfigure Windows stdout/stderr to UTF-8 with replacement so Rich emoji never raise UnicodeEncodeError."""
    if sys.platform != "win32":
        return
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except (OSError, ValueError, AttributeError):
                pass


_configure_windows_console()
console = Console()


def _validate_sandbox_option(sandbox: str | None) -> str | None:
    if sandbox is None:
        return None
    clean = sandbox.strip().lower()
    if clean not in {"local", "docker"}:
        console.print(f"[red]Unsupported --sandbox '{sandbox}'. Use local or docker.[/red]")
        raise typer.Exit(code=1)
    return clean


@app.callback()
def _cli_root_callback() -> None:
    _configure_windows_console()


@verify_app.command("web")
def verify_web(
    scenario: Path = typer.Argument(..., exists=True, dir_okay=False),
    workspace: Path = typer.Option(Path("."), "--workspace", "-w", exists=True, file_okay=False),
    browser: str = typer.Option("chromium", "--browser", help="chromium, chrome or msedge"),
    baseline: Path | None = typer.Option(None, "--baseline", exists=True, file_okay=False),
) -> None:
    """Verify a local page with Playwright. Write screenshots, HTML and JSON under .forge/evidence."""
    from forge_agent.core.web_check import WebCheck, run_check

    if browser not in {"chromium", "chrome", "msedge"}:
        raise typer.BadParameter("Expected chromium, chrome or msedge")
    try:
        check = WebCheck.model_validate_json(scenario.read_bytes())
        folder, result = run_check(check, workspace, browser, baseline)
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(str(folder / "index.html"))
    if not result["passed"]:
        typer.echo("Verification failed. See the report for details.", err=True)
        raise typer.Exit(1)


@verify_app.command("junit")
def verify_junit(report: Path = typer.Argument(..., exists=True, dir_okay=False)) -> None:
    """Summarize a JUnit XML file without executing tests. Exit 1 on failure or no executed cases."""
    from forge_agent.core.evidence import junit_summary

    try:
        summary = junit_summary(report)
    except (ValueError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(summary, ensure_ascii=False))
    if summary["failures"] or not summary["passed"]:
        raise typer.Exit(1)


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
    prompt: str | None = typer.Argument(None, help="Task instruction (reads stdin automatically when piped)"),
    workspace: str = typer.Option("", "--workspace", "-w"),
    provider: str | None = typer.Option(None, "--provider", "-p", help="OpenAI-compatible provider (openai)"),
    provider_id: str | None = typer.Option(None, "--provider-id", help="Configured provider ID from SQLite provider store"),
    model: str | None = typer.Option(None, "--model", "-m"),
    sandbox: str | None = typer.Option(None, "--sandbox", "-s", help="local | docker"),
    mcp_config: str | None = typer.Option(None, "--mcp-config", help="Path to mcp_servers.json"),
    no_explorer: bool = typer.Option(False, "--no-explorer", help="Disable read-only Explorer Subagent"),
    plan: bool = typer.Option(False, "--plan", help="Read-only Plan Mode (blocks all file edits and mutating commands)"),
    mode: str = typer.Option("code", "--mode", help="Agent mode: code | plan | debug | ask | custom workspace mode"),
    worktree: str | None = typer.Option(None, "--worktree", help="Create & run inside an isolated Git worktree branch"),
    resume: str | None = typer.Option(None, "--resume", "-r", help="Resume an existing session ID"),
    auto_approve: bool = typer.Option(False, "--auto-approve", "-y", help="Auto-approve HITL prompts"),
    headless: bool = typer.Option(False, "--headless", "--print", help="Non-interactive CI/script mode (never blocks on stdin prompt)"),
    output_format: str = typer.Option("text", "--output-format", "-f", help="text | json | stream-json"),
    require_verification: bool = typer.Option(False, "--require-verification", help="Require passing Stop hooks"),
    require_task: list[str] | None = typer.Option(None, "--require-task", help="Required todo ID (repeatable)"),
    bare: bool = typer.Option(False, "--bare", help="Minimal deterministic run (skip MCP configs and subagents)"),
    remote: str | None = typer.Option(None, "--remote", help="Remote ForgeAgent server URL (or FORGE_REMOTE_URL env)"),
    token: str = typer.Option("", "--token", help="Bearer token for remote server (or FORGE_API_TOKEN env)", hide_input=False),
    allow_insecure_http: bool = typer.Option(
        False,
        "--allow-insecure-http",
        help="Explicitly allow plaintext http:// for non-loopback remote servers",
    ),
) -> None:
    """Run an agent session interactively or headlessly (supports stdin piping & JSON/NDJSON output)."""
    piped = ""
    # Only block reading stdin when no positional prompt was provided (or prompt == "-"),
    # preventing deadlocks under non-TTY runners (CI, subprocesses, background shells) whose stdin stays open.
    want_stdin = not (prompt and prompt.strip()) or (prompt and prompt.strip() == "-")
    if want_stdin:
        try:
            if sys.stdin is not None and not sys.stdin.isatty():
                piped = sys.stdin.read().strip()
        except OSError:
            piped = ""

    clean_prompt = "" if (prompt and prompt.strip() == "-") else (prompt or "")
    parts = [p.strip() for p in (clean_prompt, piped) if p and p.strip()]
    effective_prompt = "\n\n".join(parts).strip()
    if not effective_prompt:
        console.print("[red]Error: provide a prompt argument or pipe text via stdin.[/red]")
        raise typer.Exit(code=1)

    fmt = output_format.strip().lower()
    if fmt not in {"text", "json", "stream-json"}:
        console.print(f"[red]Unsupported --output-format '{output_format}'. Use text, json, or stream-json.[/red]")
        raise typer.Exit(code=1)
    remote_url = (remote or os.environ.get("FORGE_REMOTE_URL", "")).strip()
    if remote_url:
        remote_token = (token or os.environ.get("FORGE_API_TOKEN", "")).strip()
        try:
            exit_code = asyncio.run(
                _run_remote_async(
                    remote_url,
                    remote_token,
                    effective_prompt,
                    workspace=workspace,
                    plan_only=plan,
                    agent_mode=mode,
                    require_verification=require_verification,
                    required_task_ids=require_task or None,
                    output_format=fmt,
                    auto_approve=auto_approve,
                    resume=resume,
                    provider=provider,
                    provider_id=provider_id,
                    model=model,
                    no_explorer=no_explorer,
                    allow_insecure_http=allow_insecure_http,
                )
            )
        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted by user.[/yellow]")
            raise typer.Exit(code=130)
        raise typer.Exit(code=exit_code)
    clean_sandbox = _validate_sandbox_option(sandbox)

    try:
        exit_code = asyncio.run(
            _run_async(
                effective_prompt,
                workspace,
                provider,
                model,
                clean_sandbox,
                None if bare else mcp_config,
                False if bare else (not no_explorer),
                plan,
                mode,
                worktree,
                resume,
                auto_approve,
                headless or fmt in {"json", "stream-json"},
                fmt,
                provider_id,
                require_verification,
                require_task,
                bare,
            )
        )
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user.[/yellow]")
        raise typer.Exit(code=130)
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


async def _connect_enabled_plugin_mcp_servers(
    mcp_manager: MCPManager,
) -> dict[str, Any]:
    """Mount enabled plugin MCP configs with provenance/trust enforced by MCPManager.

    Each plugin is isolated: a malformed config or rejected untrusted stdio server
    is reported and skipped without aborting the CLI command or other plugins.
    """
    result: dict[str, Any] = {"connected": [], "errors": {}}
    try:
        from forge_agent.core.plugins import get_plugin_manager

        entries = get_plugin_manager().enabled_mcp_server_entries()
    except Exception as exc:
        result["errors"]["plugin_manager"] = redact_text(f"{type(exc).__name__}: {exc}")
        return result
    for entry in entries or []:
        plugin_id = str(entry.get("plugin_id") or "")
        try:
            config_path = Path(str(entry.get("path") or ""))
            if not config_path.is_file():
                continue
            plugin_root = entry.get("plugin_root")
            trusted = entry.get("trusted") is True
            plugin_connector = getattr(mcp_manager, "connect_plugin_from_file", None)
            if callable(plugin_connector):
                res = await plugin_connector(
                    config_path,
                    plugin_id,
                    trusted=trusted,
                    plugin_root=plugin_root,
                )
            else:
                res = await mcp_manager.connect_from_file(
                    config_path,
                    plugin_id=plugin_id,
                    plugin_trusted=trusted,
                    plugin_root=plugin_root,
                )
            result["connected"].extend(res.get("connected") or [])
            for server_name, err in (res.get("errors") or {}).items():
                result["errors"][f"{plugin_id}:{server_name}"] = redact_text(str(err))
        except Exception as exc:
            label = plugin_id or str(entry.get("path") or "plugin")
            result["errors"][label] = redact_text(f"{type(exc).__name__}: {exc}")
    return result


def _print_plugin_mcp_summary(plugin_mcp: dict[str, Any], *, quiet: bool = False) -> None:
    if quiet:
        return
    connected = plugin_mcp.get("connected") or []
    if connected:
        console.print(f"[green]Connected plugin MCP servers:[/green] {', '.join(connected)}")
    for name, err in (plugin_mcp.get("errors") or {}).items():
        console.print(f"[yellow]Plugin MCP '{name}' skipped:[/yellow] {err}")


async def _run_remote_async(
    remote_url: str,
    token: str,
    prompt: str,
    *,
    workspace: str = "",
    plan_only: bool = False,
    agent_mode: str = "code",
    require_verification: bool = False,
    required_task_ids: list[str] | None = None,
    output_format: str = "text",
    auto_approve: bool = False,
    resume: str | None = None,
    provider: str | None = None,
    provider_id: str | None = None,
    model: str | None = None,
    no_explorer: bool = False,
    allow_insecure_http: bool = False,
) -> int:
    """Run a prompt against a remote ForgeAgent daemon and render its SSE stream."""
    fmt = (output_format or "text").strip().lower()
    if fmt not in {"text", "json", "stream-json"}:
        typer.echo(
            f"Error: Unsupported --output-format '{redact_text(str(output_format))}'. Use text, json, or stream-json.",
            err=True,
        )
        return 1

    def _scrub_text(text: Any) -> str:
        cleaned = redact_text(str(text or ""))
        if token:
            cleaned = cleaned.replace(token, "[REDACTED]")
        return cleaned

    def _scrub_obj(value: Any) -> Any:
        if isinstance(value, str):
            return _scrub_text(value)
        if isinstance(value, dict):
            return {
                (_scrub_text(key) if isinstance(key, str) else key): _scrub_obj(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [_scrub_obj(item) for item in value]
        if isinstance(value, tuple):
            return tuple(_scrub_obj(item) for item in value)
        return value

    async def _on_event(event: dict[str, Any]) -> None:
        ev_type = str(event.get("type") or event.get("_sse_event") or "")
        payload = event.get("payload")
        if not isinstance(payload, dict):
            payload = {}
        if fmt == "stream-json":
            print(json.dumps(_scrub_obj(event), ensure_ascii=False), flush=True)
        if ev_type == "approval_required":
            tool = _scrub_text(payload.get("tool_name") or payload.get("name") or "tool")
            reason = _scrub_text(payload.get("reason") or "")
            approval_id = str(
                payload.get("approval_id")
                or payload.get("id")
                or event.get("approval_id")
                or event.get("id")
                or ""
            ).strip()
            if not approval_id:
                raise RemoteClientError(
                    "Remote approval_required event did not include an approval id."
                )
            approved = bool(auto_approve)
            comment = (
                "Auto-approved by remote CLI (--auto-approve)."
                if approved
                else "Rejected by non-interactive remote CLI (pass --auto-approve to permit)."
            )
            if fmt == "text":
                suffix = f": {reason}" if reason else ""
                print(f"[approval required] {tool}{suffix}", flush=True)
            try:
                await client.resolve_approval(
                    approval_id,
                    approved=approved,
                    comment=comment,
                    remember_rule=False,
                )
            except RemoteClientError as exc:
                if "HTTP 409" not in str(exc):
                    raise
            if fmt == "text":
                decision = "approved" if approved else "rejected"
                print(f"[approval {decision}] {approval_id} ({tool})", flush=True)
            return
        if fmt != "text":
            return
        if ev_type == "run_started":
            print(f"[remote] run started: {_scrub_text(event.get('run_id') or '')}", flush=True)
        elif ev_type == "step_started":
            step = event.get("step")
            if step is None:
                step = payload.get("step", 0)
            print(f"[step {_scrub_text(step)}]", flush=True)
        elif ev_type == "tool_call_requested":
            name = _scrub_text(payload.get("name") or payload.get("tool_name") or "tool")
            try:
                args_text = json.dumps(payload.get("arguments", {}), ensure_ascii=False, default=str)
            except (TypeError, ValueError):
                args_text = str(payload.get("arguments", ""))
            args_text = _scrub_text(args_text)
            if len(args_text) > 160:
                args_text = args_text[:160] + "…"
            print(f"▶ Tool: {name}({args_text})", flush=True)
        elif ev_type == "run_completed":
            answer = str(payload.get("final_answer") or "")
            if answer:
                print(_scrub_text(answer), flush=True)

    try:
        async with RemoteForgeClient(
            remote_url,
            token=token,
            allow_insecure_http=allow_insecure_http,
        ) as client:
            result = await client.run(
                prompt,
                session_id=resume or None,
                workspace=workspace or "",
                provider=provider,
                provider_id=provider_id,
                model=model,
                permission_mode="turbo" if auto_approve else None,
                require_approval_for_edits=not auto_approve,
                enable_explorer=not no_explorer,
                plan_only=plan_only,
                agent_mode=agent_mode,
                require_verification=require_verification,
                required_task_ids=required_task_ids,
                on_event=_on_event,
            )
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user.[/yellow]")
        return 130
    except (RemoteClientError, ValueError) as exc:
        typer.echo(f"Error: {_scrub_text(str(exc) or exc.__class__.__name__)}", err=True)
        return 1
    except Exception as exc:
        typer.echo(f"Error: {_scrub_text(str(exc) or exc.__class__.__name__)}", err=True)
        return 1

    status = str(result.get("status") or "")
    if fmt == "json":
        print(json.dumps(_scrub_obj(result), ensure_ascii=False), flush=True)
    elif fmt == "text":
        if status != "completed" and result.get("final_answer"):
            print(_scrub_text(result["final_answer"]), flush=True)
        cost = result.get("estimated_cost_usd", 0.0)
        try:
            cost_text = f"{float(cost):.4f}"
        except (TypeError, ValueError):
            cost_text = _scrub_text(cost)
        print(
            f"[remote] status={_scrub_text(status)} run_id={_scrub_text(result.get('run_id') or '')} "
            f"tokens={result.get('total_tokens', 0)} cost=${cost_text}",
            flush=True,
        )
    return 0 if status == "completed" else 1


async def _run_async(
    prompt: str,
    workspace: str,
    provider: str | None,
    model: str | None,
    sandbox_mode: str | None,
    mcp_config: str | None,
    enable_explorer: bool,
    plan_only: bool,
    agent_mode: str,
    worktree_name: str | None,
    resume_session_id: str | None,
    auto_approve: bool,
    headless: bool = False,
    output_format: str = "text",
    provider_id: str | None = None,
    require_verification: bool = False,
    required_task_ids: list[str] | None = None,
    bare: bool = False,
) -> int:
    cfg = get_settings()
    llm_cfg = RuntimeLLMConfig(cfg)
    store = SessionStore(cfg.resolved_db_path())
    perm_store = PermissionRuleStore(cfg.resolved_db_path().parent / "permissions.json")
    quiet_chrome = headless or output_format in {"json", "stream-json"}

    if resume_session_id:
        existing = store.get_session(resume_session_id)
        if not existing:
            if output_format == "json":
                print(json.dumps({"error": f"Session '{resume_session_id}' not found."}))
            else:
                console.print(f"[red]Session '{resume_session_id}' not found.[/red]")
            return 1
        session = existing
        ws_path = Path(session["workspace"]).resolve()
        chosen_provider = provider or session["provider"]
        chosen_provider_id = provider_id or session.get("provider_id") or llm_cfg.effective_default_provider_id()
        chosen_model = model or session["model"] or llm_cfg.effective_default_model()
        chosen_sandbox = sandbox_mode or session["sandbox_mode"]
        if not quiet_chrome:
            console.print(f"[cyan]Resuming session:[/cyan] {session['id']} ({session['title']})")
    else:
        chosen_provider = "openai"
        chosen_provider_id = provider_id or llm_cfg.effective_default_provider_id()
        chosen_model = model or llm_cfg.effective_default_model()
        chosen_sandbox = sandbox_mode or cfg.forge_sandbox_mode
        ws_path = Path(workspace or llm_cfg.default_workspace).resolve()
        if worktree_name:
            wt = await create_worktree(ws_path, worktree_name)
            ws_path = Path(wt.path)
            if not quiet_chrome:
                console.print(f"[green]Isolated Git Worktree created:[/green] {wt.branch} -> {wt.path}")
        session = store.create_session(
            workspace=str(ws_path),
            title=f"CLI: {prompt[:36]}",
            sandbox_mode=chosen_sandbox,
            provider=chosen_provider,
            provider_id=chosen_provider_id,
            model=chosen_model,
        )

    # Expand custom slash prompt templates (e.g. `/review src/app.py`) in CLI too
    run_prompt = prompt
    if prompt.startswith("/"):
        sp = prompt.split(None, 1)
        cmd_obj = SlashCommandRegistry(ws_path).get(sp[0][1:])
        if cmd_obj is not None:
            run_prompt = cmd_obj.expand(sp[1] if len(sp) > 1 else "")

    mcp_manager = MCPManager()
    role_clients, owned_llm_clients = llm_cfg.build_role_clients(
        provider=chosen_provider,
        fallback_model=chosen_model,
        provider_id=chosen_provider_id,
    )
    try:
        llm = role_clients["main"]
        mcp_path_str = "" if bare else (mcp_config or ("" if quiet_chrome and mcp_config is None else cfg.forge_mcp_config.strip()))
        if mcp_path_str:
            mcp_path = Path(mcp_path_str).resolve()
            if mcp_path.exists():
                res = await mcp_manager.connect_from_file(mcp_path)
                if not quiet_chrome:
                    if res["connected"]:
                        console.print(f"[green]Connected MCP servers:[/green] {', '.join(res['connected'])}")
                    for sname, err in res["errors"].items():
                        console.print(f"[yellow]MCP server '{sname}' skipped:[/yellow] {err}")
        if not bare:
            plugin_mcp = await _connect_enabled_plugin_mcp_servers(mcp_manager)
            _print_plugin_mcp_summary(plugin_mcp, quiet=quiet_chrome)

        harness, skill_registry = assemble_harness(
            cfg=cfg,
            llm=llm,
            explorer_llm=role_clients.get("explorer"),
            reviewer_llm=role_clients.get("reviewer"),
            worker_llm=role_clients.get("worker"),
            compactor_llm=role_clients.get("compactor"),
            sandbox=create_sandbox(chosen_sandbox, str(ws_path), cfg.forge_docker_image),
            store=store,
            approvals=ApprovalManager(store=store),
            require_approval_for_edits=not auto_approve,
            permission_mode="turbo" if auto_approve else cfg.forge_permission_mode,
            plan_only=plan_only,
            agent_mode=agent_mode,
            mcp_manager=mcp_manager,
            enable_explorer=enable_explorer,
            permission_store=perm_store,
            session_id=session["id"],
        )
        if not quiet_chrome:
            mode_tag = " | [yellow]PLAN-ONLY[/yellow]" if plan_only else ""
            console.print(
                f"[dim]Session={session['id']} | skills={len(skill_registry.list_skills())} | "
                f"mcp_tools={len(mcp_manager.list_tools())} | explorer={enable_explorer}[/dim]{mode_tag}"
            )

        async def on_event(ev: AgentEvent) -> None:
            if output_format == "stream-json":
                print(ev.model_dump_json(), flush=True)
                return
            if output_format == "json":
                return
            if headless:
                return
            if ev.type == EventType.STEP_STARTED:
                console.print(f"\n[bold cyan]── Step {ev.step} ──[/bold cyan]")
            elif ev.type == EventType.LLM_STREAM_RESET:
                console.print("\n[yellow]Stream interrupted. Discard the previous draft.[/yellow]")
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
                    f"[bold blue]🔍 {ev.payload.get('role', 'explorer')} Subagent Started[/bold blue] ({ev.payload.get('subagent_id')}): "
                    f"{ev.payload.get('task')}"
                )
            elif ev.type == EventType.SUBAGENT_COMPLETED:
                console.print(
                    f"[bold blue]{ev.payload.get('role', 'explorer')} · {ev.payload.get('status', 'completed')}[/bold blue] "
                    f"(steps={ev.payload.get('steps')}, isolated_msgs={ev.payload.get('isolated_messages')}, "
                    f"tokens={ev.payload.get('total_tokens')})"
                )
            elif ev.type == EventType.TODO_UPDATED:
                todos = ev.payload.get("todos") or []
                done = sum(1 for t in todos if t.get("status") == "completed")
                console.print(f"[cyan]📋 Todo Checklist updated:[/cyan] {done}/{len(todos)} completed")
            elif ev.type == EventType.POST_HOOK_RESULT:
                if not ev.payload.get("all_passed", ev.payload.get("passed", True)):
                    failed = [r["message"] for r in (ev.payload.get("results") or []) if not r.get("passed")]
                    console.print(f"[yellow]⚠ Hook Verify Warning:[/yellow] {' | '.join(failed)}")
            elif ev.type == EventType.DOOM_LOOP_WARNING:
                console.print(
                    f"[bold red]🛑 Stuck Guard ({ev.payload.get('pattern', 'loop')} · "
                    f"{ev.payload.get('recovery_stage', 'nudge')}):[/bold red] {ev.payload.get('message', '')}"
                )
            elif ev.type == EventType.TOOL_RESULT:
                status = ev.payload.get("status", "ok")
                color = "red" if ev.payload.get("is_error") else "green"
                preview = str(ev.payload.get("output", ""))[:600]
                console.print(Panel(preview, title=f"Tool Result [{status}]", border_style=color))
            elif ev.type == EventType.RUN_COMPLETED:
                kv = ev.payload.get("cache_hit_rate")
                kv = f"{kv}%" if kv is not None else "N/A"
                cost = ev.payload.get("estimated_cost_usd", 0.0)
                label = "[bold green]Done[/bold green]" if ev.payload["status"] == "completed" else "[yellow]Stopped[/yellow]"
                console.print(
                    f"\n{label} status={ev.payload['status']} acceptance={ev.payload.get('acceptance')} "
                    f"steps={ev.payload['steps']} total_tokens={ev.payload['total_tokens']} "
                    f"kv_cache={kv} cost=${cost:.4f}"
                )

        async def resolve_cli_approval(req: dict[str, Any]) -> ApprovalResult:
            if auto_approve:
                return ApprovalResult(approved=True, comment="auto-approved")
            if headless:
                return ApprovalResult(
                    approved=False,
                    comment="Blocked in non-interactive headless mode (pass --auto-approve to permit).",
                )
            derived = derive_permission_rule(req["tool_name"], req.get("arguments") or {})
            console.print(
                Panel(
                    f"[bold yellow]Tool:[/bold yellow] {req['tool_name']}\n"
                    f"[bold yellow]Reason:[/bold yellow] {req['reason']}\n"
                    f"[bold yellow]Always-Allow Rule:[/bold yellow] {derived}\n"
                    f"[bold yellow]Args:[/bold yellow] {json.dumps(req['arguments'], ensure_ascii=False, indent=2)}",
                    title="HITL Approval Required",
                    border_style="yellow",
                )
            )
            try:
                choice = typer.prompt("Decision [y=Approve / a=Always Allow / n=Reject]", default="y").strip().lower()
            except (KeyboardInterrupt, EOFError, click.Abort):
                console.print("\n[yellow]Approval cancelled by user.[/yellow]")
                raise asyncio.CancelledError("Approval cancelled by user")
            if choice in {"a", "always"}:
                perm_store.add_rule("allow", derived)
                console.print(f"[green]Saved permission rule:[/green] {derived}")
                return ApprovalResult(approved=True, comment=f"Always allowed ({derived})")
            return ApprovalResult(approved=choice in {"y", "yes"}, comment="CLI interactive decision")

        result = await harness.run(
            session_id=session["id"],
            user_input=run_prompt,
            on_event=on_event,
            inline_approval_resolver=resolve_cli_approval,
            require_verification=require_verification,
            required_task_ids=required_task_ids,
        )
        if output_format == "json":
            print(
                json.dumps(
                    {
                        "session_id": result.session_id,
                        "run_id": result.run_id,
                        "status": result.status,
                        "acceptance": result.acceptance,
                        "revision": result.revision,
                        "final_answer": result.final_answer,
                        "steps": result.steps,
                        "total_tokens": result.total_tokens,
                        "prompt_tokens": result.prompt_tokens,
                        "completion_tokens": result.completion_tokens,
                        "cached_tokens": result.cached_tokens,
                        "cache_prompt_tokens": result.cache_prompt_tokens,
                        "cache_hit_rate": rate(result.cached_tokens, result.cache_prompt_tokens),
                        "estimated_cost_usd": result.estimated_cost_usd,
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
        elif headless and output_format == "text":
            print(result.final_answer, flush=True)

        if result.status == "completed":
            return 0
        if result.status == "cancelled":
            return 130
        if result.status in {"budget_exceeded", "max_steps_exceeded", "stuck"}:
            return 2
        return 1
    finally:
        await close_llm_clients(owned_llm_clients)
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
    disabled = load_disabled_skills(cfg.resolved_db_path().parent / "disabled_skills.json")
    reg = SkillRegistry(
        default_skill_dirs(
            workspace_root=ws_path,
            extra_dirs=cfg.parsed_skills_dirs(),
            user_skills_dir=cfg.resolved_db_path().parent / "skills",
        ),
        disabled_skills=disabled,
    )
    table = Table(title="ForgeAgent Progressive Skills")
    table.add_column("Name", style="green")
    table.add_column("Status")
    table.add_column("Tags", style="cyan")
    table.add_column("Description")
    for s in reg.list_skills(include_disabled=True):
        st = "[green]enabled[/green]" if reg.is_enabled(s.name) else "[dim]disabled[/dim]"
        table.add_row(s.name, st, ", ".join(s.tags), s.description)
    console.print(table)


@app.command("map")
def repo_map_cmd(
    workspace: str = typer.Argument("", help="Workspace directory to inspect"),
    query: str = typer.Option("", "--query", "-q", help="Optional symbol or filename focus query"),
    max_files: int = typer.Option(24, "--max-files", help="Max ranked files to show"),
) -> None:
    """Print the Aider-inspired AST Repo Map for a workspace."""
    ws = Path(workspace or get_default_workspace()).resolve()
    res = build_repo_map(ws, query=query, max_files=max_files, max_chars=4000)
    header = f"AST Repo Map · {ws.name} ({res.symbols_count} symbols · {res.files_shown}/{res.files_indexed} files)"
    console.print(Panel(res.text or "(no code symbols indexed)", title=header, border_style="cyan"))


@app.command()
def doctor(
    workspace: str = typer.Option("", "--workspace", "-w"),
) -> None:
    """Run a quick environment & Harness configuration health check (offline)."""
    cfg = get_settings()
    llm_cfg = RuntimeLLMConfig(cfg)
    db_path = cfg.resolved_db_path()
    store = SessionStore(db_path)
    ws = Path(workspace or get_default_workspace()).resolve()
    disabled = load_disabled_skills(db_path.parent / "disabled_skills.json")
    reg = SkillRegistry(
        default_skill_dirs(workspace_root=ws, extra_dirs=cfg.parsed_skills_dirs(), user_skills_dir=db_path.parent / "skills"),
        disabled_skills=disabled,
    )
    perms = PermissionRuleStore(db_path.parent / "permissions.json").load()
    hooks = PostHookStore(db_path.parent / "hooks.json").load()
    has_docker = shutil.which("docker") is not None
    has_forge_md = (ws / "FORGE.md").is_file() or (ws / "AGENTS.md").is_file()

    table = Table(title=f"ForgeAgent Doctor (v{__version__})")
    table.add_column("Check", style="cyan")
    table.add_column("Status")
    table.add_column("Details")
    table.add_row("Runtime", "[green]OK[/green]", f"Python {platform.python_version()} · {platform.system()}")
    table.add_row(
        "LLM Config",
        "[green]OK[/green]" if llm_cfg.has_available_llm() else "[yellow]WARN[/yellow]",
        f"provider={llm_cfg.effective_default_provider_id() or llm_cfg.provider} · model={llm_cfg.effective_default_model() or '(none)'} · key={'configured' if llm_cfg.has_available_llm() else 'empty'}",
    )
    table.add_row("SQLite Store", "[green]OK[/green]", f"{db_path} ({len(store.list_sessions(include_archived=True))} sessions)")
    table.add_row(
        "Skills Catalog",
        "[green]OK[/green]",
        f"{len(reg.list_skills())}/{len(reg.list_skills(include_disabled=True))} enabled",
    )
    table.add_row("Permissions", "[green]OK[/green]", f"{len(perms.allow)} allow · {len(perms.deny)} deny rules")
    table.add_row("PostToolUse Hooks", "[green]OK[/green]", f"3 builtin syntax + {len(hooks)} custom shell hooks")
    table.add_row("Workspace Memory", "[green]FOUND[/green]" if has_forge_md else "[dim]NONE[/dim]", f"{ws}")
    table.add_row("Docker Sandbox", "[green]AVAILABLE[/green]" if has_docker else "[dim]NOT INSTALLED[/dim]", cfg.forge_docker_image)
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
        if s.compact_threshold_tokens == 0:
            compact_disp = "dynamic (>=512k: 60%, <512k: 85%)"
        elif s.compact_threshold_tokens < 0:
            compact_disp = "disabled (overflow only)"
        else:
            compact_disp = f"{s.compact_threshold_tokens:,}"
        s_table.add_row(
            s.id,
            s.label,
            "ON" if s.enable_skills else "OFF",
            "ON" if s.enable_explorer else "OFF",
            compact_disp,
        )
    console.print(s_table)


@eval_app.command("run")
def eval_run(
    strategies: str = typer.Option(
        "baseline_react,full_harness", "--strategies", help="Comma-separated strategy IDs"
    ),
    tasks: str | None = typer.Option(None, "--tasks", help="Optional comma-separated task IDs"),
    provider: str | None = typer.Option(None, "--provider", "-p", help="OpenAI-compatible provider (openai)"),
    provider_id: str | None = typer.Option(None, "--provider-id", help="Configured provider ID"),
    model: str | None = typer.Option(None, "--model", "-m"),
    concurrency: int = typer.Option(3, "--concurrency", "-c", help="Parallel sandbox workers (1-8)"),
    trials: int = typer.Option(1, "--trials", min=1, max=5, help="Repeat each strategy/task pair (multiplies model usage)"),
    output: str | None = typer.Option(None, "--output", "-o", help="Optional Markdown report path"),
) -> None:
    """Run Mini-SWE-Bench across strategies and print quantitative comparison table."""
    asyncio.run(_eval_run_async(strategies, tasks, provider, model, concurrency, output, provider_id, trials))


@eval_app.command("rotate")
def eval_rotate(
    count: int = typer.Option(3, "--count", "-n", help="Number of rotating tasks to sample (1-18)"),
    strategies: str = typer.Option(
        "adaptive_harness", "--strategies", help="Comma-separated strategy IDs"
    ),
    language: str | None = typer.Option(None, "--language", "-l", help="Filter pool: python | js"),
    difficulty: str | None = typer.Option(None, "--difficulty", "-d", help="Filter pool: easy | medium | hard"),
    provider: str | None = typer.Option(None, "--provider", "-p", help="OpenAI-compatible provider (openai)"),
    provider_id: str | None = typer.Option(None, "--provider-id", help="Configured provider ID"),
    model: str | None = typer.Option(None, "--model", "-m"),
    concurrency: int = typer.Option(3, "--concurrency", "-c", help="Parallel sandbox workers (1-8)"),
    output: str | None = typer.Option(None, "--output", "-o", help="Optional Markdown report path"),
) -> None:
    """Continuously rotate through unvisited Mini-SWE-Bench tasks without repeating until full cycle completes."""
    picked = select_rotating_tasks(count=count, language=language, difficulty=difficulty)
    if not picked:
        console.print("[red]No tasks matched the requested filters.[/red]")
        raise typer.Exit(code=1)
    ids_csv = ",".join(t.id for t in picked)
    console.print(f"[bold cyan]Rotating Eval Batch ({len(picked)} tasks):[/bold cyan] {ids_csv}")
    asyncio.run(_eval_run_async(strategies, ids_csv, provider, model, concurrency, output, provider_id))


async def _eval_run_async(
    strategies_csv: str,
    tasks_csv: str | None,
    provider: str | None,
    model: str | None,
    concurrency: int,
    output_path: str | None,
    provider_id: str | None = None,
    trials: int = 1,
) -> None:
    cfg = get_settings()
    runner = EvalRunner(cfg)
    strat_ids = [s.strip() for s in strategies_csv.split(",") if s.strip()]
    task_ids = [t.strip() for t in tasks_csv.split(",") if t.strip()] if tasks_csv else None

    async def on_progress(ev: str, payload: dict[str, Any]) -> None:
        if ev == "task_completed":
            o = payload["outcome"]
            badge = "[green]PASS[/green]" if o["passed"] else "[red]FAIL[/red]"
            kv_part = f", kv={o['cache_hit_rate']}%" if o.get("cache_hit_rate") is not None else ""
            console.print(
                f"  [{payload['completed']}/{payload['total']}] {badge} "
                f"[cyan]{o['strategy_id']}[/cyan] · {o['task_id']} "
                f"(steps={o['steps']}, tokens={o['total_tokens']}{kv_part}, {o['latency_ms']}ms)"
            )

    summary = await runner.run_benchmark(
        strategy_ids=strat_ids,
        task_ids=task_ids,
        provider=provider,
        provider_id=provider_id,
        model=model,
        max_concurrency=concurrency,
        trials=trials,
        on_progress=on_progress,
    )

    table = Table(title=f"Mini-SWE-Bench Results ({summary.eval_id} · {summary.provider}/{summary.model})")
    table.add_column("Strategy", style="cyan")
    table.add_column("Pass@1", justify="right", style="bold")
    table.add_column("Graded", justify="right")
    table.add_column("All trials passed", justify="right")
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
            f"{a.always_passed_tasks}/{len(summary.task_ids)}",
            str(a.avg_steps),
            str(a.avg_tokens),
            f"{a.avg_cache_hit_rate:.2f}%" if a.avg_cache_hit_rate is not None else "N/A",
            f"${a.total_cost_usd:.4f}",
            f"{a.avg_latency_ms} ms",
        )
    console.print(table)

    md = format_markdown_report(summary.to_dict())
    if output_path:
        Path(output_path).write_text(md, encoding="utf-8")
        console.print(f"[green]Markdown report saved to:[/green] {output_path}")


class _ReplState:
    def __init__(self, session_id: str, mode: str, workspace: Path) -> None:
        self.session_id = session_id
        self.mode = mode
        self.workspace = workspace


async def handle_repl_command(
    raw_line: str,
    *,
    state: _ReplState,
    store: SessionStore,
    provider: str,
    model: str,
    sandbox_mode: str,
    compact_threshold: int = 0,
    provider_id: str = "",
    llm: Any = None,
    reviewer_llm: LLMClient | None = None,
    compactor_llm: LLMClient | None = None,
    base_url: str = "",
    api_key: str = "",
    permission_store: PermissionRuleStore | None = None,
) -> tuple[bool, str]:
    """Handle built-in `forge chat` REPL slash commands. Returns (should_exit, output_text)."""
    effective_base_url = (
        base_url
        or getattr(llm, "raw_base_url", "")
        or getattr(llm, "base_url", "")
        or ""
    ).strip()
    effective_api_key = (
        api_key
        or getattr(llm, "_api_key", "")
        or getattr(llm, "api_key", "")
        or ""
    ).strip()
    parts = raw_line.strip().split(None, 1)
    cmd = parts[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if cmd in {"/context", "/compact"} and (model or "").strip() and effective_base_url:
        try:
            await ensure_model_limits(
                model,
                base_url=effective_base_url,
                api_key=effective_api_key,
                timeout=4.0,
            )
        except Exception:
            pass

    effective_compact_threshold = (
        compact_threshold
        if compact_threshold and compact_threshold > 0
        else (
            resolve_compact_threshold(model, base_url=effective_base_url)
            if (model or "").strip()
            else 64000
        )
    )

    if cmd in {"/exit", "/quit", "/q"}:
        return True, "Bye."

    if cmd == "/help":
        return False, (
            "REPL Commands:\n"
            "  /mode [code|plan|debug|ask]  Switch or inspect active agent mode\n"
            "  /context                     Show 5-dimension context token breakdown\n"
            "  /map                         Display AST Repository Map\n"
            "  /diff                        Show git diff --stat in workspace\n"
            "  /compact [focus]             Compact older conversation turns\n"
            "  /clear                       Start a fresh session in this workspace\n"
            "  /export [file.html]          Export self-contained HTML trajectory replay\n"
            "  /memories [keyword]          List or search cross-session workspace experience\n"
            "  /learn                       Distill reusable project lessons from this session\n"
            "  /exit                        Exit interactive REPL"
        )

    if cmd == "/mode":
        reg = ModeRegistry(state.workspace)
        if not arg:
            avail = ", ".join(m.id for m in reg.list_modes())
            return False, f"Active mode: {state.mode} (available: {avail})"
        chosen = reg.get(arg)
        state.mode = chosen.id
        return False, f"Switched mode to '{chosen.id}' ({chosen.label}; read_only={chosen.read_only})."

    if cmd == "/context":
        ctx_mgr = ContextManager(compact_threshold_tokens=effective_compact_threshold)
        msgs = store.get_messages(state.session_id, include_compacted=True)
        todos = store.get_todos(state.session_id)
        lim = resolve_model_limits(model, base_url=effective_base_url) if (model or "").strip() else None
        bd = ctx_mgr.inspect_context_breakdown(
            msgs,
            state.workspace,
            sandbox_mode,
            active_todos=todos or None,
            context_window=lim.context_window if lim else None,
            effective_input_limit=lim.effective_input_limit() if lim else None,
            max_output_tokens=lim.max_output_tokens if lim else None,
            limit_source=lim.source if lim else "",
        )
        seg_str = ", ".join(f"{s['id']}={s['tokens']}" for s in bd.get("segments", []))
        win_suffix = (
            f" | window={bd['context_window']} ({bd.get('limit_source') or 'est'})"
            if bd.get("context_window")
            else ""
        )
        return False, (
            f"Context Breakdown (session={state.session_id}): "
            f"total~{bd['total_tokens_est']} / {bd['compact_threshold_tokens']} tok ({bd['pressure_pct']}%)"
            f"{win_suffix} | {seg_str}"
        )

    if cmd == "/map":
        res = build_repo_map(state.workspace, max_files=24, max_chars=2800)
        return False, res.text or "(No source symbols discovered.)"

    if cmd == "/diff":
        try:
            base_git = [
                "git",
                "--no-pager",
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.quotepath=false",
            ]
            p = subprocess.run(
                [*base_git, "diff", "--stat", "--no-ext-diff", "--no-textconv", "HEAD"],
                cwd=str(state.workspace),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if p.returncode == 0:
                out = (p.stdout or "").strip()
                return False, out or "(No uncommitted git diff.)"
            # Fallback on unborn HEAD: combine staged and unstaged stats
            diff_parts: list[str] = []
            for extra in (["--cached"], []):
                p2 = subprocess.run(
                    [*base_git, "diff", "--stat", "--no-ext-diff", "--no-textconv", *extra],
                    cwd=str(state.workspace),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                )
                if p2.returncode == 0 and (p2.stdout or "").strip():
                    diff_parts.append(p2.stdout.strip())
            if diff_parts:
                return False, "\n".join(diff_parts)
            err_msg = (p.stderr or "").strip()
            if err_msg and "not a git repository" in err_msg.lower():
                return False, f"git diff unavailable: {err_msg}"
            return False, "(No uncommitted git diff.)"
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"git diff unavailable: {exc}"

    if cmd == "/review":
        active_reviewer_llm = reviewer_llm or llm
        if active_reviewer_llm is None:
            return False, "AI review requires an active LLM client."
        from forge_agent.core.reviewer import ReviewerSubagent
        from forge_agent.sandbox.local import LocalSandbox

        eff_perm_store = permission_store
        deny_dirs: tuple[Path, ...] | None = None
        if getattr(store, "db_path", None) is not None:
            db_parent = Path(store.db_path).parent
            deny_dirs = (db_parent,)
            if eff_perm_store is None:
                eff_perm_store = PermissionRuleStore(db_parent / "permissions.json")
        reviewer = ReviewerSubagent(
            llm=active_reviewer_llm,
            sandbox=LocalSandbox(state.workspace),
            max_steps=6,
            store=store,
            permission_store=eff_perm_store,
            deny_data_dirs=deny_dirs,
        )
        rep = await reviewer.review(
            instructions=arg,
            session_id=state.session_id,
            run_id=f"cli_rev_{uuid.uuid4().hex[:8]}",
        )
        return False, rep.render_markdown()

    if cmd == "/memories":
        if arg:
            items = store.search_episodic_memories(state.workspace, arg, limit=20)
        else:
            items = store.list_episodic_memories(state.workspace, limit=30)
        if not items:
            return False, "No cross-session workspace experience recorded yet. Use /learn after solving a task."
        lines = [f"Workspace Experiences ({len(items)}) for {state.workspace}:"]
        for item in items:
            lines.append(
                f"- [{item['id']}] {item['title']} ({item['category']}, hits={item['hit_count']})"
            )
            if item.get("problem_pattern"):
                lines.append(f"  symptom: {item['problem_pattern']}")
            lines.append(f"  solution: {item['solution']}")
        return False, "\n".join(lines)

    if cmd == "/learn":
        if llm is None:
            return False, "Experience learning (/learn) requires an active LLM client."
        if not store.get_session(state.session_id):
            return False, "Active session not found in store."
        from forge_agent.core.episodic_memory import EpisodicMemoryExtractor

        extractor = EpisodicMemoryExtractor(llm)
        extracted = await extractor.extract_from_session(
            store, state.session_id, state.workspace
        )
        if not extracted:
            return False, "No reusable project experience extracted from this session."
        lines = [f"Learned {len(extracted)} workspace experience item(s):"]
        for item in extracted:
            lines.append(f"- [{item['id']}] {item['title']} ({item['category']})")
            lines.append(f"  {item['solution']}")
        return False, "\n".join(lines)

    if cmd == "/compact":
        ctx_mgr = ContextManager(compact_threshold_tokens=effective_compact_threshold)
        await asyncio.to_thread(
            ctx_mgr.bind_session, store, state.session_id, state.workspace, sandbox_mode
        )
        info = await ctx_mgr.maybe_compact_async(
            store=store,
            session_id=state.session_id,
            workspace_root=state.workspace,
            sandbox_mode=sandbox_mode,
            force=True,
            llm=compactor_llm or llm,
            focus=arg,
        )
        if info is None:
            return False, "Conversation is too short to compact."
        manual_run_id = f"cli_manual_{uuid.uuid4().hex[:8]}"
        if usage := info.get("usage"):
            store.add_trace(
                session_id=state.session_id,
                run_id=manual_run_id,
                step=0,
                kind="llm",
                name=usage["model"],
                status="ok",
                latency_ms=usage["latency_ms"],
                prompt_tokens=usage["prompt_tokens"],
                completion_tokens=usage["completion_tokens"],
                metadata={**usage, "purpose": "compaction"},
            )
        store.add_trace(
            session_id=state.session_id,
            run_id=manual_run_id,
            step=0,
            kind="compaction",
            name="manual_context_compaction",
            status="ok",
            metadata=info,
        )
        return (
            False,
            f"Compacted {info['compacted_messages']} older messages "
            f"({info.get('compaction_mode', 'rule_based')}, focus={arg or 'default'}).",
        )

    if cmd == "/clear":
        resolved_provider_id = provider_id
        if not resolved_provider_id and state.session_id:
            prev_sess = store.get_session(state.session_id)
            if prev_sess:
                resolved_provider_id = str(prev_sess.get("provider_id") or "")
        new_sess = store.create_session(
            workspace=str(state.workspace),
            title=f"REPL: {state.workspace.name}",
            sandbox_mode=sandbox_mode,
            provider=provider,
            provider_id=resolved_provider_id,
            model=model,
        )
        state.session_id = new_sess["id"]
        return False, f"Started fresh session: {state.session_id}"

    if cmd == "/export":
        sess = store.get_session(state.session_id)
        if not sess:
            return False, "Active session not found."
        msgs = store.get_messages(state.session_id, include_compacted=True)
        traces = store.get_traces(state.session_id)
        stats = store.get_session_stats(state.session_id)
        cps = store.list_checkpoints(state.session_id)
        html_doc = render_session_replay_html(sess, msgs, traces, stats, cps)
        out_file = Path(arg) if arg else (state.workspace / f"forge_replay_{state.session_id}.html")
        if not out_file.is_absolute():
            out_file = (state.workspace / out_file).resolve()
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(html_doc, encoding="utf-8")
        return False, f"Exported interactive HTML replay to: {out_file}"

    return False, ""


@app.command()
def chat(
    workspace: str = typer.Option(".", "--workspace", "-w", help="Workspace directory"),
    provider: str | None = typer.Option(None, "--provider", "-p", help="OpenAI-compatible provider (openai)"),
    provider_id: str | None = typer.Option(None, "--provider-id", help="Configured provider ID"),
    model: str | None = typer.Option(None, "--model", "-m"),
    sandbox: str | None = typer.Option(None, "--sandbox", "-s", help="local | docker"),
    mode: str = typer.Option("code", "--mode", help="Initial mode: code | plan | debug | ask"),
    resume: str | None = typer.Option(None, "--resume", "-r", help="Resume an existing session ID"),
    auto_approve: bool = typer.Option(False, "--auto-approve", "-y", help="Auto-approve HITL prompts"),
) -> None:
    """Start an interactive multi-turn terminal REPL session (`forge chat`)."""
    clean_sandbox = _validate_sandbox_option(sandbox)
    try:
        asyncio.run(_chat_repl_async(workspace, provider, model, clean_sandbox, mode, resume, auto_approve, provider_id))
    except KeyboardInterrupt:
        console.print("\n[dim]Bye.[/dim]")
        raise typer.Exit(code=130)


async def _chat_repl_async(
    workspace: str,
    provider: str | None,
    model: str | None,
    sandbox_mode: str | None,
    initial_mode: str,
    resume_session_id: str | None,
    auto_approve: bool,
    provider_id: str | None = None,
) -> None:
    cfg = get_settings()
    llm_cfg = RuntimeLLMConfig(cfg)
    store = SessionStore(cfg.resolved_db_path())
    perm_store = PermissionRuleStore(cfg.resolved_db_path().parent / "permissions.json")

    ws_path = Path(workspace).resolve()
    chosen_provider = "openai"
    chosen_provider_id = provider_id or llm_cfg.effective_default_provider_id()
    chosen_model = model or llm_cfg.effective_default_model()
    chosen_sandbox = sandbox_mode or cfg.forge_sandbox_mode

    if resume_session_id:
        existing = store.get_session(resume_session_id)
        if not existing:
            console.print(f"[red]Session '{resume_session_id}' not found.[/red]")
            raise typer.Exit(code=1)
        session = existing
        ws_path = Path(session["workspace"]).resolve()
        chosen_provider = provider or session["provider"]
        chosen_provider_id = provider_id or session.get("provider_id") or chosen_provider_id
        chosen_model = model or session["model"] or chosen_model
        chosen_sandbox = sandbox_mode or session["sandbox_mode"]
    else:
        session = store.create_session(
            workspace=str(ws_path),
            title=f"REPL: {ws_path.name}",
            sandbox_mode=chosen_sandbox,
            provider=chosen_provider,
            provider_id=chosen_provider_id,
            model=chosen_model,
        )

    repl_state = _ReplState(session_id=session["id"], mode=initial_mode, workspace=ws_path)
    console.print(
        Panel(
            f"[bold cyan]ForgeAgent v{__version__} Interactive REPL[/bold cyan]\n"
            f"Session: [green]{repl_state.session_id}[/green] | Workspace: {ws_path}\n"
            f"Model: {chosen_provider}/{chosen_model} | Mode: [yellow]{repl_state.mode}[/yellow]\n"
            "Type a task, `@file`/`@git`/`@diff`/`@problems`, or `/help` for REPL commands.",
            border_style="cyan",
        )
    )

    role_clients, owned_llm_clients = llm_cfg.build_role_clients(
        provider=chosen_provider,
        fallback_model=chosen_model,
        provider_id=chosen_provider_id,
    )
    llm = role_clients["main"]
    mcp_manager = MCPManager()
    try:
        plugin_mcp = await _connect_enabled_plugin_mcp_servers(mcp_manager)
        _print_plugin_mcp_summary(plugin_mcp)
        while True:
            try:
                line = console.input(f"\n[bold cyan]forge[/bold cyan]([yellow]{repl_state.mode}[/yellow])> ").strip()
            except (EOFError, KeyboardInterrupt):
                console.print("\n[dim]Bye.[/dim]")
                break
            if not line:
                continue

            if line.startswith("/"):
                llm_base_url = (getattr(llm, "raw_base_url", "") or getattr(llm, "base_url", "") or "").strip()
                llm_api_key = (getattr(llm, "_api_key", "") or getattr(llm, "api_key", "") or "").strip()
                if line.split(None, 1)[0].lower() in {"/context", "/compact"} and chosen_model and llm_base_url:
                    try:
                        await ensure_model_limits(
                            chosen_model,
                            base_url=llm_base_url,
                            api_key=llm_api_key,
                            timeout=4.0,
                        )
                    except Exception:
                        pass
                try:
                    should_exit, msg = await handle_repl_command(
                        line,
                        state=repl_state,
                        store=store,
                        provider=chosen_provider,
                        model=chosen_model,
                        sandbox_mode=chosen_sandbox,
                        compact_threshold=resolve_session_compact_threshold(
                            cfg, chosen_model, base_url=llm_base_url
                        ),
                        provider_id=chosen_provider_id,
                        llm=llm,
                        reviewer_llm=role_clients.get("reviewer"),
                        compactor_llm=role_clients.get("compactor"),
                        base_url=llm_base_url,
                        api_key=llm_api_key,
                        permission_store=perm_store,
                    )
                except Exception as exc:
                    console.print(f"[red]Command error:[/red] {redact_text(str(exc))}")
                    continue
                if msg:
                    console.print(msg)
                if should_exit:
                    break
                if msg:
                    continue
                # Otherwise expand custom workspace slash prompt template
                sp = line.split(None, 1)
                cmd_obj = SlashCommandRegistry(ws_path).get(sp[0][1:])
                if cmd_obj is not None:
                    line = cmd_obj.expand(sp[1] if len(sp) > 1 else "")

            try:
                harness, _ = assemble_harness(
                    cfg=cfg,
                    llm=llm,
                    explorer_llm=role_clients.get("explorer"),
                    reviewer_llm=role_clients.get("reviewer"),
                    worker_llm=role_clients.get("worker"),
                    compactor_llm=role_clients.get("compactor"),
                    sandbox=create_sandbox(chosen_sandbox, str(ws_path), cfg.forge_docker_image),
                    store=store,
                    approvals=ApprovalManager(store=store),
                    require_approval_for_edits=not auto_approve,
                    permission_mode="turbo" if auto_approve else cfg.forge_permission_mode,
                    agent_mode=repl_state.mode,
                    permission_store=perm_store,
                    session_id=repl_state.session_id,
                    mcp_manager=mcp_manager,
                )

                async def _on_event(ev: AgentEvent) -> None:
                    if ev.type == EventType.LLM_STREAM_RESET:
                        console.print("\n[yellow]Stream interrupted. Discard the previous draft.[/yellow]")
                    elif ev.type == EventType.LLM_DELTA:
                        console.print(ev.payload.get("delta", ""), end="")
                    elif ev.type == EventType.LLM_COMPLETED:
                        console.print()
                    elif ev.type == EventType.TOOL_CALL_REQUESTED:
                        console.print(f"[dim]  -> {ev.payload.get('name')}({json.dumps(ev.payload.get('arguments', {}), ensure_ascii=False)[:100]})[/dim]")

                async def _resolver(req: dict[str, Any]) -> ApprovalResult:
                    if auto_approve:
                        return ApprovalResult(approved=True)
                    console.print(f"[yellow]Approval required:[/yellow] {req['tool_name']} — {req['reason']}")
                    try:
                        ans = console.input("[bold yellow]Approve? [y/N/a(always)]: [/bold yellow]").strip().lower()
                    except (KeyboardInterrupt, EOFError, click.Abort):
                        console.print("\n[yellow]Approval cancelled by user.[/yellow]")
                        raise asyncio.CancelledError("Approval cancelled by user")
                    if ans in {"a", "always"}:
                        rule = derive_permission_rule(req["tool_name"], req.get("arguments") or {})
                        perm_store.add_rule("allow", rule)
                        return ApprovalResult(approved=True, comment=f"Always allowed ({rule})")
                    return ApprovalResult(approved=ans in {"y", "yes"})

                res = await harness.run(
                    session_id=repl_state.session_id,
                    user_input=line,
                    on_event=_on_event,
                    inline_approval_resolver=_resolver,
                )
                console.print(
                    f"[dim][{res.status} | {res.acceptance} | steps={res.steps} | tokens={res.total_tokens} | est=${res.estimated_cost_usd:.4f}][/dim]"
                )
            except asyncio.CancelledError:
                console.print("[yellow]Turn cancelled.[/yellow]")
            except Exception as exc:
                console.print(f"[red]Error:[/red] {redact_text(str(exc))}")
    finally:
        await close_llm_clients(owned_llm_clients)
        await mcp_manager.close_all()


@recipe_app.command("list")
def recipe_list(workspace: str = typer.Option(".", "--workspace", "-w")) -> None:
    """List built-in and workspace `.forge/recipes/*.yaml` workflow recipes."""
    ws = Path(workspace or get_default_workspace()).resolve()
    reg = RecipeRegistry(ws)
    table = Table(title=f"ForgeAgent Recipes ({ws.name})")
    table.add_column("Name", style="cyan")
    table.add_column("Source", style="dim")
    table.add_column("Mode")
    table.add_column("Steps", justify="right")
    table.add_column("Description")
    for r in reg.list_recipes():
        table.add_row(r.name, r.source, r.mode, str(len(r.steps)), r.description)
    console.print(table)


@recipe_app.command("run")
def recipe_run(
    recipe: str = typer.Argument(..., help="Recipe name or path to .yaml file"),
    workspace: str = typer.Option(".", "--workspace", "-w"),
    param: list[str] = typer.Option([], "--param", help="Template parameter key=value (repeatable)"),
    provider: str | None = typer.Option(None, "--provider", "-p", help="OpenAI-compatible provider (openai)"),
    provider_id: str | None = typer.Option(None, "--provider-id", help="Configured provider ID"),
    model: str | None = typer.Option(None, "--model", "-m"),
    sandbox: str | None = typer.Option(None, "--sandbox", "-s", help="local | docker"),
    auto_approve: bool = typer.Option(True, "--auto-approve/--no-auto-approve"),
) -> None:
    """Execute a parameterized multi-stage YAML recipe workflow."""
    clean_sandbox = _validate_sandbox_option(sandbox)
    ws = Path(workspace or get_default_workspace()).resolve()
    spec = RecipeRegistry(ws).get(recipe, allow_arbitrary_path=True)
    if spec is None:
        console.print(f"[red]Recipe '{recipe}' not found.[/red]")
        raise typer.Exit(code=1)
    parsed_params: dict[str, str] = {}
    for item in param:
        if "=" in item:
            k, v = item.split("=", 1)
            parsed_params[k.strip()] = v.strip()

    async def _exec() -> int:
        cfg = get_settings()
        llm_cfg = RuntimeLLMConfig(cfg)
        store = SessionStore(cfg.resolved_db_path())
        chosen_provider = "openai"
        chosen_provider_id = provider_id or llm_cfg.effective_default_provider_id()
        chosen_model = model or llm_cfg.effective_default_model()
        chosen_sandbox = clean_sandbox or cfg.forge_sandbox_mode
        recipe_role_clients, owned_recipe_clients = llm_cfg.build_role_clients(
            provider=chosen_provider,
            fallback_model=chosen_model,
            provider_id=chosen_provider_id,
        )
        mcp_manager = MCPManager()
        try:
            plugin_mcp = await _connect_enabled_plugin_mcp_servers(mcp_manager)
            _print_plugin_mcp_summary(plugin_mcp)
            llm = recipe_role_clients["main"]
            sb = create_sandbox(chosen_sandbox, str(ws), cfg.forge_docker_image)
            recipe_kwargs: dict[str, Any] = {}
            if "mcp_manager" in inspect.signature(run_recipe).parameters:
                recipe_kwargs["mcp_manager"] = mcp_manager
            res = await run_recipe(
                spec,
                params=parsed_params,
                cfg=cfg,
                llm=llm,
                explorer_llm=recipe_role_clients.get("explorer"),
                reviewer_llm=recipe_role_clients.get("reviewer"),
                worker_llm=recipe_role_clients.get("worker"),
                compactor_llm=recipe_role_clients.get("compactor"),
                sandbox=sb,
                store=store,
                auto_approve=auto_approve,
                **recipe_kwargs,
            )
            console.print(
                Panel(
                    f"Recipe: [cyan]{res.recipe_name}[/cyan] | Status: [bold]{res.status}[/bold]\n"
                    f"Session: {res.session_id} | Steps: {len(res.step_outcomes)} | "
                    f"Tokens: {res.total_tokens} | Cost: ${res.estimated_cost_usd:.4f}",
                    border_style="green" if res.status == "completed" else "red",
                )
            )
            return 0 if res.status == "completed" else 1
        finally:
            await mcp_manager.close_all()
            await close_llm_clients(owned_recipe_clients)

    code = asyncio.run(_exec())
    if code != 0:
        raise typer.Exit(code=code)


@ci_app.command("review")
def ci_review(
    workspace: str = typer.Option(".", "--workspace", "-w", help="Git repository workspace path"),
    base: str = typer.Option("", "--base", help="Git base ref to diff against (e.g. origin/main or HEAD~1)"),
    output_format: str = typer.Option("markdown", "--format", "-f", help="Output format: markdown | json"),
    fail_on: str = typer.Option("high", "--fail-on", help="Fail CI gate (exit 2) on severity >= critical|high|medium|low|none"),
    max_steps: int = typer.Option(6, "--max-steps", help="Maximum read-only inspection steps (2..12)"),
    focus: list[str] | None = typer.Option(None, "--focus", help="Relative file path filter (repeatable)"),
    instructions: str = typer.Option("", "--instructions", help="Optional extra review guidance"),
    output: str = typer.Option("", "--output", "-o", help="Optional file path to write the rendered report"),
    provider: str | None = typer.Option(None, "--provider", "-p", help="OpenAI-compatible provider (openai)"),
    provider_id: str | None = typer.Option(None, "--provider-id", help="Configured provider ID"),
    model: str | None = typer.Option(None, "--model", "-m", help="Override review model name"),
) -> None:
    """Headless read-only CI code review gate (exits 0 on pass, 2 on blocking findings, 1 on error)."""
    from forge_agent.core.ci_gate import (
        CI_EXIT_ERROR,
        VALID_FAIL_ON_LEVELS,
        VALID_OUTPUT_FORMATS,
        run_ci_review,
        validate_git_ref,
    )

    try:
        validate_git_ref(base)
        if (output_format or "").strip().lower() not in VALID_OUTPUT_FORMATS:
            raise ValueError(
                f"Invalid --format '{output_format}'. Expected one of: {', '.join(VALID_OUTPUT_FORMATS)}"
            )
        if (fail_on or "").strip().lower() not in VALID_FAIL_ON_LEVELS:
            raise ValueError(
                f"Invalid --fail-on '{fail_on}'. Expected one of: {', '.join(VALID_FAIL_ON_LEVELS)}"
            )
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=CI_EXIT_ERROR) from exc

    ws = Path(workspace or get_default_workspace()).resolve()

    async def _exec() -> int:
        cfg = get_settings()
        llm_cfg = RuntimeLLMConfig(cfg)
        db_path = cfg.resolved_db_path()
        data_dir = db_path.parent
        store = SessionStore(db_path)
        perm_store = PermissionRuleStore(data_dir / "permissions.json")
        chosen_provider = "openai"
        chosen_provider_id = provider_id or llm_cfg.effective_default_provider_id()
        explicit_model = (model or "").strip()
        owned_clients: list[LLMClient] = []
        if explicit_model:
            review_llm = llm_cfg.build_client(
                provider=chosen_provider,
                model=explicit_model,
                provider_id=chosen_provider_id,
            )
            owned_clients.append(review_llm)
        else:
            review_llm = llm_cfg.build_role_client(
                "reviewer",
                provider=chosen_provider,
                provider_id=chosen_provider_id,
                fallback_model=llm_cfg.effective_default_model(),
            )
            owned_clients.append(review_llm)
        try:
            outcome = await run_ci_review(
                workspace_root=ws,
                llm=review_llm,
                store=store,
                permission_store=perm_store,
                deny_data_dirs=(data_dir,),
                base=base,
                fail_on=fail_on,
                output_format=output_format,
                max_steps=max_steps,
                focus_paths=list(focus or []),
                instructions=instructions,
            )
            try:
                from forge_agent.core.audit import record_audit_event

                ci_payload = outcome.payload if isinstance(outcome.payload, dict) else {}
                ci_review_data = ci_payload.get("review") if isinstance(ci_payload.get("review"), dict) else {}
                record_audit_event(
                    store,
                    event_type="ci_gate_result",
                    actor="cli",
                    session_id=str(ci_review_data.get("session_id") or ""),
                    resource="ci_review",
                    outcome="ok" if outcome.passed else "denied",
                    detail={
                        "exit_code": int(outcome.exit_code),
                        "passed": bool(outcome.passed),
                        "fail_on": str(fail_on or "").lower(),
                        "base": str(base or ""),
                        "matching_findings_count": int(ci_payload.get("matching_findings_count") or 0),
                        "total_tokens": int(ci_review_data.get("total_tokens") or 0),
                        "estimated_cost_usd": float(ci_review_data.get("estimated_cost_usd") or 0.0),
                        "model": str(ci_review_data.get("model") or ""),
                    },
                )
            except Exception:
                pass
            if output.strip():
                out_path = Path(output.strip())
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(outcome.rendered, encoding="utf-8")
            typer.echo(outcome.rendered, nl=not outcome.rendered.endswith("\n"))
            return outcome.exit_code
        finally:
            await close_llm_clients(owned_clients)

    try:
        code = asyncio.run(_exec())
    except Exception as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=CI_EXIT_ERROR) from exc
    if code != 0:
        raise typer.Exit(code=code)


@ci_app.command("autofix")
def ci_autofix(
    workspace: str = typer.Option(".", "--workspace", "-w", help="Git repository workspace path"),
    base: str = typer.Option("", "--base", help="Git base ref to diff against (e.g. origin/main or HEAD~1)"),
    verify_cmd: str = typer.Option("", "--verify-cmd", help="Deterministic verification command (e.g. 'pytest -q')"),
    max_fix_rounds: int = typer.Option(2, "--max-fix-rounds", help="Maximum review-fix self-heal rounds (1..3)"),
    review_max_steps: int = typer.Option(6, "--review-max-steps", help="Maximum steps per review round (2..12)"),
    worker_max_steps: int = typer.Option(12, "--worker-max-steps", help="Maximum steps per worker fix round (3..25)"),
    output_format: str = typer.Option("markdown", "--format", "-f", help="Output format: markdown | json"),
    permission_mode: str = typer.Option("auto", "--permission-mode", help="Permission policy: auto | turbo"),
    focus: list[str] | None = typer.Option(None, "--focus", help="Relative file path filter (repeatable)"),
    instructions: str = typer.Option("", "--instructions", help="Optional extra review/fix guidance"),
    output: str = typer.Option("", "--output", "-o", help="Optional file path to write the rendered report"),
    provider: str | None = typer.Option(None, "--provider", "-p", help="OpenAI-compatible provider (openai)"),
    provider_id: str | None = typer.Option(None, "--provider-id", help="Configured provider ID"),
    model: str | None = typer.Option(None, "--model", "-m", help="Override model name"),
) -> None:
    """Headless CI review-and-autofix self-healing gate (exits 0 when converged, 2 when blocked, 1 on error)."""
    from forge_agent.core.ci_gate import (
        CI_EXIT_ERROR,
        VALID_OUTPUT_FORMATS,
        run_ci_autofix,
        validate_git_ref,
    )

    try:
        validate_git_ref(base)
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=CI_EXIT_ERROR) from exc

    ws = Path(workspace or get_default_workspace()).resolve()
    eff_perm_mode = permission_mode.strip().lower()
    if eff_perm_mode not in {"auto", "turbo"}:
        typer.echo("Error: --permission-mode must be 'auto' or 'turbo'.", err=True)
        raise typer.Exit(code=CI_EXIT_ERROR)
    if (output_format or "").strip().lower() not in VALID_OUTPUT_FORMATS:
        typer.echo(
            f"Error: Invalid --format '{output_format}'. Expected one of: {', '.join(VALID_OUTPUT_FORMATS)}",
            err=True,
        )
        raise typer.Exit(code=CI_EXIT_ERROR)

    async def _exec() -> int:
        cfg = get_settings()
        llm_cfg = RuntimeLLMConfig(cfg)
        db_path = cfg.resolved_db_path()
        data_dir = db_path.parent
        store = SessionStore(db_path)
        perm_store = PermissionRuleStore(data_dir / "permissions.json")
        chosen_provider = "openai"
        chosen_provider_id = provider_id or llm_cfg.effective_default_provider_id()
        explicit_model = (model or "").strip()
        owned_clients: list[LLMClient] = []
        if explicit_model:
            shared_llm = llm_cfg.build_client(
                provider=chosen_provider,
                model=explicit_model,
                provider_id=chosen_provider_id,
            )
            owned_clients.append(shared_llm)
            review_llm = shared_llm
            worker_llm = shared_llm
        else:
            fallback_m = llm_cfg.effective_default_model()
            review_override = llm_cfg.role_model_override("reviewer")
            worker_override = llm_cfg.role_model_override("worker")
            review_llm = llm_cfg.build_role_client(
                "reviewer",
                provider=chosen_provider,
                provider_id=chosen_provider_id,
                fallback_model=fallback_m,
            )
            owned_clients.append(review_llm)
            if worker_override == review_override:
                worker_llm = review_llm
            else:
                try:
                    worker_llm = llm_cfg.build_role_client(
                        "worker",
                        provider=chosen_provider,
                        provider_id=chosen_provider_id,
                        fallback_model=fallback_m,
                    )
                    owned_clients.append(worker_llm)
                except BaseException:
                    await close_llm_clients(owned_clients)
                    raise
        try:
            outcome = await run_ci_autofix(
                workspace_root=ws,
                reviewer_llm=review_llm,
                worker_llm=worker_llm,
                store=store,
                permission_store=perm_store,
                deny_data_dirs=(data_dir,),
                base=base,
                verify_cmd=verify_cmd,
                max_fix_rounds=max_fix_rounds,
                review_max_steps=review_max_steps,
                worker_max_steps=worker_max_steps,
                permission_mode=eff_perm_mode,
                output_format=output_format,
                focus_paths=list(focus or []),
                instructions=instructions,
            )
            if output.strip():
                out_path = Path(output.strip())
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(outcome.rendered, encoding="utf-8")
            typer.echo(outcome.rendered, nl=not outcome.rendered.endswith("\n"))
            return outcome.exit_code
        finally:
            await close_llm_clients(owned_clients)

    try:
        code = asyncio.run(_exec())
    except Exception as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=CI_EXIT_ERROR) from exc
    if code != 0:
        raise typer.Exit(code=code)


def _plugin_error_detail(exc: BaseException) -> str:
    if isinstance(exc, KeyError):
        raw = str(exc.args[0]) if exc.args else ""
    else:
        raw = str(exc)
    return redact_text(raw or exc.__class__.__name__)


def _plugin_fail(message: str) -> None:
    typer.echo(f"Error: {redact_text(message)}", err=True)
    raise typer.Exit(code=1)


def _plugin_item_dict(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return item
    to_dict = getattr(item, "to_dict", None)
    if callable(to_dict):
        try:
            data = to_dict()
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    fields = (
        "id", "name", "version", "description", "author",
        "enabled", "components_count", "audit", "path",
    )
    return {k: getattr(item, k) for k in fields if hasattr(item, k)}


def _plugin_audit_status(audit: Any) -> str:
    if audit is None:
        return "unknown"
    if isinstance(audit, bool):
        return "OK" if audit else "FAILED"
    if not isinstance(audit, dict):
        to_dict = getattr(audit, "to_dict", None)
        if callable(to_dict):
            try:
                converted = to_dict()
                if isinstance(converted, dict):
                    audit = converted
            except Exception:
                pass
    if isinstance(audit, dict):
        ok = audit.get("ok")
        if ok is None:
            ok = not bool(audit.get("errors"))
        if not ok:
            return "FAILED"
        warnings = audit.get("warnings")
        warn_count = len(warnings) if isinstance(warnings, (list, tuple)) else int(warnings or 0)
        return f"OK ({warn_count} warnings)" if warn_count else "OK"
    ok_attr = getattr(audit, "ok", None)
    if isinstance(ok_attr, bool):
        return "OK" if ok_attr else "FAILED"
    return redact_text(str(audit))


def _plugin_components_count(item: dict[str, Any]) -> int:
    value = item.get("components_count")
    if isinstance(value, bool):
        value = None
    if isinstance(value, int):
        return value
    if isinstance(value, dict):
        try:
            return sum(int(v) for v in value.values() if isinstance(v, (int, float)))
        except (TypeError, ValueError):
            return 0
    audit = item.get("audit")
    counts: Any = None
    if isinstance(audit, dict):
        counts = audit.get("component_counts")
    elif audit is not None:
        counts = getattr(audit, "component_counts", None)
        if counts is None:
            to_dict = getattr(audit, "to_dict", None)
            if callable(to_dict):
                try:
                    converted = to_dict()
                    if isinstance(converted, dict):
                        counts = converted.get("component_counts")
                except Exception:
                    counts = None
    if isinstance(counts, dict):
        try:
            return sum(int(v) for v in counts.values() if isinstance(v, (int, float)))
        except (TypeError, ValueError):
            return 0
    return 0


@plugin_app.command("list")
def plugin_list(
    json_output: bool = typer.Option(False, "--json", help="Output the full plugin list as JSON"),
) -> None:
    """List installed Forge plugin bundles with version, enabled state, components and audit status."""
    try:
        from forge_agent.core.plugins import get_plugin_manager

        raw_items = get_plugin_manager().list_plugins()
        items = [_plugin_item_dict(it) for it in (raw_items or [])]
    except Exception as exc:
        _plugin_fail(f"Failed to list plugins: {_plugin_error_detail(exc)}")
        return
    if json_output:
        typer.echo(redact_text(json.dumps(items, ensure_ascii=False, indent=2, default=str)))
        return
    if not items:
        typer.echo("No plugins installed.")
        return
    from rich.markup import escape

    table = Table(title=f"Forge Plugin Bundles ({len(items)})")
    table.add_column("ID", style="cyan")
    table.add_column("Name")
    table.add_column("Version")
    table.add_column("Enabled")
    table.add_column("Components", justify="right")
    table.add_column("Audit")
    for item in items:
        pid = str(item.get("id") or "")
        name = str(item.get("name") or "")
        version = str(item.get("version") or "")
        enabled = bool(item.get("enabled"))
        comp_count = _plugin_components_count(item)
        audit_status = _plugin_audit_status(item.get("audit"))
        table.add_row(
            escape(pid),
            escape(name),
            escape(version),
            "enabled" if enabled else "disabled",
            str(comp_count),
            escape(audit_status),
        )
    console.print(table)


@plugin_app.command("verify")
def plugin_verify(
    path: Path = typer.Argument(..., help="Path to plugin directory or archive"),
) -> None:
    """Audit a plugin bundle for manifest validity, path traversal, secrets and malicious hooks."""
    from forge_agent.core.plugins import PluginSecurityError, get_plugin_manager

    try:
        audit = get_plugin_manager().verify(path)
    except PluginSecurityError as exc:
        errors = [str(e) for e in (getattr(exc, "errors", None) or [])]
        typer.echo(f"Plugin verification FAILED: {redact_text(str(exc))}")
        for err in errors:
            typer.echo(f"  - {redact_text(err)}")
        raise typer.Exit(code=1) from exc
    except Exception as exc:
        _plugin_fail(f"Plugin verification failed: {_plugin_error_detail(exc)}")
        return

    if isinstance(audit, dict):
        ok = bool(audit.get("ok"))
        errors = list(audit.get("errors") or [])
        warnings = list(audit.get("warnings") or [])
        counts = audit.get("component_counts") or {}
    else:
        ok = bool(getattr(audit, "ok", False))
        errors = list(getattr(audit, "errors", None) or [])
        warnings = list(getattr(audit, "warnings", None) or [])
        counts = getattr(audit, "component_counts", None) or {}

    typer.echo(f"Plugin: {redact_text(str(path))}")
    typer.echo(f"Status: {'OK' if ok else 'FAILED'}")
    if isinstance(counts, dict) and counts:
        comp_text = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    else:
        comp_text = "none"
    typer.echo(f"Components: {comp_text}")
    typer.echo(f"Warnings: {len(warnings)}")
    for warning in warnings:
        typer.echo(f"  - {redact_text(str(warning))}")
    typer.echo(f"Errors: {len(errors)}")
    for error in errors:
        typer.echo(f"  - {redact_text(str(error))}")
    if not ok:
        raise typer.Exit(code=1)


@plugin_app.command("install")
def plugin_install(
    source: Path = typer.Argument(..., help="Path to plugin directory or archive"),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing plugin with the same id"),
) -> None:
    """Install a plugin bundle after the mandatory security audit."""
    from forge_agent.core.plugins import PluginSecurityError, get_plugin_manager

    try:
        result = get_plugin_manager().install(source, force=force)
    except PluginSecurityError as exc:
        errors = [str(e) for e in (getattr(exc, "errors", None) or [])]
        typer.echo(f"Plugin install FAILED: {redact_text(str(exc))}", err=True)
        for err in errors:
            typer.echo(f"  - {redact_text(err)}", err=True)
        raise typer.Exit(code=1) from exc
    except Exception as exc:
        _plugin_fail(f"Plugin install failed: {_plugin_error_detail(exc)}")
        return

    data: dict[str, Any] = result if isinstance(result, dict) else {}
    nested = data.get("plugin") if isinstance(data.get("plugin"), dict) else {}
    pid = data.get("id") or nested.get("id") or getattr(result, "id", None) or "unknown"
    version = data.get("version") or nested.get("version") or getattr(result, "version", None) or "unknown"
    typer.echo(f"Installed plugin: {redact_text(str(pid))}")
    typer.echo(f"Version: {redact_text(str(version))}")


@plugin_app.command("enable")
def plugin_enable(plugin_id: str = typer.Argument(..., help="Plugin id")) -> None:
    """Enable an installed plugin bundle."""
    try:
        from forge_agent.core.plugins import get_plugin_manager

        result = get_plugin_manager().enable(plugin_id)
    except KeyError:
        _plugin_fail(f"Plugin '{plugin_id}' not found.")
        return
    except Exception as exc:
        _plugin_fail(f"Failed to enable plugin '{plugin_id}': {_plugin_error_detail(exc)}")
        return
    if result is False:
        _plugin_fail(f"Plugin '{plugin_id}' not found.")
        return
    typer.echo(f"Enabled plugin: {redact_text(plugin_id)}")


@plugin_app.command("disable")
def plugin_disable(plugin_id: str = typer.Argument(..., help="Plugin id")) -> None:
    """Disable an installed plugin bundle."""
    try:
        from forge_agent.core.plugins import get_plugin_manager

        result = get_plugin_manager().disable(plugin_id)
    except KeyError:
        _plugin_fail(f"Plugin '{plugin_id}' not found.")
        return
    except Exception as exc:
        _plugin_fail(f"Failed to disable plugin '{plugin_id}': {_plugin_error_detail(exc)}")
        return
    if result is False:
        _plugin_fail(f"Plugin '{plugin_id}' not found.")
        return
    typer.echo(f"Disabled plugin: {redact_text(plugin_id)}")


@plugin_app.command("remove")
def plugin_remove(plugin_id: str = typer.Argument(..., help="Plugin id")) -> None:
    """Remove an installed plugin bundle."""
    try:
        from forge_agent.core.plugins import get_plugin_manager

        result = get_plugin_manager().remove(plugin_id)
    except KeyError:
        _plugin_fail(f"Plugin '{plugin_id}' not found.")
        return
    except Exception as exc:
        _plugin_fail(f"Failed to remove plugin '{plugin_id}': {_plugin_error_detail(exc)}")
        return
    if result is False:
        _plugin_fail(f"Plugin '{plugin_id}' not found.")
        return
    typer.echo(f"Removed plugin: {redact_text(plugin_id)}")


def _schedule_runtime() -> Any:
    """Build a fresh JobScheduler bound to the current settings and SQLite store.

    Never starts the background loop and never performs orphan recovery: one-shot CLI
    invocations only create/read/mutate persisted schedule state.
    """
    from forge_agent.core.scheduler import JobScheduler

    cfg = get_settings()
    llm_cfg = RuntimeLLMConfig(cfg)
    store = SessionStore(cfg.resolved_db_path())
    return JobScheduler(
        store,
        settings=cfg,
        default_workspace=str(
            llm_cfg.default_workspace or get_default_workspace() or os.getcwd()
        ),
    )


def _schedule_fail(error: BaseException | str) -> NoReturn:
    if isinstance(error, BaseException):
        raw = str(error) or error.__class__.__name__
    else:
        raw = str(error)
    typer.echo(f"Error: {redact_text(raw)}", err=True)
    raise typer.Exit(code=1)


def _schedule_redacted(value: Any, default: str = "") -> str:
    if value is None:
        return default
    text = redact_text(str(value))
    return text if text else default


def _schedule_safe_run(run: Any) -> dict[str, Any]:
    data = dict(run) if isinstance(run, dict) else {}
    for key in ("summary", "error"):
        if data.get(key) is not None:
            data[key] = redact_text(str(data[key]))
    return data


def _schedule_console() -> Console:
    """Wide console so piped output keeps ids, cron expressions and summaries on one line."""
    return Console(width=320, highlight=False)


def _schedule_parse_params(items: list[str] | None) -> dict[str, str]:
    params: dict[str, str] = {}
    for raw in items or []:
        text = str(raw)
        key, sep, value = text.partition("=")
        if not sep or not key.strip():
            raise ValueError(f"Invalid --param {text!r}: expected key=value")
        params[key.strip()] = value
    return params


def _schedule_job_panel(job: dict[str, Any], *, title: str) -> None:
    lines = [
        f"Job ID: {escape(_schedule_redacted(job.get('id'), '-'))}",
        f"Name: {escape(_schedule_redacted(job.get('name'), '-'))}",
        f"Type: {escape(_schedule_redacted(job.get('job_type'), '-'))}",
        f"Cron: {escape(_schedule_redacted(job.get('cron_expr'), '-'))}",
        f"Enabled: {'yes' if job.get('enabled') else 'no'}",
        f"Permission mode: {escape(_schedule_redacted(job.get('permission_mode'), '-'))}",
        (
            f"Budget: ${escape(_schedule_redacted(job.get('max_cost_usd'), '0'))} per run / "
            f"${escape(_schedule_redacted(job.get('daily_budget_usd'), '0'))} per day"
        ),
        f"Next run: {escape(_schedule_redacted(job.get('next_run_at'), '-'))}",
        f"Last run: {escape(_schedule_redacted(job.get('last_run_at'), '-'))}",
        f"Last status: {escape(_schedule_redacted(job.get('last_status'), '-'))}",
    ]
    _schedule_console().print(Panel("\n".join(lines), title=title, border_style="cyan", expand=False))


@schedule_app.command("add")
def schedule_add(
    name: str = typer.Option("", "--name", "-n", help="Job name (defaults to '<type>-job')"),
    workspace: str = typer.Option(".", "--workspace", "-w", help="Workspace directory for the job"),
    cron: str = typer.Option(..., "--cron", "-c", help="Standard 5-field cron expression"),
    job_type: str = typer.Option("prompt", "--type", "-t", help="Job type: recipe | ci_review | prompt"),
    prompt: str = typer.Option("", "--prompt", help="Prompt text (prompt jobs)"),
    mode: str = typer.Option("code", "--mode", help="Agent mode for prompt jobs (e.g. plan for read-only patrols)"),
    recipe: str = typer.Option("", "--recipe", help="Recipe name or YAML path (recipe jobs)"),
    param: list[str] = typer.Option([], "--param", help="Recipe parameter key=value (repeatable, recipe jobs)"),
    base: str = typer.Option("", "--base", help="Git base ref to diff against (ci_review jobs)"),
    fail_on: str = typer.Option("high", "--fail-on", help="Severity gate for ci_review: critical | high | medium | low | none"),
    max_steps: int = typer.Option(6, "--max-steps", help="Maximum read-only inspection steps (ci_review jobs)"),
    focus: list[str] = typer.Option([], "--focus", help="Relative file path filter (repeatable, ci_review jobs)"),
    instructions: str = typer.Option("", "--instructions", help="Extra review guidance (ci_review jobs)"),
    permission_mode: str = typer.Option("auto", "--permission-mode", help="Permission policy: strict | default | auto"),
    max_cost: float = typer.Option(0.25, "--max-cost", help="Per-run cost cap in USD"),
    daily_budget: float = typer.Option(1.0, "--daily-budget", help="Daily cost budget in USD"),
    enabled: bool = typer.Option(True, "--enabled/--paused", help="Create the job enabled (default) or paused"),
    json_output: bool = typer.Option(False, "--json", help="Output the created job as JSON"),
) -> None:
    """Create a persistent scheduled job (recipe, ci_review or prompt)."""
    try:
        normalized_type = (job_type or "").strip().lower()
        job_name = name.strip() if name and name.strip() else f"{normalized_type}-job"
        payload: dict[str, Any] = {}
        if normalized_type == "prompt":
            payload = {"prompt": prompt, "mode": mode}
        elif normalized_type == "recipe":
            payload = {"recipe": recipe, "params": _schedule_parse_params(param)}
        elif normalized_type == "ci_review":
            payload = {
                "base": base,
                "fail_on": fail_on,
                "max_steps": max_steps,
                "focus": list(focus or []),
                "instructions": instructions,
            }
        sched = _schedule_runtime()
        job = sched.create_job(
            name=job_name,
            workspace=workspace,
            cron_expr=cron,
            job_type=normalized_type,
            payload=payload,
            enabled=enabled,
            max_cost_usd=max_cost,
            daily_budget_usd=daily_budget,
            permission_mode=permission_mode,
        )
    except Exception as exc:
        _schedule_fail(exc)
    data = job if isinstance(job, dict) else {}
    if json_output:
        typer.echo(json.dumps(data, ensure_ascii=False, default=str))
        return
    _schedule_job_panel(data, title="Scheduled job created")


@schedule_app.command("list")
def schedule_list(
    json_output: bool = typer.Option(False, "--json", help="Output the job list as JSON"),
    enabled_only: bool = typer.Option(False, "--enabled-only", help="Only list enabled jobs"),
) -> None:
    """List persistent scheduled jobs with next run, last status and budget."""
    try:
        sched = _schedule_runtime()
        jobs = sched.list_jobs(enabled=True if enabled_only else None)
    except Exception as exc:
        _schedule_fail(exc)
    items = list(jobs or [])
    if json_output:
        typer.echo(json.dumps(items, ensure_ascii=False, default=str))
        return
    if not items:
        typer.echo("No scheduled jobs found.")
        return
    table = Table(title=f"Scheduled Jobs ({len(items)})")
    table.add_column("ID", style="cyan")
    table.add_column("Name")
    table.add_column("Type")
    table.add_column("Cron")
    table.add_column("Enabled")
    table.add_column("Next run")
    table.add_column("Last status")
    table.add_column("Max cost (USD)", justify="right")
    for job in items:
        item = job if isinstance(job, dict) else {}
        table.add_row(
            escape(_schedule_redacted(item.get("id"), "-")),
            escape(_schedule_redacted(item.get("name"), "-")),
            escape(_schedule_redacted(item.get("job_type"), "-")),
            escape(_schedule_redacted(item.get("cron_expr"), "-")),
            "yes" if item.get("enabled") else "no",
            escape(_schedule_redacted(item.get("next_run_at"), "-")),
            escape(_schedule_redacted(item.get("last_status"), "-")),
            escape(_schedule_redacted(item.get("max_cost_usd"), "0")),
        )
    _schedule_console().print(table)


@schedule_app.command("run-now")
def schedule_run_now(
    job_id: str = typer.Argument(..., help="Scheduled job id"),
    json_output: bool = typer.Option(False, "--json", help="Output the run record as JSON"),
) -> None:
    """Trigger a scheduled job immediately and print its run result."""
    try:
        sched = _schedule_runtime()
        run = asyncio.run(sched.run_now(job_id))
    except Exception as exc:
        _schedule_fail(exc)
    data = _schedule_safe_run(run)
    status = str(data.get("status") or "")
    if json_output:
        typer.echo(json.dumps(data, ensure_ascii=False, default=str))
    else:
        summary = str(data.get("summary") or "")[:300]
        lines = [
            f"Run ID: {escape(_schedule_redacted(data.get('id'), '-'))}",
            f"Job ID: {escape(_schedule_redacted(data.get('job_id') or job_id, '-'))}",
            f"Status: {escape(status or '-')}",
            f"Tokens: {escape(_schedule_redacted(data.get('total_tokens'), '0'))}",
            f"Cost: ${escape(_schedule_redacted(data.get('cost_usd'), '0'))}",
            f"Exit code: {escape(_schedule_redacted(data.get('exit_code'), '-'))}",
            f"Summary: {escape(summary) if summary else '-'}",
        ]
        error_text = str(data.get("error") or "")
        if error_text:
            lines.append(f"Error: {escape(error_text[:300])}")
        _schedule_console().print(
            Panel(
                "\n".join(lines),
                title="Scheduled run result",
                border_style="cyan" if status == "completed" else "yellow",
                expand=False,
            )
        )
    if status != "completed":
        raise typer.Exit(code=1)


@schedule_app.command("pause")
def schedule_pause(
    job_id: str = typer.Argument(..., help="Scheduled job id"),
    json_output: bool = typer.Option(False, "--json", help="Output the updated job as JSON"),
) -> None:
    """Pause a scheduled job so it will not be triggered automatically."""
    try:
        sched = _schedule_runtime()
        job = sched.pause_job(job_id)
    except Exception as exc:
        _schedule_fail(exc)
    if not isinstance(job, dict) or not job:
        _schedule_fail(f"Job '{job_id}' not found.")
    if json_output:
        typer.echo(json.dumps(job, ensure_ascii=False, default=str))
        return
    _schedule_job_panel(job, title="Job paused")


@schedule_app.command("resume")
def schedule_resume(
    job_id: str = typer.Argument(..., help="Scheduled job id"),
    json_output: bool = typer.Option(False, "--json", help="Output the updated job as JSON"),
) -> None:
    """Resume a paused scheduled job and recompute its next run time."""
    try:
        sched = _schedule_runtime()
        job = sched.resume_job(job_id)
    except Exception as exc:
        _schedule_fail(exc)
    if not isinstance(job, dict) or not job:
        _schedule_fail(f"Job '{job_id}' not found.")
    if json_output:
        typer.echo(json.dumps(job, ensure_ascii=False, default=str))
        return
    _schedule_job_panel(job, title="Job resumed")


@schedule_app.command("history")
def schedule_history(
    job_id: str = typer.Argument(..., help="Scheduled job id"),
    limit: int = typer.Option(20, "--limit", help="Maximum number of runs to show"),
    json_output: bool = typer.Option(False, "--json", help="Output the run history as JSON"),
) -> None:
    """Show persisted run history for a scheduled job."""
    try:
        sched = _schedule_runtime()
        job = sched.get_job(job_id)
    except Exception as exc:
        _schedule_fail(exc)
    if job is None:
        _schedule_fail(f"Job '{job_id}' not found.")
    try:
        raw_runs = sched.list_runs(job_id, limit)
    except Exception as exc:
        _schedule_fail(exc)
    runs = [_schedule_safe_run(run) for run in (raw_runs or [])]
    if json_output:
        typer.echo(json.dumps(runs, ensure_ascii=False, default=str))
        return
    if not runs:
        typer.echo(f"No runs recorded for job '{redact_text(job_id)}'.")
        return
    table = Table(title=f"Run History: {escape(redact_text(job_id))} ({len(runs)})")
    table.add_column("Run ID", style="cyan")
    table.add_column("Status")
    table.add_column("Started")
    table.add_column("Finished")
    table.add_column("Tokens", justify="right")
    table.add_column("Cost (USD)", justify="right")
    table.add_column("Summary")
    for run in runs:
        summary = str(run.get("summary") or "")
        if len(summary) > 100:
            summary = summary[:100]
        table.add_row(
            escape(_schedule_redacted(run.get("id"), "-")),
            escape(_schedule_redacted(run.get("status"), "-")),
            escape(_schedule_redacted(run.get("started_at"), "-")),
            escape(_schedule_redacted(run.get("finished_at"), "-")),
            escape(_schedule_redacted(run.get("total_tokens"), "0")),
            escape(_schedule_redacted(run.get("cost_usd"), "0")),
            escape(summary) if summary else "-",
        )
    _schedule_console().print(table)


@schedule_app.command("delete")
def schedule_delete(
    job_id: str = typer.Argument(..., help="Scheduled job id"),
    json_output: bool = typer.Option(False, "--json", help="Output the deletion result as JSON"),
) -> None:
    """Delete a scheduled job and its persisted run history."""
    try:
        sched = _schedule_runtime()
        deleted = sched.delete_job(job_id)
    except Exception as exc:
        _schedule_fail(exc)
    if not deleted:
        _schedule_fail(f"Job '{job_id}' not found.")
    if json_output:
        typer.echo(json.dumps({"deleted": True, "id": job_id}, ensure_ascii=False))
        return
    typer.echo(f"Deleted job: {redact_text(job_id)}")


def _audit_result_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    to_dict = getattr(raw, "to_dict", None)
    if callable(to_dict):
        try:
            converted = to_dict()
            if isinstance(converted, dict):
                return converted
        except Exception:
            pass
    try:
        from dataclasses import asdict, is_dataclass

        if is_dataclass(raw) and not isinstance(raw, type):
            return asdict(raw)
    except Exception:
        pass
    if hasattr(raw, "__dict__"):
        return {k: v for k, v in vars(raw).items() if not k.startswith("_")}
    return {"valid": bool(raw)}


@audit_app.command("verify")
def audit_verify(
    json_output: bool = typer.Option(False, "--json", help="Output the verification result as JSON"),
) -> None:
    """Verify the SHA-256 hash chain integrity of the local audit log."""
    try:
        cfg = get_settings()
        store = SessionStore(cfg.resolved_db_path())
        from forge_agent.core.audit import verify_audit_chain

        raw_result = verify_audit_chain(store)
        result = _audit_result_dict(raw_result)
    except Exception as exc:
        typer.echo(f"Error: {redact_text(str(exc) or exc.__class__.__name__)}", err=True)
        raise typer.Exit(code=1) from exc

    valid = bool(result.get("valid"))
    if json_output:
        typer.echo(json.dumps(result, ensure_ascii=False, default=str))
    else:
        total = result.get("total", result.get("total_entries", result.get("total_count", 0)))
        checked = result.get("checked", result.get("checked_entries", total))
        head_hash = result.get("head_hash", result.get("head", ""))
        typer.echo(f"valid: {valid}")
        typer.echo(f"total: {total}")
        typer.echo(f"checked: {checked}")
        typer.echo(f"head_hash: {redact_text(str(head_hash))}")
        if not valid:
            tampered_seq = result.get("tampered_seq", result.get("tampered_entry_seq"))
            reason = result.get("reason", result.get("error", ""))
            typer.echo(f"tampered_seq: {tampered_seq}")
            typer.echo(f"reason: {redact_text(str(reason))}")
    if not valid:
        raise typer.Exit(code=1)


@audit_app.command("export")
def audit_export(
    fmt: str = typer.Option("jsonl", "--format", "-f", help="Export format: jsonl | csv"),
    output: str = typer.Option("", "--output", "-o", help="Optional output file path"),
    event_type: str = typer.Option("", "--event-type", help="Filter by event type"),
    session_id: str = typer.Option("", "--session-id", help="Filter by session id"),
    actor: str = typer.Option("", "--actor", help="Filter by actor"),
    outcome: str = typer.Option("", "--outcome", help="Filter by outcome"),
    since: str = typer.Option("", "--since", help="Include entries at or after this ISO timestamp"),
    until: str = typer.Option("", "--until", help="Include entries at or before this ISO timestamp"),
    limit: int = typer.Option(100000, "--limit", help="Maximum number of entries to export"),
) -> None:
    """Export audit log entries as JSONL or CSV with optional filters."""
    try:
        clean_fmt = (fmt or "").strip().lower()
        if clean_fmt not in {"jsonl", "csv"}:
            raise ValueError(f"Unsupported export format '{fmt}'. Use jsonl or csv.")
        cfg = get_settings()
        store = SessionStore(cfg.resolved_db_path())
        from forge_agent.core.audit import export_audit

        entries = store.list_audit_entries(
            ascending=True,
            since=since or None,
            until=until or None,
            event_type=event_type or None,
            session_id=session_id or None,
            actor=actor or None,
            outcome=outcome or None,
            limit=limit,
        )
        content = export_audit(entries, clean_fmt)
        if isinstance(content, bytes):
            content = content.decode("utf-8")
        if output:
            path = Path(output).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="")
            typer.echo(f"Exported {len(entries)} audit entries to {path}")
        else:
            if clean_fmt == "csv":
                # Avoid typer.echo's Windows newline translation turning the
                # CSV module's CRLF rows into CR-CR-LF (which adds blank rows).
                try:
                    sys.stdout.write(content.replace("\r\n", "\n"))
                    sys.stdout.flush()
                except Exception:
                    typer.echo(content, nl=False)
            else:
                typer.echo(content, nl=False)
    except Exception as exc:
        typer.echo(f"Error: {redact_text(str(exc) or exc.__class__.__name__)}", err=True)
        raise typer.Exit(code=1) from exc


if __name__ == "__main__":
    app()
