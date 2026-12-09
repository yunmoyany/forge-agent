"""Shared runtime factory wiring built-in tools, Progressive Skills, MCP tools, and Explorer Subagent."""

from __future__ import annotations

from pathlib import Path

from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.context import ContextManager, count_workspace_files
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMClient
from forge_agent.core.loop import AgentHarness
from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner
from forge_agent.core.subagent import build_explorer_subagent_tool
from forge_agent.core.telemetry import OTelSpanExporter
from forge_agent.mcp.manager import MCPManager
from forge_agent.sandbox.base import SandboxBackend
from forge_agent.skills.loader import (
    SkillRegistry,
    build_load_skill_tool,
    default_skill_dirs,
    load_disabled_skills,
)
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry, build_todo_write_tool


def assemble_harness(
    *,
    cfg: Settings,
    llm: LLMClient,
    sandbox: SandboxBackend,
    store: SessionStore,
    approvals: ApprovalManager,
    require_approval_for_edits: bool = True,
    plan_only: bool = False,
    permission_mode: str | None = None,
    mcp_manager: MCPManager | None = None,
    enable_explorer: bool | None = None,
    adaptive_file_threshold: int | None = None,
    telemetry_exporter: OTelSpanExporter | None = None,
    permission_store: PermissionRuleStore | None = None,
    post_hook_store: PostHookStore | None = None,
) -> tuple[AgentHarness, SkillRegistry]:
    """Build a fully configured AgentHarness with Skills, MCP, Explorer Subagent, and optional Adaptive Gating."""
    workspace_root: Path = sandbox.workspace_root
    registry = build_default_registry()
    registry.register(build_todo_write_tool(store))

    threshold = (
        cfg.forge_adaptive_gating_threshold
        if adaptive_file_threshold is None
        else adaptive_file_threshold
    )
    is_complex_repo = threshold <= 0 or count_workspace_files(workspace_root) > threshold

    # 1. Progressive Disclosure Skills (built-in + user-created under .forge/skills + extra + workspace)
    user_skills_dir = cfg.resolved_db_path().parent / "skills"
    disabled_skills = load_disabled_skills(cfg.resolved_db_path().parent / "disabled_skills.json")
    skill_registry = SkillRegistry(
        default_skill_dirs(
            workspace_root=workspace_root,
            extra_dirs=cfg.parsed_skills_dirs(),
            user_skills_dir=user_skills_dir,
        ),
        disabled_skills=disabled_skills,
    )
    skills_catalog = ""
    if is_complex_repo and skill_registry.list_skills():
        registry.register(build_load_skill_tool(skill_registry))
        skills_catalog = skill_registry.format_catalog()

    # 2. Isolated Read-Only Explorer Subagent
    use_explorer = (
        cfg.forge_enable_explorer_subagent if enable_explorer is None else enable_explorer
    ) and is_complex_repo
    if use_explorer:
        registry.register(
            build_explorer_subagent_tool(
                llm=llm,
                sandbox=sandbox,
                max_steps=cfg.forge_subagent_max_steps,
            )
        )

    # 3. Dynamically mount connected MCP tools (zero changes to AgentHarness loop!)
    if mcp_manager is not None:
        mcp_manager.mount_into_registry(registry)

    effective_perm_store = permission_store or PermissionRuleStore(
        cfg.resolved_db_path().parent / "permissions.json"
    )
    hooks = HookEngine(
        [
            SecurityPolicyHook(
                require_approval_for_edits=require_approval_for_edits,
                read_only_tools=registry.read_only_names(),
                plan_only=plan_only,
                permission_store=effective_perm_store,
                permission_mode=permission_mode,
            )
        ]
    )
    context_mgr = ContextManager(
        tool_output_max_chars=cfg.forge_tool_output_max_chars,
        compact_threshold_tokens=cfg.forge_compact_threshold_tokens,
        skills_catalog=skills_catalog,
        plan_only=plan_only,
    )
    effective_post_hook_store = post_hook_store or PostHookStore(
        cfg.resolved_db_path().parent / "hooks.json"
    )
    harness = AgentHarness(
        llm=llm,
        tools=registry,
        sandbox=sandbox,
        store=store,
        hooks=hooks,
        post_hooks=PostToolHookRunner(hook_store=effective_post_hook_store),
        context_manager=context_mgr,
        approval_manager=approvals,
        telemetry_exporter=telemetry_exporter,
        max_steps=cfg.forge_max_steps,
        max_token_budget=cfg.forge_max_token_budget,
        max_cost_usd=cfg.forge_max_cost_usd,
        doom_loop_threshold=cfg.forge_doom_loop_threshold,
    )
    return harness, skill_registry
