"""Shared runtime factory wiring built-in tools, Progressive Skills, MCP tools, and Explorer Subagent."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx

from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.context import ContextManager, count_workspace_files
from forge_agent.core.episodic_memory import build_memory_recall_tool
from forge_agent.core.hooks import HookAction, HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMClient, resolve_session_compact_threshold
from forge_agent.core.loop import AgentHarness
from forge_agent.core.modes import ModeRegistry
from forge_agent.core.orchestrator import build_parallel_workers_tool
from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner
from forge_agent.core.reviewer import build_reviewer_subagent_tool
from forge_agent.core.subagent import build_explorer_subagent_tool, build_worker_subagent_tool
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
from forge_agent.tools.web_fetch import build_web_fetch_tool


def assemble_harness(
    *,
    cfg: Settings,
    llm: LLMClient,
    sandbox: SandboxBackend,
    store: SessionStore,
    approvals: ApprovalManager,
    require_approval_for_edits: bool = True,
    plan_only: bool = False,
    agent_mode: str = "code",
    permission_mode: str | None = None,
    mcp_manager: MCPManager | None = None,
    enable_skills: bool = True,
    enable_explorer: bool | None = None,
    enable_worker_subagent: bool = True,
    include_todo_tool: bool = True,
    enable_episodic_memory: bool = True,
    adaptive_file_threshold: int | None = None,
    compact_threshold_tokens: int | None = None,
    doom_loop_threshold: int | None = None,
    max_steps: int | None = None,
    telemetry_exporter: OTelSpanExporter | None = None,
    permission_store: PermissionRuleStore | None = None,
    post_hook_store: PostHookStore | None = None,
    use_user_permissions: bool = True,
    use_user_post_hooks: bool = True,
    use_personal_context: bool = True,
    session_id: str | None = None,
    allow_container_secrets: bool = False,
    reraise_cancelled: bool = False,
    budget_counts_cached_tokens: bool = False,
    explorer_llm: LLMClient | None = None,
    reviewer_llm: LLMClient | None = None,
    worker_llm: LLMClient | None = None,
    compactor_llm: LLMClient | None = None,
    enable_failure_reflexion: bool = True,
    enable_step_budget_guard: bool = True,
    post_edit_diagnostics: bool = True,
    lsp_manager: object | None = None,
) -> tuple[AgentHarness, SkillRegistry]:
    """Build a fully configured AgentHarness with Skills, MCP, Explorer/Worker Subagents, and Adaptive Gating.

    Shared single source of truth used by Web Server, CLI (`forge run`/`chat`/`recipe`), and Mini-SWE-Bench EvalRunner.
    """
    workspace_root: Path = sandbox.workspace_root
    # LSP is optional and lazily started. A caller-supplied manager is injected per-session via
    # ToolContext/AgentHarness; never overwrite the process-wide default (multi-session isolation).
    registry = build_default_registry()
    if include_todo_tool:
        registry.register(build_todo_write_tool(store))

    # Cross-session episodic memory stays pinned in the session tool schema; toggling it off
    # mid-session gates via hooks (`effective_denied_tools`) rather than mutating tool schemas.
    register_episodic_tool = store is not None and use_personal_context
    if register_episodic_tool:
        registry.register(build_memory_recall_tool(store))

    threshold = (
        cfg.forge_adaptive_gating_threshold
        if adaptive_file_threshold is None
        else adaptive_file_threshold
    )
    pinned_complex: bool | None = None
    pinned_explorer: bool | None = None
    if session_id:
        old_prefix, _ = store.prefix_state(session_id)
        old_scope = old_prefix.get("scope")
        if isinstance(old_scope, list) and old_scope and old_scope[0] == str(workspace_root.resolve()):
            if isinstance(old_prefix.get("complex_repo"), bool):
                pinned_complex = old_prefix["complex_repo"]
            if isinstance(old_prefix.get("pinned_explorer"), bool):
                pinned_explorer = old_prefix["pinned_explorer"]
    is_complex_repo = (
        pinned_complex
        if pinned_complex is not None
        else (threshold <= 0 or count_workspace_files(workspace_root, limit=threshold + 1) > threshold)
    )

    # 1. Progressive Disclosure Skills (built-in + user-created under .forge/skills + extra + workspace)
    if not use_personal_context:
        registry.unregister("memory_write")
    user_skills_dir = cfg.resolved_db_path().parent / "skills" if use_personal_context else None
    disabled_skills = (
        load_disabled_skills(cfg.resolved_db_path().parent / "disabled_skills.json")
        if use_personal_context else set()
    )
    skill_registry = SkillRegistry(
        default_skill_dirs(
            workspace_root=workspace_root,
            extra_dirs=cfg.parsed_skills_dirs() if use_personal_context else [],
            user_skills_dir=user_skills_dir,
            extra_plugin_dirs=None if use_personal_context else [],
        ),
        disabled_skills=disabled_skills,
        extra_plugin_dirs=None if use_personal_context else [],
    )
    skills_catalog = ""
    if enable_skills and is_complex_repo and skill_registry.list_skills():
        registry.register(build_load_skill_tool(skill_registry))
        skills_catalog = skill_registry.format_catalog()

    effective_post_hook_store = (
        post_hook_store
        or PostHookStore(
            cfg.resolved_db_path().parent / "hooks.json",
            extra_plugin_dirs=None if use_personal_context else [],
        )
        if use_user_post_hooks
        else None
    )
    if (
        effective_post_hook_store is not None
        and not use_personal_context
        and effective_post_hook_store.extra_plugin_dirs is None
    ):
        # A caller-supplied store defaults to loading installed global plugin
        # hooks; keep isolated (non-personal-context) harnesses plugin-free
        # without mutating the caller's store instance.
        effective_post_hook_store = PostHookStore(
            effective_post_hook_store.path,
            extra_plugin_dirs=[],
        )
    post_hooks = PostToolHookRunner(hook_store=effective_post_hook_store)

    resolved_compact_threshold = resolve_session_compact_threshold(
        cfg,
        str(getattr(llm, "model", "") or ""),
        explicit_tokens=compact_threshold_tokens,
        base_url=str(getattr(llm, "base_url", "") or ""),
    )
    dynamic_auto_compact = bool(
        (compact_threshold_tokens is None or compact_threshold_tokens <= 0)
        and cfg.forge_auto_compact_threshold
        and not (
            "forge_compact_threshold_tokens" in cfg.model_fields_set
            and "forge_auto_compact_threshold" not in cfg.model_fields_set
        )
    )
    effective_doom_threshold = (
        cfg.forge_doom_loop_threshold if doom_loop_threshold is None else doom_loop_threshold
    )

    # 2. Isolated Read-Only Explorer Subagent & General-Purpose Worker Subagent (optional Git Worktree)
    # Subagents share the parent's global token/USD budget (`max_token_budget=None`), inherit the full
    # tool output truncation limit and dynamic compaction threshold, and guard against loops via StuckDetector.
    # Pin subagent tool registration per session so toggling `enable_explorer` mid-session gates via hook
    # instead of mutating `tools` schemas and busting KV-Cache.
    want_explorer = (
        cfg.forge_enable_explorer_subagent if enable_explorer is None else enable_explorer
    ) and is_complex_repo
    use_explorer = pinned_explorer if pinned_explorer is not None else want_explorer
    subagent_compact_threshold = None if dynamic_auto_compact else resolved_compact_threshold
    eff_explorer_llm = explorer_llm or llm
    eff_reviewer_llm = reviewer_llm or llm
    eff_worker_llm = worker_llm or llm
    data_dir = cfg.resolved_db_path().parent
    subagent_perm_store = (
        permission_store or PermissionRuleStore(data_dir / "permissions.json")
        if use_user_permissions
        else None
    )
    if use_explorer:
        registry.register(
            build_explorer_subagent_tool(
                llm=eff_explorer_llm,
                sandbox=sandbox,
                max_steps=cfg.forge_subagent_max_steps,
                max_token_budget=None,
                tool_output_max_chars=cfg.forge_tool_output_max_chars,
                doom_loop_threshold=effective_doom_threshold,
                compact_threshold_tokens=subagent_compact_threshold,
                compact_threshold_ratio=cfg.forge_compact_threshold_ratio,
                permission_store=subagent_perm_store,
                deny_data_dirs=(data_dir,),
                allow_container_secrets=allow_container_secrets,
                lsp_manager=lsp_manager,
            )
        )
        registry.register(
            build_reviewer_subagent_tool(
                llm=eff_reviewer_llm,
                sandbox=sandbox,
                max_steps=6,
                tool_output_max_chars=min(24_000, cfg.forge_tool_output_max_chars),
                store=store,
                permission_store=subagent_perm_store,
                deny_data_dirs=(data_dir,),
                allow_container_secrets=allow_container_secrets,
                lsp_manager=lsp_manager,
            )
        )
        if enable_worker_subagent:
            registry.register(
                build_worker_subagent_tool(
                    llm=eff_worker_llm,
                    sandbox=sandbox,
                    max_steps=max(25, cfg.forge_subagent_max_steps + 10),
                    max_token_budget=None,
                    tool_output_max_chars=cfg.forge_tool_output_max_chars,
                    doom_loop_threshold=effective_doom_threshold,
                    compact_threshold_tokens=subagent_compact_threshold,
                    compact_threshold_ratio=cfg.forge_compact_threshold_ratio,
                    store=store if include_todo_tool else None,
                    post_hooks=post_hooks,
                    permission_store=subagent_perm_store,
                    deny_data_dirs=(data_dir,),
                    allow_container_secrets=allow_container_secrets,
                    lsp_manager=lsp_manager,
                )
            )
            registry.register(
                build_parallel_workers_tool(
                    llm=eff_worker_llm,
                    reviewer_llm=eff_reviewer_llm,
                    sandbox=sandbox,
                    store=store,
                    post_hooks=post_hooks,
                    max_steps=max(20, cfg.forge_subagent_max_steps + 5),
                    max_concurrency=3,
                    tool_output_max_chars=cfg.forge_tool_output_max_chars,
                    doom_loop_threshold=effective_doom_threshold,
                    compact_threshold_tokens=subagent_compact_threshold,
                    compact_threshold_ratio=cfg.forge_compact_threshold_ratio,
                    permission_store=subagent_perm_store,
                    deny_data_dirs=(data_dir,),
                    allow_container_secrets=allow_container_secrets,
                    lsp_manager=lsp_manager,
                )
            )

    # 3. Dynamically mount connected MCP tools (zero changes to AgentHarness loop!)
    if mcp_manager is not None:
        mcp_manager.mount_into_registry(registry)

    mode_registry = ModeRegistry(
        workspace_root,
        extra_plugin_dirs=None if use_personal_context else [],
    )
    effective_mode_id = "plan" if (plan_only and (not agent_mode or agent_mode == "code")) else (agent_mode or "code")
    active_mode = mode_registry.get(effective_mode_id)
    effective_plan_only = bool(plan_only or active_mode.read_only)
    effective_permission_mode = permission_mode or active_mode.default_permission_mode

    effective_perm_store = subagent_perm_store
    effective_denied_tools = list(active_mode.denied_tools)
    if register_episodic_tool and not enable_episodic_memory and "memory_recall" not in effective_denied_tools:
        effective_denied_tools.append("memory_recall")
    if use_explorer and not want_explorer:
        for sub_t in ("delegate_explore", "delegate_task", "delegate_workers_parallel", "review_diff"):
            if sub_t not in effective_denied_tools:
                effective_denied_tools.append(sub_t)

    is_windows_sandbox = bool(sandbox.mode == "local" and sys.platform == "win32")
    mcp_policies = mcp_manager.server_policies() if mcp_manager is not None else None
    security_hook = SecurityPolicyHook(
        require_approval_for_edits=require_approval_for_edits,
        read_only_tools=registry.read_only_names(),
        plan_only=effective_plan_only,
        permission_store=effective_perm_store,
        permission_mode=effective_permission_mode,
        denied_tools=effective_denied_tools,
        allowed_tools=active_mode.allowed_tools,
        is_windows=is_windows_sandbox,
        deny_data_dirs=(data_dir,),
        allow_container_secrets=allow_container_secrets,
        mcp_server_policies=mcp_policies,
        mcp_policy_resolver=mcp_manager.resolve_policy_for_tool if mcp_manager is not None else None,
        workspace_root=workspace_root,
    )
    # Runtime PostToolUse/Stop shell hooks share the session's real security
    # policy and are skipped unconditionally in read-only Plan Mode.
    post_hooks.security_hook = security_hook
    post_hooks.plan_only = effective_plan_only
    post_hooks.lsp_manager = lsp_manager
    post_hooks.deny_data_dirs = tuple(getattr(security_hook, "deny_data_dirs", ()) or (data_dir,))

    def _check_web_fetch_redirect(original_url: str, next_url: str) -> tuple[bool, str]:
        decision = security_hook.evaluate("web_fetch", {"url": next_url})
        if decision.action == HookAction.DENY:
            return False, decision.reason
        if decision.action == HookAction.ALLOW:
            return True, ""
        # Allow same-host path redirects after an approved initial host, but block unapproved cross-host redirects.
        try:
            orig_host = (httpx.URL(original_url).host or "").lower()
            next_host = (httpx.URL(next_url).host or "").lower()
        except (httpx.InvalidURL, ValueError):
            return False, f"Invalid redirect URL '{next_url}'."
        if orig_host and orig_host == next_host:
            return True, ""
        return False, f"Cross-host redirect to '{next_host or next_url}' requires permission ({decision.reason})"

    if registry.get("web_fetch") is not None:
        registry.register(build_web_fetch_tool(redirect_policy_check=_check_web_fetch_redirect))

    hooks = HookEngine([security_hook])
    context_mgr = ContextManager(
        tool_output_max_chars=cfg.forge_tool_output_max_chars,
        compact_threshold_tokens=resolved_compact_threshold,
        auto_compact_threshold=dynamic_auto_compact,
        compact_threshold_ratio=cfg.forge_compact_threshold_ratio,
        skills_catalog=skills_catalog,
        plan_only=effective_plan_only,
        mode_prompt=active_mode.system_prompt,
        use_personal_context=use_personal_context,
        complex_repo=is_complex_repo,
        pinned_explorer=use_explorer,
    )
    harness = AgentHarness(
        llm=llm,
        tools=registry,
        sandbox=sandbox,
        store=store,
        hooks=hooks,
        post_hooks=post_hooks,
        context_manager=context_mgr,
        approval_manager=approvals,
        telemetry_exporter=telemetry_exporter,
        max_steps=cfg.forge_max_steps if max_steps is None else max_steps,
        max_token_budget=cfg.forge_max_token_budget,
        max_cost_usd=cfg.forge_max_cost_usd,
        doom_loop_threshold=effective_doom_threshold,
        enable_episodic_memory=enable_episodic_memory,
        budget_counts_cached_tokens=budget_counts_cached_tokens,
        reraise_cancelled=reraise_cancelled,
        compactor_llm=compactor_llm,
        enable_failure_reflexion=enable_failure_reflexion,
        enable_step_budget_guard=enable_step_budget_guard,
        post_edit_diagnostics=post_edit_diagnostics,
        lsp_manager=lsp_manager,
        plan_only=effective_plan_only,
    )
    return harness, skill_registry
