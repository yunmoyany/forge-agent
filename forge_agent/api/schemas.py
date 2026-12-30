"""HTTP request models shared by the ForgeAgent API routes."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from forge_agent.core.providers import DEFAULT_COMPLETIONS_PATH

_MCP_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


class CreateSessionRequest(BaseModel):
    title: str | None = None
    workspace: str = Field(default="")
    sandbox_mode: Literal["local", "docker"] | None = None
    provider: str | None = None
    provider_id: str | None = None
    model: str | None = None


class UpdateSessionRequest(BaseModel):
    provider: str | None = None
    provider_id: str | None = None
    model: str | None = None
    sandbox_mode: Literal["local", "docker"] | None = None
    title: str | None = None
    is_pinned: bool | None = None
    is_archived: bool | None = None


class ForkSessionRequest(BaseModel):
    up_to_seq: int | None = Field(default=None, ge=1)
    title: str | None = None


class RewindSessionRequest(BaseModel):
    up_to_seq: int = Field(ge=0)
    rollback_files: bool = False


class QueuedPrompt(BaseModel):
    prompt: str = Field(min_length=1, max_length=100000)


class StartRunRequest(BaseModel):
    queue_id: int | None = None
    require_verification: bool = False
    required_task_ids: list[str] = Field(default_factory=list, max_length=200)
    prompt: str = Field(min_length=1)
    require_approval_for_edits: bool = True
    permission_mode: Literal["strict", "default", "auto", "turbo"] | None = None
    enable_explorer: bool = True
    plan_only: bool = False
    agent_mode: str = Field(default="code", max_length=40)
    images: list[dict[str, str]] = Field(default_factory=list)


class SaveModeRequest(BaseModel):
    workspace: str = Field(default="")
    id: str = Field(min_length=1, max_length=32)
    label: str = Field(default="", max_length=32)
    description: str = Field(default="", max_length=240)
    system_prompt: str = Field(default="", max_length=4000)
    read_only: bool = False
    denied_tools: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    default_permission_mode: Literal["strict", "default", "auto", "turbo"] | None = None


class SaveRuleRequest(BaseModel):
    workspace: str = Field(default="")
    name: str = Field(min_length=1, max_length=48)
    description: str = Field(default="", max_length=240)
    body: str = Field(min_length=1, max_length=12000)
    globs: list[str] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)
    always_apply: bool = False


class RunRecipeRequest(BaseModel):
    recipe: str = Field(min_length=1, max_length=200)
    workspace: str = Field(default="")
    params: dict[str, str] = Field(default_factory=dict)
    provider_id: str | None = None
    model: str | None = None
    sandbox_mode: Literal["local", "docker"] | None = None
    auto_approve: bool = True


class ReadMCPResourceRequest(BaseModel):
    server: str = Field(min_length=1)
    uri: str = Field(min_length=1)


class GetMCPPromptRequest(BaseModel):
    server: str = Field(min_length=1)
    name: str = Field(min_length=1)
    arguments: dict[str, str] = Field(default_factory=dict)


class RevertHunkRequest(BaseModel):
    workspace: str = Field(default="")
    path: str = Field(min_length=1)
    diff: str = Field(min_length=1)
    hunk_index: int = Field(ge=0)


class CompactSessionRequest(BaseModel):
    focus: str = Field(default="", max_length=300)
    use_llm: bool = True


class ApprovalDecisionRequest(BaseModel):
    approved: bool
    comment: str = ""
    remember_rule: bool = False


class PermissionRuleRequest(BaseModel):
    kind: Literal["allow", "deny"] = "allow"
    rule: str = Field(min_length=1, max_length=200)


class CreatePostHookRequest(BaseModel):
    name: str = Field(default="", max_length=80)
    matcher: str = Field(default="edit_file|write_file|multi_edit", max_length=120)
    command: str = Field(min_length=1, max_length=300)
    timeout: int = Field(default=15, ge=2, le=60)
    event: Literal["PostToolUse", "Stop"] = "PostToolUse"


class TogglePostHookRequest(BaseModel):
    enabled: bool


class SnapshotRestoreRequest(BaseModel):
    preview_id: str = Field(pattern=r"^[a-f0-9]{40,64}$")
    paths: list[str] = Field(min_length=1, max_length=256)


class WorkspaceGitCommitRequest(BaseModel):
    paths: list[str] = Field(min_length=1, max_length=256)
    preview_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    workspace: str = Field(default="")
    message: str = Field(min_length=1, max_length=300)


class WorkspaceGitDiscardRequest(BaseModel):
    workspace: str = Field(default="")
    path: str = Field(min_length=1, max_length=400)


class CreateWorktreeRequest(BaseModel):
    workspace: str = Field(default=".")
    name: str = Field(min_length=1, max_length=60)


class ConnectMCPServerRequest(BaseModel):
    name: str = Field(min_length=1)
    transport: Literal["stdio", "http"] = "stdio"
    command: str = ""
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    url: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    timeout: float = Field(default=30.0, ge=0.5, le=300.0, allow_inf_nan=False)
    policy: Literal["default", "read_only", "require_approval", "deny"] = "default"
    circuit_breaker_threshold: int = Field(default=3, ge=1, le=20)
    circuit_breaker_cooldown_s: float = Field(default=60.0, ge=1.0, le=3600.0, allow_inf_nan=False)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
            raise ValueError("MCP server name must not contain control characters.")
        cleaned = v.strip()
        if not cleaned or ".." in cleaned or not _MCP_SERVER_NAME_RE.fullmatch(cleaned):
            raise ValueError(
                "MCP server name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ and must not contain '..'."
            )
        return cleaned


class UpdateMCPServerPolicyRequest(BaseModel):
    policy: Literal["default", "read_only", "require_approval", "deny"]


class UpdateLLMConfigRequest(BaseModel):
    provider: Literal["openai"] | None = None
    provider_id: str | None = None
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = None
    clear_api_key: bool = False
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)


class CreateProviderRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    providerType: str = Field(default="custom", max_length=48)
    baseUrl: str = Field(min_length=1, max_length=500)
    completionsPath: str = Field(default=DEFAULT_COMPLETIONS_PATH, max_length=200)
    apiKey: str = Field(default="", max_length=1000)
    models: list[str] = Field(default_factory=list)
    modelLimits: dict[str, dict[str, Any]] | None = None
    defaultModel: str = Field(default="", max_length=200)
    enabled: bool = True
    isDefault: bool | None = None


class UpdateProviderRequest(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    providerType: str | None = Field(default=None, max_length=48)
    baseUrl: str | None = Field(default=None, max_length=500)
    completionsPath: str | None = Field(default=None, max_length=200)
    apiKey: str | None = Field(default=None, max_length=1000)
    clearApiKey: bool = False
    models: list[str] | None = None
    modelLimits: dict[str, dict[str, Any]] | None = None
    defaultModel: str | None = Field(default=None, max_length=200)
    enabled: bool | None = None
    isDefault: bool | None = None


class FetchProviderModelsRequest(BaseModel):
    baseUrl: str = Field(min_length=1, max_length=500)
    apiKey: str = Field(default="", max_length=1000)
    providerId: str | None = None


class ProbeModelLimitsRequest(BaseModel):
    baseUrl: str = Field(default="", max_length=500)
    apiKey: str = Field(default="", max_length=1000)
    model: str = Field(default="", max_length=200)
    providerId: str | None = None
    forceRefresh: bool = True


class UpdateProviderModelLimitsRequest(BaseModel):
    model: str = Field(min_length=1, max_length=200)
    contextWindow: int | None = Field(default=None, ge=1024, le=50_000_000)
    maxInputTokens: int | None = Field(default=None, ge=1024, le=50_000_000)
    maxOutputTokens: int | None = Field(default=None, ge=64, le=4_000_000)
    clear: bool = False


class TestProviderRequest(BaseModel):
    model: str | None = None


class TestLLMConfigRequest(BaseModel):
    provider: Literal["openai"] | None = None
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = None


class UpdateGlobalSettingsRequest(BaseModel):
    provider: Literal["openai"] | None = None
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = None
    clear_api_key: bool = False
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    fallback_base_url: str | None = None
    fallback_model: str | None = None
    fallback_api_key: str | None = None
    clear_fallback_api_key: bool = False
    default_workspace: str | None = None
    sandbox_mode: Literal["local", "docker"] | None = None
    permission_mode: Literal["strict", "default", "auto", "turbo"] | None = None
    docker_image: str | None = None
    max_steps: int | None = None
    max_token_budget: int | None = None
    max_cost_usd: float | None = Field(default=None, ge=0.0, le=100.0)
    max_output_tokens: int | None = Field(default=None, ge=0, le=4_000_000)
    compact_threshold_tokens: int | None = None
    auto_compact_threshold: bool | None = None
    compact_threshold_ratio: float | None = Field(default=None, ge=0.20, le=0.90)
    tool_output_max_chars: int | None = None
    doom_loop_threshold: int | None = None
    subagent_max_steps: int | None = None
    tenant_rpm_limit: int | None = None
    tenant_tpm_limit: int | None = None
    otlp_endpoint: str | None = None
    explorer_model: str | None = Field(default=None, max_length=200)
    reviewer_model: str | None = Field(default=None, max_length=200)
    worker_model: str | None = Field(default=None, max_length=200)
    compactor_model: str | None = Field(default=None, max_length=200)


class SaveSkillRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=300)
    tags: list[str] = Field(default_factory=list)
    body: str = Field(min_length=1)


class SaveSlashCommandRequest(BaseModel):
    name: str = Field(min_length=1, max_length=48)
    description: str = Field(default="", max_length=200)
    template: str = Field(min_length=1)
    workspace: str = Field(default="")


class ToggleSkillRequest(BaseModel):
    enabled: bool


class ImportMCPJsonRequest(BaseModel):
    config_json: str = Field(min_length=2)


class SaveWorkspaceMemoryRequest(BaseModel):
    workspace: str = Field(min_length=1)
    content: str = Field(default="")


class StartEvalRequest(BaseModel):
    strategies: list[str] = Field(default_factory=lambda: ["baseline_react", "full_harness"])
    task_ids: list[str] | None = None
    provider: str | None = None
    provider_id: str | None = None
    model: str | None = None
    sandbox_mode: Literal["local", "docker"] = "local"
    max_concurrency: int = Field(default=3, ge=1, le=8)


class WorkerHandoffAdoptRequest(BaseModel):
    preview_id: str = Field(min_length=1, max_length=128)
    paths: list[str] = Field(default_factory=list, max_length=256)
    hunks: dict[str, list[int]] = Field(default_factory=dict)
    run_verification: bool = True


class WorkerHandoffBatchAdoptRequest(BaseModel):
    handoff_ids: list[str] = Field(min_length=1, max_length=20)
    run_verification: bool = True


class UpsertEpisodicMemoryRequest(BaseModel):
    workspace: str = Field(min_length=1, max_length=1000)
    id: str = Field(default="", max_length=64)
    title: str = Field(min_length=1, max_length=120)
    category: str = Field(default="bugfix", max_length=40)
    problem_pattern: str = Field(default="", max_length=1000)
    root_cause: str = Field(default="", max_length=800)
    solution: str = Field(min_length=1, max_length=800)
    related_paths: list[str] = Field(default_factory=list, max_length=30)
    tags: list[str] = Field(default_factory=list, max_length=20)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    source_session_id: str = Field(default="", max_length=64)


class CodeReviewRequest(BaseModel):
    handoff_id: str = Field(default="", max_length=64)
    focus_paths: list[str] = Field(default_factory=list, max_length=64)
    instructions: str = Field(default="", max_length=2000)
    max_steps: int = Field(default=6, ge=2, le=10)


class ReviewSelfHealRequest(BaseModel):
    instructions: str = Field(default="", max_length=2000)
    focus_paths: list[str] = Field(default_factory=list, max_length=64)
    max_fix_rounds: int = Field(default=2, ge=0, le=3)
    verify_cmd: str = Field(default="", max_length=500)
    review_max_steps: int = Field(default=6, ge=2, le=10)
    worker_max_steps: int = Field(default=10, ge=2, le=15)


class PluginVerifyRequest(BaseModel):
    path: str = Field(default="", max_length=4096)


class PluginInstallRequest(BaseModel):
    path: str = Field(default="", max_length=4096)
    force: bool = False


class PluginToggleRequest(BaseModel):
    enabled: bool | None = None


class ScheduleCreateRequest(BaseModel):
    name: str = ""
    workspace: str = ""
    cron_expr: str
    job_type: str = "prompt"
    payload: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    max_cost_usd: float = 0.25
    daily_budget_usd: float = 1.0
    permission_mode: str = "auto"


class ScheduleUpdateRequest(BaseModel):
    name: str | None = None
    cron_expr: str | None = None
    payload: dict[str, Any] | None = None
    enabled: bool | None = None
    max_cost_usd: float | None = None
    daily_budget_usd: float | None = None
    permission_mode: str | None = None
