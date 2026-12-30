"""Goose-inspired Parameterized YAML Recipes Multi-Stage Workflow Engine (`forge recipe run`).

Allows teams to define reusable, multi-stage agent pipelines in `<workspace>/.forge/recipes/*.yaml`
with typed parameters (`{{param}}`), per-stage modes, and optional deterministic shell verification
gates (`verify_cmd`) between stages.
"""

from __future__ import annotations

import asyncio
import math
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import LLMClient
from forge_agent.core.modes import ModeRegistry
from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.core.redaction import redact_text
from forge_agent.core.verification import workspace_revision
from forge_agent.sandbox.base import SandboxBackend, resolve_safe_path
from forge_agent.storage.store import SessionStore

_PARAM_RE = re.compile(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}")
_RECIPE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
_RECIPE_PERMISSION_MODES = ("strict", "default", "auto")


def _plugin_component_paths(
    kind: str, extra_plugin_dirs: list[Path] | list[str] | None = None
) -> list[Path]:
    """Resolve enabled plugin component paths (lazy import; missing plugin module => [])."""
    try:
        from forge_agent.core.plugins import plugin_component_paths
    except ImportError:
        return []
    try:
        raw_paths = plugin_component_paths(kind, extra_plugin_dirs=extra_plugin_dirs)
    except Exception:
        return []
    out: list[Path] = []
    for raw in raw_paths or []:
        try:
            path = Path(raw)
        except TypeError:
            continue
        if path not in out:
            out.append(path)
    return out


@dataclass(slots=True)
class RecipeParameter:
    name: str
    description: str = ""
    required: bool = False
    default: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "required": self.required,
            "default": self.default,
        }


@dataclass(slots=True)
class RecipeStep:
    id: str
    prompt: str
    mode: str = ""
    verify_cmd: str = ""
    max_steps: int = 0
    max_retries: int = 0
    required_task_ids: list[str] = field(default_factory=list)
    require_verification: bool = False
    verify_timeout: int = 90

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "prompt": self.prompt,
            "mode": self.mode,
            "verify_cmd": self.verify_cmd,
            "verify_timeout": self.verify_timeout,
            "max_steps": self.max_steps,
            "max_retries": self.max_retries,
            "required_task_ids": self.required_task_ids,
            "require_verification": self.require_verification,
        }


@dataclass(slots=True)
class RecipeSpec:
    name: str
    description: str
    steps: list[RecipeStep]
    parameters: list[RecipeParameter] = field(default_factory=list)
    mode: str = "code"
    source: str = "workspace"  # builtin | plugin | workspace | file
    path: str = ""

    def resolve_params(self, supplied: dict[str, str] | None = None) -> dict[str, str]:
        provided = {k.strip(): str(v) for k, v in (supplied or {}).items()}
        resolved: dict[str, str] = {}
        for p in self.parameters:
            if p.name in provided and provided[p.name] != "":
                resolved[p.name] = provided[p.name]
            elif p.default != "":
                resolved[p.name] = p.default
            elif p.required:
                raise ValueError(f"Missing required recipe parameter: '{p.name}'")
            else:
                resolved[p.name] = ""
        for k, v in provided.items():
            resolved.setdefault(k, v)
        return resolved

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "mode": self.mode,
            "source": self.source,
            "path": self.path,
            "parameters": [p.to_dict() for p in self.parameters],
            "steps": [s.to_dict() for s in self.steps],
        }


@dataclass(slots=True)
class RecipeStepOutcome:
    step_id: str
    status: str  # completed | verify_failed | failed
    final_answer: str
    agent_steps: int
    tokens: int
    cost_usd: float
    verify_exit_code: int | None = None
    verify_output: str = ""
    attempts: int = 1
    acceptance: str = "not_verified"
    revision: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "status": self.status,
            "final_answer": self.final_answer,
            "agent_steps": self.agent_steps,
            "tokens": self.tokens,
            "cost_usd": self.cost_usd,
            "verify_exit_code": self.verify_exit_code,
            "verify_output": self.verify_output,
            "attempts": self.attempts,
            "acceptance": self.acceptance,
            "revision": self.revision,
        }


@dataclass(slots=True)
class RecipeRunResult:
    recipe_name: str
    session_id: str
    status: str  # completed | failed
    step_outcomes: list[RecipeStepOutcome] = field(default_factory=list)
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0
    latency_ms: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "recipe_name": self.recipe_name,
            "session_id": self.session_id,
            "status": self.status,
            "total_tokens": self.total_tokens,
            "estimated_cost_usd": round(self.estimated_cost_usd, 6),
            "latency_ms": self.latency_ms,
            "error": self.error,
            "step_outcomes": [s.to_dict() for s in self.step_outcomes],
        }


def render_recipe_template(text: str, params: dict[str, str]) -> str:
    def _sub(match: re.Match[str]) -> str:
        key = match.group(1)
        return params.get(key, match.group(0))

    return _PARAM_RE.sub(_sub, text)


def _safe_nonneg_int(val: Any, *, field_name: str, cap: int | None = None) -> int:
    if val is None or val == "":
        return 0
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        raise ValueError(f"Recipe field '{field_name}' must be an integer.")
    try:
        parsed = int(val)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Recipe field '{field_name}' must be an integer.") from exc
    parsed = max(0, parsed)
    return min(cap, parsed) if cap is not None else parsed


def _safe_verify_timeout(val: Any, *, default: int = 90) -> int:
    if val is None or val == "":
        return default
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        raise ValueError("Recipe field 'verify_timeout' must be an integer.")
    try:
        parsed = int(val)
    except (ValueError, TypeError) as exc:
        raise ValueError("Recipe field 'verify_timeout' must be an integer.") from exc
    return max(5, min(600, parsed))


def _clip_verify_output(text: str, max_chars: int = 4000) -> str:
    """Head+tail clipping preserving 1,000 chars head + 2,800 chars tail (pytest tracebacks)."""
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars < 200:
        return text[:max_chars]
    if max_chars == 4000:
        head_len = 1000
        tail_len = 2800
    else:
        head_len = max(40, int(max_chars * 0.25))
        tail_len = max(80, int(max_chars * 0.70))
    omitted = len(text) - head_len - tail_len
    if omitted <= 0:
        return text
    marker = f"\n... [{omitted} chars omitted] ...\n"
    if head_len + tail_len + len(marker) > max_chars:
        excess = head_len + tail_len + len(marker) - max_chars
        head_len = max(20, head_len - excess // 2)
        tail_len = max(40, tail_len - (excess - excess // 2))
        omitted = max(0, len(text) - head_len - tail_len)
        marker = f"\n... [{omitted} chars omitted] ...\n"
    return text[:head_len] + marker + text[-tail_len:]


def parse_recipe_yaml(raw: str, *, default_name: str = "recipe", source: str = "file", path: str = "") -> RecipeSpec:
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError("Recipe YAML must be a mapping object.")
    name = str(data.get("name") or default_name).strip().lower()
    if not _RECIPE_SLUG_RE.match(name):
        raise ValueError(f"Invalid recipe name '{name}'. Use lowercase letters, digits, '-' or '_'.")
    desc = str(data.get("description") or f"Workflow recipe '{name}'").strip()
    mode = str(data.get("mode") or "code").strip().lower()

    raw_params = data.get("parameters")
    if raw_params is not None and not isinstance(raw_params, list):
        raise ValueError(f"Recipe '{name}' field 'parameters' must be a list.")
    params: list[RecipeParameter] = []
    for item in raw_params or []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        params.append(
            RecipeParameter(
                name=str(item["name"]).strip(),
                description=str(item.get("description") or "").strip(),
                required=bool(item.get("required", False)),
                default="" if item.get("default") is None else str(item.get("default")),
            )
        )

    raw_steps = data.get("steps")
    if raw_steps is not None and not isinstance(raw_steps, list):
        raise ValueError(f"Recipe '{name}' field 'steps' must be a list.")
    steps: list[RecipeStep] = []
    for idx, st in enumerate(raw_steps or [], start=1):
        if isinstance(st, str) and st.strip():
            steps.append(RecipeStep(id=f"step_{idx}", prompt=st.strip()))
        elif isinstance(st, dict) and str(st.get("prompt") or "").strip():
            ids = st.get("required_task_ids", [])
            required = st.get("require_verification", False)
            if not isinstance(ids, list) or not all(isinstance(i, str) and i.strip() for i in ids):
                raise ValueError("required_task_ids must be a list of task IDs")
            if not isinstance(required, bool):
                raise ValueError("require_verification must be boolean")
            steps.append(
                RecipeStep(
                    required_task_ids=ids,
                    require_verification=required,
                    id=str(st.get("id") or f"step_{idx}").strip(),
                    prompt=str(st["prompt"]).strip(),
                    mode=str(st.get("mode") or "").strip().lower(),
                    verify_cmd=str(st.get("verify_cmd") or "").strip(),
                    verify_timeout=_safe_verify_timeout(st.get("verify_timeout"), default=90),
                    max_steps=_safe_nonneg_int(st.get("max_steps", 0), field_name="max_steps"),
                    max_retries=_safe_nonneg_int(
                        st.get("max_retries", st.get("verify_retries", 0)),
                        field_name="max_retries",
                        cap=5,
                    ),
                )
            )
    if not steps:
        raise ValueError(f"Recipe '{name}' must define at least one step with a prompt.")
    return RecipeSpec(
        name=name,
        description=desc,
        steps=steps,
        parameters=params,
        mode=mode,
        source=source,
        path=path,
    )


BUILTIN_RECIPES: tuple[RecipeSpec, ...] = (
    RecipeSpec(
        name="code-review",
        description="Two-stage read-only security & architecture review pipeline.",
        mode="ask",
        source="builtin",
        parameters=[
            RecipeParameter(name="target", description="File or directory scope", required=False, default="."),
        ],
        steps=[
            RecipeStep(
                id="inspect",
                prompt="Inspect `{{target}}` using `repo_map`, `lsp_diagnostics`, and `read_file`. Summarize architecture and high-risk areas.",
                mode="ask",
            ),
            RecipeStep(
                id="audit",
                prompt="Based on your inspection of `{{target}}`, output prioritized `[CRITICAL]`/`[WARN]`/`[SUGGESTION]` findings with exact `file:line` references.",
                mode="ask",
            ),
        ],
    ),
    RecipeSpec(
        name="bug-fix-verify",
        description="Reproduce, fix, and deterministically verify a target module.",
        mode="debug",
        source="builtin",
        parameters=[
            RecipeParameter(name="target", description="Target module or issue description", required=True),
            RecipeParameter(name="test_cmd", description="Verification command", required=False, default="python -m pytest -q"),
        ],
        steps=[
            RecipeStep(
                id="diagnose_and_fix",
                prompt="Diagnose and apply the minimal root-cause fix for: {{target}}. Verify with `{{test_cmd}}`.",
                mode="debug",
                verify_cmd="{{test_cmd}}",
            ),
        ],
    ),
)


class RecipeRegistry:
    """Discovers built-in -> enabled plugin recipes -> workspace `.forge/recipes/*.yaml`."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        extra_plugin_dirs: list[Path] | list[str] | None = None,
    ) -> None:
        self.workspace_root = workspace_root.resolve()
        self.recipes_dir = self.workspace_root / ".forge" / "recipes"
        self.extra_plugin_dirs = extra_plugin_dirs

    def _plugin_recipe_files(self) -> list[Path]:
        files: list[Path] = []
        for component in _plugin_component_paths("recipes", self.extra_plugin_dirs):
            try:
                if component.is_file():
                    if component.suffix.lower() not in {".yaml", ".yml"}:
                        continue
                    candidates = [component]
                    base_dir = component.parent
                elif component.is_dir():
                    candidates = sorted(
                        [p for p in component.glob("*.yaml") if p.is_file()]
                        + [p for p in component.glob("*.yml") if p.is_file()]
                    )
                    base_dir = component
                else:
                    continue
            except OSError:
                continue
            for fp in candidates:
                try:
                    safe_fp = resolve_safe_path(base_dir, fp.name)
                    if safe_fp.is_file():
                        files.append(safe_fp)
                except (OSError, PermissionError):
                    continue
        return files

    def list_recipes(self) -> list[RecipeSpec]:
        merged: dict[str, RecipeSpec] = {r.name: r for r in BUILTIN_RECIPES}
        for safe_fp in self._plugin_recipe_files():
            try:
                raw = safe_fp.read_text(encoding="utf-8", errors="replace")
                spec = parse_recipe_yaml(
                    raw, default_name=safe_fp.stem, source="plugin", path=str(safe_fp)
                )
                merged[spec.name] = spec
            except (OSError, PermissionError, ValueError, TypeError, yaml.YAMLError):
                continue
        if self.recipes_dir.is_dir():
            for fp in sorted(list(self.recipes_dir.glob("*.yaml")) + list(self.recipes_dir.glob("*.yml"))):
                try:
                    safe_fp = resolve_safe_path(self.recipes_dir, fp.name)
                    if not safe_fp.is_file():
                        continue
                    raw = safe_fp.read_text(encoding="utf-8", errors="replace")
                    spec = parse_recipe_yaml(raw, default_name=safe_fp.stem, source="workspace", path=str(safe_fp))
                    merged[spec.name] = spec
                except (OSError, PermissionError, ValueError, TypeError, yaml.YAMLError):
                    continue
        order = {"workspace": 0, "plugin": 1}
        return sorted(merged.values(), key=lambda r: (order.get(r.source, 2), r.name))

    def get(self, name_or_path: str, *, allow_arbitrary_path: bool = False) -> RecipeSpec | None:
        raw_ref = (name_or_path or "").strip()
        if not raw_ref:
            return None
        if allow_arbitrary_path:
            candidate = Path(raw_ref)
            if candidate.is_file():
                raw = candidate.read_text(encoding="utf-8", errors="replace")
                return parse_recipe_yaml(raw, default_name=candidate.stem, source="file", path=str(candidate.resolve()))
        slug = raw_ref.lower()
        if not _RECIPE_SLUG_RE.match(slug):
            return None
        for r in self.list_recipes():
            if r.name == slug:
                return r
        return None


def _resolve_recipe_permission_mode(
    permission_mode: str | None,
    auto_approve: bool,
    cfg: Settings,
) -> str:
    """Resolve the effective permission mode without ever escalating to turbo.

    Scheduled callers pass ``permission_mode`` explicitly (strict/default/auto).
    Legacy callers without it keep backward-compatible mapping: auto_approve=True
    maps to ``auto`` (never turbo); auto_approve=False inherits the configured
    mode when it is one of the three allowed modes, otherwise fail-closed default.
    """
    if permission_mode is not None:
        if not isinstance(permission_mode, str):
            raise ValueError(
                "permission_mode must be one of strict, default, auto (turbo is forbidden)."
            )
        mode = permission_mode.strip().lower()
        if mode not in _RECIPE_PERMISSION_MODES:
            raise ValueError(
                f"permission_mode '{permission_mode}' is not allowed for recipes "
                "(turbo is forbidden; allowed: strict, default, auto)."
            )
        return mode
    if auto_approve:
        return "auto"
    raw = str(getattr(cfg, "forge_permission_mode", "default") or "default").strip().lower()
    return raw if raw in _RECIPE_PERMISSION_MODES else "default"


def _resolve_recipe_cost_budget(max_cost_usd: float | None, cfg: Settings) -> float:
    raw = max_cost_usd if max_cost_usd is not None else getattr(cfg, "forge_max_cost_usd", 0.0)
    try:
        budget = float(raw or 0.0)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if not math.isfinite(budget) or budget <= 0.0:
        return 0.0
    return budget


def _is_plugin_recipe(recipe: RecipeSpec) -> bool:
    if str(recipe.source or "").strip().lower() == "plugin":
        return True
    raw_path = str(recipe.path or "").strip()
    if not raw_path:
        return False
    try:
        recipe_path = Path(raw_path).resolve()
        for base in _plugin_component_paths("recipes"):
            base_path = Path(base).resolve()
            if recipe_path == base_path or recipe_path.is_relative_to(base_path):
                return True
    except Exception:
        pass
    return False


def _recheck_plugin_verify_cmd(recipe: RecipeSpec, command: str) -> list[str]:
    """Re-validate a plugin recipe's rendered verify_cmd at run time (fail-closed)."""
    if not command or not _is_plugin_recipe(recipe):
        return []
    try:
        from forge_agent.core.plugins import _check_recipe_verify_cmd
    except Exception as exc:
        return [f"plugin verify_cmd validator unavailable: {type(exc).__name__}"]
    try:
        problems = _check_recipe_verify_cmd(command)
    except Exception as exc:
        return [f"plugin verify_cmd validation failed: {type(exc).__name__}"]
    if not isinstance(problems, (list, tuple)):
        return ["plugin verify_cmd validation returned an invalid result"]
    return [str(problem) for problem in problems if str(problem).strip()]


async def run_recipe(
    recipe: RecipeSpec,
    *,
    params: dict[str, str] | None,
    cfg: Settings,
    llm: LLMClient,
    sandbox: SandboxBackend,
    store: SessionStore,
    auto_approve: bool = True,
    permission_mode: str | None = None,
    max_cost_usd: float | None = None,
    explorer_llm: LLMClient | None = None,
    reviewer_llm: LLMClient | None = None,
    worker_llm: LLMClient | None = None,
    compactor_llm: LLMClient | None = None,
    mcp_manager: Any | None = None,
) -> RecipeRunResult:
    """Execute a multi-stage YAML Recipe sequentially inside one shared session."""
    t0 = time.perf_counter()
    resolved_params = recipe.resolve_params(params)
    effective_permission_mode = _resolve_recipe_permission_mode(
        permission_mode,
        auto_approve,
        cfg,
    )
    cost_budget = _resolve_recipe_cost_budget(max_cost_usd, cfg)
    require_edits_approval = effective_permission_mode != "auto"

    session = store.create_session(
        workspace=str(sandbox.workspace_root),
        title=f"Recipe: {recipe.name}",
        sandbox_mode=sandbox.mode,
        provider=cfg.forge_provider,
        model=llm.model,
    )

    async def _auto_resolve(_req: dict[str, Any]) -> ApprovalResult:
        # Recipe runs are unattended: never auto-approve a REQUIRE_APPROVAL request.
        return ApprovalResult(
            approved=False,
            comment="Unattended recipe runner: interactive approval is unavailable.",
        )

    outcomes: list[RecipeStepOutcome] = []
    total_tokens = 0
    total_cost = 0.0
    overall_status = "completed"
    overall_error = ""

    for step_spec in recipe.steps:
        if cost_budget > 0.0 and total_cost >= cost_budget - 1e-12:
            overall_status = "failed"
            overall_error = "max_cost_usd_exceeded"
            break
        rendered_prompt = render_recipe_template(step_spec.prompt, resolved_params)
        step_mode = step_spec.mode or recipe.mode or "code"
        rendered_verify_cmd = (
            render_recipe_template(step_spec.verify_cmd, resolved_params)
            if step_spec.verify_cmd
            else ""
        )
        plugin_problems = _recheck_plugin_verify_cmd(recipe, rendered_verify_cmd)
        if plugin_problems:
            verify_out = redact_text(
                "Plugin recipe verification command blocked by secondary validation: "
                + "; ".join(plugin_problems)
            )[:4000]
            outcomes.append(
                RecipeStepOutcome(
                    step_id=step_spec.id,
                    status="verify_failed",
                    final_answer="",
                    agent_steps=0,
                    tokens=0,
                    cost_usd=0.0,
                    verify_exit_code=-1,
                    verify_output=verify_out,
                    attempts=0,
                    acceptance="failed",
                    revision="",
                )
            )
            overall_status = "failed"
            overall_error = "plugin_verify_cmd_blocked"
            break
        harness, _ = assemble_harness(
            cfg=cfg,
            llm=llm,
            sandbox=sandbox,
            store=store,
            approvals=ApprovalManager(store=store),
            require_approval_for_edits=require_edits_approval,
            permission_mode=effective_permission_mode,
            agent_mode=step_mode,
            session_id=session["id"],
            explorer_llm=explorer_llm,
            reviewer_llm=reviewer_llm,
            worker_llm=worker_llm,
            compactor_llm=compactor_llm,
            mcp_manager=mcp_manager,
        )
        if step_spec.max_steps > 0:
            harness.max_steps = step_spec.max_steps
        if cost_budget > 0.0:
            harness.max_cost_usd = max(0.0, cost_budget - total_cost)

        step_tokens = 0
        step_cost = 0.0
        step_agent_steps = 0
        verify_exit: int | None = None
        verify_out = ""
        st_status = "failed"
        final_answer = ""
        acceptance = "failed"
        revision = ""
        attempts = 0
        current_prompt = rendered_prompt
        max_attempts = 1 + max(0, step_spec.max_retries)

        while attempts < max_attempts:
            if cost_budget > 0.0:
                remaining_budget = cost_budget - (total_cost + step_cost)
                if remaining_budget <= 1e-12:
                    st_status = "failed"
                    overall_error = "max_cost_usd_exceeded"
                    break
                harness.max_cost_usd = remaining_budget
            attempts += 1
            res = await harness.run(
                session_id=session["id"],
                user_input=current_prompt,
                inline_approval_resolver=_auto_resolve,
                required_task_ids=step_spec.required_task_ids,
                require_verification=step_spec.require_verification and not step_spec.verify_cmd,
            )
            if res.status == "cancelled":
                raise asyncio.CancelledError("Recipe execution cancelled")
            acceptance, revision = res.acceptance, res.revision
            step_tokens += int(res.total_tokens or 0)
            step_cost = round(step_cost + float(res.estimated_cost_usd or 0.0), 6)
            step_agent_steps += int(res.steps or 0)
            final_answer = res.final_answer
            st_status = "completed" if res.status == "completed" else "failed"
            cumulative_cost = total_cost + step_cost
            if res.status == "budget_exceeded" or (
                cost_budget > 0.0 and cumulative_cost > cost_budget + 1e-12
            ):
                st_status = "failed"
                overall_error = "max_cost_usd_exceeded"
                break
            if st_status != "completed" or not step_spec.verify_cmd:
                break

            vcmd = render_recipe_template(step_spec.verify_cmd, resolved_params)
            plugin_problems = _recheck_plugin_verify_cmd(recipe, vcmd)
            if plugin_problems:
                verify_exit = -1
                verify_out = redact_text(
                    "Plugin recipe verification command blocked by secondary validation: "
                    + "; ".join(plugin_problems)
                )[:4000]
                st_status = "verify_failed"
                overall_error = "plugin_verify_cmd_blocked"
                break
            data_dir = cfg.resolved_db_path().parent
            perm_store = PermissionRuleStore(data_dir / "permissions.json")
            active_mode = ModeRegistry(sandbox.workspace_root).get(step_mode)
            verify_policy = SecurityPolicyHook(
                require_approval_for_edits=require_edits_approval,
                plan_only=active_mode.read_only,
                permission_mode=effective_permission_mode,
                permission_store=perm_store,
                deny_data_dirs=(data_dir,),
                is_windows=bool(sandbox.mode == "local" and sys.platform == "win32"),
                workspace_root=Path(sandbox.workspace_root).resolve(),
            )
            vdecision = verify_policy.evaluate("run_bash", {"command": vcmd})
            # Scheduled / explicit-permission runs are unattended and must fail closed on
            # REQUIRE_APPROVAL; legacy direct run_recipe(auto_approve=True, permission_mode=None)
            # keeps its historical non-interactive verify behavior while still using "auto"
            # (never escalating to "turbo") for the policy evaluation itself.
            _unattended_explicit = permission_mode is not None or not auto_approve
            if vdecision.action == HookAction.DENY or (
                vdecision.action == HookAction.REQUIRE_APPROVAL and _unattended_explicit
            ):
                verify_exit = -1
                verify_out = redact_text(
                    f"Verification command blocked by security policy ({vdecision.action.value}): {vdecision.reason}"
                )
                st_status = "verify_failed"
                break
            before = await workspace_revision(sandbox.workspace_root)
            verify_timeout = max(5, min(600, int(step_spec.verify_timeout or 90)))
            try:
                vres = await sandbox.run_command(vcmd, timeout=verify_timeout)
            except Exception as exc:
                verify_exit = -1
                verify_out = redact_text(f"Verification command failed to execute: {exc}")[:4000]
                st_status = "verify_failed"
                break
            verify_exit = vres.exit_code
            raw_verify_out = redact_text(
                ((vres.stdout or "") + ("\n" + vres.stderr if vres.stderr else "")).strip()
            )
            verify_out = _clip_verify_output(raw_verify_out, max_chars=4000)
            if not before or before != await workspace_revision(sandbox.workspace_root):
                verify_out = "Workspace changed or could not be fingerprinted"
                st_status = "verify_failed"
                break
            if vres.exit_code == 0 and not vres.timed_out:
                acceptance, revision = "verified", before
                st_status = "completed"
                break
            st_status = "verify_failed"
            if attempts < max_attempts:
                if cost_budget > 0.0 and (total_cost + step_cost) >= cost_budget - 1e-12:
                    overall_error = "max_cost_usd_exceeded"
                    break
                current_prompt = (
                    f"Verification command `{vcmd}` failed (exit={vres.exit_code}). "
                    f"Diagnose and fix the issue based on this output:\n{verify_out}"
                )

        total_tokens += step_tokens
        total_cost = round(total_cost + step_cost, 6)

        outcomes.append(
            RecipeStepOutcome(
                step_id=step_spec.id,
                status=st_status,
                final_answer=final_answer,
                agent_steps=step_agent_steps,
                tokens=step_tokens,
                cost_usd=step_cost,
                verify_exit_code=verify_exit,
                verify_output=verify_out,
                attempts=attempts,
                acceptance="failed" if st_status == "verify_failed" else acceptance,
                revision=revision if st_status == "completed" else "",
            )
        )
        if st_status != "completed":
            overall_status = "failed"
            break

    return RecipeRunResult(
        recipe_name=recipe.name,
        session_id=session["id"],
        status=overall_status,
        step_outcomes=outcomes,
        total_tokens=total_tokens,
        estimated_cost_usd=round(total_cost, 6),
        latency_ms=int((time.perf_counter() - t0) * 1000),
        error=overall_error,
    )
