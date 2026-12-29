"""Rule Provenance, Directory-Scoped Instructions, Change Diffing & Cache Explanation (v0.55 R1/R2).

Single source of truth for discovering, ordering, budgeting, rendering, and explaining every
instruction/rule layer sent to the LLM:
  1. Global user memory (`~/.forge/FORGE.md`)                  -> workspace_prefix (KV-cache frozen)
  2. Project root instructions (`FORGE.md` > `AGENTS.md`)      -> workspace_prefix (KV-cache frozen)
  3. Workspace always-on rules (`.forge/rules/*.md` alwaysOn)  -> workspace_prefix (KV-cache frozen)
  4. Workspace conditional rules (`.forge/rules/*.md` scoped)  -> turn_tail (dynamic per turn)
  5. Subdirectory instructions (`<dir>/FORGE.md` > `AGENTS.md`)-> turn_tail (dynamic per turn)

Every discovered source is recorded with its deterministic loading order, scope, injection target,
exact status (`loaded` / `truncated` / `skipped`), human-readable reason, matched triggers,
character accounting, and canonical content SHA-256 (never leaking raw secrets).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.memory import resolve_global_memory_path
from forge_agent.core.rules import (
    _RULE_SLUG_RE,
    ScopedRule,
    _glob_match,
    parse_rule_markdown,
    strip_dot_slash,
)
from forge_agent.sandbox.base import resolve_safe_path

_PATH_TOKEN_RE = re.compile(r"(?:^|[\s`\"'(\[,])([A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+)")


def _sha256_text(text: str) -> str:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _extract_prompt_paths(prompt: str) -> set[str]:
    """Extract POSIX-like relative file/dir hints mentioned in a user prompt (preserving dot-dirs like `.github/`)."""
    found: set[str] = set()
    if not prompt:
        return found
    normalized = prompt.replace("\\", "/")
    for match in _PATH_TOKEN_RE.finditer(normalized):
        cand = strip_dot_slash(match.group(1).strip()).rstrip(".,;:!?`\"')]:")
        if cand and "://" not in cand:
            found.add(cand)
    return found


@dataclass(slots=True)
class RuleSourceEntry:
    order: int
    id: str
    layer: str
    layer_label: str
    source_path: str
    title: str
    scope: str
    injection_target: str  # "workspace_prefix" | "turn_tail" | "none"
    status: str  # "loaded" | "truncated" | "skipped"
    reason: str
    matched_by: list[str] = field(default_factory=list)
    raw_chars: int = 0
    included_chars: int = 0
    budget_chars: int = 0
    content_sha256: str = ""
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "order": self.order,
            "id": self.id,
            "layer": self.layer,
            "layer_label": self.layer_label,
            "source_path": self.source_path,
            "title": self.title,
            "scope": self.scope,
            "injection_target": self.injection_target,
            "status": self.status,
            "reason": self.reason,
            "matched_by": list(self.matched_by),
            "raw_chars": self.raw_chars,
            "included_chars": self.included_chars,
            "budget_chars": self.budget_chars,
            "content_sha256": self.content_sha256,
            "description": self.description,
        }


@dataclass(slots=True)
class RuleResolution:
    entries: list[RuleSourceEntry]
    project_memory_block: str
    always_rules_block: str
    conditional_rules_block: str
    directory_rules_block: str
    matched_conditional_rules: list[ScopedRule]
    prefix_rule_digest: str
    tail_rule_digest: str

    @property
    def tail_rules_block(self) -> str:
        parts = [p for p in (self.conditional_rules_block, self.directory_rules_block) if p]
        return "\n\n".join(parts)

    def to_report(self) -> dict[str, Any]:
        entry_dicts = [e.to_dict() for e in self.entries]
        loaded = sum(1 for e in self.entries if e.status == "loaded")
        truncated = sum(1 for e in self.entries if e.status == "truncated")
        skipped = sum(1 for e in self.entries if e.status == "skipped")
        prefix_chars = sum(e.included_chars for e in self.entries if e.injection_target == "workspace_prefix")
        tail_chars = sum(e.included_chars for e in self.entries if e.injection_target == "turn_tail")
        return {
            "entries": entry_dicts,
            "summary": {
                "total": len(self.entries),
                "loaded": loaded,
                "truncated": truncated,
                "skipped": skipped,
                "active": loaded + truncated,
                "prefix_chars": prefix_chars,
                "tail_chars": tail_chars,
            },
            "prefix_rule_digest": self.prefix_rule_digest,
            "tail_rule_digest": self.tail_rule_digest,
            "snapshot": build_rule_snapshot(self),
        }


def _match_scoped_rule_reasons(
    rule: ScopedRule,
    *,
    prompt: str = "",
    file_paths: list[str] | set[str] = (),
) -> list[str]:
    reasons: list[str] = []
    if rule.always_apply:
        return ["alwaysApply"]
    if rule.keywords and prompt:
        low = prompt.lower()
        for kw in rule.keywords:
            if kw.lower() in low:
                reasons.append(f"keyword:{kw}")
    if rule.globs and file_paths:
        for fp in sorted({strip_dot_slash(str(p)) for p in file_paths if str(p).strip()}):
            for pat in rule.globs:
                norm_pat = strip_dot_slash(pat)
                if _glob_match(fp, norm_pat):
                    reasons.append(f"glob:{pat} -> {fp}")
                    break
    return reasons


def _format_rule_header(rule: ScopedRule) -> str:
    meta: list[str] = []
    if rule.globs:
        meta.append("globs=" + ",".join(rule.globs))
    if rule.keywords:
        meta.append("keywords=" + ",".join(rule.keywords))
    tag = f" ({'; '.join(meta)})" if meta else ""
    return f"### Rule: {rule.name}{tag}\n"


def _format_rule_section(rule: ScopedRule) -> str:
    return f"{_format_rule_header(rule)}{rule.body}"


def discover_subdir_instruction_files(workspace_root: Path) -> list[tuple[str, str, Path]]:
    """Return sorted `(rel_dir, filename, full_path)` for nested `<dir>/FORGE.md` & `<dir>/AGENTS.md`."""
    ws = workspace_root.resolve() if workspace_root.exists() else workspace_root
    if not ws.exists():
        return []
    found: list[tuple[str, str, Path]] = []
    for rel, full_path in iter_workspace_files(ws):
        if "/" not in rel:
            continue
        name = full_path.name
        if name not in {"FORGE.md", "AGENTS.md"}:
            continue
        rel_dir = rel.rsplit("/", 1)[0]
        found.append((rel_dir, name, full_path))
    # Shallowest directory first, then alphabetical; within the same directory FORGE.md before AGENTS.md
    found.sort(key=lambda item: (item[0].count("/"), item[0], 0 if item[1] == "FORGE.md" else 1))
    return found


_discover_subdirectory_instruction_files = discover_subdir_instruction_files


def resolve_effective_rules(
    workspace_root: Path,
    *,
    prompt: str = "",
    file_paths: list[str] | set[str] = (),
    use_personal_context: bool = True,
    global_memory_path: str | Path | None = None,
    max_global_chars: int = 4000,
    max_project_chars: int = 12000,
    max_always_chars: int = 3000,
    max_conditional_chars: int = 3000,
    max_directory_chars: int = 3000,
    discovered_subdir_files: list[tuple[str, str, Path]] | None = None,
) -> RuleResolution:
    """Resolve all 5 rule/instruction layers in exact loading order with full provenance."""
    ws = workspace_root.resolve() if workspace_root.exists() else workspace_root
    entries: list[RuleSourceEntry] = []
    order = 0

    def _next_order() -> int:
        nonlocal order
        order += 1
        return order

    # ---------- Layer 1 & 2: Global user memory + Project root FORGE.md / AGENTS.md ----------
    memory_sections: list[str] = []

    g_path = resolve_global_memory_path(global_memory_path)
    if g_path.is_file():
        if not use_personal_context:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id="global:FORGE.md",
                    layer="global_memory",
                    layer_label="全局用户记忆",
                    source_path="~/.forge/FORGE.md",
                    title="~/.forge/FORGE.md",
                    scope="全局 (~/.forge)",
                    injection_target="none",
                    status="skipped",
                    reason="当前模式已关闭个人上下文（use_personal_context=false），已跳过全局记忆",
                    budget_chars=max_global_chars,
                )
            )
        else:
            try:
                g_raw = g_path.read_text(encoding="utf-8", errors="replace").strip()
            except OSError as exc:
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id="global:FORGE.md",
                        layer="global_memory",
                        layer_label="全局用户记忆",
                        source_path="~/.forge/FORGE.md",
                        title="~/.forge/FORGE.md",
                        scope="全局 (~/.forge)",
                        injection_target="none",
                        status="skipped",
                        reason=f"读取失败: {exc}",
                        budget_chars=max_global_chars,
                    )
                )
            else:
                if not g_raw:
                    entries.append(
                        RuleSourceEntry(
                            order=_next_order(),
                            id="global:FORGE.md",
                            layer="global_memory",
                            layer_label="全局用户记忆",
                            source_path="~/.forge/FORGE.md",
                            title="~/.forge/FORGE.md",
                            scope="全局 (~/.forge)",
                            injection_target="none",
                            status="skipped",
                            reason="文件内容为空，已跳过",
                            budget_chars=max_global_chars,
                        )
                    )
                else:
                    is_trunc = len(g_raw) > max_global_chars
                    clipped = g_raw[:max_global_chars] + ("\n... [truncated]" if is_trunc else "")
                    memory_sections.append(f"[Global User Memory (~/.forge/FORGE.md)]\n{clipped}")
                    entries.append(
                        RuleSourceEntry(
                            order=_next_order(),
                            id="global:FORGE.md",
                            layer="global_memory",
                            layer_label="全局用户记忆",
                            source_path="~/.forge/FORGE.md",
                            title="~/.forge/FORGE.md",
                            scope="全局 (~/.forge)",
                            injection_target="workspace_prefix",
                            status="truncated" if is_trunc else "loaded",
                            reason=(
                                f"全局用户记忆已加载至静态前缀，因超过 {max_global_chars} 字符上限已截断尾部"
                                if is_trunc
                                else "全局用户记忆优先加载并冻结在会话静态前缀"
                            ),
                            matched_by=["global"],
                            raw_chars=len(g_raw),
                            included_chars=min(len(g_raw), max_global_chars),
                            budget_chars=max_global_chars,
                            content_sha256=_sha256_text(g_raw),
                        )
                    )

    if ws.exists():
        project_winner: str | None = None
        for fname in ("FORGE.md", "AGENTS.md"):
            cand = ws / fname
            if not cand.is_file():
                continue
            if not use_personal_context:
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"project:{fname}",
                        layer="project_memory",
                        layer_label="项目根指令",
                        source_path=fname,
                        title=fname,
                        scope="项目根 (*)",
                        injection_target="none",
                        status="skipped",
                        reason="当前模式已关闭个人/项目记忆上下文（use_personal_context=false）",
                        budget_chars=max_project_chars,
                    )
                )
                continue
            try:
                raw = resolve_safe_path(ws, fname).read_text(encoding="utf-8", errors="replace").strip()
            except OSError as exc:
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"project:{fname}",
                        layer="project_memory",
                        layer_label="项目根指令",
                        source_path=fname,
                        title=fname,
                        scope="项目根 (*)",
                        injection_target="none",
                        status="skipped",
                        reason=f"读取失败: {exc}",
                        budget_chars=max_project_chars,
                    )
                )
                continue
            if not raw:
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"project:{fname}",
                        layer="project_memory",
                        layer_label="项目根指令",
                        source_path=fname,
                        title=fname,
                        scope="项目根 (*)",
                        injection_target="none",
                        status="skipped",
                        reason="文件内容为空，已跳过",
                        budget_chars=max_project_chars,
                    )
                )
                continue
            if project_winner is not None:
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"project:{fname}",
                        layer="project_memory",
                        layer_label="项目根指令",
                        source_path=fname,
                        title=fname,
                        scope="项目根 (*)",
                        injection_target="none",
                        status="skipped",
                        reason=f"已被同级更高优先级的 {project_winner} 覆盖（项目根指令仅生效一份）",
                        raw_chars=len(raw),
                        included_chars=0,
                        budget_chars=max_project_chars,
                        content_sha256=_sha256_text(raw),
                    )
                )
                continue
            project_winner = fname
            is_trunc = len(raw) > max_project_chars
            clipped = raw[:max_project_chars] + ("\n... [truncated]" if is_trunc else "")
            memory_sections.append(f"[Project Instructions ({fname})]\n{clipped}")
            reason = (
                f"项目根指令 {fname} 已注入会话静态前缀，因超过 {max_project_chars} 字符上限已截断尾部"
                if is_trunc
                else (
                    "项目根 FORGE.md 优先级高于 AGENTS.md，已注入会话静态前缀"
                    if fname == "FORGE.md"
                    else "项目根未配置有效 FORGE.md，已加载 AGENTS.md 至会话静态前缀"
                )
            )
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"project:{fname}",
                    layer="project_memory",
                    layer_label="项目根指令",
                    source_path=fname,
                    title=fname,
                    scope="项目根 (*)",
                    injection_target="workspace_prefix",
                    status="truncated" if is_trunc else "loaded",
                    reason=reason,
                    matched_by=[f"project_root:{fname}"],
                    raw_chars=len(raw),
                    included_chars=min(len(raw), max_project_chars),
                    budget_chars=max_project_chars,
                    content_sha256=_sha256_text(raw),
                )
            )

    project_memory_block = "\n\n".join(memory_sections)

    # ---------- Layer 3 & 4: Workspace `.forge/rules/*.md` (alwaysApply + conditional) ----------
    rules_dir = ws / ".forge" / "rules"
    always_candidates: list[ScopedRule] = []
    cond_candidates: list[ScopedRule] = []
    skipped_rule_files: list[tuple[str, str, str]] = []  # (rel_path, title, reason)

    if rules_dir.is_dir():
        for fp in sorted(rules_dir.glob("*.md")):
            rel_rule = f".forge/rules/{fp.name}"
            slug = fp.stem.lower()
            if not _RULE_SLUG_RE.match(slug):
                skipped_rule_files.append(
                    (rel_rule, fp.name, "文件名不符合规则命名规范（仅允许小写字母、数字、-、_，长度不超过 49）")
                )
                continue
            try:
                safe_fp = resolve_safe_path(rules_dir, fp.name)
                if not safe_fp.is_file():
                    skipped_rule_files.append((rel_rule, slug, "目标不是常规文件，已跳过"))
                    continue
                raw = safe_fp.read_text(encoding="utf-8", errors="replace")
            except (OSError, PermissionError) as exc:
                skipped_rule_files.append((rel_rule, slug, f"路径越界或无法读取: {exc}"))
                continue
            parsed = parse_rule_markdown(slug, raw, safe_fp)
            if not parsed.body:
                skipped_rule_files.append((rel_rule, slug, "规则正文为空，已跳过"))
                continue
            if parsed.always_apply:
                always_candidates.append(parsed)
            else:
                cond_candidates.append(parsed)

    # Layer 3: Always-on rules (exact same budget algorithm as format_rules_block)
    always_parts: list[str] = ["[Workspace Always-On Rules]"] if always_candidates else []
    always_total = len(always_parts[0]) if always_parts else 0
    always_exhausted = False
    for rule in always_candidates:
        header = _format_rule_header(rule)
        section = f"{header}{rule.body}"
        sep_len = 2 if always_parts else 0
        rel_path = f".forge/rules/{Path(rule.path).name}"
        if always_exhausted:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"rule:{rule.name}",
                    layer="always_rule",
                    layer_label="常驻规则 (.forge/rules)",
                    source_path=rel_path,
                    title=rule.name,
                    scope="常驻 (alwaysApply=true)",
                    injection_target="none",
                    status="skipped",
                    reason=f"常驻规则总预算（{max_always_chars} 字符）已耗尽，该规则被跳过",
                    matched_by=["alwaysApply"],
                    raw_chars=len(rule.body),
                    included_chars=0,
                    budget_chars=max_always_chars,
                    content_sha256=_sha256_text(rule.body),
                    description=rule.description,
                )
            )
            continue
        if always_total + sep_len + len(section) > max_always_chars:
            remaining = max(0, max_always_chars - always_total - sep_len - 24)
            body_remaining = remaining - len(header)
            always_exhausted = True
            if remaining > 60 and body_remaining > 20:
                clipped_body = rule.body[:body_remaining]
                clipped_sec = f"{header}{clipped_body}\n... [truncated]"
                always_parts.append(clipped_sec)
                always_total += sep_len + len(clipped_sec)
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"rule:{rule.name}",
                        layer="always_rule",
                        layer_label="常驻规则 (.forge/rules)",
                        source_path=rel_path,
                        title=rule.name,
                        scope="常驻 (alwaysApply=true)",
                        injection_target="workspace_prefix",
                        status="truncated",
                        reason=f"配置了 alwaysApply=true，但超出 {max_always_chars} 字符常驻规则总预算，已截断尾部后注入静态前缀",
                        matched_by=["alwaysApply"],
                        raw_chars=len(rule.body),
                        included_chars=len(clipped_body),
                        budget_chars=max_always_chars,
                        content_sha256=_sha256_text(rule.body),
                        description=rule.description,
                    )
                )
            else:
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"rule:{rule.name}",
                        layer="always_rule",
                        layer_label="常驻规则 (.forge/rules)",
                        source_path=rel_path,
                        title=rule.name,
                        scope="常驻 (alwaysApply=true)",
                        injection_target="none",
                        status="skipped",
                        reason=f"超出 {max_always_chars} 字符常驻规则总预算（剩余正文空间不足），已跳过",
                        matched_by=["alwaysApply"],
                        raw_chars=len(rule.body),
                        included_chars=0,
                        budget_chars=max_always_chars,
                        content_sha256=_sha256_text(rule.body),
                        description=rule.description,
                    )
                )
        else:
            always_parts.append(section)
            always_total += sep_len + len(section)
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"rule:{rule.name}",
                    layer="always_rule",
                    layer_label="常驻规则 (.forge/rules)",
                    source_path=rel_path,
                    title=rule.name,
                    scope="常驻 (alwaysApply=true)",
                    injection_target="workspace_prefix",
                    status="loaded",
                    reason="配置了 alwaysApply=true，常驻注入会话静态前缀",
                    matched_by=["alwaysApply"],
                    raw_chars=len(rule.body),
                    included_chars=len(rule.body),
                    budget_chars=max_always_chars,
                    content_sha256=_sha256_text(rule.body),
                    description=rule.description,
                )
            )
    always_rules_block = "\n\n".join(always_parts) if len(always_parts) > 1 else ""

    # Layer 4: Conditional `.forge/rules/*.md` rules
    effective_paths: set[str] = {strip_dot_slash(str(p)) for p in file_paths if str(p).strip()}
    effective_paths.update(_extract_prompt_paths(prompt))

    matched_conditional: list[ScopedRule] = []
    cond_parts: list[str] = ["[Matched Scoped Rules]"]
    cond_total = len(cond_parts[0])
    cond_exhausted = False
    for rule in cond_candidates:
        rel_path = f".forge/rules/{Path(rule.path).name}"
        scope_bits: list[str] = []
        if rule.globs:
            scope_bits.append("globs: " + ", ".join(rule.globs))
        if rule.keywords:
            scope_bits.append("keywords: " + ", ".join(rule.keywords))
        scope_desc = "；".join(scope_bits) if scope_bits else "无触发条件"

        if not rule.globs and not rule.keywords:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"rule:{rule.name}",
                    layer="conditional_rule",
                    layer_label="条件规则 (.forge/rules)",
                    source_path=rel_path,
                    title=rule.name,
                    scope=scope_desc,
                    injection_target="none",
                    status="skipped",
                    reason="未设置 alwaysApply=true，也未配置 globs 或 keywords，不会自动触发",
                    raw_chars=len(rule.body),
                    included_chars=0,
                    budget_chars=max_conditional_chars,
                    content_sha256=_sha256_text(rule.body),
                    description=rule.description,
                )
            )
            continue

        triggers = _match_scoped_rule_reasons(rule, prompt=prompt, file_paths=effective_paths)
        header = _format_rule_header(rule)
        section = f"{header}{rule.body}"
        sep_len = 2 if cond_parts else 0
        if not triggers:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"rule:{rule.name}",
                    layer="conditional_rule",
                    layer_label="条件规则 (.forge/rules)",
                    source_path=rel_path,
                    title=rule.name,
                    scope=scope_desc,
                    injection_target="none",
                    status="skipped",
                    reason="当前对话关键词与涉及文件均未命中该规则条件，已跳过以保持前缀精简",
                    raw_chars=len(rule.body),
                    included_chars=0,
                    budget_chars=max_conditional_chars,
                    content_sha256=_sha256_text(rule.body),
                    description=rule.description,
                )
            )
            continue

        matched_conditional.append(rule)
        if cond_exhausted:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"rule:{rule.name}",
                    layer="conditional_rule",
                    layer_label="条件规则 (.forge/rules)",
                    source_path=rel_path,
                    title=rule.name,
                    scope=scope_desc,
                    injection_target="none",
                    status="skipped",
                    reason=f"虽命中条件（{', '.join(triggers[:3])}），但条件规则总预算（{max_conditional_chars} 字符）已耗尽，已跳过",
                    matched_by=triggers,
                    raw_chars=len(rule.body),
                    included_chars=0,
                    budget_chars=max_conditional_chars,
                    content_sha256=_sha256_text(rule.body),
                    description=rule.description,
                )
            )
            continue
        if cond_total + sep_len + len(section) > max_conditional_chars:
            remaining = max(0, max_conditional_chars - cond_total - sep_len - 24)
            body_remaining = remaining - len(header)
            cond_exhausted = True
            if remaining > 60 and body_remaining > 20:
                clipped_body = rule.body[:body_remaining]
                clipped_sec = f"{header}{clipped_body}\n... [truncated]"
                cond_parts.append(clipped_sec)
                cond_total += sep_len + len(clipped_sec)
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"rule:{rule.name}",
                        layer="conditional_rule",
                        layer_label="条件规则 (.forge/rules)",
                        source_path=rel_path,
                        title=rule.name,
                        scope=scope_desc,
                        injection_target="turn_tail",
                        status="truncated",
                        reason=f"命中条件（{', '.join(triggers[:3])}），但超出 {max_conditional_chars} 字符动态规则总预算，已截断尾部注入本轮尾部",
                        matched_by=triggers,
                        raw_chars=len(rule.body),
                        included_chars=len(clipped_body),
                        budget_chars=max_conditional_chars,
                        content_sha256=_sha256_text(rule.body),
                        description=rule.description,
                    )
                )
            else:
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"rule:{rule.name}",
                        layer="conditional_rule",
                        layer_label="条件规则 (.forge/rules)",
                        source_path=rel_path,
                        title=rule.name,
                        scope=scope_desc,
                        injection_target="none",
                        status="skipped",
                        reason=f"命中条件（{', '.join(triggers[:3])}），但超出 {max_conditional_chars} 字符动态规则总预算（剩余正文空间不足），已跳过",
                        matched_by=triggers,
                        raw_chars=len(rule.body),
                        included_chars=0,
                        budget_chars=max_conditional_chars,
                        content_sha256=_sha256_text(rule.body),
                        description=rule.description,
                    )
                )
        else:
            cond_parts.append(section)
            cond_total += sep_len + len(section)
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"rule:{rule.name}",
                    layer="conditional_rule",
                    layer_label="条件规则 (.forge/rules)",
                    source_path=rel_path,
                    title=rule.name,
                    scope=scope_desc,
                    injection_target="turn_tail",
                    status="loaded",
                    reason=f"命中条件（{', '.join(triggers[:3])}），按需注入本轮动态尾部（不破坏静态缓存前缀）",
                    matched_by=triggers,
                    raw_chars=len(rule.body),
                    included_chars=len(rule.body),
                    budget_chars=max_conditional_chars,
                    content_sha256=_sha256_text(rule.body),
                    description=rule.description,
                )
            )

    for rel_rule, title, reason in skipped_rule_files:
        entries.append(
            RuleSourceEntry(
                order=_next_order(),
                id=f"rule_file:{title}",
                layer="conditional_rule",
                layer_label="工作区规则 (.forge/rules)",
                source_path=rel_rule,
                title=title,
                scope="无效规则文件",
                injection_target="none",
                status="skipped",
                reason=reason,
                budget_chars=max_conditional_chars,
            )
        )

    conditional_rules_block = "\n\n".join(cond_parts) if len(cond_parts) > 1 else ""

    # ---------- Layer 5: Subdirectory FORGE.md / AGENTS.md rules ----------
    dir_files = (
        list(discovered_subdir_files)
        if discovered_subdir_files is not None
        else discover_subdir_instruction_files(ws)
    )
    dir_winners: dict[str, str] = {}
    dir_parts: list[str] = ["[Directory Rules]"]
    dir_total = len(dir_parts[0])
    dir_exhausted = False

    for rel_dir, fname, full_path in dir_files:
        if discovered_subdir_files is not None and not full_path.is_file():
            continue
        rel_path = f"{rel_dir}/{fname}"
        matched_paths = sorted(
            fp for fp in effective_paths if fp == rel_dir or fp.startswith(rel_dir + "/")
        )
        try:
            raw = resolve_safe_path(ws, rel_path).read_text(encoding="utf-8", errors="replace").strip()
        except OSError as exc:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"dir:{rel_path}",
                    layer="directory_memory",
                    layer_label="子目录规则",
                    source_path=rel_path,
                    title=rel_path,
                    scope=f"目录: {rel_dir}/**",
                    injection_target="none",
                    status="skipped",
                    reason=f"读取失败: {exc}",
                    budget_chars=max_directory_chars,
                )
            )
            continue
        if not raw:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"dir:{rel_path}",
                    layer="directory_memory",
                    layer_label="子目录规则",
                    source_path=rel_path,
                    title=rel_path,
                    scope=f"目录: {rel_dir}/**",
                    injection_target="none",
                    status="skipped",
                    reason="文件内容为空，已跳过",
                    budget_chars=max_directory_chars,
                )
            )
            continue
        if rel_dir in dir_winners:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"dir:{rel_path}",
                    layer="directory_memory",
                    layer_label="子目录规则",
                    source_path=rel_path,
                    title=rel_path,
                    scope=f"目录: {rel_dir}/**",
                    injection_target="none",
                    status="skipped",
                    reason=f"同目录已存在更高优先级的 {rel_dir}/{dir_winners[rel_dir]}，已跳过 {fname}",
                    raw_chars=len(raw),
                    included_chars=0,
                    budget_chars=max_directory_chars,
                    content_sha256=_sha256_text(raw),
                )
            )
            continue
        if not matched_paths:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"dir:{rel_path}",
                    layer="directory_memory",
                    layer_label="子目录规则",
                    source_path=rel_path,
                    title=rel_path,
                    scope=f"目录: {rel_dir}/**",
                    injection_target="none",
                    status="skipped",
                    reason=f"当前未涉及目录 {rel_dir}/ 下的文件，暂不加载",
                    raw_chars=len(raw),
                    included_chars=0,
                    budget_chars=max_directory_chars,
                    content_sha256=_sha256_text(raw),
                )
            )
            continue

        dir_winners[rel_dir] = fname
        triggers = [f"dir:{rel_dir} -> {p}" for p in matched_paths[:3]]
        dir_header = f"### Directory Rule: {rel_path} (scope={rel_dir}/**)\n"
        section = f"{dir_header}{raw}"
        sep_len = 2 if dir_parts else 0
        if dir_exhausted:
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"dir:{rel_path}",
                    layer="directory_memory",
                    layer_label="子目录规则",
                    source_path=rel_path,
                    title=rel_path,
                    scope=f"目录: {rel_dir}/**",
                    injection_target="none",
                    status="skipped",
                    reason=f"命中目录 {rel_dir}/，但子目录规则总预算（{max_directory_chars} 字符）已耗尽，已跳过",
                    matched_by=triggers,
                    raw_chars=len(raw),
                    included_chars=0,
                    budget_chars=max_directory_chars,
                    content_sha256=_sha256_text(raw),
                )
            )
            continue
        if dir_total + sep_len + len(section) > max_directory_chars:
            remaining = max(0, max_directory_chars - dir_total - sep_len - 24)
            body_remaining = remaining - len(dir_header)
            dir_exhausted = True
            if remaining > 60 and body_remaining > 20:
                clipped_body = raw[:body_remaining]
                clipped_sec = f"{dir_header}{clipped_body}\n... [truncated]"
                dir_parts.append(clipped_sec)
                dir_total += sep_len + len(clipped_sec)
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"dir:{rel_path}",
                        layer="directory_memory",
                        layer_label="子目录规则",
                        source_path=rel_path,
                        title=rel_path,
                        scope=f"目录: {rel_dir}/**",
                        injection_target="turn_tail",
                        status="truncated",
                        reason=f"命中目录 {rel_dir}/（{matched_paths[0]}），因超出 {max_directory_chars} 字符子目录总预算已截断尾部",
                        matched_by=triggers,
                        raw_chars=len(raw),
                        included_chars=len(clipped_body),
                        budget_chars=max_directory_chars,
                        content_sha256=_sha256_text(raw),
                    )
                )
            else:
                entries.append(
                    RuleSourceEntry(
                        order=_next_order(),
                        id=f"dir:{rel_path}",
                        layer="directory_memory",
                        layer_label="子目录规则",
                        source_path=rel_path,
                        title=rel_path,
                        scope=f"目录: {rel_dir}/**",
                        injection_target="none",
                        status="skipped",
                        reason=f"命中目录 {rel_dir}/，但剩余子目录规则正文预算不足，已跳过",
                        matched_by=triggers,
                        raw_chars=len(raw),
                        included_chars=0,
                        budget_chars=max_directory_chars,
                        content_sha256=_sha256_text(raw),
                    )
                )
        else:
            dir_parts.append(section)
            dir_total += sep_len + len(section)
            entries.append(
                RuleSourceEntry(
                    order=_next_order(),
                    id=f"dir:{rel_path}",
                    layer="directory_memory",
                    layer_label="子目录规则",
                    source_path=rel_path,
                    title=rel_path,
                    scope=f"目录: {rel_dir}/**",
                    injection_target="turn_tail",
                    status="loaded",
                    reason=f"涉及目录 {rel_dir}/ 下文件（{matched_paths[0]}），已按目录由浅入深注入本轮动态尾部",
                    matched_by=triggers,
                    raw_chars=len(raw),
                    included_chars=len(raw),
                    budget_chars=max_directory_chars,
                    content_sha256=_sha256_text(raw),
                )
            )

    directory_rules_block = "\n\n".join(dir_parts) if len(dir_parts) > 1 else ""

    prefix_rule_digest = _sha256_text(project_memory_block + "\n---\n" + always_rules_block)
    tail_rule_digest = _sha256_text(conditional_rules_block + "\n---\n" + directory_rules_block)

    return RuleResolution(
        entries=entries,
        project_memory_block=project_memory_block,
        always_rules_block=always_rules_block,
        conditional_rules_block=conditional_rules_block,
        directory_rules_block=directory_rules_block,
        matched_conditional_rules=matched_conditional,
        prefix_rule_digest=prefix_rule_digest,
        tail_rule_digest=tail_rule_digest,
    )


def combine_frozen_prefix_with_tail(
    frozen_prefix: RuleResolution,
    live_tail: RuleResolution,
) -> RuleResolution:
    """Pair run-start frozen prefix entries with per-step dynamic tail entries for exact verification."""
    prefix_layers = {"global_memory", "project_memory", "always_rule"}
    merged: list[RuleSourceEntry] = []
    order = 0
    for e in frozen_prefix.entries:
        if e.layer in prefix_layers:
            order += 1
            merged.append(
                RuleSourceEntry(
                    order=order,
                    id=e.id,
                    layer=e.layer,
                    layer_label=e.layer_label,
                    source_path=e.source_path,
                    title=e.title,
                    scope=e.scope,
                    injection_target=e.injection_target,
                    status=e.status,
                    reason=e.reason,
                    matched_by=list(e.matched_by),
                    raw_chars=e.raw_chars,
                    included_chars=e.included_chars,
                    budget_chars=e.budget_chars,
                    content_sha256=e.content_sha256,
                    description=e.description,
                )
            )
    for e in live_tail.entries:
        if e.layer not in prefix_layers:
            order += 1
            merged.append(
                RuleSourceEntry(
                    order=order,
                    id=e.id,
                    layer=e.layer,
                    layer_label=e.layer_label,
                    source_path=e.source_path,
                    title=e.title,
                    scope=e.scope,
                    injection_target=e.injection_target,
                    status=e.status,
                    reason=e.reason,
                    matched_by=list(e.matched_by),
                    raw_chars=e.raw_chars,
                    included_chars=e.included_chars,
                    budget_chars=e.budget_chars,
                    content_sha256=e.content_sha256,
                    description=e.description,
                )
            )
    return RuleResolution(
        entries=merged,
        project_memory_block=frozen_prefix.project_memory_block,
        always_rules_block=frozen_prefix.always_rules_block,
        conditional_rules_block=live_tail.conditional_rules_block,
        directory_rules_block=live_tail.directory_rules_block,
        matched_conditional_rules=live_tail.matched_conditional_rules,
        prefix_rule_digest=frozen_prefix.prefix_rule_digest,
        tail_rule_digest=live_tail.tail_rule_digest,
    )


def build_rule_snapshot(resolution: RuleResolution) -> dict[str, Any]:
    """Build a secret-free, compact rule provenance snapshot stored per request for R2 diffing."""
    return {
        "prefix_digest": resolution.prefix_rule_digest,
        "tail_digest": resolution.tail_rule_digest,
        "entries": {
            e.id: {
                "id": e.id,
                "source_path": e.source_path,
                "layer": e.layer,
                "layer_label": e.layer_label,
                "injection_target": e.injection_target,
                "status": e.status,
                "included_chars": e.included_chars,
                "content_sha256": e.content_sha256,
            }
            for e in resolution.entries
        },
    }


def diff_rule_snapshots(
    previous: dict[str, Any] | None,
    current: dict[str, Any],
) -> dict[str, Any]:
    """Compare rule snapshots across consecutive requests to explain add/modify/delete/switch changes."""
    if not previous or not isinstance(previous, dict) or not isinstance(previous.get("entries"), dict):
        return {
            "has_previous": False,
            "changed": False,
            "prefix_changed": False,
            "tail_changed": False,
            "changes": [],
            "summary": "",
        }

    prev_entries: dict[str, dict[str, Any]] = previous.get("entries") or {}
    curr_entries: dict[str, dict[str, Any]] = current.get("entries") or {}
    all_ids = sorted(set(prev_entries) | set(curr_entries))
    changes: list[dict[str, Any]] = []
    prefix_changed = previous.get("prefix_digest") != current.get("prefix_digest")
    tail_changed = previous.get("tail_digest") != current.get("tail_digest")

    for rid in all_ids:
        old = prev_entries.get(rid)
        new = curr_entries.get(rid)
        if old is None and new is not None:
            kind = "added"
            target_lbl = (
                "静态前缀" if new["injection_target"] == "workspace_prefix"
                else "本轮尾部" if new["injection_target"] == "turn_tail"
                else "未生效"
            )
            summary = f"新增规则 {new['source_path']}（{new['status']} · {target_lbl}）"
            changes.append({
                "kind": kind,
                "id": rid,
                "source_path": new["source_path"],
                "layer": new["layer"],
                "injection_target": new["injection_target"],
                "summary": summary,
            })
        elif old is not None and new is None:
            summary = f"删除规则 {old['source_path']}"
            changes.append({
                "kind": "deleted",
                "id": rid,
                "source_path": old["source_path"],
                "layer": old["layer"],
                "injection_target": old["injection_target"],
                "summary": summary,
            })
        elif old is not None and new is not None:
            if old["injection_target"] != new["injection_target"]:
                summary = (
                    f"切换规则 {new['source_path']}（{old['status']}/{old['injection_target']} "
                    f"-> {new['status']}/{new['injection_target']}）"
                )
                changes.append({
                    "kind": "switched",
                    "id": rid,
                    "source_path": new["source_path"],
                    "layer": new["layer"],
                    "injection_target": new["injection_target"],
                    "previous_target": old["injection_target"],
                    "summary": summary,
                })
            elif old["status"] != new["status"]:
                summary = f"切换规则状态 {new['source_path']}（{old['status']} -> {new['status']}）"
                changes.append({
                    "kind": "switched",
                    "id": rid,
                    "source_path": new["source_path"],
                    "layer": new["layer"],
                    "injection_target": new["injection_target"],
                    "summary": summary,
                })
            elif old["content_sha256"] != new["content_sha256"] or old["included_chars"] != new["included_chars"]:
                summary = f"修改规则内容 {new['source_path']}"
                changes.append({
                    "kind": "modified",
                    "id": rid,
                    "source_path": new["source_path"],
                    "layer": new["layer"],
                    "injection_target": new["injection_target"],
                    "summary": summary,
                })

    summary_text = "；".join(c["summary"] for c in changes[:4])
    if len(changes) > 4:
        summary_text += f" 等共 {len(changes)} 项规则变化"
    return {
        "has_previous": True,
        "changed": bool(changes or prefix_changed or tail_changed),
        "prefix_changed": prefix_changed,
        "tail_changed": tail_changed,
        "changes": changes,
        "summary": summary_text,
    }


def explain_cache_with_rules(
    cache_reason: str,
    rule_diff: dict[str, Any],
) -> tuple[str, str]:
    """Combine low-level `cache_reason` with R2 rule diffing into an actionable explanation."""
    summary = str(rule_diff.get("summary") or "").strip()
    prefix_changed = bool(rule_diff.get("prefix_changed"))
    tail_changed = bool(rule_diff.get("tail_changed"))

    if cache_reason == "cold":
        return "cold", "首次请求，正在建立初始上下文与规则静态前缀缓存"
    if cache_reason == "workspace":
        if prefix_changed:
            detail = f"：{summary}" if summary else ""
            return (
                "workspace_rules",
                f"规则更新导致工作区静态前缀变化{detail}；本轮重新建立前缀缓存，下一轮起恢复命中",
            )
        return "workspace_index", "工作区静态前缀变化（工作区索引基线或忽略规则变更，项目规则未变）"
    if cache_reason == "stable":
        if tail_changed:
            detail = f"：{summary}" if summary else ""
            return (
                "tail_rules_updated",
                f"静态缓存前缀保持稳定（未失效）；仅本轮尾部动态规则更新{detail}",
            )
        return "stable", "历史与规则静态前缀保持稳定"
    base_labels = {
        "route": "模型或接口路由变化，需重建缓存前缀",
        "tools": "工具集合变化，需重建缓存前缀",
        "system": "系统指令或技能目录变化，需重建缓存前缀",
        "history": "历史消息发生压缩、裁剪或回退，历史前缀变化",
    }
    return cache_reason, base_labels.get(cache_reason, f"前缀变化原因：{cache_reason}")


def verify_rules_in_messages(
    resolution: RuleResolution,
    llm_messages: list[dict[str, Any]],
) -> dict[str, Any]:
    """Verify that active rules actually appear in the sent OpenAI messages and skipped rules do not."""
    ws_msg = str(llm_messages[1].get("content") or "") if len(llm_messages) > 1 else ""

    def _msg_text(msg: dict[str, Any]) -> str:
        raw_content = msg.get("content")
        if isinstance(raw_content, str):
            return raw_content
        if isinstance(raw_content, list):
            return "\n".join(str(part.get("text") or "") for part in raw_content if isinstance(part, dict))
        return ""

    post_prefix = llm_messages[2:]
    tail_content = "\n\n".join(_msg_text(m) for m in post_prefix)
    # Current turn slice (from the latest regular user message onward) so previously anchored
    # conditional/directory rules from earlier turns aren't falsely flagged as newly injected on later turns.
    curr_turn_start = 0
    for idx in range(len(post_prefix) - 1, -1, -1):
        m = post_prefix[idx]
        if m.get("role") == "user" and not _msg_text(m).lstrip().startswith(
            (
                "[Scoped Rules Activated]",
                "[Scoped Rules Applied]",
                "[Active Task Checklist]",
                "[Stuck Guard]",
                "[Mode Switch]",
                "[Execution Mode Update]",
                "[Stop Completion Gate Blocked",
                "Output limit reached. Continue exactly where you stopped",
            )
        ):
            curr_turn_start = idx
            break
    current_turn_content = "\n\n".join(_msg_text(m) for m in post_prefix[curr_turn_start:])

    missing_active: list[str] = []
    unexpected_skipped: list[str] = []
    checked_active = 0
    checked_skipped = 0

    def _entry_marker(e: RuleSourceEntry) -> str:
        if e.layer == "global_memory":
            return "[Global User Memory (~/.forge/FORGE.md)]"
        if e.layer == "project_memory":
            return f"[Project Instructions ({e.title})]"
        if e.layer in {"always_rule", "conditional_rule"}:
            return f"### Rule: {e.title}"
        if e.layer == "directory_memory":
            return f"### Directory Rule: {e.source_path}"
        return e.source_path

    def _marker_present(entry: RuleSourceEntry, haystack: str) -> bool:
        marker = _entry_marker(entry)
        if entry.layer in {"always_rule", "conditional_rule"}:
            return re.search(rf"(?m)^{re.escape(marker)}(?:\s|\(|$)", haystack) is not None
        if entry.layer == "directory_memory":
            return re.search(rf"(?m)^{re.escape(marker)}(?:\s|$)", haystack) is not None
        return marker in haystack

    for entry in resolution.entries:
        if entry.status in {"loaded", "truncated"}:
            checked_active += 1
            haystack = ws_msg if entry.injection_target == "workspace_prefix" else tail_content
            if not _marker_present(entry, haystack):
                missing_active.append(entry.id)
        elif entry.status == "skipped":
            checked_skipped += 1
            if _marker_present(entry, ws_msg) or _marker_present(entry, current_turn_content):
                unexpected_skipped.append(entry.id)

    return {
        "verified": not missing_active and not unexpected_skipped,
        "checked_active": checked_active,
        "checked_skipped": checked_skipped,
        "missing_active": missing_active,
        "unexpected_skipped": unexpected_skipped,
    }
