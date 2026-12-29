"""Progressive Disclosure Skill Loader (SKILL.md frontmatter catalog + on-demand body loading)."""

from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from forge_agent.paths import get_bundled_skills_dir
from forge_agent.sandbox.base import resolve_safe_path
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult

_FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)
_IGNORED_SKILL_SCAN_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build", "target"}
)
_ALLOWED_RESOURCE_SUBDIRS = frozenset({"references", "scripts", "templates"})
_MAX_INSTALL_FILES = 100
_MAX_INSTALL_BYTES = 10 * 1024 * 1024
_MAX_SKILL_DESC_CHARS = 200
_MAX_CATALOG_CHARS = 16_000
_DEFAULT_SKILL_RESOURCE_MAX_CHARS = 120_000


@dataclass(slots=True)
class SkillMetadata:
    name: str
    description: str
    skill_file: Path
    tags: list[str] = field(default_factory=list)
    allowed_tools: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "tags": self.tags,
            "allowed_tools": self.allowed_tools,
            "path": str(self.skill_file),
        }


def _parse_skill_file(skill_file: Path) -> tuple[SkillMetadata, str]:
    raw = skill_file.read_text(encoding="utf-8", errors="replace")
    meta_dict: dict[str, Any] = {}
    body = raw

    match = _FRONTMATTER_RE.match(raw)
    if match:
        try:
            parsed = yaml.safe_load(match.group(1))
            if isinstance(parsed, dict):
                meta_dict = parsed
        except yaml.YAMLError:
            meta_dict = {}
        body = raw[match.end() :].strip()

    name = str(meta_dict.get("name") or skill_file.parent.name).strip()
    description = str(meta_dict.get("description") or "").strip()
    if not description:
        # Fall back to first non-heading non-empty line in body
        for line in body.splitlines():
            clean = line.strip().lstrip("#").strip()
            if clean:
                description = clean[:140]
                break
        if not description:
            description = f"Skill loaded from {skill_file.parent.name}"

    raw_tags = meta_dict.get("tags") or []
    tags = [str(t).strip() for t in raw_tags] if isinstance(raw_tags, list) else []

    raw_tools = meta_dict.get("allowed_tools") or []
    allowed_tools = [str(t).strip() for t in raw_tools] if isinstance(raw_tools, list) else []

    return (
        SkillMetadata(
            name=name,
            description=description,
            skill_file=skill_file.resolve(),
            tags=tags,
            allowed_tools=allowed_tools,
        ),
        body,
    )


def load_disabled_skills(state_file: Path) -> set[str]:
    if not state_file.exists():
        return set()
    try:
        raw = json.loads(state_file.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return {str(x).strip() for x in raw if str(x).strip()}
        if isinstance(raw, dict) and isinstance(raw.get("disabled"), list):
            return {str(x).strip() for x in raw["disabled"] if str(x).strip()}
    except (OSError, json.JSONDecodeError):
        pass
    return set()


def save_disabled_skills(state_file: Path, disabled: set[str]) -> set[str]:
    clean = sorted({s.strip() for s in disabled if s.strip()})
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps({"disabled": clean}, indent=2, ensure_ascii=False), encoding="utf-8")
    return set(clean)


class SkillRegistry:
    """Discovers SKILL.md manifests without loading bodies until explicitly activated.

    Follows the Progressive Disclosure pattern:
      - L1 (Catalog): tiny name + one-line description injected into static system prefix (KV-cache friendly).
      - L2 (Body): full SKILL.md instructions loaded on demand via `load_skill(name)`.
      - L3 (Resources): lists sibling `references/` or `scripts/` files for optional inspection.
    """

    def __init__(
        self,
        search_dirs: list[Path] | None = None,
        disabled_skills: set[str] | None = None,
        *,
        extra_plugin_dirs: list[Path] | list[str] | None = None,
    ) -> None:
        self._skills: dict[str, SkillMetadata] = {}
        self._disabled: set[str] = {s.strip().lower() for s in (disabled_skills or set()) if s.strip()}
        self.search_dirs: list[Path] = []
        if search_dirs:
            ordered = [Path(d) for d in search_dirs]
            plugin_dirs = _plugin_skill_dirs(extra_plugin_dirs)
            if plugin_dirs:
                # Enabled plugin skills sit before the workspace `.forge/skills`
                # directory (workspace overrides plugin; plugin overrides builtin).
                plugin_resolved: set[Path] = set()
                for p in plugin_dirs:
                    try:
                        plugin_resolved.add(p.resolve())
                    except OSError:
                        plugin_resolved.add(p)

                def _resolved_or_self(path: Path) -> Path:
                    try:
                        return path.resolve()
                    except OSError:
                        return path

                ordered = [d for d in ordered if _resolved_or_self(d) not in plugin_resolved]
                ws_idx = next(
                    (i for i, d in enumerate(ordered) if _is_workspace_skill_dir(d)),
                    len(ordered),
                )
                ordered[ws_idx:ws_idx] = plugin_dirs
            for d in ordered:
                self.discover_dir(d)

    def discover_dir(self, directory: Path) -> int:
        root = directory.resolve()
        if root not in self.search_dirs:
            self.search_dirs.append(root)
        if not root.exists() or not root.is_dir():
            return 0

        loaded = 0
        skill_files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in _IGNORED_SKILL_SCAN_DIRS and not (Path(dirpath) / d).is_symlink()
            )
            if "SKILL.md" in filenames:
                candidate = Path(dirpath) / "SKILL.md"
                try:
                    resolved = candidate.resolve()
                    resolved.relative_to(root)
                except (OSError, ValueError):
                    continue
                skill_files.append(resolved)

        for skill_file in sorted(skill_files):
            try:
                meta, _ = _parse_skill_file(skill_file)
                key = meta.name.strip().lower()
                if not key:
                    continue
                # Later roots (e.g., workspace-local `.forge/skills`) override built-in skills of the same name (case-insensitive)
                self._skills[key] = meta
                loaded += 1
            except OSError:
                continue
        return loaded

    def is_enabled(self, name: str) -> bool:
        return name.strip().lower() not in self._disabled

    def list_skills(self, include_disabled: bool = False) -> list[SkillMetadata]:
        return [
            self._skills[k]
            for k in sorted(self._skills.keys())
            if include_disabled or self.is_enabled(k)
        ]

    def get(self, name: str) -> SkillMetadata | None:
        return self._skills.get(name.strip().lower())

    def format_catalog(self, *, max_chars: int = _MAX_CATALOG_CHARS) -> str:
        """Render a compact, deterministic catalog suitable for the static system prompt prefix."""
        skills = self.list_skills()
        if not skills:
            return ""
        lines = [
            "[Available Skills — Progressive Disclosure]",
            "Call `load_skill(name)` ONLY when a task matches a skill below to load its full SOP:",
        ]
        used_chars = sum(len(ln) for ln in lines) + max(0, len(lines) - 1)
        omitted = 0
        total = len(skills)
        for idx, s in enumerate(skills):
            clean_tags = sorted({t.strip() for t in s.tags if t and t.strip()})
            tag_str = f" [{', '.join(clean_tags)}]" if clean_tags else ""
            desc = " ".join(s.description.split())
            if len(desc) > _MAX_SKILL_DESC_CHARS:
                desc = desc[: _MAX_SKILL_DESC_CHARS - 3].rstrip() + "..."
            entry_line = f"- {s.name}{tag_str}: {desc}"
            remaining_after = total - idx - 1
            footer_reserve = (
                len(f"\n... (+{remaining_after} more skills omitted)")
                if remaining_after > 0
                else 0
            )
            if used_chars + 1 + len(entry_line) + footer_reserve > max_chars:
                omitted = total - idx
                break
            lines.append(entry_line)
            used_chars += 1 + len(entry_line)
        if omitted > 0:
            lines.append(f"... (+{omitted} more skills omitted)")
        return "\n".join(lines)

    def load_skill_body(self, name: str, *, allow_disabled: bool = False) -> tuple[SkillMetadata, str, list[str]]:
        meta = self.get(name)
        if meta is None:
            available = ", ".join(s.name for s in self.list_skills()) or "(none)"
            raise KeyError(f"Skill '{name}' not found. Available skills: {available}")
        if not allow_disabled and not self.is_enabled(meta.name):
            raise PermissionError(f"Skill '{meta.name}' is disabled.")

        _, body = _parse_skill_file(meta.skill_file)
        skill_dir = meta.skill_file.parent.resolve()
        extras: list[str] = []
        for sub_name in ("references", "scripts", "templates"):
            sub_dir = skill_dir / sub_name
            if sub_dir.exists() and sub_dir.is_dir() and not sub_dir.is_symlink():
                for child in sorted(sub_dir.rglob("*")):
                    if child.is_file() and not child.is_symlink():
                        try:
                            child.resolve().relative_to(sub_dir.resolve())
                        except (OSError, ValueError):
                            continue
                        extras.append(child.relative_to(skill_dir).as_posix())
        return meta, body, extras

    def read_skill_resource(
        self,
        name: str,
        rel_resource: str,
        max_chars: int = _DEFAULT_SKILL_RESOURCE_MAX_CHARS,
        start_line: int | None = None,
        end_line: int | None = None,
    ) -> str:
        """Safely read a bundled resource inside a skill package (`references/`, `scripts/`, `templates/`)."""
        meta = self.get(name)
        if meta is None:
            raise KeyError(f"Skill '{name}' not found.")
        if not self.is_enabled(meta.name):
            raise PermissionError(f"Skill '{meta.name}' is disabled.")
        skill_dir = meta.skill_file.parent.resolve()
        raw_norm = rel_resource.replace("\\", "/").strip()
        if not raw_norm or raw_norm.startswith("/"):
            raise PermissionError(
                f"Skill resource '{rel_resource}' must reside under references/, scripts/, or templates/."
            )
        parts = [p for p in raw_norm.split("/") if p and p != "."]
        if len(parts) < 2 or parts[0] not in _ALLOWED_RESOURCE_SUBDIRS or ".." in parts:
            raise PermissionError(
                f"Skill resource '{rel_resource}' must reside under references/, scripts/, or templates/."
            )
        sub_root = resolve_safe_path(skill_dir, parts[0])
        if not sub_root.is_dir():
            raise FileNotFoundError(f"Resource '{'/'.join(parts)}' not found inside skill '{meta.name}'.")
        target = resolve_safe_path(sub_root, "/".join(parts[1:]))
        if not target.is_file():
            raise FileNotFoundError(f"Resource '{'/'.join(parts)}' not found inside skill '{meta.name}'.")
        if start_line is not None or end_line is not None:
            s_line = max(1, int(start_line)) if start_line is not None else 1
            e_line = max(s_line, int(end_line)) if end_line is not None else None
            selected: list[str] = []
            total_lines = 0
            collected_chars = 0
            truncated = False
            with target.open("r", encoding="utf-8", errors="replace") as fh:
                for lineno, raw_line in enumerate(fh, start=1):
                    total_lines = lineno
                    if lineno < s_line:
                        continue
                    if e_line is not None and lineno > e_line:
                        continue
                    if truncated:
                        continue
                    clean_line = raw_line.rstrip("\r\n")
                    formatted = f"{lineno:>4} | {clean_line}"
                    if collected_chars + len(formatted) + 1 > max_chars:
                        remaining = max(0, max_chars - collected_chars)
                        if remaining > 0 and not selected:
                            selected.append(formatted[:remaining])
                        truncated = True
                        continue
                    selected.append(formatted)
                    collected_chars += len(formatted) + 1
            if total_lines == 0:
                return "(empty resource, 0 lines)"
            if s_line > total_lines:
                return f"(resource has only {total_lines} lines; requested start_line={s_line})"
            actual_end = min(total_lines, e_line) if e_line is not None else total_lines
            header = f"(showing lines {s_line}-{actual_end} of {total_lines})\n"
            body = "\n".join(selected)
            if truncated:
                return header + body + f"\n... [truncated at {max_chars} chars]"
            return header + body
        max_bytes = max(1024, max_chars * 4)
        with target.open("rb") as fh:
            raw_bytes = fh.read(max_bytes + 1)
        truncated_bytes = len(raw_bytes) > max_bytes
        text = raw_bytes[:max_bytes].decode("utf-8", errors="replace")
        if len(text) > max_chars or truncated_bytes:
            return text[:max_chars] + f"\n... [truncated at {max_chars} chars]"
        return text


def install_skill_from_directory(src_dir: Path, dest_root: Path) -> SkillMetadata:
    """Install a directory-based Skill package (`SKILL.md` + optional `references/`/`scripts/`/`templates/`)."""
    src = src_dir.resolve()
    skill_md = src / "SKILL.md"
    if not skill_md.is_file():
        raise FileNotFoundError(f"No SKILL.md found in '{src}'.")
    if skill_md.is_symlink():
        raise PermissionError(f"Refusing to install symlinked SKILL.md from '{src}'.")
    meta, _ = _parse_skill_file(skill_md)
    safe_slug = re.sub(r"[^a-z0-9_-]+", "-", meta.name.lower()).strip("-") or "custom-skill"
    target_dir = resolve_safe_path(dest_root.resolve(), safe_slug)
    if src == target_dir:
        return meta

    # Validate bundled resource tree before mutating destination (no symlinks, bounded size/count)
    files_to_copy: list[tuple[Path, Path]] = []
    total_bytes = skill_md.stat().st_size
    if total_bytes > _MAX_INSTALL_BYTES:
        raise ValueError("Skill package exceeds maximum allowed size.")
    for sub in ("references", "scripts", "templates"):
        s_sub = src / sub
        if not s_sub.exists():
            continue
        if s_sub.is_symlink():
            raise PermissionError(f"Refusing to install symlinked resource directory '{sub}'.")
        if not s_sub.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(s_sub, followlinks=False):
            dp = Path(dirpath)
            for dname in list(dirnames):
                if (dp / dname).is_symlink():
                    raise PermissionError(f"Refusing to install symlinked directory '{dname}'.")
            for fname in filenames:
                fpath = dp / fname
                if fpath.is_symlink():
                    raise PermissionError(f"Refusing to install symlinked file '{fname}'.")
                rel = fpath.relative_to(src)
                files_to_copy.append((fpath, target_dir / rel))
                if len(files_to_copy) > _MAX_INSTALL_FILES:
                    raise ValueError(f"Skill package exceeds maximum file count ({_MAX_INSTALL_FILES}).")
                total_bytes += fpath.stat().st_size
                if total_bytes > _MAX_INSTALL_BYTES:
                    raise ValueError("Skill package exceeds maximum allowed size.")

    target_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(skill_md, target_dir / "SKILL.md")
    for sub in ("references", "scripts", "templates"):
        d_sub = target_dir / sub
        if d_sub.exists():
            shutil.rmtree(d_sub)
    for src_file, dst_file in files_to_copy:
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dst_file)
    installed_meta, _ = _parse_skill_file(target_dir / "SKILL.md")
    return installed_meta


def _plugin_skill_dirs(
    extra_plugin_dirs: list[Path] | list[str] | None = None,
) -> list[Path]:
    """Return enabled plugin skill directories via the optional plugin registry (lazy import)."""
    try:
        from forge_agent.core.plugins import plugin_component_paths
    except ImportError:
        return []
    try:
        raw_paths = plugin_component_paths("skills", extra_plugin_dirs=extra_plugin_dirs)
    except Exception:
        return []
    out: list[Path] = []
    for raw in raw_paths or []:
        try:
            path = Path(raw)
        except TypeError:
            continue
        try:
            if path.is_file() and path.name == "SKILL.md":
                # Tolerate a component declared as a direct SKILL.md file path.
                path = path.parent
        except OSError:
            pass
        if path not in out:
            out.append(path)
    return out


def _is_workspace_skill_dir(path: Path) -> bool:
    try:
        return path.name.lower() == "skills" and path.parent.name.lower() == ".forge"
    except Exception:
        return False


def default_skill_dirs(
    workspace_root: Path | None = None,
    extra_dirs: list[str] | None = None,
    user_skills_dir: Path | None = None,
    extra_plugin_dirs: list[Path] | list[str] | None = None,
) -> list[Path]:
    """Return ordered skill discovery directories (built-in -> user -> extra -> enabled plugins -> workspace-local)."""
    dirs: list[Path] = [get_bundled_skills_dir()]
    if user_skills_dir is not None:
        dirs.append(user_skills_dir)
    for raw in extra_dirs or []:
        if raw.strip():
            dirs.append(Path(raw.strip()))
    dirs.extend(_plugin_skill_dirs(extra_plugin_dirs))
    if workspace_root is not None:
        dirs.append(workspace_root / ".forge" / "skills")
    return dirs


def build_load_skill_tool(registry: SkillRegistry) -> Tool:
    """Create the `load_skill` tool that dynamically activates a skill's SKILL.md instructions."""

    async def _load_skill(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        name = str(args.get("name", "")).strip()
        resource = str(args.get("resource") or "").strip()
        if not name:
            available = ", ".join(s.name for s in registry.list_skills()) or "(none)"
            return ToolExecutionResult(
                output=f"Error: 'name' is required. Available skills: {available}",
                is_error=True,
            )
        if resource:
            start_line_raw = args.get("start_line")
            end_line_raw = args.get("end_line")
            start_line = int(start_line_raw) if start_line_raw is not None else None
            end_line = int(end_line_raw) if end_line_raw is not None else None
            try:
                res_text = registry.read_skill_resource(
                    name, resource, start_line=start_line, end_line=end_line
                )
            except (KeyError, PermissionError, FileNotFoundError) as exc:
                return ToolExecutionResult(output=str(exc), is_error=True)
            return ToolExecutionResult(
                output=f"# Skill Resource: {name}/{resource}\n\n{res_text}",
                metadata={"skill_name": name, "skill_resource": resource, "skill_chars": len(res_text)},
            )
        try:
            meta, body, extras = registry.load_skill_body(name)
        except (KeyError, PermissionError) as exc:
            return ToolExecutionResult(output=str(exc), is_error=True)

        sections = [
            f"# Skill Activated: {meta.name}",
            f"Description: {meta.description}",
            "",
            body,
        ]
        if extras:
            sections.append("\n## Bundled Skill Resources (call `load_skill(name=..., resource=...)` to read)")
            sections.extend(f"- {item}" for item in extras)

        output = "\n".join(sections)
        return ToolExecutionResult(
            output=output,
            metadata={
                "skill_name": meta.name,
                "skill_chars": len(output),
                "skill_resources": extras,
            },
        )

    return Tool(
        name="load_skill",
        description=(
            "Load the full Standard Operating Procedure (SKILL.md) for a named skill from the Available Skills catalog, "
            "or read a bundled `references/`/`scripts/`/`templates/` file by passing `resource`."
        ),
        parameters={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Exact skill name from the Available Skills catalog.",
                },
                "resource": {
                    "type": "string",
                    "description": "Optional bundled relative path inside the skill (e.g. 'references/checklist.md').",
                },
                "start_line": {
                    "type": "integer",
                    "description": "Optional 1-indexed first line to read when loading a bundled `resource`.",
                },
                "end_line": {
                    "type": "integer",
                    "description": "Optional 1-indexed last line (inclusive) to read when loading a bundled `resource`.",
                },
            },
            "required": ["name"],
        },
        handler=_load_skill,
        read_only=True,
    )
