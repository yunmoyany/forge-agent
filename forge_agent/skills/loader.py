"""Progressive Disclosure Skill Loader (SKILL.md frontmatter catalog + on-demand body loading)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult

_FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)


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
    ) -> None:
        self._skills: dict[str, SkillMetadata] = {}
        self._disabled: set[str] = set(disabled_skills or set())
        self.search_dirs: list[Path] = []
        if search_dirs:
            for d in search_dirs:
                self.discover_dir(d)

    def discover_dir(self, directory: Path) -> int:
        root = directory.resolve()
        if root not in self.search_dirs:
            self.search_dirs.append(root)
        if not root.exists() or not root.is_dir():
            return 0

        loaded = 0
        for skill_file in sorted(root.glob("**/SKILL.md")):
            try:
                meta, _ = _parse_skill_file(skill_file)
                # Later roots (e.g., workspace-local `.forge/skills`) override built-in skills of the same name
                self._skills[meta.name] = meta
                loaded += 1
            except OSError:
                continue
        return loaded

    def is_enabled(self, name: str) -> bool:
        return name not in self._disabled

    def list_skills(self, include_disabled: bool = False) -> list[SkillMetadata]:
        return [
            self._skills[k]
            for k in sorted(self._skills.keys())
            if include_disabled or k not in self._disabled
        ]

    def get(self, name: str) -> SkillMetadata | None:
        return self._skills.get(name)

    def format_catalog(self) -> str:
        """Render a compact, deterministic catalog suitable for the static system prompt prefix."""
        skills = self.list_skills()
        if not skills:
            return ""
        lines = [
            "[Available Skills — Progressive Disclosure]",
            "Call `load_skill(name)` ONLY when a task matches a skill below to load its full SOP:",
        ]
        for s in skills:
            tag_str = f" [{', '.join(s.tags)}]" if s.tags else ""
            lines.append(f"- {s.name}{tag_str}: {s.description}")
        return "\n".join(lines)

    def load_skill_body(self, name: str) -> tuple[SkillMetadata, str, list[str]]:
        meta = self._skills.get(name)
        if meta is None:
            available = ", ".join(sorted(self._skills.keys())) or "(none)"
            raise KeyError(f"Skill '{name}' not found. Available skills: {available}")

        _, body = _parse_skill_file(meta.skill_file)
        skill_dir = meta.skill_file.parent
        extras: list[str] = []
        for sub_name in ("references", "scripts", "templates"):
            sub_dir = skill_dir / sub_name
            if sub_dir.exists() and sub_dir.is_dir():
                for child in sorted(sub_dir.rglob("*")):
                    if child.is_file():
                        extras.append(child.relative_to(skill_dir).as_posix())
        return meta, body, extras


def default_skill_dirs(
    workspace_root: Path | None = None,
    extra_dirs: list[str] | None = None,
    user_skills_dir: Path | None = None,
) -> list[Path]:
    """Return ordered skill discovery directories (built-in -> user-managed -> extra -> workspace-local)."""
    package_repo_root = Path(__file__).resolve().parent.parent.parent
    dirs: list[Path] = [package_repo_root / "skills"]
    if user_skills_dir is not None:
        dirs.append(user_skills_dir)
    for raw in extra_dirs or []:
        if raw.strip():
            dirs.append(Path(raw.strip()))
    if workspace_root is not None:
        dirs.append(workspace_root / ".forge" / "skills")
    return dirs


def build_load_skill_tool(registry: SkillRegistry) -> Tool:
    """Create the `load_skill` tool that dynamically activates a skill's SKILL.md instructions."""

    async def _load_skill(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        name = str(args.get("name", "")).strip()
        if not name:
            available = ", ".join(s.name for s in registry.list_skills()) or "(none)"
            return ToolExecutionResult(
                output=f"Error: 'name' is required. Available skills: {available}",
                is_error=True,
            )
        try:
            meta, body, extras = registry.load_skill_body(name)
        except KeyError as exc:
            return ToolExecutionResult(output=str(exc), is_error=True)

        sections = [
            f"# Skill Activated: {meta.name}",
            f"Description: {meta.description}",
            "",
            body,
        ]
        if extras:
            sections.append("\n## Bundled Skill Resources")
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
            "Load the full Standard Operating Procedure (SKILL.md) for a named skill from the Available Skills catalog. "
            "Use this before starting specialized workflows like debugging, code review, or test authoring."
        ),
        parameters={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Exact skill name from the Available Skills catalog.",
                }
            },
            "required": ["name"],
        },
        handler=_load_skill,
        read_only=True,
    )
