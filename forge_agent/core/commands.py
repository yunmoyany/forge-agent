"""Custom Slash Prompt Commands (`.forge/commands/*.md` — Claude Code / Codex pattern).

Allows teams and developers to drop reusable Markdown prompt templates in
`<workspace>/.forge/commands/<slug>.md` (with optional YAML frontmatter `description:`
and `$ARGUMENTS` placeholder) and invoke them directly as `/<slug> [args]` in Web or CLI.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from forge_agent.sandbox.base import resolve_safe_path

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
_FM_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n?", re.DOTALL)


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
class SlashCommand:
    name: str
    description: str
    template: str
    source: str  # "builtin" | "plugin" | "workspace"
    path: str = ""
    takes_arguments: bool = False

    def expand(self, arguments: str = "") -> str:
        arg_text = arguments.strip()
        if "$ARGUMENTS" in self.template:
            return self.template.replace("$ARGUMENTS", arg_text).strip()
        if arg_text:
            return f"{self.template.strip()}\n\nAdditional context / arguments:\n{arg_text}"
        return self.template.strip()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "cmd": f"/{self.name}",
            "description": self.description,
            "template": self.template,
            "source": self.source,
            "path": self.path,
            "takes_arguments": self.takes_arguments,
            "editable": self.source == "workspace",
        }


BUILTIN_COMMANDS: tuple[SlashCommand, ...] = (
    SlashCommand(
        name="review",
        description="对当前变更或指定文件执行严格代码安全与边界审查",
        template=(
            "请以资深工程师视角对工作区代码（或指定范围：$ARGUMENTS）执行一次严格的代码审查：\n"
            "1. 优先检查 `repo_map` 与相关文件源码；\n"
            "2. 按 `[CRITICAL]`、`[WARN]`、`[SUGGESTION]` 分级列出正确性、边界条件、安全与并发隐患；\n"
            "3. 每条问题给出精确 `file:line` 与最小改动修复建议。"
        ),
        source="builtin",
        takes_arguments=True,
    ),
    SlashCommand(
        name="fix-tests",
        description="运行测试套件定位所有失败用例并完成最小化修复与回归验证",
        template=(
            "请运行测试套件（目标范围：$ARGUMENTS，留空则运行全部测试），定位每个失败原因，"
            "使用最小化精准编辑修复根因，并重新运行测试直至 100% 通过。"
        ),
        source="builtin",
        takes_arguments=True,
    ),
    SlashCommand(
        name="explain",
        description="梳理指定模块或当前仓库的核心架构与调用链路",
        template=(
            "请基于真实代码（目标：$ARGUMENTS，留空则分析整个工作区）绘制清晰的模块职责与核心调用链路，"
            "引用准确的文件路径与函数签名，不要臆测未读取的代码。"
        ),
        source="builtin",
        takes_arguments=True,
    ),
)


def _parse_command_markdown(
    name: str, raw: str, path: Path, *, source: str = "workspace"
) -> SlashCommand:
    text = raw.replace("\r\n", "\n").replace("\r", "\n").strip()
    desc = ""
    body = text
    fm = _FM_RE.match(text)
    if fm:
        header = fm.group(1)
        body = text[fm.end() :].strip()
        parsed_yaml: Any = None
        try:
            parsed_yaml = yaml.safe_load(header)
        except yaml.YAMLError:
            parsed_yaml = None
        if isinstance(parsed_yaml, dict):
            for k, v in parsed_yaml.items():
                if str(k).strip().lower() == "description" and v is not None:
                    desc = str(v).strip()
                    break
        else:
            for line in header.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip().lower() == "description":
                        desc = v.strip().strip('"').strip("'")
                        break
    if not desc:
        for line in body.splitlines():
            clean = line.strip().lstrip("#").strip()
            if clean:
                desc = clean[:90]
                break
    return SlashCommand(
        name=name,
        description=desc or f"自定义指令 /{name}",
        template=body,
        source=source,
        path=str(path),
        takes_arguments="$ARGUMENTS" in body,
    )


class SlashCommandRegistry:
    """Discovers built-in -> enabled plugin commands -> workspace `.forge/commands/*.md`."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        extra_plugin_dirs: list[Path] | list[str] | None = None,
    ) -> None:
        self.workspace_root = workspace_root.resolve()
        self.commands_dir = self.workspace_root / ".forge" / "commands"
        self.extra_plugin_dirs = extra_plugin_dirs

    def _plugin_command_files(self) -> list[tuple[Path, str]]:
        files: list[tuple[Path, str]] = []
        for component in _plugin_component_paths("commands", self.extra_plugin_dirs):
            try:
                if component.is_file():
                    if component.suffix.lower() != ".md":
                        continue
                    candidates = [component]
                    base_dir = component.parent
                elif component.is_dir():
                    candidates = sorted(p for p in component.glob("*.md") if p.is_file())
                    base_dir = component
                else:
                    continue
            except OSError:
                continue
            for fp in candidates:
                try:
                    safe_fp = resolve_safe_path(base_dir, fp.name)
                    if safe_fp.is_file():
                        files.append((safe_fp, safe_fp.stem.lower()))
                except (OSError, PermissionError):
                    continue
        return files

    def list_commands(self) -> list[SlashCommand]:
        merged: dict[str, SlashCommand] = {c.name: c for c in BUILTIN_COMMANDS}
        for safe_fp, slug in self._plugin_command_files():
            if not _SLUG_RE.match(slug):
                continue
            try:
                raw = safe_fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            merged[slug] = _parse_command_markdown(slug, raw, safe_fp, source="plugin")
        if self.commands_dir.is_dir():
            for fp in sorted(self.commands_dir.glob("*.md")):
                slug = fp.stem.lower()
                if not _SLUG_RE.match(slug):
                    continue
                try:
                    safe_fp = resolve_safe_path(self.commands_dir, fp.name)
                    if not safe_fp.is_file():
                        continue
                    raw = safe_fp.read_text(encoding="utf-8", errors="replace")
                except (OSError, PermissionError):
                    continue
                merged[slug] = _parse_command_markdown(slug, raw, safe_fp)
        # Workspace commands first, then plugin commands, then built-ins (each sorted by name)
        order = {"workspace": 0, "plugin": 1}
        return sorted(merged.values(), key=lambda c: (order.get(c.source, 2), c.name))

    def get(self, name: str) -> SlashCommand | None:
        slug = name.strip().lstrip("/").lower()
        for c in self.list_commands():
            if c.name == slug:
                return c
        return None

    def save_command(self, name: str, description: str, template: str) -> SlashCommand:
        slug = name.strip().lstrip("/").lower()
        if not _SLUG_RE.match(slug):
            raise ValueError("指令标识仅允许小写字母、数字、下划线或连字符（如 review-pr）。")
        body = template.strip()
        if not body:
            raise ValueError("指令提示词模板不能为空。")
        self.commands_dir.mkdir(parents=True, exist_ok=True)
        fp = resolve_safe_path(self.commands_dir, f"{slug}.md")
        desc_clean = re.sub(r"[\r\n]+", " ", description.strip()).strip() or f"自定义指令 /{slug}"
        fm_yaml = yaml.safe_dump({"description": desc_clean}, sort_keys=False, allow_unicode=True).strip()
        content = f"---\n{fm_yaml}\n---\n\n{body}\n"
        fp.write_text(content, encoding="utf-8")
        return _parse_command_markdown(slug, content, fp)

    def delete_command(self, name: str) -> bool:
        slug = name.strip().lstrip("/").lower()
        if not _SLUG_RE.match(slug):
            return False
        try:
            fp = resolve_safe_path(self.commands_dir, f"{slug}.md")
        except PermissionError:
            return False
        if fp.is_file():
            fp.unlink()
            return True
        return False
