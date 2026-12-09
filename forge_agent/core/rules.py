"""Path- and Keyword-Scoped Workspace Rules (`.forge/rules/*.md`).

Inspired by Claude Code `.claude/rules/` and OpenHands Microagents:
- Rules live in `<workspace>/.forge/rules/<name>.md` with YAML frontmatter:
    ---
    description: SQL migration conventions
    globs: ["*.sql", "migrations/**"]
    keywords: ["migration", "schema"]
    alwaysApply: false
    ---
- `alwaysApply: true` rules are injected once into the frozen session prefix (KV-Cache safe).
- Conditional (`globs` / `keywords`) rules are injected dynamically into the turn's tail context
  only when the user prompt or accessed/mentioned files match—keeping unrelated prompts lean.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_FM_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n?", re.DOTALL)
_RULE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")


@dataclass(frozen=True, slots=True)
class ScopedRule:
    name: str
    description: str
    body: str
    globs: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    always_apply: bool = False
    path: str = ""

    def matches(self, *, prompt: str = "", file_paths: list[str] | set[str] = ()) -> bool:
        if self.always_apply:
            return True
        if self.keywords and prompt:
            low = prompt.lower()
            for kw in self.keywords:
                if kw.lower() in low:
                    return True
        if self.globs and file_paths:
            for fp in file_paths:
                norm = fp.replace("\\", "/").lstrip("./")
                for pattern in self.globs:
                    pat = pattern.replace("\\", "/").lstrip("./")
                    if _glob_match(norm, pat):
                        return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "globs": list(self.globs),
            "keywords": list(self.keywords),
            "always_apply": self.always_apply,
            "body": self.body,
            "path": self.path,
        }


def _glob_match(path: str, pattern: str) -> bool:
    """Match a POSIX relative path against glob patterns including `**/` prefixes."""
    if fnmatch.fnmatch(path, pattern):
        return True
    if pattern.startswith("**/"):
        tail = pattern[3:]
        if fnmatch.fnmatch(path, tail) or fnmatch.fnmatch(Path(path).name, tail):
            return True
    if "/" not in pattern and fnmatch.fnmatch(Path(path).name, pattern):
        return True
    return False


def _parse_yaml_list(val: str) -> list[str]:
    text = val.strip()
    if not text:
        return []
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1]
        return [p.strip().strip('"').strip("'") for p in inner.split(",") if p.strip().strip('"').strip("'")]
    return [p.strip().strip('"').strip("'") for p in text.split(",") if p.strip().strip('"').strip("'")]


def parse_rule_markdown(name: str, raw: str, path: Path) -> ScopedRule:
    text = raw.replace("\r\n", "\n").strip()
    desc = ""
    globs: list[str] = []
    keywords: list[str] = []
    always_apply = False
    body = text

    fm = _FM_RE.match(text)
    if fm:
        header = fm.group(1)
        body = text[fm.end() :].strip()
        current_list_key: str | None = None
        for line in header.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("- ") and current_list_key in {"globs", "keywords"}:
                val = stripped[2:].strip().strip('"').strip("'")
                if val:
                    (globs if current_list_key == "globs" else keywords).append(val)
                continue
            current_list_key = None
            if ":" not in stripped:
                continue
            k, v = stripped.split(":", 1)
            key = k.strip().lower()
            val = v.strip()
            if key == "description":
                desc = val.strip('"').strip("'")
            elif key in {"glob", "globs", "paths"}:
                if val:
                    globs.extend(_parse_yaml_list(val))
                else:
                    current_list_key = "globs"
            elif key in {"keyword", "keywords", "triggers"}:
                if val:
                    keywords.extend(_parse_yaml_list(val))
                else:
                    current_list_key = "keywords"
            elif key in {"alwaysapply", "always_apply"}:
                always_apply = val.lower() in {"true", "yes", "1"}

    if not desc:
        for line in body.splitlines():
            clean = line.strip().lstrip("#").strip()
            if clean:
                desc = clean[:90]
                break

    # If a rule has neither globs nor keywords and did not explicitly set alwaysApply: false,
    # treat it as always-apply only when explicitly requested; otherwise keep conditional list empty.
    return ScopedRule(
        name=name,
        description=desc or f"Workspace rule {name}",
        body=body,
        globs=tuple(globs),
        keywords=tuple(keywords),
        always_apply=always_apply,
        path=str(path),
    )


class ScopedRuleRegistry:
    """Discovers and evaluates `<workspace>/.forge/rules/*.md` conditional instruction rules."""

    def __init__(self, workspace_root: Path) -> None:
        self.workspace_root = workspace_root.resolve()
        self.rules_dir = self.workspace_root / ".forge" / "rules"

    def list_rules(self) -> list[ScopedRule]:
        if not self.rules_dir.is_dir():
            return []
        rules: list[ScopedRule] = []
        for fp in sorted(self.rules_dir.glob("*.md")):
            slug = fp.stem.lower()
            if not _RULE_SLUG_RE.match(slug):
                continue
            try:
                raw = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rule = parse_rule_markdown(slug, raw, fp)
            if rule.body:
                rules.append(rule)
        return rules

    def always_apply_block(self, max_chars: int = 3000) -> str:
        """Render `alwaysApply: true` rules for inclusion in the frozen session prefix."""
        active = [r for r in self.list_rules() if r.always_apply]
        return format_rules_block(active, header="Workspace Always-On Rules", max_chars=max_chars)

    def match_conditional(
        self,
        *,
        prompt: str = "",
        file_paths: list[str] | set[str] = (),
    ) -> list[ScopedRule]:
        """Return non-always-apply rules triggered by current prompt keywords or touched file globs."""
        matched: list[ScopedRule] = []
        for rule in self.list_rules():
            if rule.always_apply:
                continue
            if rule.matches(prompt=prompt, file_paths=file_paths):
                matched.append(rule)
        return matched

    def save_rule(
        self,
        *,
        name: str,
        description: str,
        body: str,
        globs: list[str] | None = None,
        keywords: list[str] | None = None,
        always_apply: bool = False,
    ) -> ScopedRule:
        slug = name.strip().lower()
        if not _RULE_SLUG_RE.match(slug):
            raise ValueError("Rule name must be lowercase alphanumeric/hyphen/underscore (e.g. 'sql-style').")
        clean_body = body.strip()
        if not clean_body:
            raise ValueError("Rule content cannot be empty.")
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        fp = self.rules_dir / f"{slug}.md"
        fm_lines = [
            "---",
            f"description: {(description.strip() or slug).replace(chr(10), ' ')}",
            f"alwaysApply: {'true' if always_apply else 'false'}",
        ]
        if globs:
            fm_lines.append("globs: [" + ", ".join(f'"{g.strip()}"' for g in globs if g.strip()) + "]")
        if keywords:
            fm_lines.append("keywords: [" + ", ".join(f'"{k.strip()}"' for k in keywords if k.strip()) + "]")
        fm_lines.append("---")
        content = "\n".join(fm_lines) + "\n\n" + clean_body + "\n"
        fp.write_text(content, encoding="utf-8")
        return parse_rule_markdown(slug, content, fp)

    def delete_rule(self, name: str) -> bool:
        slug = name.strip().lower()
        if not _RULE_SLUG_RE.match(slug):
            return False
        fp = self.rules_dir / f"{slug}.md"
        if fp.is_file():
            fp.unlink()
            return True
        return False


def format_rules_block(
    rules: list[ScopedRule],
    *,
    header: str = "Matched Scoped Rules",
    max_chars: int = 3000,
) -> str:
    if not rules:
        return ""
    parts: list[str] = [f"[{header}]"]
    total = len(parts[0])
    for rule in rules:
        meta = []
        if rule.globs:
            meta.append("globs=" + ",".join(rule.globs))
        if rule.keywords:
            meta.append("keywords=" + ",".join(rule.keywords))
        tag = f" ({'; '.join(meta)})" if meta else ""
        section = f"### Rule: {rule.name}{tag}\n{rule.body}"
        if total + len(section) > max_chars:
            remaining = max(0, max_chars - total - 24)
            if remaining > 60:
                parts.append(section[:remaining] + "\n... [truncated]")
            break
        parts.append(section)
        total += len(section)
    return "\n\n".join(parts)
