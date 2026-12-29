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

import functools
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from forge_agent.sandbox.base import resolve_safe_path

_FM_RE = re.compile(r"^---[ \t]*\n(?:(.*?)\n)?---[ \t]*(?:\n|$)", re.DOTALL)
_RULE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")


def strip_dot_slash(raw: str) -> str:
    """Strip leading `./` and `/` prefixes WITHOUT corrupting dot-directories like `.github/`."""
    s = str(raw or "").replace("\\", "/").strip()
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


@functools.lru_cache(maxsize=512)
def _compile_posix_glob(pattern: str) -> re.Pattern[str]:
    """Translate a POSIX glob pattern (with proper zero-or-more `**/` matching) into a regex."""
    i = 0
    n = len(pattern)
    parts: list[str] = ["^"]
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                while i + 1 < n and pattern[i + 1] == "*":
                    i += 1
                if i + 1 < n and pattern[i + 1] == "/":
                    parts.append("(?:.+/)?")
                    i += 2
                    continue
                parts.append(".*")
                i += 1
                continue
            parts.append("[^/]*")
            i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                parts.append(re.escape("["))
                i += 1
            else:
                inner = pattern[i + 1 : j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                inner = inner.replace("\\", "\\\\")
                try:
                    re.compile(f"[{inner}]")
                    parts.append(f"[{inner}]")
                except re.error:
                    # Invalid character ranges (e.g. Next.js dynamic route `[user-id]` or `[z-a]`) -> match literally.
                    parts.append(re.escape(pattern[i : j + 1]))
                i = j + 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def match_posix_glob(path: str, pattern: str) -> bool:
    """Match a POSIX relative path against glob patterns with proper `**` and dot-directory support."""
    norm_path = strip_dot_slash(path)
    norm_pat = strip_dot_slash(pattern)
    if not norm_path or not norm_pat:
        return False
    rx = _compile_posix_glob(norm_pat)
    if rx.match(norm_path) is not None:
        return True
    if "/" not in norm_pat:
        basename = norm_path.rsplit("/", 1)[-1]
        if rx.match(basename) is not None:
            return True
    return False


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
                norm = strip_dot_slash(fp)
                for pattern in self.globs:
                    pat = strip_dot_slash(pattern)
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
    """Match a POSIX relative path against glob patterns including zero-or-more `**/` segments."""
    return match_posix_glob(path, pattern)


def _parse_yaml_list(val: str) -> list[str]:
    text = val.strip()
    if not text:
        return []
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1]
        return [p.strip().strip('"').strip("'") for p in inner.split(",") if p.strip().strip('"').strip("'")]
    return [p.strip().strip('"').strip("'") for p in text.split(",") if p.strip().strip('"').strip("'")]


def _coerce_str_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str):
        return _parse_yaml_list(val)
    return []


def parse_rule_markdown(name: str, raw: str, path: Path) -> ScopedRule:
    text = raw.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n").strip()
    desc = ""
    globs: list[str] = []
    keywords: list[str] = []
    always_apply = False
    body = text

    fm = _FM_RE.match(text)
    if fm:
        header = fm.group(1) or ""
        body = text[fm.end() :].strip()
        parsed_yaml: Any = None
        try:
            parsed_yaml = yaml.safe_load(header)
        except yaml.YAMLError:
            parsed_yaml = None

        if isinstance(parsed_yaml, dict):
            lowered = {str(k).strip().lower(): v for k, v in parsed_yaml.items()}
            if lowered.get("description") is not None:
                desc = str(lowered["description"]).strip()
            for gk in ("glob", "globs", "paths"):
                if gk in lowered:
                    globs.extend(_coerce_str_list(lowered[gk]))
            for kk in ("keyword", "keywords", "triggers"):
                if kk in lowered:
                    keywords.extend(_coerce_str_list(lowered[kk]))
            for ak in ("alwaysapply", "always_apply"):
                if ak in lowered:
                    v = lowered[ak]
                    always_apply = v if isinstance(v, bool) else str(v).strip().lower() in {"true", "yes", "1"}
        else:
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
                safe_fp = resolve_safe_path(self.rules_dir, fp.name)
                if not safe_fp.is_file():
                    continue
                raw = safe_fp.read_text(encoding="utf-8", errors="replace")
            except (OSError, PermissionError):
                continue
            rule = parse_rule_markdown(slug, raw, safe_fp)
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
        fp = resolve_safe_path(self.rules_dir, f"{slug}.md")
        clean_desc = re.sub(r"[\r\n]+", " ", (description.strip() or slug)).strip()
        fm_data: dict[str, Any] = {
            "description": clean_desc,
            "alwaysApply": bool(always_apply),
        }
        clean_globs = [re.sub(r"[\r\n]+", " ", g).strip() for g in (globs or []) if g and g.strip()]
        clean_keywords = [re.sub(r"[\r\n]+", " ", k).strip() for k in (keywords or []) if k and k.strip()]
        if clean_globs:
            fm_data["globs"] = clean_globs
        if clean_keywords:
            fm_data["keywords"] = clean_keywords
        fm_yaml = yaml.safe_dump(fm_data, sort_keys=False, allow_unicode=True).strip()
        content = f"---\n{fm_yaml}\n---\n\n{clean_body}\n"
        fp.write_text(content, encoding="utf-8")
        return parse_rule_markdown(slug, content, fp)

    def delete_rule(self, name: str) -> bool:
        slug = name.strip().lower()
        if not _RULE_SLUG_RE.match(slug):
            return False
        try:
            fp = resolve_safe_path(self.rules_dir, f"{slug}.md")
        except PermissionError:
            return False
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
