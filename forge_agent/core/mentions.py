"""Cursor / Claude Code-inspired `@file` & `@file:start-end` prompt mention resolver.

Resolves explicit workspace file references inside a user prompt BEFORE the first LLM turn,
attaching line-numbered excerpts directly to the LLM context so the agent skips redundant
discovery turns while keeping the stored user message clean and respecting all security rules
(path traversal guard + secret file deny patterns).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from forge_agent.core.hooks import SecurityPolicyHook
from forge_agent.sandbox.base import resolve_safe_path

# Matches `@path/to/file.ext` or `@file.py:10-40` preceded by start-of-string or whitespace/punctuation
_MENTION_RE = re.compile(
    r"(?:^|(?<=[\s(\[\"'，。；：]))@([A-Za-z0-9_./\\-]*\.[A-Za-z0-9_+-]+)(?::(\d+)(?:-(\d+))?)?"
)


@dataclass(slots=True)
class ResolvedMention:
    raw: str
    rel_path: str
    start_line: int
    end_line: int
    total_lines: int
    content: str
    truncated: bool = False


@dataclass(slots=True)
class MentionResolutionResult:
    mentions: list[ResolvedMention] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    def format_context_block(self) -> str:
        if not self.mentions:
            return ""
        parts = ["[Referenced Workspace Files via @mention]"]
        for m in self.mentions:
            trunc_note = " [truncated]" if m.truncated else ""
            parts.append(
                f"--- {m.rel_path} (lines {m.start_line}-{m.end_line} of {m.total_lines}){trunc_note} ---\n"
                f"{m.content}"
            )
        return "\n\n".join(parts)


def resolve_at_mentions(
    user_input: str,
    workspace_root: Path,
    *,
    max_files: int = 5,
    max_chars_per_file: int = 4500,
    max_total_chars: int = 12000,
) -> MentionResolutionResult:
    """Safely extract and read `@file` / `@file:start-end` references from user input."""
    result = MentionResolutionResult()
    if not user_input or "@" not in user_input or not workspace_root.exists():
        return result

    ws = workspace_root.resolve()
    seen_keys: set[tuple[str, int | None, int | None]] = set()
    used_chars = 0

    for match in _MENTION_RE.finditer(user_input):
        if len(result.mentions) >= max_files or used_chars >= max_total_chars:
            break

        raw_path = match.group(1).replace("\\", "/").strip()
        start_raw = int(match.group(2)) if match.group(2) else None
        end_raw = int(match.group(3)) if match.group(3) else (start_raw if start_raw is not None else None)
        dedup_key = (raw_path, start_raw, end_raw)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        # Security invariant: NEVER expand secret files (.env, .pem, .key, id_rsa)
        if any(pat.search(raw_path) for pat in SecurityPolicyHook.DENY_PATH_PATTERNS):
            result.skipped.append(f"{raw_path} (blocked secret path)")
            continue

        try:
            target = resolve_safe_path(ws, raw_path)
        except PermissionError:
            result.skipped.append(f"{raw_path} (outside workspace)")
            continue

        if not target.exists() or not target.is_file():
            continue

        try:
            st = target.stat()
            if st.st_size > 256_000:
                result.skipped.append(f"{raw_path} (file too large)")
                continue
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        total_lines = len(lines)
        if total_lines == 0:
            rel_norm = target.relative_to(ws).as_posix()
            result.mentions.append(
                ResolvedMention(
                    raw=match.group(0),
                    rel_path=rel_norm,
                    start_line=1,
                    end_line=0,
                    total_lines=0,
                    content="(empty file)",
                )
            )
            continue

        s_line = max(1, start_raw if start_raw is not None else 1)
        e_line = min(total_lines, max(s_line, end_raw if end_raw is not None else min(total_lines, s_line + 199)))
        selected = lines[s_line - 1 : e_line]
        numbered = "\n".join(f"{idx:>4} | {ln}" for idx, ln in enumerate(selected, start=s_line))

        remaining_budget = max(400, min(max_chars_per_file, max_total_chars - used_chars))
        truncated = len(numbered) > remaining_budget or e_line < total_lines
        if len(numbered) > remaining_budget:
            numbered = numbered[:remaining_budget] + "\n... [truncated]"

        rel_norm = target.relative_to(ws).as_posix()
        result.mentions.append(
            ResolvedMention(
                raw=match.group(0),
                rel_path=rel_norm,
                start_line=s_line,
                end_line=e_line,
                total_lines=total_lines,
                content=numbered,
                truncated=truncated,
            )
        )
        used_chars += len(numbered)

    return result
