"""Two-level persistent memory (global `~/.forge/FORGE.md` + project `FORGE.md`/`AGENTS.md`)
and `memory_write` autonomous sedimentation helper.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

_SECRET_LIKE_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY-----)",
    re.IGNORECASE,
)


def resolve_global_memory_path(override: str | Path | None = None) -> Path:
    if override is not None:
        return Path(override).expanduser().resolve()
    env_override = os.environ.get("FORGE_GLOBAL_MEMORY_PATH", "").strip()
    if env_override:
        return Path(env_override).expanduser().resolve()
    return (Path.home() / ".forge" / "FORGE.md").resolve()


_MIDDLE_TRUNC_MARKER = "\n... [middle truncated to preserve recent learned notes] ...\n"


def _truncate_head_tail(raw: str, max_chars: int) -> str:
    """Keep 60% head + 35% tail when memory exceeds max_chars so newly appended tail notes stay visible."""
    if max_chars <= 0:
        return ""
    if len(raw) <= max_chars:
        return raw
    if max_chars <= len(_MIDDLE_TRUNC_MARKER) + 20:
        return raw[:max_chars]
    head_len = int(max_chars * 0.60)
    tail_len = int(max_chars * 0.35)
    avail = max_chars - len(_MIDDLE_TRUNC_MARKER)
    if head_len + tail_len > avail:
        head_len = max(1, int(avail * (60 / 95)))
        tail_len = max(1, avail - head_len)
    return raw[:head_len].rstrip() + _MIDDLE_TRUNC_MARKER + raw[-tail_len:].lstrip()


def _read_text_bounded(path: Path, max_chars: int) -> str:
    """Read a regular file with a hard byte budget (head+tail for oversized files) to avoid unbounded RAM use."""
    try:
        size = path.stat().st_size
        budget = max(65_536, max(1, max_chars) * 8)
        with path.open("rb") as fh:
            if size <= budget:
                data = fh.read(budget + 1)
            else:
                half = budget // 2
                head = fh.read(half)
                fh.seek(max(0, size - half))
                tail = fh.read(half)
                data = head + b"\n" + tail
        return data.decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def load_layered_memory(
    workspace_root: Path,
    *,
    global_memory_path: str | Path | None = None,
    max_global_chars: int = 4000,
    max_project_chars: int = 12000,
) -> str:
    """Load global user memory (`~/.forge/FORGE.md`) + project memory (`FORGE.md`/`AGENTS.md`).

    Frozen once per session by ContextManager so KV-Cache prefixes remain byte-identical.
    Project memory symlinks resolving OUTSIDE the workspace (or onto secret files such as `.env`) are skipped
    so they cannot silently inject external secrets into the static system prompt without tool hooks.
    """
    from forge_agent.core.hooks import matches_denied_secret_path

    sections: list[str] = []

    g_path = resolve_global_memory_path(global_memory_path)
    if g_path.is_file():
        g_raw = _read_text_bounded(g_path, max_global_chars).strip()
        if g_raw:
            clipped = _truncate_head_tail(g_raw, max_global_chars)
            sections.append(f"[Global User Memory (~/.forge/FORGE.md)]\n{clipped}")

    if workspace_root.exists():
        try:
            ws_resolved = workspace_root.resolve()
        except (OSError, RuntimeError):
            ws_resolved = workspace_root.absolute()
        for fname in ("FORGE.md", "AGENTS.md"):
            candidate = workspace_root / fname
            if candidate.is_file():
                try:
                    resolved = candidate.resolve()
                    resolved.relative_to(ws_resolved)
                except (OSError, ValueError, RuntimeError):
                    # Symlink escapes workspace root — never inject its target into the system prompt.
                    continue
                if matches_denied_secret_path(str(candidate), resolved_path=resolved):
                    continue
                raw = _read_text_bounded(resolved, max_project_chars).strip()
                if not raw:
                    continue
                clipped = _truncate_head_tail(raw, max_project_chars)
                sections.append(f"[Project Instructions ({fname})]\n{clipped}")
                break

    return "\n\n".join(sections)


def append_memory_entry(
    target_path: Path,
    *,
    content: str,
    section: str = "Learned Notes",
) -> tuple[bool, str]:
    """Safely append a deduplicated bullet note into a FORGE.md memory file."""
    clean = " ".join(content.strip().splitlines()).strip()
    if not clean:
        return False, "Memory content cannot be empty."
    if len(clean) > 800:
        return False, "Memory entry is too long (max 800 chars per entry)."
    if _SECRET_LIKE_RE.search(clean):
        return False, "Blocked: refusing to persist API keys or private key material into memory."

    sec_title = (section.strip() or "Learned Notes").lstrip("#").strip()[:60]
    bullet = f"- {clean}"

    target_path.parent.mkdir(parents=True, exist_ok=True)
    existing = target_path.read_text(encoding="utf-8", errors="replace") if target_path.is_file() else ""
    if bullet in existing:
        return True, f"Already recorded in {target_path.name} under '## {sec_title}'."

    header_line = f"## {sec_title}"
    lines = existing.replace("\r\n", "\n").splitlines()
    if not lines:
        updated = f"# ForgeAgent Memory\n\n{header_line}\n{bullet}\n"
    elif header_line in lines:
        idx = lines.index(header_line)
        insert_at = idx + 1
        while insert_at < len(lines) and not lines[insert_at].startswith("## "):
            insert_at += 1
        while insert_at > idx + 1 and lines[insert_at - 1].strip() == "":
            insert_at -= 1
        lines.insert(insert_at, bullet)
        updated = "\n".join(lines).rstrip() + "\n"
    else:
        updated = existing.rstrip() + f"\n\n{header_line}\n{bullet}\n"

    target_path.write_text(updated, encoding="utf-8")
    return True, f"Saved memory entry to '{target_path}' under '## {sec_title}'."
