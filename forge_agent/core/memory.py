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


def load_layered_memory(
    workspace_root: Path,
    *,
    global_memory_path: str | Path | None = None,
    max_global_chars: int = 2000,
    max_project_chars: int = 4000,
) -> str:
    """Load global user memory (`~/.forge/FORGE.md`) + project memory (`FORGE.md`/`AGENTS.md`).

    Frozen once per session by ContextManager so KV-Cache prefixes remain byte-identical.
    """
    sections: list[str] = []

    g_path = resolve_global_memory_path(global_memory_path)
    if g_path.is_file():
        try:
            g_raw = g_path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            g_raw = ""
        if g_raw:
            clipped = g_raw[:max_global_chars] + ("\n... [truncated]" if len(g_raw) > max_global_chars else "")
            sections.append(f"[Global User Memory (~/.forge/FORGE.md)]\n{clipped}")

    if workspace_root.exists():
        for fname in ("FORGE.md", "AGENTS.md"):
            candidate = workspace_root / fname
            if candidate.is_file():
                try:
                    raw = candidate.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    continue
                if not raw:
                    continue
                clipped = raw[:max_project_chars] + ("\n... [truncated]" if len(raw) > max_project_chars else "")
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
