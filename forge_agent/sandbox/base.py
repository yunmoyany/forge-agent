"""Sandbox protocol and strict path-confinement utilities."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable, Protocol

OutputCallback = Callable[[str], Awaitable[None]]


@dataclass(slots=True)
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    duration_ms: int = 0


class SandboxBackend(Protocol):
    mode: str
    workspace_root: Path

    async def run_command(
        self,
        command: str,
        timeout: int = 30,
        on_output: OutputCallback | None = None,
    ) -> CommandResult:
        """Execute a shell command confined to the workspace."""
        ...


def resolve_safe_path(workspace_root: Path, target_path: str) -> Path:
    """Resolve target_path inside workspace_root and block path traversal escapes."""
    root = workspace_root.resolve()
    candidate = Path(target_path)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()

    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PermissionError(
            f"Access denied: path '{target_path}' escapes workspace '{root}'."
        ) from exc

    return resolved
