"""Sandbox protocol and strict path-confinement utilities."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable, Protocol

OutputCallback = Callable[[str], Awaitable[None]]

# Global flags for read-only Git invocations:
# - --no-pager: never spawn external pager processes
# - --no-optional-locks: avoid mutating .git/index.lock during read-only queries
# - core.fsmonitor=false: repo-controlled core.fsmonitor hook otherwise executes arbitrary
#   shell commands on `git status` even with --no-optional-locks
SAFE_GIT_GLOBAL_FLAGS: tuple[str, ...] = (
    "--no-pager",
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
)

# Patch-emitting git diff/show/log-p flags preventing repo-configured external diff/textconv RCE.
SAFE_GIT_DIFF_FLAGS: tuple[str, ...] = ("--no-ext-diff", "--no-textconv")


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
