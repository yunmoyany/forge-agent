"""Tool abstraction and dispatch registry (OpenAI Function Calling schema generator)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from forge_agent.sandbox.base import SandboxBackend
from forge_agent.tools.validation import argument_error


@dataclass(slots=True)
class ToolContext:
    workspace_root: Path
    sandbox: SandboxBackend
    session_id: str
    run_id: str
    step: int = 0
    tool_call_id: str = ""
    emit_event: Callable[[Any], Awaitable[None]] | None = None
    file_fingerprints: dict[str, tuple[int, str]] = field(default_factory=dict)
    record_usage: Callable[[dict[str, Any]], None] | None = None
    budget_exhausted: Callable[[], bool] | None = None
    post_edit_diagnostics: bool = True
    deny_data_dirs: tuple[Path, ...] = ()
    allow_container_secrets: bool = False
    lsp_manager: Any = None


@dataclass(slots=True)
class ToolExecutionResult:
    output: str
    is_error: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


ToolHandler = Callable[[dict[str, Any], ToolContext], Awaitable[ToolExecutionResult]]


def _canonicalize_json(obj: Any) -> Any:
    """Recursively sort all dict keys for byte-identical JSON schema serialization."""
    if isinstance(obj, dict):
        return {k: _canonicalize_json(obj[k]) for k in sorted(obj.keys(), key=str)}
    if isinstance(obj, (list, tuple)):
        return [_canonicalize_json(item) for item in obj]
    return obj


@dataclass(slots=True)
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: ToolHandler
    read_only: bool = False

    def to_openai_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": _canonicalize_json(self.parameters),
            },
        }


class ToolRegistry:
    """Explicit Dispatch Map for tools (extensible to MCP / Skills without changing loop)."""

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def unregister(self, name: str) -> None:
        self._tools.pop(name, None)

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def list_names(self) -> list[str]:
        return sorted(self._tools.keys())

    def read_only_names(self) -> set[str]:
        return {name for name, tool in self._tools.items() if tool.read_only}

    def to_openai_schemas(self) -> list[dict[str, Any]]:
        return [self._tools[name].to_openai_schema() for name in sorted(self._tools)]

    def validate_arguments(self, name: str, arguments: dict[str, Any]) -> str | None:
        tool = self.get(name)
        if tool is None:
            return None
        if not isinstance(arguments, dict):
            return "$: expected object"
        return argument_error(arguments, tool.parameters)

    async def execute(
        self, name: str, arguments: dict[str, Any], ctx: ToolContext
    ) -> ToolExecutionResult:
        tool = self._tools.get(name)
        if tool is None:
            return ToolExecutionResult(
                output=f"Unknown tool '{name}'. Available tools: {', '.join(self.list_names())}",
                is_error=True,
            )
        if error := self.validate_arguments(name, arguments):
            return ToolExecutionResult(
                output=f"Invalid arguments for {name}: {error}. Correct the call and retry.",
                is_error=True, metadata={"error_type": "invalid_arguments", "detail": error},
            )
        try:
            return await tool.handler(arguments, ctx)
        except PermissionError as exc:
            return ToolExecutionResult(output=f"PermissionError: {exc}", is_error=True)
        except Exception as exc:  # pragma: no cover - defensive catch for tool crashes
            return ToolExecutionResult(
                output=f"Tool '{name}' failed with {type(exc).__name__}: {exc}",
                is_error=True,
            )
