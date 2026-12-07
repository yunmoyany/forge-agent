from forge_agent.sandbox.base import CommandResult, SandboxBackend, resolve_safe_path
from forge_agent.sandbox.docker_sandbox import DockerSandbox
from forge_agent.sandbox.local import LocalSandbox

__all__ = [
    "CommandResult",
    "SandboxBackend",
    "LocalSandbox",
    "DockerSandbox",
    "resolve_safe_path",
    "create_sandbox",
]


def create_sandbox(
    mode: str,
    workspace_root: str,
    docker_image: str = "python:3.12-slim",
) -> SandboxBackend:
    if mode == "docker":
        return DockerSandbox(workspace_root=workspace_root, image=docker_image)
    return LocalSandbox(workspace_root=workspace_root)
