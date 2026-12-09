from forge_agent.sandbox.base import CommandResult, SandboxBackend, resolve_safe_path
from forge_agent.sandbox.docker_sandbox import DockerSandbox, DockerSandboxPool
from forge_agent.sandbox.local import LocalSandbox

__all__ = [
    "CommandResult",
    "SandboxBackend",
    "LocalSandbox",
    "DockerSandbox",
    "DockerSandboxPool",
    "resolve_safe_path",
    "create_sandbox",
]


def create_sandbox(
    mode: str,
    workspace_root: str,
    docker_image: str = "python:3.12-slim",
    *,
    session_id: str | None = None,
    docker_pool: DockerSandboxPool | None = None,
    persistent_docker: bool = False,
) -> SandboxBackend:
    if mode == "docker":
        if docker_pool is not None and session_id:
            return docker_pool.get_or_create(
                session_id=session_id,
                workspace_root=workspace_root,
                image=docker_image,
            )
        return DockerSandbox(
            workspace_root=workspace_root,
            image=docker_image,
            persistent=persistent_docker,
            session_id=session_id,
        )
    return LocalSandbox(workspace_root=workspace_root)
