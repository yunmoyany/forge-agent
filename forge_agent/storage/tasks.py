"""Validation and dependency checks for persistent task checklists."""

from __future__ import annotations

from graphlib import CycleError, TopologicalSorter
from typing import Any


def validate_dependencies(todos: list[dict[str, Any]]) -> None:
    by_id = {task["id"]: task for task in todos}
    if len(by_id) != len(todos) or "" in by_id:
        raise ValueError("Task IDs must be unique and non-empty.")
    graph = {}
    for task in todos:
        deps = task.get("depends_on", [])
        if not isinstance(deps, list) or not all(isinstance(dep, str) for dep in deps):
            raise ValueError("depends_on must be a list of task IDs.")
        if any(dep not in by_id for dep in deps):
            raise ValueError(f"Task {task['id']} references an unknown dependency.")
        graph[task["id"]] = deps
    try:
        TopologicalSorter(graph).prepare()
    except CycleError as exc:
        raise ValueError("Task dependencies contain a cycle.") from exc
    for task in todos:
        if task["status"] != "pending" and blocked_by(task, by_id):
            raise ValueError(f"Task {task['id']} must stay pending until its dependencies are complete.")


def blocked_by(task: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> list[str]:
    return [dep for dep in task.get("depends_on", []) if by_id.get(dep, {}).get("status") != "completed"]


def check_delegation(todos: list[dict[str, Any]], task_id: str) -> str | None:
    by_id = {item["id"]: item for item in todos}
    task = by_id.get(task_id)
    if task is None:
        return f"Unknown checklist task {task_id}."
    if task["status"] == "completed":
        return f"Task {task_id} is already complete."
    waiting = blocked_by(task, by_id)
    if waiting:
        return f"Task {task_id} is waiting for {', '.join(waiting)}."
    return None
