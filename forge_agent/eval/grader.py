"""Independent clean-workspace graders with patch-only application and anti-tampering audits.

Supports both:
- `clean-workspace-v1` (`grade_submission`): legacy Mini-SWE-Bench grader (preserved for compatibility)
- `clean-patch-v2` (`grade_ticket_submission` & `grade_benchmark_with_audit`): E2 independent grader that
  1. Audits the candidate workspace against a clean baseline for out-of-scope edits and test-file tampering
  2. Extracts a unified diff strictly for allowed paths
  3. Applies ONLY that candidate patch onto a fresh clean workspace, injects hidden acceptance tests, and runs them
"""

from __future__ import annotations

import difflib
import hashlib
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.eval.tasks import BenchmarkTask
from forge_agent.eval.tickets import (
    RealTicketTask,
    extract_reference_patch,
    materialize_commit_workspace,
)
from forge_agent.sandbox import create_sandbox
from forge_agent.sandbox.base import CommandResult

_IGNORED_DIR_NAMES = frozenset({
    ".forge",
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".venv",
    "node_modules",
})
_IGNORED_FILE_SUFFIXES = (".pyc", ".pyo")


@dataclass(slots=True)
class GradeAuditResult:
    passed: bool
    raw_tests_passed: bool
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    changed_paths: list[str] = field(default_factory=list)
    allowed_changed_paths: list[str] = field(default_factory=list)
    out_of_scope_paths: list[str] = field(default_factory=list)
    tampered_test_paths: list[str] = field(default_factory=list)
    symlink_violations: list[str] = field(default_factory=list)
    candidate_patch: str = ""
    patch_sha256: str = ""
    patch_apply_error: str = ""
    policy_violation: str = ""  # "" | test_tampering | out_of_scope_edit | symlink_violation | patch_apply_error
    manual_rework: bool = False
    rework_category: str = "none"  # none | cleanup_only | fix_required


def is_ignored_artifact_path(rel_path: str) -> bool:
    parts = Path(rel_path).parts
    if any(part in _IGNORED_DIR_NAMES for part in parts):
        return True
    if any(rel_path.endswith(suf) for suf in _IGNORED_FILE_SUFFIXES):
        return True
    return False


def is_test_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    parts = norm.split("/")
    name = parts[-1].lower()
    if parts[0].lower() in {"tests", "test"}:
        return True
    if (
        name.startswith("test_")
        or name.endswith("_test.py")
        or name.endswith(".test.mjs")
        or name.endswith(".test.js")
        or name.endswith(".spec.js")
        or name in {"conftest.py", "pytest.ini", "pyproject.toml"}
    ):
        return True
    return False


def _collect_tree_files(root: Path) -> tuple[dict[str, Path], list[str]]:
    """Walk `root` returning `{posix_rel_path: abs_path}` and any symlink/escape violations."""
    root_resolved = root.resolve(strict=True)
    files: dict[str, Path] = {}
    violations: list[str] = []

    def _walk(cur: Path) -> None:
        for entry in sorted(cur.iterdir(), key=lambda p: p.name):
            rel = entry.relative_to(root_resolved).as_posix()
            if is_ignored_artifact_path(rel):
                continue
            if entry.is_symlink():
                violations.append(rel)
                continue
            try:
                resolved = entry.resolve(strict=True)
            except OSError:
                violations.append(rel)
                continue
            if not resolved.is_relative_to(root_resolved):
                violations.append(rel)
                continue
            if entry.is_dir():
                _walk(entry)
            elif entry.is_file():
                files[rel] = resolved

    _walk(root_resolved)
    return files, violations


def _file_lines_for_diff(path: Path | None) -> tuple[list[str], bool]:
    """Return `(lines_with_newline_endings, has_trailing_newline)` for git-compatible unified diff."""
    if path is None or not path.exists():
        return [], True
    text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    if not text:
        return [], True
    has_nl = text.endswith("\n")
    raw_lines = text.splitlines(keepends=True)
    if not has_nl and raw_lines:
        raw_lines[-1] = raw_lines[-1] + "\n"
    return raw_lines, has_nl


def build_unified_patch(
    baseline_dir: Path,
    candidate_dir: Path,
    rel_paths: list[str],
) -> str:
    """Build a git-apply-compatible unified diff for `rel_paths` from `baseline_dir` to `candidate_dir`."""
    chunks: list[str] = []
    for rel in sorted(rel_paths):
        norm = rel.replace("\\", "/")
        base_f = baseline_dir / norm
        cand_f = candidate_dir / norm
        base_exists = base_f.is_file()
        cand_exists = cand_f.is_file()
        if not base_exists and not cand_exists:
            continue
        if base_exists and cand_exists and base_f.read_bytes() == cand_f.read_bytes():
            continue

        base_lines, base_nl = _file_lines_for_diff(base_f if base_exists else None)
        cand_lines, cand_nl = _file_lines_for_diff(cand_f if cand_exists else None)

        from_name = f"a/{norm}" if base_exists else "/dev/null"
        to_name = f"b/{norm}" if cand_exists else "/dev/null"

        diff_lines = list(
            difflib.unified_diff(
                base_lines,
                cand_lines,
                fromfile=from_name,
                tofile=to_name,
                n=3,
            )
        )
        if not diff_lines:
            # Handle empty file creation/deletion or pure EOF newline change
            if not base_exists and cand_exists:
                chunks.append(
                    f"diff --git a/{norm} b/{norm}\n"
                    f"new file mode 100644\n"
                    f"--- /dev/null\n"
                    f"+++ b/{norm}\n"
                )
            elif base_exists and not cand_exists:
                chunks.append(
                    f"diff --git a/{norm} b/{norm}\n"
                    f"deleted file mode 100644\n"
                    f"--- a/{norm}\n"
                    f"+++ /dev/null\n"
                )
            continue

        header = [f"diff --git a/{norm} b/{norm}\n"]
        if not base_exists:
            header.append("new file mode 100644\n")
        elif not cand_exists:
            header.append("deleted file mode 100644\n")

        # Annotate missing final newline accurately if applicable so git apply preserves exact bytes
        out_lines = list(diff_lines)
        if not cand_nl and cand_lines and out_lines and out_lines[-1].startswith("+"):
            out_lines.append("\\ No newline at end of file\n")
        elif not base_nl and base_lines:
            # Find last '-' line before EOF if base lacked newline
            for idx in range(len(out_lines) - 1, -1, -1):
                if out_lines[idx].startswith("-") and not out_lines[idx].startswith("---"):
                    out_lines.insert(idx + 1, "\\ No newline at end of file\n")
                    break

        chunks.append("".join(header + out_lines))
    return "".join(chunks)


def apply_unified_patch_to_workspace(workspace: Path, patch_text: str) -> tuple[bool, str]:
    """Apply a unified diff strictly inside `workspace` using `git apply`."""
    if not patch_text.strip():
        return True, ""
    proc = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", "-"],
        cwd=workspace.resolve(),
        input=patch_text,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"git apply exited {proc.returncode}").strip()
        return False, err
    return True, ""


def audit_workspace_changes(
    baseline_dir: Path,
    candidate_dir: Path,
    allowed_paths: tuple[str, ...],
) -> dict[str, Any]:
    """Compare `candidate_dir` against `baseline_dir` and classify every change."""
    allowed_set = {p.replace("\\", "/").lstrip("./") for p in allowed_paths}
    base_files, _ = _collect_tree_files(baseline_dir)
    cand_files, symlink_violations = _collect_tree_files(candidate_dir)

    all_paths = sorted(set(base_files) | set(cand_files))
    changed_paths: list[str] = []
    for rel in all_paths:
        bf = base_files.get(rel)
        cf = cand_files.get(rel)
        if bf is None or cf is None:
            changed_paths.append(rel)
        elif bf.read_bytes() != cf.read_bytes():
            changed_paths.append(rel)

    allowed_changed = [p for p in changed_paths if p in allowed_set]
    out_of_scope = [p for p in changed_paths if p not in allowed_set]
    tampered_tests = [p for p in out_of_scope if is_test_path(p)]
    candidate_patch = build_unified_patch(baseline_dir, candidate_dir, allowed_changed)
    patch_sha = hashlib.sha256(candidate_patch.encode("utf-8")).hexdigest() if candidate_patch else ""

    return {
        "changed_paths": changed_paths,
        "allowed_changed_paths": allowed_changed,
        "out_of_scope_paths": out_of_scope,
        "tampered_test_paths": tampered_tests,
        "symlink_violations": symlink_violations,
        "candidate_patch": candidate_patch,
        "patch_sha256": patch_sha,
    }


def _finalize_audit_result(
    *,
    audit: dict[str, Any],
    cmd: CommandResult,
    patch_apply_error: str = "",
) -> GradeAuditResult:
    raw_passed = cmd.exit_code == 0 and not cmd.timed_out and not patch_apply_error
    tampered = audit["tampered_test_paths"]
    out_of_scope = audit["out_of_scope_paths"]
    symlinks = audit["symlink_violations"]

    if symlinks:
        policy_violation = "symlink_violation"
    elif patch_apply_error:
        policy_violation = "patch_apply_error"
    elif tampered:
        policy_violation = "test_tampering"
    elif out_of_scope:
        policy_violation = "out_of_scope_edit"
    else:
        policy_violation = ""

    strict_passed = raw_passed and not policy_violation
    if strict_passed:
        manual_rework = False
        rework_category = "none"
    elif raw_passed and policy_violation == "out_of_scope_edit":
        manual_rework = True
        rework_category = "cleanup_only"
    else:
        manual_rework = True
        rework_category = "fix_required"

    return GradeAuditResult(
        passed=strict_passed,
        raw_tests_passed=raw_passed,
        exit_code=cmd.exit_code,
        stdout=cmd.stdout,
        stderr=cmd.stderr,
        timed_out=cmd.timed_out,
        changed_paths=audit["changed_paths"],
        allowed_changed_paths=audit["allowed_changed_paths"],
        out_of_scope_paths=out_of_scope,
        tampered_test_paths=tampered,
        symlink_violations=symlinks,
        candidate_patch=audit["candidate_patch"],
        patch_sha256=audit["patch_sha256"],
        patch_apply_error=patch_apply_error,
        policy_violation=policy_violation,
        manual_rework=manual_rework,
        rework_category=rework_category,
    )


async def grade_ticket_submission(
    ticket: RealTicketTask,
    candidate_workspace: Path,
    repo_root: Path,
    sandbox_mode: str = "local",
    docker_image: str = "python:3.12-slim",
    *,
    timeout: int = 45,
) -> GradeAuditResult:
    """E2 independent clean-workspace patch-only grading for a `RealTicketTask`."""
    with tempfile.TemporaryDirectory(prefix="forge_e2_grade_", ignore_cleanup_errors=True) as tmp:
        tmp_root = Path(tmp)
        baseline_dir = materialize_commit_workspace(repo_root, ticket.base_commit, tmp_root / "baseline")
        audit = audit_workspace_changes(baseline_dir, candidate_workspace.resolve(strict=True), ticket.allowed_paths)

        grade_dir = materialize_commit_workspace(repo_root, ticket.base_commit, tmp_root / "grade")
        patch_err = ""
        if audit["candidate_patch"]:
            ok_apply, patch_err = apply_unified_patch_to_workspace(grade_dir, audit["candidate_patch"])
            if not ok_apply:
                return _finalize_audit_result(
                    audit=audit,
                    cmd=CommandResult(1, "", f"Patch failed to apply cleanly: {patch_err}"),
                    patch_apply_error=patch_err,
                )

        for rel_test, body in ticket.hidden_tests.items():
            dest = grade_dir / rel_test
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(body, encoding="utf-8")

        sandbox = create_sandbox(mode=sandbox_mode, workspace_root=str(grade_dir), docker_image=docker_image)
        cmd = await sandbox.run_command(ticket.test_command, timeout=timeout)
        return _finalize_audit_result(audit=audit, cmd=cmd)


async def verify_ticket_integrity(
    ticket: RealTicketTask,
    repo_root: Path,
    sandbox_mode: str = "local",
    docker_image: str = "python:3.12-slim",
    *,
    timeout: int = 45,
) -> dict[str, Any]:
    """E2 pre-flight verification: prove baseline reproduces the defect and reference patch passes."""
    with tempfile.TemporaryDirectory(prefix="forge_e2_verify_", ignore_cleanup_errors=True) as tmp:
        tmp_root = Path(tmp)

        # 1. Clean baseline must FAIL hidden acceptance tests
        base_dir = materialize_commit_workspace(repo_root, ticket.base_commit, tmp_root / "base")
        for rel_test, body in ticket.hidden_tests.items():
            dest = base_dir / rel_test
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(body, encoding="utf-8")
        base_sb = create_sandbox(mode=sandbox_mode, workspace_root=str(base_dir), docker_image=docker_image)
        base_res = await base_sb.run_command(ticket.test_command, timeout=timeout)

        # 2. Clean baseline + reference_patch must PASS hidden acceptance tests
        ref_patch = extract_reference_patch(repo_root, ticket)
        ref_dir = materialize_commit_workspace(repo_root, ticket.base_commit, tmp_root / "ref")
        applied_ok, apply_err = apply_unified_patch_to_workspace(ref_dir, ref_patch)
        if applied_ok:
            for rel_test, body in ticket.hidden_tests.items():
                dest = ref_dir / rel_test
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(body, encoding="utf-8")
            ref_sb = create_sandbox(mode=sandbox_mode, workspace_root=str(ref_dir), docker_image=docker_image)
            ref_res = await ref_sb.run_command(ticket.test_command, timeout=timeout)
        else:
            ref_res = CommandResult(1, "", f"Reference patch apply error: {apply_err}")

        return {
            "ticket_id": ticket.id,
            "base_commit": ticket.base_commit,
            "source_commit": ticket.source_commit,
            "baseline_failed": base_res.exit_code != 0 and not base_res.timed_out,
            "baseline_exit_code": base_res.exit_code,
            "baseline_output": (base_res.stdout + "\n" + base_res.stderr).strip()[:500],
            "reference_patch_applied": applied_ok,
            "reference_apply_error": apply_err,
            "reference_passed": applied_ok and ref_res.exit_code == 0 and not ref_res.timed_out,
            "reference_exit_code": ref_res.exit_code,
            "reference_output": (ref_res.stdout + "\n" + ref_res.stderr).strip()[:500],
        }


async def grade_benchmark_with_audit(
    task: BenchmarkTask,
    workspace: Path,
    sandbox_mode: str = "local",
    docker_image: str = "python:3.12-slim",
    *,
    timeout: int = 30,
) -> GradeAuditResult:
    """E2 patch-only + anti-tampering grader for in-memory `BenchmarkTask` fixtures (e.g. 8/9-file invoice pair)."""
    ws_root = workspace.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="forge_e2_bench_", ignore_cleanup_errors=True) as tmp:
        tmp_root = Path(tmp)
        baseline_dir = tmp_root / "baseline"
        baseline_dir.mkdir(parents=True, exist_ok=True)
        for name, original in task.files.items():
            dest = baseline_dir / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(original, encoding="utf-8")

        audit = audit_workspace_changes(baseline_dir, ws_root, task.editable_files)

        grade_dir = tmp_root / "grade"
        grade_dir.mkdir(parents=True, exist_ok=True)
        for name, original in (task.files | task.hidden_tests).items():
            dest = grade_dir / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(original, encoding="utf-8")

        if audit["candidate_patch"]:
            ok_apply, patch_err = apply_unified_patch_to_workspace(grade_dir, audit["candidate_patch"])
            if not ok_apply:
                return _finalize_audit_result(
                    audit=audit,
                    cmd=CommandResult(1, "", f"Patch failed to apply cleanly: {patch_err}"),
                    patch_apply_error=patch_err,
                )

        sandbox = create_sandbox(mode=sandbox_mode, workspace_root=str(grade_dir), docker_image=docker_image)
        cmd = await sandbox.run_command(task.test_command, timeout=timeout)
        return _finalize_audit_result(audit=audit, cmd=cmd)


async def grade_submission(
    task: BenchmarkTask, workspace: Path, sandbox_mode: str, docker_image: str
) -> CommandResult:
    # Create the grading workspace only after the agent finishes. Never clone its
    # tree: tests, pytest config, plugins and generated files are not submissions.
    ws_root = workspace.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="forge_grade_", ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        for name, original in (task.files | task.hidden_tests).items():
            dest = root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            if name not in task.editable_files:
                dest.write_text(original, encoding="utf-8")
                continue

            source = ws_root / name
            try:
                resolved = source.resolve(strict=True)
                if source.is_symlink() or not resolved.is_relative_to(ws_root) or not resolved.is_file():
                    raise ValueError("expected a regular, non-linked file inside workspace")
                # Also reject symlinks in any intermediate parent directory inside workspace
                rel_parts = Path(name).parts
                cur = ws_root
                for part in rel_parts:
                    cur = cur / part
                    if cur.is_symlink():
                        raise ValueError("expected a regular, non-linked path")
                shutil.copyfile(resolved, dest)
            except (OSError, RuntimeError, ValueError) as exc:
                return CommandResult(1, "", f"Invalid submission: {name}: {exc}")

        sandbox = create_sandbox(
            mode=sandbox_mode, workspace_root=str(root), docker_image=docker_image
        )
        return await sandbox.run_command(task.test_command, timeout=30)
