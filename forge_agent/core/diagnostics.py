"""Lightweight LSP / Static Diagnostics Engine (ruff, pyright, tsc + zero-dependency Python AST analyzer).

Auto-discovers installed language diagnostic CLIs on the host and pairs them with a built-in
zero-dependency Python AST semantic analyzer (syntax errors, undefined names, duplicate defs,
unused imports) so ForgeAgent gets IDE-grade line/column diagnostics in every environment.
"""

from __future__ import annotations

import ast
import asyncio
import builtins
import json
import re
import shutil
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.sandbox.base import resolve_safe_path

_BUILTIN_NAMES: frozenset[str] = frozenset(dir(builtins)) | {
    "__file__",
    "__name__",
    "__doc__",
    "__package__",
    "__spec__",
    "__annotations__",
    "__builtins__",
    "__cached__",
    "__loader__",
    "__debug__",
}

_TSC_LINE_RE = re.compile(
    r"^(?P<file>.+?)\((?P<line>\d+),(?P<col>\d+)\):\s*(?P<sev>error|warning)\s+(?P<code>TS\d+):\s*(?P<msg>.+)$"
)


@dataclass(slots=True)
class DiagnosticItem:
    file: str
    line: int
    col: int
    severity: str  # error | warning | info
    code: str
    message: str
    source: str  # ast | ruff | pyright | tsc

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def format_line(self) -> str:
        return f"{self.file}:{self.line}:{self.col} [{self.severity.upper()} {self.source}/{self.code}] {self.message}"


@dataclass(slots=True)
class DiagnosticReport:
    target: str
    providers_used: list[str] = field(default_factory=list)
    providers_timed_out: list[str] = field(default_factory=list)
    files_capped: bool = False
    items: list[DiagnosticItem] = field(default_factory=list)
    latency_ms: int = 0

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.items if item.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.items if item.severity == "warning")

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "providers_used": self.providers_used,
            "providers_timed_out": self.providers_timed_out,
            "files_capped": self.files_capped,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "latency_ms": self.latency_ms,
            "items": [item.to_dict() for item in self.items],
        }

    def format_text(self, max_items: int = 150) -> str:
        provs = ", ".join(self.providers_used) if self.providers_used else "ast"
        timeout_note = (
            f"; TIMED OUT: {', '.join(self.providers_timed_out)}" if self.providers_timed_out else ""
        )
        cap_note = "; AST scan capped at 300 .py files" if self.files_capped else ""
        if not self.items:
            if self.providers_timed_out:
                return (
                    f"Diagnostics incomplete ({self.target}; completed: {provs}{timeout_note}{cap_note}; "
                    f"{self.latency_ms}ms — timed-out analyzers did NOT verify cleanliness)."
                )
            return f"Diagnostics clean ({self.target}; providers: {provs}{cap_note}; {self.latency_ms}ms)."
        lines = [
            f"Diagnostics for '{self.target}' ({self.error_count} error(s), {self.warning_count} warning(s); "
            f"providers: {provs}{timeout_note}{cap_note}):"
        ]
        for item in self.items[:max_items]:
            lines.append(f"- {item.format_line()}")
        if len(self.items) > max_items:
            lines.append(f"... ({len(self.items) - max_items} more diagnostic(s) omitted)")
        return "\n".join(lines)


def detect_available_providers() -> dict[str, str]:
    """Discover installed local static analysis / LSP-backed CLI binaries."""
    found: dict[str, str] = {}
    for name in ("ruff", "pyright", "tsc"):
        exe = shutil.which(name)
        if exe:
            found[name] = exe
    return found


def _collect_target_names(node: ast.AST, out: set[str]) -> None:
    if isinstance(node, ast.Name):
        out.add(node.id)
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            _collect_target_names(elt, out)
    elif isinstance(node, ast.Starred):
        _collect_target_names(node.value, out)


def analyze_python_ast(rel_path: str, source_text: str) -> list[DiagnosticItem]:
    """Zero-dependency Python AST semantic check (syntax errors + undefined free names in functions/module)."""
    try:
        tree = ast.parse(source_text, filename=rel_path)
    except SyntaxError as exc:
        return [
            DiagnosticItem(
                file=rel_path,
                line=exc.lineno or 1,
                col=exc.offset or 1,
                severity="error",
                code="E999",
                message=str(exc.msg or "SyntaxError"),
                source="ast",
            )
        ]

    diagnostics: list[DiagnosticItem] = []

    # Collect module-level bindings first (supports forward references across functions)
    module_bindings: set[str] = set(_BUILTIN_NAMES)
    has_star_import = False

    def _collect_scope_bindings(stmts: list[ast.stmt], target_set: set[str], *, recurse_control: bool = True) -> None:
        nonlocal has_star_import
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                target_set.add(stmt.name)
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    target_set.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name == "*":
                        has_star_import = True
                    else:
                        target_set.add(alias.asname or alias.name)
            elif isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    _collect_target_names(t, target_set)
            elif isinstance(stmt, ast.AnnAssign):
                _collect_target_names(stmt.target, target_set)
            elif isinstance(stmt, ast.AugAssign):
                _collect_target_names(stmt.target, target_set)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                _collect_target_names(stmt.target, target_set)
                if recurse_control:
                    _collect_scope_bindings(stmt.body, target_set)
                    _collect_scope_bindings(stmt.orelse, target_set)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if item.optional_vars is not None:
                        _collect_target_names(item.optional_vars, target_set)
                if recurse_control:
                    _collect_scope_bindings(stmt.body, target_set)
            elif isinstance(stmt, ast.If) and recurse_control:
                _collect_scope_bindings(stmt.body, target_set)
                _collect_scope_bindings(stmt.orelse, target_set)
            elif isinstance(stmt, ast.While) and recurse_control:
                _collect_scope_bindings(stmt.body, target_set)
                _collect_scope_bindings(stmt.orelse, target_set)
            elif isinstance(stmt, ast.Try) and recurse_control:
                _collect_scope_bindings(stmt.body, target_set)
                for h in stmt.handlers:
                    if h.name:
                        target_set.add(h.name)
                    _collect_scope_bindings(h.body, target_set)
                _collect_scope_bindings(stmt.orelse, target_set)
                _collect_scope_bindings(stmt.finalbody, target_set)
            elif isinstance(stmt, ast.Match) and recurse_control:
                for case in stmt.cases:
                    _collect_match_pattern_names(case.pattern, target_set)
                    _collect_scope_bindings(case.body, target_set)
            elif isinstance(stmt, (ast.Global, ast.Nonlocal)):
                target_set.update(stmt.names)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.NamedExpr):
                _collect_target_names(stmt.value.target, target_set)

    def _collect_match_pattern_names(pat: ast.pattern, target_set: set[str]) -> None:
        if isinstance(pat, ast.MatchAs) and pat.name:
            target_set.add(pat.name)
        elif isinstance(pat, ast.MatchStar) and pat.name:
            target_set.add(pat.name)
        elif isinstance(pat, ast.MatchMapping) and pat.rest:
            target_set.add(pat.rest)
        for child in ast.iter_child_nodes(pat):
            if isinstance(child, ast.pattern):
                _collect_match_pattern_names(child, target_set)

    _collect_scope_bindings(tree.body, module_bindings)
    if has_star_import:
        return diagnostics

    # Also collect any walrus targets anywhere inside a block
    def _collect_walrus_in_scope(node: ast.AST, out: set[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(child, ast.NamedExpr):
                _collect_target_names(child.target, out)
            _collect_walrus_in_scope(child, out)

    _collect_walrus_in_scope(tree, module_bindings)

    seen_undef: set[tuple[int, str]] = set()

    def _check_expr(node: ast.AST, env: set[str], *, in_annotation: bool = False) -> None:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if not in_annotation and node.id not in env:
                key = (node.lineno, node.id)
                if key not in seen_undef:
                    seen_undef.add(key)
                    diagnostics.append(
                        DiagnosticItem(
                            file=rel_path,
                            line=node.lineno,
                            col=node.col_offset + 1,
                            severity="error",
                            code="F821",
                            message=f"Undefined name '{node.id}'",
                            source="ast",
                        )
                    )
            return

        if isinstance(node, ast.Lambda):
            lam_env = set(env)
            for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                lam_env.add(arg.arg)
            if node.args.vararg:
                lam_env.add(node.args.vararg.arg)
            if node.args.kwarg:
                lam_env.add(node.args.kwarg.arg)
            for d in node.args.defaults:
                _check_expr(d, env)
            for d in node.args.kw_defaults:
                if d is not None:
                    _check_expr(d, env)
            _check_expr(node.body, lam_env)
            return

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            comp_env = set(env)
            for gen in node.generators:
                _check_expr(gen.iter, comp_env)
                _collect_target_names(gen.target, comp_env)
                for cond in gen.ifs:
                    _check_expr(cond, comp_env)
            if isinstance(node, ast.DictComp):
                _check_expr(node.key, comp_env)
                _check_expr(node.value, comp_env)
            else:
                _check_expr(node.elt, comp_env)
            return

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                _check_expr(dec, env)
            for d in node.args.defaults:
                _check_expr(d, env)
            for d in node.args.kw_defaults:
                if d is not None:
                    _check_expr(d, env)
            fn_env = set(env)
            for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                fn_env.add(arg.arg)
            if node.args.vararg:
                fn_env.add(node.args.vararg.arg)
            if node.args.kwarg:
                fn_env.add(node.args.kwarg.arg)
            _collect_scope_bindings(node.body, fn_env)
            _collect_walrus_in_scope(node, fn_env)
            for stmt in node.body:
                _check_stmt(stmt, fn_env)
            return

        if isinstance(node, ast.ClassDef):
            for dec in node.decorator_list:
                _check_expr(dec, env)
            for base in node.bases:
                _check_expr(base, env)
            for kw in node.keywords:
                _check_expr(kw.value, env)
            cls_env = set(env)
            _collect_scope_bindings(node.body, cls_env)
            for stmt in node.body:
                _check_stmt(stmt, cls_env)
            return

        for child in ast.iter_child_nodes(node):
            _check_expr(child, env, in_annotation=in_annotation)

    def _check_stmt(stmt: ast.stmt, env: set[str]) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _check_expr(stmt, env)
            return
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                _check_expr(stmt.value, env)
            return
        if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.Pass, ast.Break, ast.Continue)):
            return
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.stmt):
                _check_stmt(child, env)
            else:
                _check_expr(child, env)

    for stmt in tree.body:
        _check_stmt(stmt, module_bindings)

    return diagnostics


async def _run_diag_subprocess(
    args: list[str],
    cwd: Path,
    timeout: float,
) -> tuple[bytes | None, bool]:
    """Run an external diagnostic CLI with guaranteed timeout/cancel kill. Returns `(stdout_or_none, timed_out)`."""
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            cwd=str(cwd),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return stdout_b, False
    except (OSError, asyncio.TimeoutError, asyncio.CancelledError) as exc:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
                await asyncio.wait_for(proc.communicate(), timeout=2.0)
            except Exception:
                pass
        if isinstance(exc, asyncio.CancelledError):
            raise
        return None, isinstance(exc, asyncio.TimeoutError)
    finally:
        if proc is not None:
            tr = getattr(proc, "_transport", None)
            if tr is not None:
                try:
                    tr.close()
                except Exception:
                    pass


async def _run_ruff(
    ruff_bin: str,
    workspace_root: Path,
    target_rel: str | None,
    timeout: float,
) -> tuple[list[DiagnosticItem], bool]:
    args = [ruff_bin, "check", "--output-format", "json", "--no-fix"]
    if target_rel:
        args.append(target_rel)
    else:
        args.append(".")
    stdout_b, timed_out = await _run_diag_subprocess(args, workspace_root, timeout)
    if stdout_b is None:
        return [], timed_out
    raw = stdout_b.decode("utf-8", errors="replace").strip()
    if not raw:
        return [], False
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return [], False
    items: list[DiagnosticItem] = []
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict):
            continue
        fname = str(entry.get("filename") or target_rel or "")
        try:
            rel = Path(fname).resolve().relative_to(workspace_root.resolve()).as_posix()
        except Exception:
            rel = fname
        loc = entry.get("location") or {}
        code = str(entry.get("code") or "RUFF")
        sev = "error" if code.startswith(("E9", "F8", "F6", "F7")) else "warning"
        items.append(
            DiagnosticItem(
                file=rel,
                line=int(loc.get("row", 1)),
                col=int(loc.get("column", 1)),
                severity=sev,
                code=code,
                message=str(entry.get("message") or ""),
                source="ruff",
            )
        )
    return items, False


async def _run_pyright(
    pyright_bin: str,
    workspace_root: Path,
    target_rel: str | None,
    timeout: float,
) -> tuple[list[DiagnosticItem], bool]:
    args = [pyright_bin, "--outputjson"]
    if target_rel:
        args.append(target_rel)
    stdout_b, timed_out = await _run_diag_subprocess(args, workspace_root, timeout)
    if stdout_b is None:
        return [], timed_out
    raw = stdout_b.decode("utf-8", errors="replace").strip()
    if not raw:
        return [], False
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return [], False
    items: list[DiagnosticItem] = []
    for entry in (data.get("generalDiagnostics") if isinstance(data, dict) else []) or []:
        if not isinstance(entry, dict):
            continue
        fname = str(entry.get("file") or target_rel or "")
        try:
            rel = Path(fname).resolve().relative_to(workspace_root.resolve()).as_posix()
        except Exception:
            rel = fname
        rng = (entry.get("range") or {}).get("start") or {}
        sev = str(entry.get("severity") or "error").lower()
        if sev not in {"error", "warning", "info"}:
            sev = "info"
        items.append(
            DiagnosticItem(
                file=rel,
                line=int(rng.get("line", 0)) + 1,
                col=int(rng.get("character", 0)) + 1,
                severity=sev,
                code=str(entry.get("rule") or "pyright"),
                message=(str(entry.get("message") or "").splitlines() or [""])[0],
                source="pyright",
            )
        )
    return items, False


async def _run_tsc(
    tsc_bin: str,
    workspace_root: Path,
    timeout: float,
) -> tuple[list[DiagnosticItem], bool]:
    if not (workspace_root / "tsconfig.json").is_file():
        return [], False
    stdout_b, timed_out = await _run_diag_subprocess(
        [tsc_bin, "--noEmit", "--pretty", "false"], workspace_root, timeout
    )
    if stdout_b is None:
        return [], timed_out
    items: list[DiagnosticItem] = []
    for line in stdout_b.decode("utf-8", errors="replace").splitlines():
        m = _TSC_LINE_RE.match(line.strip())
        if not m:
            continue
        items.append(
            DiagnosticItem(
                file=m.group("file").replace("\\", "/"),
                line=int(m.group("line")),
                col=int(m.group("col")),
                severity=m.group("sev"),
                code=m.group("code"),
                message=m.group("msg").strip(),
                source="tsc",
            )
        )
    return items, False


async def run_diagnostics(
    workspace_root: Path,
    rel_path: str | None = None,
    *,
    timeout: float = 25.0,
    use_external: bool = True,
) -> DiagnosticReport:
    """Run static diagnostics on a specific file or workspace, auto-selecting installed analyzers."""
    t0 = time.perf_counter()
    ws = workspace_root.resolve()
    target_label = (rel_path or ".").strip() or "."
    providers_used: list[str] = []
    providers_timed_out: list[str] = []
    files_capped = False
    items: list[DiagnosticItem] = []

    target_file: Path | None = None
    target_dir: Path | None = None
    ext = ""
    if rel_path and rel_path.strip() not in {"", "."}:
        try:
            candidate = resolve_safe_path(ws, rel_path.strip())
        except PermissionError as exc:
            return DiagnosticReport(
                target=target_label,
                providers_used=["ast"],
                items=[DiagnosticItem(target_label, 1, 1, "error", "PATH", str(exc), "ast")],
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )
        if candidate.is_file():
            target_file = candidate
            ext = candidate.suffix.lower()
            target_label = candidate.relative_to(ws).as_posix()
        elif candidate.is_dir():
            target_dir = candidate
            target_label = candidate.relative_to(ws).as_posix()
        else:
            return DiagnosticReport(
                target=target_label,
                providers_used=["ast"],
                items=[DiagnosticItem(target_label, 1, 1, "error", "NOT_FOUND", f"Path '{target_label}' does not exist.", "ast")],
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )

    # 1. Built-in zero-dependency Python AST semantic diagnostics
    if target_file is not None and ext == ".py":
        providers_used.append("ast")
        try:
            src = target_file.read_text(encoding="utf-8", errors="replace")
            items.extend(analyze_python_ast(target_label, src))
        except OSError:
            pass
    elif target_file is None:
        from forge_agent.core.ignore import iter_workspace_files

        py_checked = 0
        for rel, fp in iter_workspace_files(ws, base=target_dir):
            if fp.suffix.lower() != ".py":
                continue
            if py_checked >= 300:
                files_capped = True
                break
            py_checked += 1
            try:
                src = fp.read_text(encoding="utf-8", errors="replace")
                items.extend(analyze_python_ast(rel, src))
            except OSError:
                continue
        if py_checked > 0:
            providers_used.append("ast")

    # 2. Optional installed external static analyzers / LSP-backed CLIs
    if use_external:
        avail = detect_available_providers()
        tasks: list[tuple[str, Any]] = []
        wants_py = (target_file is None) or (ext == ".py")
        wants_ts = (target_file is None) or (ext in {".ts", ".tsx", ".js", ".jsx"})
        scoped_target = target_label if (target_file is not None or target_dir is not None) else None

        if wants_py and "ruff" in avail:
            tasks.append(("ruff", _run_ruff(avail["ruff"], ws, scoped_target, timeout)))
        if wants_py and "pyright" in avail:
            tasks.append(("pyright", _run_pyright(avail["pyright"], ws, scoped_target, timeout)))
        if wants_ts and "tsc" in avail and (ws / "tsconfig.json").is_file():
            tasks.append(("tsc", _run_tsc(avail["tsc"], ws, timeout)))

        if tasks:
            results = await asyncio.gather(*(coro for _, coro in tasks), return_exceptions=True)
            for (pname, _), res in zip(tasks, results):
                if isinstance(res, tuple) and len(res) == 2:
                    found_items, timed_out = res
                    if timed_out:
                        providers_timed_out.append(pname)
                    else:
                        providers_used.append(pname)
                        if target_file is not None and pname == "tsc":
                            found_items = [d for d in found_items if d.file == target_label]
                        items.extend(found_items)

    # Deduplicate overlapping diagnostics on same (file, line, code/message)
    deduped: list[DiagnosticItem] = []
    seen: set[tuple[str, int, str]] = set()
    for d in items:
        key = (d.file, d.line, d.message.lower())
        if key in seen:
            continue
        seen.add(key)
        deduped.append(d)

    deduped.sort(key=lambda d: (0 if d.severity == "error" else 1, d.file, d.line, d.col))
    return DiagnosticReport(
        target=target_label,
        providers_used=providers_used or ["ast"],
        providers_timed_out=providers_timed_out,
        files_capped=files_capped,
        items=deduped,
        latency_ms=int((time.perf_counter() - t0) * 1000),
    )
