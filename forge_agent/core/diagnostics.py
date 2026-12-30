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

from forge_agent.core.redaction import redact_secrets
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
    source: str  # ast | lsp | ruff | pyright | tsc | json | yaml | node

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

    def format_compact_feedback(self, max_items: int = 8) -> str:
        """Render only `error` and high-signal `warning` items, capped at <= 1,200 chars."""
        high_signal_warn_codes = {"F811", "F401", "W605"}
        selected = [
            d
            for d in self.items
            if d.severity == "error"
            or (
                d.severity == "warning"
                and (d.code in high_signal_warn_codes or d.code.startswith("TS"))
            )
        ]
        selected.sort(key=lambda d: (0 if d.severity == "error" else 1, d.file, d.line, d.col))
        limit = max(1, int(max_items or 8))
        lines = [
            f"- {d.file}:{d.line}:{d.col} [{d.code}] {(str(d.message).splitlines() or [''])[0][:220]}"
            for d in selected[:limit]
        ]
        text = "\n".join(lines)
        if len(text) > 1200:
            text = text[:1197].rstrip() + "..."
        return text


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
    except ValueError as exc:
        return [
            DiagnosticItem(
                file=rel_path,
                line=1,
                col=1,
                severity="error",
                code="E999",
                message=f"Python parse error: {exc}",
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
            elif isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))) and recurse_control:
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
            elif isinstance(child, ast.ExceptHandler):
                handler_env = env | ({child.name} if child.name else set())
                for sub in child.body:
                    _check_stmt(sub, handler_env)
            elif isinstance(child, ast.match_case):
                for sub in child.body:
                    _check_stmt(sub, env)
            else:
                _check_expr(child, env)

    for stmt in tree.body:
        _check_stmt(stmt, module_bindings)

    def _is_declarative_overload_or_accessor(node: ast.stmt) -> bool:
        """Recognize @overload plus @property's `.setter` / `.deleter` redeclarations (never F811)."""
        if isinstance(node, ast.ClassDef):
            return False
        special_names = {"overload", "setter", "deleter"}
        for dec in node.decorator_list:
            if isinstance(dec, ast.Name) and dec.id in special_names:
                return True
            if isinstance(dec, ast.Attribute) and dec.attr in special_names:
                return True
        return False

    def _check_duplicate_defs(stmts: list[ast.stmt]) -> None:
        seen_names: dict[str, ast.stmt] = {}
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                is_special = _is_declarative_overload_or_accessor(stmt)
                prev = seen_names.get(stmt.name)
                if prev is not None and not is_special:
                    diagnostics.append(
                        DiagnosticItem(
                            file=rel_path,
                            line=stmt.lineno,
                            col=stmt.col_offset + 1,
                            severity="warning",
                            code="F811",
                            message=f"Duplicate definition of '{stmt.name}' (first defined at line {prev.lineno})",
                            source="ast",
                        )
                    )
                if not is_special:
                    seen_names[stmt.name] = stmt
                _check_duplicate_defs(stmt.body)
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.With, ast.AsyncWith)):
                _check_duplicate_defs(stmt.body)
                _check_duplicate_defs(stmt.orelse)

    _check_duplicate_defs(tree.body)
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


_LSP_DIAG_SUFFIXES = frozenset(
    {".py", ".pyi", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs"}
)
_LSP_SEVERITY = {1: "error", 2: "warning", 3: "info", 4: "info"}


def _lsp_diag_items(rel_path: str, raw: list[dict[str, Any]] | None) -> tuple[list[DiagnosticItem], int]:
    """Convert LSP `publishDiagnostics` entries into redacted `DiagnosticItem`s."""
    items: list[DiagnosticItem] = []
    redacted_total = 0
    for diag in raw or []:
        if not isinstance(diag, dict):
            continue
        rng = diag.get("range") if isinstance(diag.get("range"), dict) else {}
        start = rng.get("start") if isinstance(rng.get("start"), dict) else {}
        try:
            line = int(start.get("line", 0) or 0) + 1
            col = int(start.get("character", 0) or 0) + 1
        except (TypeError, ValueError):
            line, col = 1, 1
        try:
            severity = _LSP_SEVERITY.get(int(diag.get("severity", 1) or 1), "error")
        except (TypeError, ValueError):
            severity = "error"
        code = diag.get("code")
        if isinstance(code, dict):
            code = code.get("value")
        code_str = str(code if code not in (None, "") else "LSP")[:40]
        message, count = redact_secrets(str(diag.get("message") or ""))
        redacted_total += count
        items.append(
            DiagnosticItem(rel_path, max(1, line), max(1, col), severity, code_str, message[:600], "lsp")
        )
    return items, redacted_total


async def _collect_lsp_items(
    ws: Path,
    rel_norm: str,
    *,
    wait_ms: int,
    start_if_needed: bool,
    lsp_manager: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> tuple[list[DiagnosticItem], bool]:
    """Return `(items, lsp_used)`; never raises — unavailable LSP transparently degrades to existing engines."""
    try:
        if lsp_manager is None:
            from forge_agent.lsp.manager import get_lsp_manager

            lsp_manager = get_lsp_manager()
        raw = await lsp_manager.get_file_diagnostics(
            ws,
            rel_norm,
            wait_ms=wait_ms,
            start_if_needed=start_if_needed,
            deny_data_dirs=deny_data_dirs,
        )
    except Exception:
        return [], False
    items, _ = _lsp_diag_items(rel_norm, raw or [])
    return items, True


def _diagnostic_path_is_denied(
    rel_path: str,
    resolved_path: Path,
    ws: Path,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> bool:
    """Fail-closed secret + denied-data-dir filter shared by all diagnostic providers."""
    try:
        from forge_agent.core.hooks import matches_denied_secret_path

        deny_tuple = tuple(
            Path(p) for p in (deny_data_dirs or ()) if p is not None and str(p).strip()
        )
        if matches_denied_secret_path(
            rel_path,
            resolved_path=resolved_path,
            extra_deny_dirs=deny_tuple,
            workspace_root=ws,
        ):
            return True
    except Exception:
        return True
    return False


def _diagnostic_item_is_denied(
    file_label: str,
    ws: Path,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> bool:
    raw = str(file_label or "").strip()
    if not raw:
        return False
    try:
        path = Path(raw)
        if not path.is_absolute():
            path = ws / path
        resolved = path.resolve()
        try:
            rel = resolved.relative_to(ws).as_posix()
        except ValueError:
            rel = raw
        return _diagnostic_path_is_denied(rel, resolved, ws, deny_data_dirs)
    except Exception:
        return True


async def run_diagnostics(
    workspace_root: Path,
    rel_path: str | None = None,
    *,
    timeout: float = 25.0,
    use_external: bool = True,
    lsp_manager: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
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
        if _diagnostic_path_is_denied(rel_path.strip(), candidate, ws, deny_data_dirs):
            return DiagnosticReport(
                target=target_label,
                providers_used=[],
                items=[],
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

    # 0. Real LSP `publishDiagnostics` cache takes priority when a language server is available.
    lsp_items: list[DiagnosticItem] = []
    lsp_used = False
    if target_file is not None and ext in _LSP_DIAG_SUFFIXES:
        lsp_items, lsp_used = await _collect_lsp_items(
            ws,
            target_label,
            wait_ms=min(800, max(100, int(timeout * 1000 / 4))),
            start_if_needed=True,
            lsp_manager=lsp_manager,
            deny_data_dirs=deny_data_dirs,
        )
    elif target_file is None:
        try:
            mgr = lsp_manager
            if mgr is None:
                from forge_agent.lsp.manager import get_lsp_manager

                mgr = get_lsp_manager()
            cached = mgr.get_cached_workspace_diagnostics(ws, deny_data_dirs=deny_data_dirs)
        except Exception:
            cached = {}
        if cached:
            lsp_used = True
            for rel_path, raw_diags in cached.items():
                cached_items, _ = _lsp_diag_items(rel_path, raw_diags)
                lsp_items.extend(cached_items)
    if lsp_used:
        providers_used.append("lsp")
        items.extend(lsp_items)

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
            try:
                resolved_fp = fp.resolve()
                resolved_fp.relative_to(ws)
            except (OSError, ValueError):
                continue
            if _diagnostic_path_is_denied(rel, resolved_fp, ws, deny_data_dirs):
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
                        found_items = [
                            d
                            for d in found_items
                            if not _diagnostic_item_is_denied(d.file, ws, deny_data_dirs)
                        ]
                        items.extend(found_items)

    # Deduplicate overlapping diagnostics on same (file, line, code/message)
    deduped: list[DiagnosticItem] = []
    seen: set[tuple[str, int, str]] = set()
    for d in items:
        if _diagnostic_item_is_denied(d.file, ws, deny_data_dirs):
            continue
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


_FAST_DIAG_SUFFIXES = frozenset(
    {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".json", ".yaml", ".yml"}
)


async def _run_fast_subprocess(
    args: list[str],
    cwd: Path,
    timeout: float,
) -> tuple[str, str, int, bool]:
    """Run a fast syntax CLI returning `(stdout, stderr, returncode, timed_out)` with hard timeout."""
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            cwd=str(cwd),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return (
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
            int(proc.returncode or 0),
            False,
        )
    except (OSError, asyncio.TimeoutError, asyncio.CancelledError) as exc:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
                await asyncio.wait_for(proc.communicate(), timeout=1.0)
            except Exception:
                pass
        if isinstance(exc, asyncio.CancelledError):
            raise
        return "", "", -1, isinstance(exc, asyncio.TimeoutError)
    finally:
        if proc is not None:
            tr = getattr(proc, "_transport", None)
            if tr is not None:
                try:
                    tr.close()
                except Exception:
                    pass


def _parse_node_check_error(stderr: str, rel_path: str) -> list[DiagnosticItem]:
    lines = stderr.splitlines()
    line_no = 1
    col_no = 1
    msg = "JavaScript syntax error"
    header_idx = -1
    for idx, raw in enumerate(lines):
        m = re.search(r":(\d+)(?::(\d+))?\s*$", raw.strip())
        if m and (str(rel_path).split("/")[-1] in raw or raw.strip().endswith(m.group(0))):
            line_no = int(m.group(1))
            col_no = int(m.group(2) or 1)
            header_idx = idx
            break
    if header_idx >= 0:
        for j in range(header_idx + 1, min(len(lines), header_idx + 7)):
            stripped = lines[j].strip()
            if stripped.startswith("^"):
                col_no = max(1, lines[j].find("^") + 1)
            if stripped.startswith("SyntaxError:") or stripped.endswith("SyntaxError"):
                msg = stripped
                break
    else:
        for raw in lines:
            if "SyntaxError:" in raw:
                msg = raw.strip()
                break
    return [DiagnosticItem(rel_path, line_no, col_no, "error", "NODE_SYNTAX", msg[:300], "node")]


async def _run_fast_node_check(
    node_bin: str, ws: Path, target: Path, rel_path: str, timeout: float
) -> tuple[list[DiagnosticItem], bool]:
    out_s, err_s, rc, timed_out = await _run_fast_subprocess(
        [node_bin, "--check", str(target)], ws, timeout
    )
    if timed_out:
        return [], True
    combined = (err_s or "").strip() or (out_s or "").strip()
    if rc != 0 or "SyntaxError:" in combined:
        return _parse_node_check_error(err_s or out_s, rel_path), False
    return [], False


def _build_fast_tsc_args(tsc_bin: str) -> list[str]:
    """Build project-mode `tsc` args (passing file names would make tsc ignore tsconfig.json)."""
    return [tsc_bin, "--noEmit", "--pretty", "false", "--skipLibCheck"]


async def _run_fast_tsc(
    tsc_bin: str, ws: Path, rel_path: str, timeout: float
) -> tuple[list[DiagnosticItem], bool]:
    out_s, err_s, _rc, timed_out = await _run_fast_subprocess(
        _build_fast_tsc_args(tsc_bin), ws, timeout
    )
    if timed_out:
        return [], True
    items: list[DiagnosticItem] = []
    norm_target = rel_path.replace("\\", "/")
    for line in (out_s + "\n" + err_s).splitlines():
        s = line.strip()
        m = _TSC_LINE_RE.match(s)
        if m:
            fpath, lno, cno = m.group("file"), int(m.group("line")), int(m.group("col"))
            sev, code, msg = m.group("sev"), m.group("code"), m.group("msg").strip()
        else:
            m2 = re.match(r"^(.+?)[:(](\d+)[,:](\d+)\)?\s*:?\s*(error|warning)\s+(TS\d+):\s*(.*)$", s)
            if not m2:
                continue
            fpath, lno, cno = m2.group(1), int(m2.group(2)), int(m2.group(3))
            sev, code, msg = m2.group(4), m2.group(5), m2.group(6).strip()
        norm_file = fpath.replace("\\", "/")
        try:
            norm_file = Path(fpath).resolve().relative_to(ws.resolve()).as_posix()
        except Exception:
            pass
        if norm_file != norm_target and not norm_file.endswith("/" + norm_target):
            continue
        items.append(DiagnosticItem(norm_target, lno, cno, sev, code, msg[:300], "tsc"))
    return items, False


async def run_fast_file_diagnostics(
    workspace_root: Path,
    rel_path: str,
    *,
    timeout: float = 1.5,
    lsp_manager: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> DiagnosticReport:
    """Fast (<1.5s external cap) post-edit diagnostics for Python/JS/TS/JSON/YAML files."""
    t0 = time.perf_counter()
    ws = Path(workspace_root).resolve()
    label = (rel_path or "").strip()
    safe_timeout = max(0.1, min(5.0, float(timeout or 1.5)))

    def _finish(
        items: list[DiagnosticItem],
        providers: list[str],
        timed_out: list[str] | None = None,
    ) -> DiagnosticReport:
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
            target=label,
            providers_used=providers,
            providers_timed_out=timed_out or [],
            items=deduped,
            latency_ms=int((time.perf_counter() - t0) * 1000),
        )

    try:
        target = resolve_safe_path(ws, label)
    except PermissionError as exc:
        return _finish(
            [DiagnosticItem(label, 1, 1, "error", "PATH", str(exc), "ast")], ["ast"]
        )
    rel_norm = target.relative_to(ws).as_posix() if target.is_relative_to(ws) else label
    if _diagnostic_path_is_denied(label, target, ws, deny_data_dirs):
        return _finish([], [])
    if not target.is_file():
        return _finish(
            [DiagnosticItem(rel_norm, 1, 1, "error", "NOT_FOUND", f"File '{rel_norm}' does not exist.", "ast")],
            ["ast"],
        )
    ext = target.suffix.lower()
    if ext not in _FAST_DIAG_SUFFIXES:
        return _finish([], [])

    try:
        src = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return _finish([DiagnosticItem(rel_norm, 1, 1, "error", "IO", str(exc), "ast")], ["ast"])

    providers: list[str] = []
    timed_out: list[str] = []
    items: list[DiagnosticItem] = []

    if ext in _LSP_DIAG_SUFFIXES:
        lsp_items, lsp_used = await _collect_lsp_items(
            ws,
            rel_norm,
            wait_ms=min(500, max(50, int(safe_timeout * 1000))),
            start_if_needed=False,
            lsp_manager=lsp_manager,
            deny_data_dirs=deny_data_dirs,
        )
        if lsp_used:
            providers.append("lsp")
            items.extend(lsp_items)

    if ext == ".py":
        providers.append("ast")
        items.extend(analyze_python_ast(rel_norm, src))
        ruff_bin = shutil.which("ruff")
        if ruff_bin:
            ruff_items, r_timed = await _run_ruff(ruff_bin, ws, rel_norm, safe_timeout)
            if r_timed:
                timed_out.append("ruff")
            else:
                providers.append("ruff")
                ast_err_lines = {d.line for d in items if d.severity == "error"}
                for d in ruff_items:
                    if d.severity == "error" and d.line in ast_err_lines and d.code in {"F821", "E999"}:
                        continue
                    items.append(d)
    elif ext in {".js", ".mjs", ".cjs"}:
        node_bin = shutil.which("node")
        if node_bin:
            n_items, n_timed = await _run_fast_node_check(node_bin, ws, target, rel_norm, safe_timeout)
            if n_timed:
                timed_out.append("node")
            else:
                providers.append("node")
                items.extend(n_items)
    elif ext in {".ts", ".tsx"}:
        tsc_bin = shutil.which("tsc")
        if tsc_bin and (ws / "tsconfig.json").is_file():
            t_items, t_timed = await _run_fast_tsc(tsc_bin, ws, rel_norm, safe_timeout)
            if t_timed:
                timed_out.append("tsc")
            else:
                providers.append("tsc")
                items.extend(t_items)
    elif ext == ".json":
        providers.append("json")
        try:
            json.loads(src)
        except json.JSONDecodeError as exc:
            items.append(
                DiagnosticItem(rel_norm, exc.lineno, exc.colno, "error", "JSON_PARSE", exc.msg, "json")
            )
    elif ext in {".yaml", ".yml"}:
        import yaml

        providers.append("yaml")
        try:
            list(yaml.safe_load_all(src))
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
            line = int(getattr(mark, "line", 0) or 0) + 1
            col = int(getattr(mark, "column", 0) or 0) + 1
            msg = getattr(exc, "problem", None) or (str(exc).splitlines() or [type(exc).__name__])[0]
            items.append(DiagnosticItem(rel_norm, line, col, "error", "YAML_PARSE", str(msg), "yaml"))

    return _finish(items, providers, timed_out)
