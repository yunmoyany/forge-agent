"""AST-backed Code Symbol Navigation Engine (Go to Definition, References & Impact Graph).

Zero external dependencies:
- Uses Python `ast` for exact scope-aware definitions and references, plus `Call` call-site
  discovery with enclosing function/class `scope`.
- Builds a single-pass in-memory workspace symbol index for `trace_symbol_impact` so multi-hop
  BFS and test-file association never rescan disk per node.
- Supports multi-language fallback (JS/TS/Go/Rust/Java) for polyglot workspaces.
"""

from __future__ import annotations

import ast
import os
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.redaction import redact_secrets, redact_text, redact_value
from forge_agent.sandbox.base import resolve_safe_path

_POLYGLOT_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java"}
_MAX_SYMBOL_FILE_BYTES = 2 * 1024 * 1024
_REDACTED_MARKER_RE = re.compile(r"\[REDACTED:[^\]]+\]")


def _normalize_deny_dirs(
    deny_data_dirs: tuple[Path, ...] | list[Path] | None,
    workspace_root: Path | None = None,
) -> tuple[Path, ...]:
    if not deny_data_dirs:
        return ()
    out: list[Path] = []
    for item in deny_data_dirs:
        try:
            path = item if isinstance(item, Path) else Path(item)
            if workspace_root is not None and not path.is_absolute():
                path = workspace_root / path
            out.append(path)
        except (TypeError, ValueError):
            continue
    return tuple(out)


def _stat_regular(path: Path) -> os.stat_result | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return st if stat.S_ISREG(st.st_mode) else None


def _matches_denied_secret_path(
    raw_path: str,
    *,
    resolved_path: Path | None = None,
    extra_deny_dirs: tuple[Path, ...] = (),
    workspace_root: Path | None = None,
) -> bool:
    # Lazy import avoids core.context -> repomap/symbols -> hooks -> tools.builtin cycle.
    from forge_agent.core.hooks import matches_denied_secret_path

    return matches_denied_secret_path(
        raw_path,
        resolved_path=resolved_path,
        extra_deny_dirs=extra_deny_dirs,
        workspace_root=workspace_root,
    )


def _safe_workspace_file(
    ws: Path,
    fp: Path,
    deny_dirs: tuple[Path, ...],
    *,
    max_bytes: int | None = None,
) -> tuple[Path, str] | None:
    try:
        resolved = fp.resolve()
        rel = resolved.relative_to(ws).as_posix()
    except (OSError, ValueError, RuntimeError):
        return None
    try:
        if _matches_denied_secret_path(
            rel,
            resolved_path=resolved,
            extra_deny_dirs=deny_dirs,
            workspace_root=ws,
        ):
            return None
    except Exception:
        return None
    st = _stat_regular(fp)
    if st is None:
        return None
    if max_bytes is not None and st.st_size > max_bytes:
        return None
    return resolved, rel


def _path_is_denied(ws: Path, fp: Path, deny_dirs: tuple[Path, ...]) -> bool:
    try:
        resolved = fp.resolve()
        rel = resolved.relative_to(ws).as_posix()
    except (OSError, ValueError, RuntimeError):
        return True
    try:
        return bool(
            _matches_denied_secret_path(
                rel,
                resolved_path=resolved,
                extra_deny_dirs=deny_dirs,
                workspace_root=ws,
            )
        )
    except Exception:
        return True


def _iter_candidate_paths(ws: Path, base: Path, deny_dirs: tuple[Path, ...]):
    if _stat_regular(base) is not None:
        yield base
        return
    try:
        is_dir = base.is_dir()
    except OSError:
        is_dir = False
    if not is_dir:
        return
    for _, fp in iter_workspace_files(ws, base=base):
        yield fp


def _iter_source_files(ws: Path, base: Path, deny_dirs: tuple[Path, ...]):
    for fp in _iter_candidate_paths(ws, base, deny_dirs):
        ext = fp.suffix.lower()
        if ext != ".py" and ext not in _POLYGLOT_EXTS:
            continue
        checked = _safe_workspace_file(ws, fp, deny_dirs, max_bytes=_MAX_SYMBOL_FILE_BYTES)
        if checked is None:
            continue
        resolved, rel = checked
        try:
            src = resolved.read_text(encoding="utf-8", errors="ignore")
        except (OSError, RecursionError):
            continue
        yield rel, ext, src


@dataclass(slots=True)
class SymbolHit:
    file: str
    line: int
    col: int
    kind: str  # class | function | method | variable | import | reference | call
    name: str
    snippet: str
    scope: str = ""

    def __post_init__(self) -> None:
        self.snippet = redact_text(self.snippet)
        self.scope = redact_text(self.scope)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("file", "kind", "name", "snippet", "scope"):
            value = data.get(key)
            if isinstance(value, str):
                data[key] = redact_text(value)
        return data

    def format_line(self) -> str:
        safe_file = redact_text(self.file)
        safe_scope = redact_text(self.scope)
        safe_snippet = redact_text(self.snippet)
        sc = f" (in {safe_scope})" if safe_scope else ""
        return f"{safe_file}:{self.line}:{self.col} [{self.kind}]{sc} {safe_snippet}"


def _py_find_definitions(rel: str, src: str, symbol: str) -> list[SymbolHit]:
    try:
        tree = ast.parse(src, filename=rel)
    except (SyntaxError, ValueError, RecursionError):
        return []
    lines = src.splitlines()
    hits: list[SymbolHit] = []

    def _visit(node: ast.AST, scope: list[str]) -> None:
        if isinstance(node, ast.ClassDef):
            if node.name == symbol:
                snip = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else f"class {node.name}"
                hits.append(SymbolHit(rel, node.lineno, node.col_offset + 1, "class", node.name, snip, ".".join(scope)))
            for child in node.body:
                _visit(child, scope + [node.name])
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name == symbol:
                kind = "method" if scope else "function"
                snip = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else f"def {node.name}"
                hits.append(SymbolHit(rel, node.lineno, node.col_offset + 1, kind, node.name, snip, ".".join(scope)))
            for child in node.body:
                _visit(child, scope + [node.name])
            return
        if isinstance(node, ast.Assign) and not scope:
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == symbol:
                    snip = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else symbol
                    hits.append(SymbolHit(rel, node.lineno, node.col_offset + 1, "variable", symbol, snip, ""))
        elif isinstance(node, ast.AnnAssign) and not scope:
            if isinstance(node.target, ast.Name) and node.target.id == symbol:
                snip = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else symbol
                hits.append(SymbolHit(rel, node.lineno, node.col_offset + 1, "variable", symbol, snip, ""))

    try:
        for stmt in tree.body:
            _visit(stmt, [])
    except RecursionError:
        pass
    return hits


def _py_find_references(rel: str, src: str, symbol: str) -> list[SymbolHit]:
    try:
        tree = ast.parse(src, filename=rel)
    except (SyntaxError, ValueError, RecursionError):
        return []
    lines = src.splitlines()
    hits: list[SymbolHit] = []
    seen_lines: set[tuple[int, int]] = set()

    def _add(lineno: int, col: int, kind: str, scope: str) -> None:
        key = (lineno, col)
        if key in seen_lines:
            return
        seen_lines.add(key)
        snip = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else symbol
        hits.append(SymbolHit(rel, lineno, col + 1, kind, symbol, snip, scope))

    def _walk(node: ast.AST, scope: list[str]) -> None:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            next_scope = scope + [node.name]
            for child in ast.iter_child_nodes(node):
                _walk(child, next_scope)
            return
        sc_str = ".".join(scope)
        if isinstance(node, ast.Name) and node.id == symbol:
            _add(node.lineno, node.col_offset, "reference", sc_str)
        elif isinstance(node, ast.Attribute) and node.attr == symbol:
            _add(node.lineno, node.col_offset, "reference", sc_str)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == symbol or alias.asname == symbol:
                    _add(node.lineno, node.col_offset, "import", sc_str)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[-1] == symbol or alias.asname == symbol:
                    _add(node.lineno, node.col_offset, "import", sc_str)
        for child in ast.iter_child_nodes(node):
            _walk(child, scope)

    try:
        _walk(tree, [])
    except RecursionError:
        pass
    return hits


def _polyglot_find_definitions(rel: str, src: str, symbol: str) -> list[SymbolHit]:
    esc = re.escape(symbol)
    pat = re.compile(
        rf"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?"
        rf"(?:(?:function|class|interface|type|enum|struct|trait|func|fn)\s+{esc}\b"
        rf"|(?:const|let|var)\s+{esc}\s*=)"
    )
    hits: list[SymbolHit] = []
    for idx, line in enumerate(src.splitlines(), start=1):
        m = pat.search(line)
        if m:
            hits.append(SymbolHit(rel, idx, m.start() + 1, "definition", symbol, line.strip()))
    return hits


def _polyglot_find_references(rel: str, src: str, symbol: str) -> list[SymbolHit]:
    pat = re.compile(rf"\b{re.escape(symbol)}\b")
    hits: list[SymbolHit] = []
    for idx, line in enumerate(src.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*", "#")):
            continue
        m = pat.search(line)
        if m:
            hits.append(SymbolHit(rel, idx, m.start() + 1, "reference", symbol, stripped))
    return hits


def find_symbols(
    workspace_root: Path,
    symbol: str,
    *,
    action: str = "definition",
    subpath: str = ".",
    max_results: int = 100,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> list[SymbolHit]:
    """Find definitions or references of `symbol` across workspace files."""
    ws = workspace_root.resolve()
    base = resolve_safe_path(ws, subpath or ".")
    deny_dirs = _normalize_deny_dirs(deny_data_dirs, ws)
    hits: list[SymbolHit] = []

    for rel, ext, src in _iter_source_files(ws, base, deny_dirs):
        if symbol not in src:
            continue
        if ext == ".py":
            found = (
                _py_find_references(rel, src, symbol)
                if action == "references"
                else _py_find_definitions(rel, src, symbol)
            )
        else:
            found = (
                _polyglot_find_references(rel, src, symbol)
                if action == "references"
                else _polyglot_find_definitions(rel, src, symbol)
            )
        hits.extend(found)
        if len(hits) >= max_results:
            break

    return hits[:max_results]


# ---------------------------------------------------------------------------
# Single-pass in-memory call index, callers & multi-hop impact graph (v0.58)
# ---------------------------------------------------------------------------

_POLY_DEF_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?"
    r"(?:(?:function|class|interface|type|enum|struct|trait|func|fn)\s+([A-Za-z_$][\w$]*)"
    r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=)"
)
_POLY_CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
_POLY_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "catch", "with", "return", "function", "def", "fn", "func", "new", "typeof"}
)


def _callee_short_name(func_node: ast.AST) -> str:
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        return func_node.attr
    return ""


def _infer_polyglot_scope(lines: list[str], line_idx: int) -> str:
    sig_re = re.compile(
        r"(?:function\s+([A-Za-z_$][\w$]*)|def\s+([A-Za-z_]\w*)|fn\s+([A-Za-z_]\w*)|"
        r"func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)|([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{?\s*$)"
    )
    for idx in range(line_idx, max(-1, line_idx - 60), -1):
        s = lines[idx].strip()
        if not s or s.startswith(("//", "#", "*", "/*")):
            continue
        m = sig_re.search(s)
        if m:
            name = next((g for g in m.groups() if g), "")
            if name and name not in _POLY_KEYWORDS:
                return name
    return ""


def _is_test_file(rel_posix: str) -> bool:
    name = rel_posix.rsplit("/", 1)[-1].lower()
    if Path(name).suffix == ".py":
        if name.startswith("test_") or name.endswith("_test.py"):
            return True
    return bool(re.search(r"\.(?:test|spec)\.(?:js|jsx|mjs|cjs|ts|tsx)$", name))


class _SymbolWorkspaceIndex:
    """Single traversal per query: definitions, call sites and test sources held in memory."""

    def __init__(
        self,
        workspace_root: Path,
        subpath: str = ".",
        *,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> None:
        self.ws = Path(workspace_root).resolve()
        self.subpath = subpath or "."
        self.base = resolve_safe_path(self.ws, self.subpath)
        self.deny_data_dirs = _normalize_deny_dirs(deny_data_dirs, self.ws)
        self.defs_by_name: dict[str, list[SymbolHit]] = {}
        self.calls_by_name: dict[str, list[SymbolHit]] = {}
        self.test_sources: list[tuple[str, str]] = []
        self._load()

    def _record_def(
        self, rel: str, lines: list[str], name: str, node: ast.AST, kind: str, scope: list[str]
    ) -> None:
        lineno = int(getattr(node, "lineno", 1) or 1)
        col = int(getattr(node, "col_offset", 0) or 0) + 1
        snip = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else name
        self.defs_by_name.setdefault(name, []).append(
            SymbolHit(rel, lineno, col, kind, name, redact_text(snip)[:200], ".".join(scope))
        )

    def _load(self) -> None:
        for rel, ext, src in _iter_source_files(self.ws, self.base, self.deny_data_dirs):
            if _is_test_file(rel):
                self.test_sources.append((rel, src))
            if ext == ".py":
                self._index_python(rel, src)
            else:
                self._index_polyglot(rel, src)
        for bucket in (self.defs_by_name, self.calls_by_name):
            for key in bucket:
                bucket[key].sort(key=lambda h: (h.file, h.line, h.col))
        self.test_sources.sort(key=lambda pair: pair[0])

    def _index_python(self, rel: str, src: str) -> None:
        try:
            tree = ast.parse(src, filename=rel)
        except (SyntaxError, ValueError, RecursionError):
            return
        lines = src.splitlines()
        seen_calls: set[tuple[int, int, int | None, int | None, str]] = set()

        def _walk(node: ast.AST, scope: list[str]) -> None:
            if isinstance(node, ast.ClassDef):
                self._record_def(rel, lines, node.name, node, "class", scope)
                for child in ast.iter_child_nodes(node):
                    _walk(child, scope + [node.name])
                return
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                kind = "method" if scope else "function"
                self._record_def(rel, lines, node.name, node, kind, scope)
                for child in ast.iter_child_nodes(node):
                    _walk(child, scope + [node.name])
                return
            if isinstance(node, ast.Call):
                cname = _callee_short_name(node.func)
                key = (
                    int(node.lineno),
                    int(node.col_offset),
                    getattr(node, "end_lineno", None),
                    getattr(node, "end_col_offset", None),
                    cname,
                )
                if cname and key not in seen_calls:
                    seen_calls.add(key)
                    target_node = node.func if isinstance(node.func, (ast.Name, ast.Attribute)) else node
                    snip = (
                        lines[target_node.lineno - 1].strip()
                        if 0 < target_node.lineno <= len(lines)
                        else cname
                    )
                    self.calls_by_name.setdefault(cname, []).append(
                        SymbolHit(
                            rel,
                            target_node.lineno,
                            target_node.col_offset + 1,
                            "call",
                            cname,
                            redact_text(snip)[:200],
                            ".".join(scope),
                        )
                    )
            elif isinstance(node, ast.Assign) and not scope:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self._record_def(rel, lines, t.id, node, "variable", scope)
            elif isinstance(node, ast.AnnAssign) and not scope and isinstance(node.target, ast.Name):
                self._record_def(rel, lines, node.target.id, node, "variable", scope)

            for child in ast.iter_child_nodes(node):
                _walk(child, scope)

        try:
            _walk(tree, [])
        except RecursionError:
            pass

    def _index_polyglot(self, rel: str, src: str) -> None:
        lines = src.splitlines()
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "/*", "*", "#")):
                continue
            dm = _POLY_DEF_RE.search(line)
            if dm:
                name = dm.group(1) or dm.group(2)
                if name:
                    self.defs_by_name.setdefault(name, []).append(
                        SymbolHit(
                            rel,
                            idx + 1,
                            dm.start(1 if dm.group(1) else 2) + 1,
                            "definition",
                            name,
                            redact_text(stripped)[:200],
                        )
                    )
            matches = [
                m for m in _POLY_CALL_RE.finditer(line)
                if m.group(1) not in _POLY_KEYWORDS
                and not re.search(r"(?:function|def|fn|func)\s+$", line[: m.start()])
            ]
            if not matches:
                continue
            scope = _infer_polyglot_scope(lines, idx)
            for m in matches:
                cname = m.group(1)
                self.calls_by_name.setdefault(cname, []).append(
                    SymbolHit(
                        rel,
                        idx + 1,
                        m.start() + 1,
                        "call",
                        cname,
                        redact_text(stripped)[:200],
                        scope,
                    )
                )

    def get_callers(self, symbol: str, max_results: int = 120) -> list[SymbolHit]:
        hits = list(self.calls_by_name.get(symbol, ()))
        return hits[: max(1, int(max_results or 120))]


def find_callers(
    workspace_root: Path,
    symbol: str,
    *,
    max_results: int = 60,
    subpath: str = ".",
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> list[SymbolHit]:
    """Find call sites (`foo(...)` / `obj.foo(...)`) for `symbol` with enclosing `scope` and `subpath` filter."""
    target_symbol = (symbol or "").strip()
    if not target_symbol:
        return []
    index = _SymbolWorkspaceIndex(workspace_root, subpath=subpath, deny_data_dirs=deny_data_dirs)
    return index.get_callers(target_symbol, max_results=max(1, min(500, int(max_results or 60))))


def trace_symbol_impact(
    workspace_root: Path,
    symbol: str,
    *,
    depth: int = 2,
    max_nodes: int = 40,
    subpath: str = ".",
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> dict[str, Any]:
    """Trace definition -> multi-hop callers -> related tests using ONE workspace index pass."""
    from collections import deque

    root_symbol = (symbol or "").strip()
    safe_depth = max(1, min(4, int(depth or 2)))
    safe_max = max(5, min(200, int(max_nodes or 40)))
    index = _SymbolWorkspaceIndex(workspace_root, subpath=subpath, deny_data_dirs=deny_data_dirs)

    definitions = list(index.defs_by_name.get(root_symbol, ()))[:20]
    hops: dict[str, list[dict[str, Any]]] = {str(i): [] for i in range(1, safe_depth + 1)}
    caller_nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    truncated = False

    queue: deque[tuple[str, int]] = deque([(root_symbol, 0)])
    visited_callees: set[str] = {root_symbol} if root_symbol else set()
    seen_call_sites: set[tuple[str, int, int, str, str]] = set()

    while queue:
        callee, hop_done = queue.popleft()
        hop = hop_done + 1
        if hop > safe_depth or not callee:
            continue
        callers = index.get_callers(callee, max_results=200)
        for hit in callers:
            key = (hit.file, hit.line, hit.col, hit.scope, callee)
            if key in seen_call_sites:
                continue
            seen_call_sites.add(key)
            caller_short = hit.scope.split(".")[-1] if hit.scope else ""
            caller_id = caller_short or f"{Path(hit.file).stem}@{hit.file}:{hit.line}"
            node = {
                "symbol": caller_short or Path(hit.file).stem,
                "caller": caller_id,
                "callee": callee,
                "hop": hop,
                "file": hit.file,
                "line": hit.line,
                "col": hit.col,
                "scope": hit.scope,
                "kind": hit.kind,
                "snippet": hit.snippet,
            }
            if len(caller_nodes) >= safe_max:
                truncated = True
                break
            caller_nodes.append(node)
            hops[str(hop)].append(node)
            edges.append(
                {
                    "caller": caller_id,
                    "caller_symbol": node["symbol"],
                    "callee": callee,
                    "file": hit.file,
                    "line": hit.line,
                    "hop": hop,
                    "scope": hit.scope,
                }
            )
            if hop < safe_depth and caller_short and caller_short not in visited_callees:
                visited_callees.add(caller_short)
                queue.append((caller_short, hop))
        if truncated:
            break

    # Associate test files across ALL hops (root symbol + Hop 1 + Hop 2 + ... callers).
    test_tokens = {root_symbol} if root_symbol else set()
    for n in caller_nodes[:120]:
        if n.get("symbol"):
            test_tokens.add(str(n["symbol"]))
    compiled_tok = [
        re.compile(rf"\b{re.escape(tok)}\b") for tok in sorted(test_tokens) if len(tok) >= 2
    ]
    test_files: list[str] = []
    test_matches: list[dict[str, Any]] = []
    for rel, src in index.test_sources:
        matched = [pat.pattern for pat in compiled_tok if pat.search(src)]
        if matched:
            test_files.append(rel)
            test_matches.append({"file": rel, "matched_patterns": len(matched)})

    scope_label = f" | scope={index.subpath}" if index.subpath != "." else ""
    text_lines = [
        f"[Symbol Impact: {root_symbol}{scope_label} | depth={safe_depth} | callers={len(caller_nodes)} | related_tests={len(test_files)}]"
    ]
    if definitions:
        text_lines.append("Definitions:")
        for d in definitions[:5]:
            text_lines.append(f"  - {d.format_line()}")
    for h in range(1, safe_depth + 1):
        entries = hops[str(h)]
        text_lines.append(f"Hop {h} callers ({len(entries)}):")
        if entries:
            for n in entries[:25]:
                sc = f" (in {n['scope']})" if n.get("scope") else ""
                text_lines.append(
                    f"  - {n['file']}:{n['line']} {n['symbol']}() calls {n['callee']}(){sc}"
                )
        else:
            text_lines.append("  - (none)")
    text_lines.append(f"Related test files ({len(test_files)}):")
    if test_files:
        text_lines.extend(f"  - {p}" for p in test_files[:30])
    else:
        text_lines.append("  - (none)")
    text = redact_text("\n".join(text_lines))
    if len(text) > 6000:
        text = text[:5997].rstrip() + "..."

    result = {
        "symbol": root_symbol,
        "depth": safe_depth,
        "subpath": index.subpath,
        "definitions": [d.to_dict() for d in definitions],
        "hops": hops,
        "nodes": caller_nodes,
        "edges": edges,
        "test_files": test_files,
        "test_matches": test_matches,
        "truncated": truncated,
        "text": text,
    }
    return redact_value(result)


# ---------------------------------------------------------------------------
# Optional real-LSP semantic layer with AST fallback (v0.63)
# ---------------------------------------------------------------------------

_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def _resolve_lsp_manager(lsp_manager: Any = None) -> Any:
    if lsp_manager is not None:
        return lsp_manager
    from forge_agent.lsp.manager import get_lsp_manager

    return get_lsp_manager()


async def lsp_hover(
    workspace_root: Path,
    rel_path: str,
    line: int,
    column: int,
    *,
    lsp_manager: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> dict[str, Any] | None:
    """Real LSP `textDocument/hover` (1-based line/column at this boundary)."""
    mgr = _resolve_lsp_manager(lsp_manager)
    return await mgr.get_hover(Path(workspace_root), rel_path, line, column, deny_data_dirs=deny_data_dirs)


async def lsp_definition(
    workspace_root: Path,
    rel_path: str,
    line: int,
    column: int,
    *,
    lsp_manager: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> list[dict[str, Any]]:
    """Real LSP `textDocument/definition`."""
    mgr = _resolve_lsp_manager(lsp_manager)
    return await mgr.get_definition(Path(workspace_root), rel_path, line, column, deny_data_dirs=deny_data_dirs)


async def lsp_references(
    workspace_root: Path,
    rel_path: str,
    line: int,
    column: int,
    *,
    lsp_manager: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> list[dict[str, Any]]:
    """Real LSP `textDocument/references`."""
    mgr = _resolve_lsp_manager(lsp_manager)
    return await mgr.get_references(Path(workspace_root), rel_path, line, column, deny_data_dirs=deny_data_dirs)


async def lsp_rename_preview(
    workspace_root: Path,
    rel_path: str,
    line: int,
    column: int,
    new_name: str,
    *,
    lsp_manager: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> dict[str, Any]:
    """Real LSP read-only `prepareRename` + `rename` preview (never writes to disk)."""
    mgr = _resolve_lsp_manager(lsp_manager)
    return await mgr.preview_rename(
        Path(workspace_root), rel_path, line, column, new_name, deny_data_dirs=deny_data_dirs
    )


def identifier_at_position(
    workspace_root: Path,
    rel_path: str,
    line: int,
    column: int,
    *,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> str:
    """Best-effort identifier under a 1-based (line, column) cursor in a workspace file."""
    try:
        ws = Path(workspace_root).resolve()
        deny_dirs = _normalize_deny_dirs(deny_data_dirs, ws)
        target = resolve_safe_path(ws, rel_path)
        checked = _safe_workspace_file(ws, target, deny_dirs)
        if checked is None:
            return ""
        resolved, _rel = checked
        text = resolved.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""
    lines = text.splitlines()
    if not (1 <= int(line) <= len(lines)):
        return ""
    src_line = lines[int(line) - 1]
    idx = max(0, min(len(src_line), int(column) - 1))
    for m in _IDENT_RE.finditer(src_line):
        if m.start() <= idx < m.end():
            return redact_text(m.group(0))
    if idx > 0:
        for m in _IDENT_RE.finditer(src_line):
            if m.start() <= idx - 1 < m.end():
                return redact_text(m.group(0))
    return ""


def ast_fallback_hover(
    workspace_root: Path,
    rel_path: str,
    line: int,
    column: int,
    *,
    symbol: str = "",
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> dict[str, Any]:
    """AST-based hover approximation used only when LSP is unavailable/circuit-open."""
    ws = Path(workspace_root).resolve()
    deny_dirs = _normalize_deny_dirs(deny_data_dirs, ws)
    target = resolve_safe_path(ws, rel_path)
    rel_norm = target.relative_to(ws).as_posix() if target.is_relative_to(ws) else rel_path
    if _path_is_denied(ws, target, deny_dirs):
        safe_path, n_path = redact_secrets(rel_norm)
        safe_symbol, n_symbol = redact_secrets((symbol or "").strip())
        return {
            "path": safe_path,
            "line": int(line),
            "column": int(column),
            "symbol": safe_symbol,
            "contents": "",
            "range": None,
            "secrets_redacted": n_path + n_symbol,
            "approximate": True,
        }
    name = (symbol or "").strip() or identifier_at_position(
        ws, rel_norm, line, column, deny_data_dirs=deny_dirs
    )
    lines: list[str] = []
    checked = _safe_workspace_file(ws, target, deny_dirs)
    if checked is not None:
        try:
            lines = checked[0].read_text(encoding="utf-8", errors="replace").splitlines()
        except (OSError, RecursionError):
            pass
    contents_lines: list[str] = []
    if name:
        defs = find_symbols(
            ws,
            name,
            action="definition",
            subpath=rel_norm,
            max_results=10,
            deny_data_dirs=deny_dirs,
        )
        for d in defs:
            contents_lines.append(
                f"{redact_text(d.file)}:{d.line}:{d.col} [{d.kind}] {redact_text(d.snippet)}"
            )
    if not contents_lines and 1 <= int(line) <= len(lines):
        contents_lines.append(lines[int(line) - 1].strip())
    contents, redacted_count = redact_secrets("\n".join(contents_lines))
    marker_count = len(_REDACTED_MARKER_RE.findall(contents))
    redacted_count = max(redacted_count, marker_count)
    safe_path, n_path = redact_secrets(rel_norm)
    safe_symbol, n_symbol = redact_secrets(name)
    return {
        "path": safe_path,
        "line": int(line),
        "column": int(column),
        "symbol": safe_symbol,
        "contents": contents,
        "range": None,
        "secrets_redacted": redacted_count + n_path + n_symbol,
        "approximate": True,
    }


def ast_fallback_locations(
    workspace_root: Path,
    rel_path: str,
    line: int,
    column: int,
    *,
    action: str = "definition",
    symbol: str = "",
    max_results: int = 100,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> list[dict[str, Any]]:
    """AST-based definition/reference locations used when LSP is unavailable/circuit-open."""
    ws = Path(workspace_root).resolve()
    deny_dirs = _normalize_deny_dirs(deny_data_dirs, ws)
    target = resolve_safe_path(ws, rel_path)
    if _path_is_denied(ws, target, deny_dirs):
        return []
    rel_norm = target.relative_to(ws).as_posix() if target.is_relative_to(ws) else rel_path
    name = (symbol or "").strip() or identifier_at_position(
        ws, rel_norm, line, column, deny_data_dirs=deny_dirs
    )
    if not name:
        return []
    hits = find_symbols(
        ws,
        name,
        action="references" if action == "references" else "definition",
        subpath=".",
        max_results=max_results,
        deny_data_dirs=deny_dirs,
    )
    out: list[dict[str, Any]] = []
    for h in hits:
        snippet, extra_redacted = redact_secrets(h.snippet)
        marker_count = len(_REDACTED_MARKER_RE.findall(snippet))
        safe_path, n_path = redact_secrets(h.file)
        safe_name, n_name = redact_secrets(name)
        redacted_count = max(extra_redacted, marker_count) + n_path + n_name
        out.append(
            {
                "path": safe_path,
                "line": h.line,
                "col": h.col,
                "kind": h.kind,
                "name": safe_name,
                "snippet": snippet,
                "secrets_redacted": redacted_count,
            }
        )
    return out


def _empty_rename_preview(new_name: str) -> dict[str, Any]:
    return {
        "applicable": False,
        "new_name": redact_text(new_name),
        "file_count": 0,
        "edit_count": 0,
        "files": [],
        "changes": {},
        "read_only": True,
        "approximate": True,
    }


def ast_fallback_rename_preview(
    workspace_root: Path,
    rel_path: str,
    line: int,
    column: int,
    new_name: str,
    *,
    symbol: str = "",
    max_results: int = 300,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> dict[str, Any]:
    """Scope-unaware AST rename preview (read-only, clearly marked approximate) when LSP is unavailable."""
    ws = Path(workspace_root).resolve()
    deny_dirs = _normalize_deny_dirs(deny_data_dirs, ws)
    target = resolve_safe_path(ws, rel_path)
    if _path_is_denied(ws, target, deny_dirs):
        return _empty_rename_preview(new_name)
    rel_norm = target.relative_to(ws).as_posix() if target.is_relative_to(ws) else rel_path
    name = (symbol or "").strip() or identifier_at_position(
        ws, rel_norm, line, column, deny_data_dirs=deny_dirs
    )
    if not name:
        return _empty_rename_preview(new_name)
    hits = find_symbols(
        ws,
        name,
        action="definition",
        subpath=".",
        max_results=max_results,
        deny_data_dirs=deny_dirs,
    )
    hits += find_symbols(
        ws,
        name,
        action="references",
        subpath=".",
        max_results=max_results,
        deny_data_dirs=deny_dirs,
    )
    files_map: dict[str, list[dict[str, Any]]] = {}
    seen: set[tuple[str, int, int]] = set()
    for h in hits:
        checked = _safe_workspace_file(ws, ws / h.file, deny_dirs)
        if checked is None:
            continue
        resolved, _rel = checked
        try:
            src_lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
        except (OSError, RecursionError):
            continue
        if not (1 <= h.line <= len(src_lines)):
            continue
        src_line = src_lines[h.line - 1]
        start_idx = src_line.find(name, max(0, h.col - 1))
        if start_idx < 0:
            start_idx = src_line.find(name)
        if start_idx < 0:
            continue
        edit_key = (h.file, h.line, start_idx)
        if edit_key in seen:
            continue
        seen.add(edit_key)
        files_map.setdefault(h.file, []).append(
            {
                "start_line": h.line,
                "start_col": start_idx + 1,
                "end_line": h.line,
                "end_col": start_idx + 1 + len(name),
                "new_text": new_name,
                "newText": new_name,
                "range": {
                    "start": {"line": h.line - 1, "character": start_idx},
                    "end": {"line": h.line - 1, "character": start_idx + len(name)},
                },
            }
        )
    files = [
        {"path": redact_text(p), "edits": redact_value(edits)}
        for p, edits in sorted(files_map.items())
    ]
    return {
        "applicable": bool(files),
        "new_name": redact_text(new_name),
        "file_count": len(files),
        "edit_count": sum(len(f["edits"]) for f in files),
        "files": files,
        "changes": {
            redact_text(p): redact_value(edits) for p, edits in sorted(files_map.items())
        },
        "read_only": True,
        "approximate": True,
    }
