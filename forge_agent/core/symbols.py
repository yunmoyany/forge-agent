"""AST-backed Code Symbol Navigation Engine (Go to Definition & Find All References).

Zero external dependencies:
- Uses Python `ast` for exact scope-aware definitions (`class`, `def`, `async def`, methods, constants)
  and true semantic references (`Name`, `Attribute`, `Import`, `ImportFrom`)—ignoring comments/strings.
- Supports multi-language fallback (JS/TS/Go/Rust/Java) for polyglot workspaces.
"""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from forge_agent.core.ignore import iter_workspace_files
from forge_agent.sandbox.base import resolve_safe_path

_POLYGLOT_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java"}


@dataclass(slots=True)
class SymbolHit:
    file: str
    line: int
    col: int
    kind: str  # class | function | method | variable | import | reference
    name: str
    snippet: str
    scope: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def format_line(self) -> str:
        sc = f" (in {self.scope})" if self.scope else ""
        return f"{self.file}:{self.line}:{self.col} [{self.kind}]{sc} {self.snippet}"


def _py_find_definitions(rel: str, src: str, symbol: str) -> list[SymbolHit]:
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError:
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

    for stmt in tree.body:
        _visit(stmt, [])
    return hits


def _py_find_references(rel: str, src: str, symbol: str) -> list[SymbolHit]:
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError:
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

    _walk(tree, [])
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


_MAX_SYMBOL_FILE_BYTES = 2 * 1024 * 1024


def find_symbols(
    workspace_root: Path,
    symbol: str,
    *,
    action: str = "definition",
    subpath: str = ".",
    max_results: int = 100,
) -> list[SymbolHit]:
    """Find definitions or references of `symbol` across workspace files."""
    ws = workspace_root.resolve()
    base = resolve_safe_path(ws, subpath or ".")
    files = [base] if base.is_file() else [fp for _, fp in iter_workspace_files(ws, base=base)]
    hits: list[SymbolHit] = []

    for fp in files:
        ext = fp.suffix.lower()
        if ext != ".py" and ext not in _POLYGLOT_EXTS:
            continue
        try:
            if fp.stat().st_size > _MAX_SYMBOL_FILE_BYTES:
                continue
            src = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if symbol not in src:
            continue
        rel = fp.resolve().relative_to(ws).as_posix()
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
# Call-site discovery & cross-file symbol impact graph (v0.58)
# ---------------------------------------------------------------------------


def _callee_short_name(func_node: ast.AST) -> str:
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        return func_node.attr
    return ""


def _py_find_callers(rel: str, src: str, symbol: str) -> list[SymbolHit]:
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError:
        return []
    lines = src.splitlines()
    hits: list[SymbolHit] = []
    seen: set[tuple[int, int]] = set()

    def _walk(node: ast.AST, scope: list[str]) -> None:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.iter_child_nodes(node):
                _walk(child, scope + [node.name])
            return
        if isinstance(node, ast.Call) and _callee_short_name(node.func) == symbol:
            key = (node.lineno, node.col_offset)
            if key not in seen:
                seen.add(key)
                target_node = node.func if isinstance(node.func, (ast.Name, ast.Attribute)) else node
                snip = (
                    lines[target_node.lineno - 1].strip()
                    if 0 < target_node.lineno <= len(lines)
                    else symbol
                )
                hits.append(
                    SymbolHit(
                        rel,
                        target_node.lineno,
                        target_node.col_offset + 1,
                        "call",
                        symbol,
                        snip[:200],
                        ".".join(scope),
                    )
                )
        for child in ast.iter_child_nodes(node):
            _walk(child, scope)

    _walk(tree, [])
    return hits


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
            if name and name not in {"if", "for", "while", "switch", "catch", "return"}:
                return name
    return ""


def _polyglot_find_callers(rel: str, src: str, symbol: str) -> list[SymbolHit]:
    lines = src.splitlines()
    pat = re.compile(rf"\b{re.escape(symbol)}\s*\(")
    hits: list[SymbolHit] = []
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*", "#")):
            continue
        if _polyglot_find_definitions(rel, line, symbol):
            continue
        m = pat.search(line)
        if m:
            scope = _infer_polyglot_scope(lines, idx)
            hits.append(SymbolHit(rel, idx + 1, m.start() + 1, "call", symbol, stripped[:200], scope))
    return hits


def find_callers(
    workspace_root: Path,
    symbol: str,
    *,
    max_results: int = 60,
) -> list[SymbolHit]:
    """Find call sites (`foo(...)` / `obj.foo(...)`) for `symbol` with enclosing `scope`."""
    target_symbol = (symbol or "").strip()
    if not target_symbol:
        return []
    ws = Path(workspace_root).resolve()
    limit = max(1, min(500, int(max_results or 60)))
    hits: list[SymbolHit] = []

    for _rel, fp in iter_workspace_files(ws):
        ext = fp.suffix.lower()
        if ext != ".py" and ext not in _POLYGLOT_EXTS:
            continue
        try:
            if fp.stat().st_size > _MAX_SYMBOL_FILE_BYTES:
                continue
            src = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if target_symbol not in src:
            continue
        rel = fp.resolve().relative_to(ws).as_posix()
        found = (
            _py_find_callers(rel, src, target_symbol)
            if ext == ".py"
            else _polyglot_find_callers(rel, src, target_symbol)
        )
        hits.extend(found)

    hits.sort(key=lambda h: (h.file, h.line, h.col))
    return hits[:limit]


def _is_test_file(rel_posix: str) -> bool:
    name = rel_posix.rsplit("/", 1)[-1].lower()
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith("_test.py"):
        return True
    return bool(re.search(r"\.(?:test|spec)\.(?:js|jsx|mjs|cjs|ts|tsx)$", name))


def trace_symbol_impact(
    workspace_root: Path,
    symbol: str,
    *,
    depth: int = 2,
    max_nodes: int = 40,
) -> dict[str, Any]:
    """Trace definition -> Hop 1 callers -> Hop 2 callers -> related test files (BFS)."""
    from collections import deque

    ws = Path(workspace_root).resolve()
    root_symbol = (symbol or "").strip()
    safe_depth = max(1, min(4, int(depth or 2)))
    safe_max = max(5, min(200, int(max_nodes or 40)))

    definitions = (
        find_symbols(ws, root_symbol, action="definition", max_results=20) if root_symbol else []
    )
    hops: dict[str, list[dict[str, Any]]] = {str(i): [] for i in range(1, safe_depth + 1)}
    caller_nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    truncated = False

    queue: deque[tuple[str, int]] = deque([(root_symbol, 0)])
    visited_callees: set[str] = {root_symbol} if root_symbol else set()
    seen_call_sites: set[tuple[str, int, str]] = set()

    while queue:
        callee, hop_done = queue.popleft()
        hop = hop_done + 1
        if hop > safe_depth or not callee:
            continue
        callers = find_callers(ws, callee, max_results=120)
        for hit in callers:
            key = (hit.file, hit.line, hit.scope)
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

    # Find test files that directly reference the root symbol or its immediate callers.
    test_tokens = {root_symbol} if root_symbol else set()
    for n in hops["1"][:20]:
        if n.get("symbol"):
            test_tokens.add(str(n["symbol"]))
    compiled_tok = [
        re.compile(rf"\b{re.escape(tok)}\b") for tok in sorted(test_tokens) if len(tok) >= 2
    ]
    test_files: list[str] = []
    test_matches: list[dict[str, Any]] = []
    for rel, fp in iter_workspace_files(ws):
        if not _is_test_file(rel):
            continue
        try:
            if fp.stat().st_size > _MAX_SYMBOL_FILE_BYTES:
                continue
            src = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        matched = [pat.pattern for pat in compiled_tok if pat.search(src)]
        if matched:
            test_files.append(rel)
            test_matches.append({"file": rel, "matched_patterns": len(matched)})
    test_files.sort()

    text_lines = [
        f"[Symbol Impact: {root_symbol} | depth={safe_depth} | callers={len(caller_nodes)} | related_tests={len(test_files)}]"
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
    text = "\n".join(text_lines)
    if len(text) > 6000:
        text = text[:5997].rstrip() + "..."

    return {
        "symbol": root_symbol,
        "depth": safe_depth,
        "definitions": [d.to_dict() for d in definitions],
        "hops": hops,
        "nodes": caller_nodes,
        "edges": edges,
        "test_files": test_files,
        "test_matches": test_matches,
        "truncated": truncated,
        "text": text,
    }
