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
