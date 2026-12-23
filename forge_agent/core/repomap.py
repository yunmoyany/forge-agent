"""Aider-inspired Structural AST Repo Map with mtime caching and token budgeting.

Zero native dependencies: uses Python stdlib `ast` for .py files and lightweight
structural extractors for JS/TS/Go/Rust/Java so any repository gets an ultra-compact
architectural skeleton (classes, methods, function signatures) in <1k tokens.
"""

from __future__ import annotations

import ast
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.ignore import iter_workspace_files

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".forge",
    "dist",
    "build",
    ".next",
    ".tox",
    ".mypy_cache",
}

CODE_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".java",
    ".vue",
}

# Bounded LRU cache keyed by (resolved_path_str, mtime_ns, st_size) -> (symbols, imports_and_refs)
_PARSE_CACHE_MAX = 2048
_PARSE_CACHE: OrderedDict[tuple[str, int, int], tuple[list[dict[str, Any]], set[str]]] = OrderedDict()


@dataclass(slots=True)
class RepoMapResult:
    text: str
    files_indexed: int
    files_shown: int
    symbols_count: int
    truncated: bool
    entries: list[dict[str, Any]] = field(default_factory=list)


def _format_py_args(args: ast.arguments) -> str:
    names: list[str] = []
    for a in args.posonlyargs:
        names.append(a.arg)
    if args.posonlyargs:
        names.append("/")
    for a in args.args:
        names.append(a.arg)
    if args.vararg:
        names.append(f"*{args.vararg.arg}")
    elif args.kwonlyargs:
        names.append("*")
    for a in args.kwonlyargs:
        names.append(a.arg)
    if args.kwarg:
        names.append(f"**{args.kwarg.arg}")
    sig = ", ".join(names)
    return sig if len(sig) <= 64 else sig[:61] + "..."


def _extract_python(source: str) -> tuple[list[dict[str, Any]], set[str]]:
    symbols: list[dict[str, Any]] = []
    refs: set[str] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return symbols, refs

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                refs.add(alias.name.split(".")[-1])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                refs.add(node.module.split(".")[-1])
            for alias in node.names:
                refs.add(alias.name)
        elif isinstance(node, ast.ClassDef):
            bases = []
            for b in node.bases[:3]:
                if isinstance(b, ast.Name):
                    bases.append(b.id)
                    refs.add(b.id)
                elif isinstance(b, ast.Attribute):
                    bases.append(b.attr)
                    refs.add(b.attr)
            base_str = f"({', '.join(bases)})" if bases else ""
            symbols.append(
                {
                    "kind": "class",
                    "name": node.name,
                    "signature": f"class {node.name}{base_str}",
                    "line": node.lineno,
                }
            )
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    prefix = "async def" if isinstance(item, ast.AsyncFunctionDef) else "def"
                    sig = f"  {prefix} {item.name}({_format_py_args(item.args)})"
                    symbols.append(
                        {
                            "kind": "method",
                            "name": f"{node.name}.{item.name}",
                            "signature": sig,
                            "line": item.lineno,
                        }
                    )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            sig = f"{prefix} {node.name}({_format_py_args(node.args)})"
            symbols.append(
                {
                    "kind": "function",
                    "name": node.name,
                    "signature": sig,
                    "line": node.lineno,
                }
            )
    return symbols, refs


_JS_PATTERNS = [
    (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_]\w*)(?:\s+extends\s+([A-Za-z_]\w*))?"), "class"),
    (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]{0,60})\)"), "function"),
    (re.compile(r"^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s+)?\(([^)]{0,60})\)\s*=>"), "function"),
    (re.compile(r"^\s*(?:export\s+)?interface\s+([A-Za-z_]\w*)"), "interface"),
    (re.compile(r"^\s*(?:export\s+)?type\s+([A-Za-z_]\w*)\s*="), "type"),
]
_GO_PATTERNS = [
    (re.compile(r"^\s*type\s+([A-Za-z_]\w*)\s+(struct|interface)\b"), "type"),
    (re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*\(([^)]{0,60})\)"), "function"),
]
_RUST_PATTERNS = [
    (re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_]\w*)"), "type"),
    (re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]{0,40}>)?\s*\(([^)]{0,60})\)"), "function"),
]
_JAVA_PATTERNS = [
    (re.compile(r"^\s*(?:public|private|protected)?\s*(?:static\s+)?(?:final\s+)?(?:class|interface|enum|record)\s+([A-Za-z_]\w*)"), "class"),
    (re.compile(r"^\s*(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?(?:synchronized\s+)?(?:[\w<>?,\[\]]+\s+)+([a-zA-Z_]\w*)\s*\(([^)]{0,60})\)\s*(?:throws\s+[\w,\s]+)?\{"), "function"),
]
_IMPORT_REF_RE = re.compile(r"""(?:import|from)\s+['"\w./-]*?([A-Za-z_]\w+)['";\s]""")


def _extract_regex_lang(source: str, ext: str) -> tuple[list[dict[str, Any]], set[str]]:
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue"}:
        patterns = _JS_PATTERNS
    elif ext == ".go":
        patterns = _GO_PATTERNS
    elif ext == ".rs":
        patterns = _RUST_PATTERNS
    elif ext == ".java":
        patterns = _JAVA_PATTERNS
    else:
        return [], set()

    symbols: list[dict[str, Any]] = []
    refs: set[str] = set()
    for lineno, line in enumerate(source.splitlines(), start=1):
        for m in _IMPORT_REF_RE.finditer(line):
            refs.add(m.group(1))
        for pat, kind in patterns:
            m = pat.search(line)
            if m:
                name = m.group(1)
                args = m.group(2).strip() if m.lastindex and m.lastindex >= 2 and m.group(2) else ""
                sig = f"{kind} {name}({args})" if kind == "function" else f"{kind} {name}"
                symbols.append({"kind": kind, "name": name, "signature": sig, "line": lineno})
                break
    return symbols, refs


def _parse_file_cached(path: Path) -> tuple[list[dict[str, Any]], set[str]]:
    try:
        st = path.stat()
    except OSError:
        return [], set()
    # Skip oversized generated/minified files
    if st.st_size > 512_000:
        return [], set()
    key = (str(path.resolve()), st.st_mtime_ns, st.st_size)
    cached = _PARSE_CACHE.get(key)
    if cached is not None:
        _PARSE_CACHE.move_to_end(key)
        return cached

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], set()

    ext = path.suffix.lower()
    if ext == ".py":
        parsed = _extract_python(text)
    else:
        parsed = _extract_regex_lang(text, ext)

    # Evict least-recently-used entries instead of cold-wiping the entire cache
    _PARSE_CACHE[key] = parsed
    while len(_PARSE_CACHE) > _PARSE_CACHE_MAX:
        _PARSE_CACHE.popitem(last=False)
    return parsed


def build_repo_map(
    workspace_root: Path,
    *,
    query: str = "",
    focus_files: list[str] | None = None,
    max_files: int = 24,
    max_chars: int = 2400,
) -> RepoMapResult:
    """Build a token-budgeted structural Repo Map ranked by dependency references + focus query."""
    if not workspace_root.exists():
        return RepoMapResult(text="", files_indexed=0, files_shown=0, symbols_count=0, truncated=False)

    root = workspace_root.resolve()
    q_tokens = [tok for tok in re.split(r"[\s/._-]+", query.lower().strip()) if tok]
    focus_set = {f.replace("\\", "/").strip("/") for f in (focus_files or []) if f}

    # Prioritize focus/query-matching paths BEFORE capping so large >300-file repos never hide matching files!
    priority_files: list[tuple[str, Path]] = []
    regular_files: list[tuple[str, Path]] = []
    for rel_str, p in iter_workspace_files(root):
        if p.suffix.lower() not in CODE_EXTENSIONS:
            continue
        low_rel = rel_str.lower()
        if rel_str in focus_set or (q_tokens and any(tok in low_rel for tok in q_tokens)):
            priority_files.append((rel_str, p))
        elif len(regular_files) < 350:
            regular_files.append((rel_str, p))
        if len(priority_files) >= 150 and len(regular_files) >= 350:
            break
    code_files = (priority_files + regular_files)[:350]

    if not code_files:
        return RepoMapResult(text="", files_indexed=0, files_shown=0, symbols_count=0, truncated=False)

    # Phase 1: Parse symbols & cross-file references with mtime+size caching
    parsed_files: list[dict[str, Any]] = []
    ref_counts: dict[str, int] = {}
    for rel, path in code_files:
        symbols, refs = _parse_file_cached(path)
        for r in refs:
            ref_counts[r] = ref_counts.get(r, 0) + 1
        parsed_files.append({"path": rel, "symbols": symbols, "refs": refs})

    # Phase 2: Lightweight Personalized Reference Ranking (Aider PageRank intuition)

    for item in parsed_files:
        rel: str = item["path"]
        stem = Path(rel).stem
        symbols: list[dict[str, Any]] = item["symbols"]
        score = 1.0 + min(len(symbols), 15) * 0.15
        # Boost files whose module name or defined symbols are imported/referenced elsewhere
        score += ref_counts.get(stem, 0) * 1.8
        for sym in symbols:
            base_name = sym["name"].split(".")[-1]
            score += ref_counts.get(base_name, 0) * 0.7
        # Slightly de-prioritize tests unless queried explicitly
        low_path = rel.lower()
        if ("test_" in low_path or low_path.startswith("tests/")) and not any("test" in t for t in q_tokens):
            score *= 0.65
        # Focus file boost
        if rel in focus_set:
            score += 25.0
        # Query keyword boost
        if q_tokens:
            haystack = (rel + " " + " ".join(s["name"] for s in symbols)).lower()
            hits = sum(1 for t in q_tokens if t in haystack)
            if hits == 0:
                score *= 0.08
            else:
                score += hits * 12.0
        item["score"] = round(score, 2)

    # Filter out symbol-less files if we have symbol-rich ones, then sort by rank
    ranked = [f for f in parsed_files if f["symbols"]]
    if not ranked:
        return RepoMapResult(
            text="",
            files_indexed=len(code_files),
            files_shown=0,
            symbols_count=0,
            truncated=False,
        )
    ranked.sort(key=lambda x: (-x["score"], x["path"]))

    # Phase 3: Token-budgeted rendering
    lines: list[str] = []
    entries_out: list[dict[str, Any]] = []
    used_chars = 0
    total_symbols = 0
    truncated = False

    for item in ranked[:max_files]:
        file_lines = [f"{item['path']}:"]
        shown_syms: list[dict[str, Any]] = []
        for sym in item["symbols"][:24]:
            file_lines.append(f"  L{sym['line']}: {sym['signature']}")
            shown_syms.append(sym)
        block = "\n".join(file_lines)
        if used_chars + len(block) + 2 > max_chars and lines:
            truncated = True
            break
        lines.append(block)
        used_chars += len(block) + 1
        total_symbols += len(shown_syms)
        entries_out.append(
            {
                "path": item["path"],
                "score": item["score"],
                "symbols": shown_syms,
            }
        )

    if len(ranked) > len(entries_out):
        truncated = True
    if truncated:
        lines.append(f"... ({len(ranked) - len(entries_out)} more files omitted; call repo_map(query=...) to zoom in)")

    return RepoMapResult(
        text="\n".join(lines),
        files_indexed=len(code_files),
        files_shown=len(entries_out),
        symbols_count=total_symbols,
        truncated=truncated,
        entries=entries_out,
    )
