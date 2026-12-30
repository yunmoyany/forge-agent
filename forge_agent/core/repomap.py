"""Aider-inspired Structural AST Repo Map with mtime caching and token budgeting.

Zero native dependencies: uses Python stdlib `ast` for .py files and lightweight
structural extractors for JS/TS/Go/Rust/Java so any repository gets an ultra-compact
architectural skeleton (classes, methods, function signatures) in <1k tokens.
"""

from __future__ import annotations

import ast
import re
import stat
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.redaction import redact_text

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
    ".pyi",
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
_PAGERANK_WEIGHT = 0.35  # Bounded PageRank gain on repomap's lexical scale (separate from code_index RRF score).
_MAX_PARSE_BYTES = 512_000
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_RAW_IDENT_RE = re.compile(r"[A-Za-z0-9_$]+")
_FILENAME_QUERY_RE = re.compile(r"^([^\s/\\]+)\.([A-Za-z0-9]{1,10})$")
_KNOWN_FILE_EXTENSIONS = frozenset(
    {
        *(ext.lstrip(".").lower() for ext in CODE_EXTENSIONS),
        "pyi",
        "json",
        "jsonl",
        "md",
        "txt",
        "yaml",
        "yml",
        "toml",
        "ini",
        "cfg",
        "conf",
        "sql",
        "html",
        "htm",
        "css",
        "scss",
        "sh",
        "bash",
        "ps1",
        "bat",
        "cmd",
        "c",
        "h",
        "cc",
        "cpp",
        "hpp",
        "cs",
        "rb",
        "php",
        "swift",
        "kt",
        "xml",
        "csv",
    }
)


@dataclass(slots=True)
class RepoMapResult:
    text: str
    files_indexed: int
    files_shown: int
    symbols_count: int
    truncated: bool
    entries: list[dict[str, Any]] = field(default_factory=list)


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


def _normalize_rel_path(value: str) -> str:
    rel = (value or "").strip().replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    return rel.lstrip("/")


def _matches_denied_secret_path(
    raw_path: str,
    *,
    resolved_path: Path | None = None,
    extra_deny_dirs: tuple[Path, ...] = (),
    workspace_root: Path | None = None,
) -> bool:
    # Lazy import avoids core.context -> repomap -> hooks -> tools.builtin -> repomap cycle.
    from forge_agent.core.hooks import matches_denied_secret_path

    return matches_denied_secret_path(
        raw_path,
        resolved_path=resolved_path,
        extra_deny_dirs=extra_deny_dirs,
        workspace_root=workspace_root,
    )


def _name_tokens(text: str) -> set[str]:
    """Boundary-aware name/path tokens; keeps `foo.py` distinct from `foo.pyi`."""
    if not text:
        return set()
    spaced = _CAMEL_BOUNDARY_RE.sub(" ", text)
    tokens = set(_TOKEN_RE.findall(spaced.lower()))
    for raw in _RAW_IDENT_RE.findall(text):
        tokens.add(raw.lower())
    return tokens


def _is_path_like_query(query: str) -> bool:
    q = (query or "").strip()
    if not q or any(ch.isspace() for ch in q) or "(" in q or ")" in q:
        return False
    normalized = q.replace("\\", "/")
    if "/" in normalized:
        return True
    match = _FILENAME_QUERY_RE.fullmatch(normalized)
    if not match:
        return False
    stem, ext = match.groups()
    # `SessionStore.append_audit_entry` / `Class.method` are qualified symbols, not
    # filenames. A real filename may still start uppercase when its suffix is a known
    # file extension (e.g. `Audit.py`).
    if stem[:1].isupper() and ext.lower() not in _KNOWN_FILE_EXTENSIONS:
        return False
    return True


def _query_tokens(query: str) -> list[str]:
    """Split a repo-map query into path/symbol tokens, dropping filename extensions."""
    out: list[str] = []
    seen: set[str] = set()
    for chunk in (query or "").lower().strip().split():
        parts = [tok for tok in re.split(r"[/._-]+", chunk) if tok]
        if _is_path_like_query(chunk) and "." in chunk:
            clean = chunk.replace("\\", "/").rstrip("/")
            basename = clean.rsplit("/", 1)[-1]
            if "." in basename:
                ext_tok = basename.rsplit(".", 1)[-1].lower()
                if parts and parts[-1] == ext_tok:
                    parts = parts[:-1]
        for tok in parts:
            if tok not in seen:
                seen.add(tok)
                out.append(tok)
    return out


def _query_hints(query: str) -> tuple[list[str], list[str]]:
    """Return explicit `(path_hints, symbol_hints)` from a whitespace-separated query."""
    path_hints: list[str] = []
    symbol_hints: list[str] = []
    for raw_chunk in (query or "").strip().split():
        chunk = raw_chunk.strip("`'\"")
        if not chunk:
            continue
        if "." in chunk or "/" in chunk or "\\" in chunk:
            if _is_path_like_query(chunk):
                norm = _normalize_rel_path(chunk).lower()
                if norm and norm not in path_hints:
                    path_hints.append(norm)
                continue
        if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$.]*", chunk):
            continue
        looks_symbolic = (
            "_" in chunk
            or "." in chunk
            or any(ch.isupper() for ch in chunk[1:])
        )
        if looks_symbolic:
            low = chunk.lower()
            if low not in symbol_hints:
                symbol_hints.append(low)
    return path_hints, symbol_hints


def _symbol_matches_hint(name: str, hint: str) -> bool:
    if not name or not hint:
        return False
    if name == hint:
        return True
    if "." in hint:
        return name == hint.rsplit(".", 1)[-1]
    return name.rsplit(".", 1)[-1] == hint


def _path_matches_query_path(rel: str, query_path: str) -> bool:
    rel_norm = _normalize_rel_path(rel).lower()
    query_norm = _normalize_rel_path(query_path).lower()
    if not rel_norm or not query_norm:
        return False
    if rel_norm == query_norm or rel_norm.endswith("/" + query_norm):
        return True
    return rel_norm.rsplit("/", 1)[-1] == query_norm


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
    except (SyntaxError, ValueError, RecursionError, MemoryError):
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


def _parse_file_cached(
    path: Path,
    *,
    workspace_root: Path | None = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> tuple[list[dict[str, Any]], set[str]]:
    try:
        st = path.stat()
    except OSError:
        return [], set()
    # Never open FIFOs, sockets, devices or symlinks to them; stat first.
    if not stat.S_ISREG(st.st_mode):
        return [], set()
    # Skip oversized generated/minified files
    if st.st_size > _MAX_PARSE_BYTES:
        return [], set()

    root_resolved: Path | None = None
    try:
        resolved = path.resolve()
        if workspace_root is not None:
            root_resolved = workspace_root.resolve()
            resolved.relative_to(root_resolved)
            rel_for_check = resolved.relative_to(root_resolved).as_posix()
        else:
            rel_for_check = str(path)
    except (OSError, ValueError, RuntimeError):
        return [], set()
    try:
        if _matches_denied_secret_path(
            rel_for_check,
            resolved_path=resolved,
            extra_deny_dirs=_normalize_deny_dirs(deny_data_dirs, root_resolved),
            workspace_root=root_resolved,
        ):
            return [], set()
    except Exception:
        return [], set()

    key = (str(resolved), st.st_mtime_ns, st.st_size)
    cached = _PARSE_CACHE.get(key)
    if cached is not None:
        _PARSE_CACHE.move_to_end(key)
        return cached

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, RecursionError):
        return [], set()

    ext = path.suffix.lower()
    if ext in {".py", ".pyi"}:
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
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> RepoMapResult:
    """Build a token-budgeted structural Repo Map ranked by dependency references + focus query."""
    if not workspace_root.exists():
        return RepoMapResult(text="", files_indexed=0, files_shown=0, symbols_count=0, truncated=False)

    root = workspace_root.resolve()
    deny_dirs = _normalize_deny_dirs(deny_data_dirs, root)
    raw_query = query or ""
    q_tokens = _query_tokens(raw_query)
    path_hints, symbol_hints = _query_hints(raw_query)
    focus_set = {_normalize_rel_path(f) for f in (focus_files or []) if f}
    path_like_query = _is_path_like_query(raw_query)
    query_path = _normalize_rel_path(raw_query) if path_like_query else ""

    # Prioritize focus/query-matching paths BEFORE capping so large >1500-file repos never hide matching files!
    max_indexed_files = 1500
    priority_files: list[tuple[str, Path]] = []
    regular_files: list[tuple[str, Path]] = []
    has_targeting = bool(q_tokens or focus_set)
    for rel_str, p in iter_workspace_files(root):
        if p.suffix.lower() not in CODE_EXTENSIONS:
            continue
        try:
            resolved = p.resolve()
            resolved.relative_to(root)
            st = p.stat()
        except (OSError, ValueError, RuntimeError):
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        try:
            if _matches_denied_secret_path(
                rel_str,
                resolved_path=resolved,
                extra_deny_dirs=deny_dirs,
                workspace_root=root,
            ):
                continue
        except Exception:
            continue
        is_priority = rel_str in focus_set
        if not is_priority and q_tokens:
            if path_like_query:
                is_priority = _path_matches_query_path(rel_str, query_path)
            else:
                rel_tokens = _name_tokens(rel_str)
                is_priority = any(tok in rel_tokens for tok in q_tokens)
        if is_priority:
            priority_files.append((rel_str, p))
        elif len(regular_files) < max_indexed_files:
            regular_files.append((rel_str, p))
        if not has_targeting and len(regular_files) >= max_indexed_files:
            break
        if has_targeting and len(priority_files) >= 150 and len(regular_files) >= max_indexed_files:
            break
    code_files = (priority_files + regular_files)[:max_indexed_files]

    if not code_files:
        return RepoMapResult(text="", files_indexed=0, files_shown=0, symbols_count=0, truncated=False)

    # Phase 1: Parse symbols & cross-file references with mtime+size caching
    parsed_files: list[dict[str, Any]] = []
    ref_counts: dict[str, int] = {}
    for rel, path in code_files:
        symbols, refs = _parse_file_cached(path, workspace_root=root, deny_data_dirs=deny_dirs)
        for r in refs:
            ref_counts[r] = ref_counts.get(r, 0) + 1
        parsed_files.append({"path": rel, "symbols": symbols, "refs": refs})

    # Phase 2: Persistent index PageRank centrality when available; otherwise legacy reference ranking.
    pagerank_map: dict[str, float] = {}
    try:
        from forge_agent.core.code_index import WorkspaceCodeIndex

        _idx = WorkspaceCodeIndex(root)
        if _idx.exists():
            pagerank_map = _idx.pagerank_map()
    except Exception:
        pagerank_map = {}
    pr_max = max(
        (float(v) for v in pagerank_map.values() if isinstance(v, (int, float))),
        default=0.0,
    )
    for item in parsed_files:
        rel: str = item["path"]
        stem = Path(rel).stem
        symbols: list[dict[str, Any]] = item["symbols"]
        pr_value = pagerank_map.get(rel)
        item["pagerank"] = pr_value
        # Unified scale: lexical/reference base is identical with or without a persistent index;
        # normalized PageRank is a bounded 0..0.35 signal on this 1..25 lexical scale,
        # so centrality never swamps focus/query/lexical relevance.
        score = 1.0 + min(len(symbols), 15) * 0.15
        score += ref_counts.get(stem, 0) * 1.8
        for sym in symbols:
            base_name = sym["name"].split(".")[-1]
            score += ref_counts.get(base_name, 0) * 0.7
        pr_norm = 0.0
        if pr_max > 0 and isinstance(pr_value, (int, float)):
            pr_norm = max(0.0, min(1.0, float(pr_value) / pr_max))
        score += _PAGERANK_WEIGHT * pr_norm
        # Slightly de-prioritize tests unless queried explicitly
        low_path = rel.lower()
        path_parts = [seg for seg in low_path.split("/") if seg]
        base_name_low = path_parts[-1] if path_parts else low_path
        is_test_path = (
            "tests" in path_parts[:-1]
            or any(seg.startswith("test_") for seg in path_parts)
            or base_name_low.endswith("_test.py")
        )
        if is_test_path and not any("test" in t for t in q_tokens):
            score *= 0.65
        # Focus file boost
        matched_zoom = rel in focus_set
        if matched_zoom:
            score += 25.0
        # Query keyword boost
        if q_tokens:
            hay_tokens = _name_tokens(rel)
            for sym in symbols:
                hay_tokens |= _name_tokens(str(sym.get("name", "")))
            if path_like_query:
                hits = (
                    sum(1 for t in q_tokens if t in hay_tokens)
                    if _path_matches_query_path(rel, query_path)
                    else 0
                )
            else:
                hits = sum(1 for t in q_tokens if t in hay_tokens)
            if hits == 0:
                score *= 0.08
            else:
                score += hits * 12.0
                matched_zoom = True
        if path_hints:
            if any(_path_matches_query_path(rel, hint) for hint in path_hints):
                score += 80.0
                matched_zoom = True
            else:
                score *= 0.2
        if symbol_hints:
            sym_names = [str(sym.get("name") or "").lower() for sym in symbols]
            if any(
                _symbol_matches_hint(sym_name, hint)
                for sym_name in sym_names
                for hint in symbol_hints
            ):
                score += 120.0
                matched_zoom = True
            else:
                score *= 0.2
        matched_sym_indices: list[int] = []
        if q_tokens or symbol_hints:
            ranked_syms: list[tuple[int, int, int]] = []
            for sym_idx, sym in enumerate(symbols):
                sym_name = str(sym.get("name") or "")
                sym_low = sym_name.lower()
                sym_tokens = _name_tokens(sym_name)
                tok_hits = sum(1 for tok in q_tokens if tok in sym_tokens)
                hint_hit = any(
                    _symbol_matches_hint(sym_low, hint) for hint in symbol_hints
                )
                if tok_hits or hint_hit:
                    ranked_syms.append((0 if hint_hit else 1, -tok_hits, sym_idx))
            ranked_syms.sort()
            matched_sym_indices = [sym_idx for _, _, sym_idx in ranked_syms]
        item["matched_symbol_indices"] = matched_sym_indices
        item["matched_zoom"] = matched_zoom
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

    # Phase 3: Token-budgeted rendering with dynamic per-file symbol budgeting
    def _render_file_block(path_str: str, syms: list[dict[str, Any]], total_syms: int) -> str:
        safe_path = redact_text(path_str)
        out_lines = [f"{safe_path}:"]
        for sym in syms:
            safe_sig = redact_text(str(sym.get("signature", "")))
            out_lines.append(f"  L{sym.get('line', 0)}: {safe_sig}")
        omitted = total_syms - len(syms)
        if omitted > 0:
            out_lines.append(f"  ... (+{omitted} more symbols)")
        return "\n".join(out_lines)

    def _redact_symbol(sym: dict[str, Any]) -> dict[str, Any]:
        safe_sym = dict(sym)
        for key in ("name", "signature"):
            if isinstance(safe_sym.get(key), str):
                safe_sym[key] = redact_text(safe_sym[key])
        return safe_sym

    zoom_matches = sum(1 for f in ranked if f.get("matched_zoom")) if has_targeting else 0
    if has_targeting and zoom_matches > 0:
        zoom_target = max(1, min(max_files, zoom_matches))
        per_file_sym_cap = max(4, min(60, max_chars // max(1, zoom_target * 50)))
    else:
        per_file_sym_cap = max(4, min(24, max_chars // max(1, min(max_files, len(ranked)) * 45)))

    lines: list[str] = []
    entries_out: list[dict[str, Any]] = []
    used_chars = 0
    total_symbols = 0
    truncated = False

    for item in ranked:
        if len(entries_out) >= max_files:
            break
        remaining = max_chars - used_chars - (1 if lines else 0)
        if lines and remaining < 80:
            truncated = True
            break

        all_syms: list[dict[str, Any]] = item["symbols"]
        file_cap = per_file_sym_cap
        if has_targeting and zoom_matches > 0 and not item.get("matched_zoom"):
            file_cap = min(per_file_sym_cap, 12)
        matched_indices: list[int] = list(item.get("matched_symbol_indices") or [])
        if matched_indices:
            selected_indices = matched_indices[:file_cap]
            selected_set = set(selected_indices)
            for sym_idx in range(len(all_syms)):
                if len(selected_indices) >= file_cap:
                    break
                if sym_idx not in selected_set:
                    selected_indices.append(sym_idx)
                    selected_set.add(sym_idx)
            selected_indices.sort()
            shown_syms = [all_syms[sym_idx] for sym_idx in selected_indices]
            matched_names = {
                str(all_syms[sym_idx].get("name") or "")
                for sym_idx in matched_indices[:file_cap]
            }
        else:
            shown_syms = all_syms[:file_cap]
            matched_names = set()
        block = _render_file_block(item["path"], shown_syms, len(all_syms))

        if len(block) > remaining:
            min_syms = min(2, len(all_syms))
            trimmed_syms = shown_syms
            while len(trimmed_syms) > min_syms and len(block) > remaining:
                drop_idx = len(trimmed_syms) - 1
                if matched_names:
                    for cand_idx in range(len(trimmed_syms) - 1, -1, -1):
                        if str(trimmed_syms[cand_idx].get("name") or "") not in matched_names:
                            drop_idx = cand_idx
                            break
                trimmed_syms = trimmed_syms[:drop_idx] + trimmed_syms[drop_idx + 1 :]
                block = _render_file_block(item["path"], trimmed_syms, len(all_syms))
            if len(block) > remaining and lines:
                truncated = True
                continue
            shown_syms = trimmed_syms

        lines.append(block)
        used_chars += len(block) + (1 if len(lines) > 1 else 0)
        total_symbols += len(shown_syms)
        entries_out.append(
            {
                "path": redact_text(item["path"]),
                "score": item["score"],
                "pagerank": item.get("pagerank"),
                "symbols": [_redact_symbol(sym) for sym in shown_syms],
            }
        )

    omitted_files = len(ranked) - len(entries_out)
    if omitted_files > 0:
        truncated = True
        lines.append(f"... ({omitted_files} more files omitted; call repo_map(query=...) to zoom in)")

    return RepoMapResult(
        text=redact_text("\n".join(lines)),
        files_indexed=len(code_files),
        files_shown=len(entries_out),
        symbols_count=total_symbols,
        truncated=truncated,
        entries=entries_out,
    )
