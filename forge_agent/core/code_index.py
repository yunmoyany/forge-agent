"""Hybrid persistent codebase index: AST/regex chunks + FTS5 BM25 + PageRank graph + optional embeddings.

The index lives in an isolated SQLite database under `<data_dir>/indexes/<sha1(workspace)[:16]>.db`
and never touches the main session store (`forge.db`). Secret files are hard-excluded before parsing.
"""

from __future__ import annotations

import ast
import hashlib
import json
import math
import os
import re
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.redaction import redact_secrets
from forge_agent.paths import get_app_data_dir

_MAX_CHUNK_CONTENT_CHARS = 16_000
_MAX_CHUNKS_PER_FILE = 500
_WINDOW_LINES = 80
_WINDOW_STEP = 60
_PAGERANK_ITERATIONS = 20
_PAGERANK_DAMPING = 0.85
_RRF_K = 60.0
_PAGERANK_WEIGHT = 0.35

_LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".vue": "vue",
    ".md": "markdown",
    ".markdown": "markdown",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".sql": "sql",
    ".sh": "shell",
    ".ps1": "powershell",
    ".html": "html",
    ".css": "css",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".kt": "kotlin",
}

_ASCII_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CJK_RUN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]+")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_ASCII_STOP = frozenset(
    {
        "the", "and", "for", "with", "from", "that", "this", "what", "where", "how", "why",
        "which", "when", "who", "are", "is", "was", "were", "be", "been", "being", "to", "of",
        "in", "on", "at", "by", "or", "an", "as", "it", "its", "into", "does", "do", "did",
        "can", "could", "should", "would", "will", "please", "find", "show", "code", "file",
        "files", "function", "functions", "class", "def", "return", "import", "const", "let",
        "var", "async", "await", "true", "false", "none", "null", "self", "cls",
    }
)
_CJK_STOP = frozenset(
    {
        "在哪", "哪里", "怎么", "怎样", "什么", "如何", "是否", "请问", "一下", "这个", "那个",
        "哪个", "哪些", "吗", "呢", "的", "了", "在", "是", "和", "与", "或", "中", "里",
        "处理", "实现", "逻辑", "代码", "文件", "函数", "模块", "地方", "位置",
    }
)

_JS_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$]*))?"), "class"),
    (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]{0,80})\)"), "function"),
    (re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\(([^)]{0,80})\)|[A-Za-z_$][\w$]*)\s*=>"), "function"),
    (re.compile(r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)"), "class"),
    (re.compile(r"^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*="), "class"),
]
_GO_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^\s*type\s+([A-Za-z_]\w*)\s+(struct|interface)\b"), "class"),
    (re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*\(([^)]{0,80})\)"), "function"),
]
_RUST_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_]\w*)"), "class"),
    (re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]{0,40}>)?\s*\(([^)]{0,80})\)"), "function"),
]
_JAVA_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^\s*(?:public|private|protected)?\s*(?:static\s+)?(?:final\s+)?(?:abstract\s+)?(?:class|interface|enum|record)\s+([A-Za-z_]\w*)"), "class"),
    (re.compile(r"^\s*(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?(?:synchronized\s+)?(?:[\w<>?,\[\]]+\s+)+([a-zA-Z_]\w*)\s*\(([^)]{0,80})\)\s*(?:throws\s+[\w,\s]+)?\{"), "function"),
]
_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_IMPORT_REF_RE = re.compile(r"""(?:import|from|require\()\s*['"\w./-]*?([A-Za-z_]\w*)['";\s)]""")

_BASE_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS indexed_files (
    rel_path TEXT PRIMARY KEY,
    mtime_ns INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    language TEXT NOT NULL,
    pagerank REAL NOT NULL DEFAULT 0.0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS code_chunks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rel_path TEXT NOT NULL,
    symbol_name TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'block',
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    signature TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    embedding_json TEXT NOT NULL DEFAULT '',
    FOREIGN KEY(rel_path) REFERENCES indexed_files(rel_path) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_chunks_path ON code_chunks(rel_path);

CREATE TABLE IF NOT EXISTS symbol_edges (
    src_path TEXT NOT NULL,
    dst_path TEXT NOT NULL,
    weight REAL NOT NULL DEFAULT 1.0,
    PRIMARY KEY (src_path, dst_path)
);

CREATE TABLE IF NOT EXISTS file_refs (
    rel_path TEXT NOT NULL,
    ref TEXT NOT NULL,
    PRIMARY KEY (rel_path, ref)
);
"""

_FTS_TRIGRAM_SQL = """
CREATE VIRTUAL TABLE IF NOT EXISTS code_chunks_fts USING fts5(
    rel_path, symbol_name, signature, content,
    content='code_chunks', content_rowid='id',
    tokenize='trigram'
);
"""

_FTS_UNICODE_SQL = """
CREATE VIRTUAL TABLE IF NOT EXISTS code_chunks_fts USING fts5(
    rel_path, symbol_name, signature, content,
    content='code_chunks', content_rowid='id',
    tokenize="unicode61 tokenchars '_'"
);
"""

_FTS_TRIGGERS_SQL = """
CREATE TRIGGER IF NOT EXISTS code_chunks_ai AFTER INSERT ON code_chunks BEGIN
    INSERT INTO code_chunks_fts(rowid, rel_path, symbol_name, signature, content)
    VALUES (new.id, new.rel_path, new.symbol_name, new.signature, new.content);
END;

CREATE TRIGGER IF NOT EXISTS code_chunks_ad AFTER DELETE ON code_chunks BEGIN
    INSERT INTO code_chunks_fts(code_chunks_fts, rowid, rel_path, symbol_name, signature, content)
    VALUES ('delete', old.id, old.rel_path, old.symbol_name, old.signature, old.content);
END;

CREATE TRIGGER IF NOT EXISTS code_chunks_au AFTER UPDATE ON code_chunks BEGIN
    INSERT INTO code_chunks_fts(code_chunks_fts, rowid, rel_path, symbol_name, signature, content)
    VALUES ('delete', old.id, old.rel_path, old.symbol_name, old.signature, old.content);
    INSERT INTO code_chunks_fts(rowid, rel_path, symbol_name, signature, content)
    VALUES (new.id, new.rel_path, new.symbol_name, new.signature, new.content);
END;
"""


@dataclass(slots=True)
class IndexSyncStats:
    workspace: str
    index_db: str
    scanned_files: int = 0
    indexed_files: int = 0
    reparsed_files: int = 0
    unchanged_files: int = 0
    deleted_files: int = 0
    chunks_written: int = 0
    edges: int = 0
    truncated: bool = False
    skipped_secret: int = 0
    skipped_binary: int = 0
    skipped_oversize: int = 0
    skipped_unsupported: int = 0
    skipped_error: int = 0
    elapsed_ms: int = 0
    pagerank_top: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CodeSearchHit:
    rel_path: str
    symbol_name: str
    kind: str
    start_line: int
    end_line: int
    signature: str
    snippet: str
    score: float
    pagerank: float
    lexical_rank: int = 0
    vector_rank: int = 0
    secrets_redacted: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class _Chunk:
    symbol_name: str
    kind: str
    start_line: int
    end_line: int
    signature: str
    content: str


def language_for_path(path: str | Path) -> str | None:
    suffix = Path(path).suffix.lower()
    return _LANGUAGE_BY_EXT.get(suffix)


def _sha1_workspace(ws: Path) -> str:
    return hashlib.sha1(os.path.normcase(str(ws)).encode("utf-8")).hexdigest()[:16]


def _normalize_vector(vec: Iterable[float]) -> list[float]:
    vals: list[float] = []
    for v in vec:
        try:
            f = float(v)
        except (TypeError, ValueError):
            f = 0.0
        vals.append(f if math.isfinite(f) else 0.0)
    norm = math.sqrt(sum(v * v for v in vals))
    if norm <= 0.0:
        return []
    return [round(v / norm, 6) for v in vals]


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b))


def _clean_chunk_content(content: str) -> tuple[str, int]:
    cleaned, count = redact_secrets(content)
    if len(cleaned) > _MAX_CHUNK_CONTENT_CHARS:
        cleaned = cleaned[:_MAX_CHUNK_CONTENT_CHARS]
    return cleaned, count


def _slice_lines(lines: list[str], start: int, end: int) -> str:
    start = max(1, int(start))
    end = min(len(lines), int(end))
    if end < start:
        return ""
    return "\n".join(lines[start - 1 : end])


def _python_signature(node: ast.AST, prefix: str = "def") -> str:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        try:
            args = ast.unparse(node.args)
        except Exception:
            args = "..."
        sig = f"{prefix} {node.name}({args})"
        if getattr(node, "returns", None) is not None:
            try:
                sig += f" -> {ast.unparse(node.returns)}"
            except Exception:
                pass
        return sig[:300]
    if isinstance(node, ast.ClassDef):
        bases: list[str] = []
        for b in node.bases[:4]:
            try:
                bases.append(ast.unparse(b))
            except Exception:
                pass
        suffix = f"({', '.join(bases)})" if bases else ""
        return f"class {node.name}{suffix}"[:300]
    return ""


def _python_chunks_and_refs(source: str, stem: str) -> tuple[list[_Chunk], set[str]]:
    refs: set[str] = set()
    chunks: list[_Chunk] = []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return [], set()

    lines = source.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if len(node.id) >= 2:
                refs.add(node.id)
        elif isinstance(node, ast.Attribute):
            if len(node.attr) >= 2:
                refs.add(node.attr)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                for part in alias.name.split("."):
                    if len(part) >= 2:
                        refs.add(part)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                for part in node.module.split("."):
                    if len(part) >= 2:
                        refs.add(part)
            for alias in node.names:
                if alias.name != "*" and len(alias.name) >= 2:
                    refs.add(alias.name)

    def _start_line(n: ast.AST) -> int:
        lineno = int(getattr(n, "lineno", 1) or 1)
        for dec in getattr(n, "decorator_list", []) or []:
            lineno = min(lineno, int(getattr(dec, "lineno", lineno) or lineno))
        return lineno

    first_top_def: int | None = None
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = _start_line(node)
            end = int(getattr(node, "end_lineno", start) or start)
            if first_top_def is None:
                first_top_def = start
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            content, _ = _clean_chunk_content(_slice_lines(lines, start, end))
            if content.strip():
                chunks.append(
                    _Chunk(
                        symbol_name=node.name[:120],
                        kind="function",
                        start_line=start,
                        end_line=end,
                        signature=_python_signature(node, prefix),
                        content=content,
                    )
                )
        elif isinstance(node, ast.ClassDef):
            start = _start_line(node)
            end = int(getattr(node, "end_lineno", start) or start)
            if first_top_def is None:
                first_top_def = start
            class_content, _ = _clean_chunk_content(_slice_lines(lines, start, end))
            if class_content.strip():
                chunks.append(
                    _Chunk(
                        symbol_name=node.name[:120],
                        kind="class",
                        start_line=start,
                        end_line=end,
                        signature=_python_signature(node),
                        content=class_content,
                    )
                )
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    m_start = _start_line(item)
                    m_end = int(getattr(item, "end_lineno", m_start) or m_start)
                    prefix = "async def" if isinstance(item, ast.AsyncFunctionDef) else "def"
                    m_content, _ = _clean_chunk_content(_slice_lines(lines, m_start, m_end))
                    if not m_content.strip():
                        continue
                    chunks.append(
                        _Chunk(
                            symbol_name=f"{node.name}.{item.name}"[:120],
                            kind="method",
                            start_line=m_start,
                            end_line=m_end,
                            signature=_python_signature(item, prefix),
                            content=m_content,
                        )
                    )
                    if len(chunks) >= _MAX_CHUNKS_PER_FILE:
                        break

    if lines:
        header_end = min(len(lines), 40)
        if first_top_def is not None and first_top_def > 1:
            header_end = min(header_end, first_top_def - 1)
        elif first_top_def == 1:
            header_end = 0
        if header_end > 0:
            header = _slice_lines(lines, 1, header_end)
            if header.strip():
                cleaned, _ = _clean_chunk_content(header)
                chunks.insert(
                    0,
                    _Chunk(
                        symbol_name=stem[:120],
                        kind="module",
                        start_line=1,
                        end_line=header_end,
                        signature=f"module {stem}"[:300],
                        content=cleaned,
                    ),
                )
    return chunks[:_MAX_CHUNKS_PER_FILE], refs


def _patterns_for_language(language: str) -> list[tuple[re.Pattern[str], str]]:
    if language in {"javascript", "typescript", "vue"}:
        return _JS_PATTERNS
    if language == "go":
        return _GO_PATTERNS
    if language == "rust":
        return _RUST_PATTERNS
    if language == "java":
        return _JAVA_PATTERNS
    return []


def _regex_chunks_and_refs(source: str, language: str, stem: str) -> tuple[list[_Chunk], set[str]]:
    lines = source.splitlines()
    total = len(lines)
    chunks: list[_Chunk] = []
    refs: set[str] = set()
    if total == 0:
        return chunks, refs

    defs: list[tuple[int, str, str, str]] = []  # start_line, symbol, kind, signature
    if language == "markdown":
        for idx, line in enumerate(lines, start=1):
            m = _MD_HEADING_RE.match(line)
            if m:
                heading = m.group(2).strip()
                defs.append((idx, heading[:120], "block", line.strip()[:300]))
    else:
        patterns = _patterns_for_language(language)
        for idx, line in enumerate(lines, start=1):
            if language in {"javascript", "typescript", "vue"} or language in {"go", "rust", "java"}:
                for m_imp in _IMPORT_REF_RE.finditer(line):
                    name = m_imp.group(1)
                    if len(name) >= 2:
                        refs.add(name)
            if not patterns:
                continue
            for pat, kind in patterns:
                m = pat.search(line)
                if m:
                    name = m.group(1)
                    args = ""
                    if m.lastindex and m.lastindex >= 2 and m.group(2):
                        args = str(m.group(2)).strip()
                    sig = f"{kind} {name}({args})" if kind == "function" else f"{kind} {name}"
                    defs.append((idx, name[:120], kind, sig[:300]))
                    break
        if language not in {"markdown"}:
            for ident in _IDENT_RE.findall(source):
                if len(ident) >= 3 and ident.lower() not in _ASCII_STOP:
                    refs.add(ident)
                    if len(refs) >= 5000:
                        break

    for i, (start, name, kind, sig) in enumerate(defs):
        next_start = defs[i + 1][0] if i + 1 < len(defs) else total + 1
        end = min(total, next_start - 1, start + 119)
        content, _ = _clean_chunk_content(_slice_lines(lines, start, end))
        if content.strip():
            chunks.append(_Chunk(name, kind, start, end, sig, content))
        if len(chunks) >= _MAX_CHUNKS_PER_FILE:
            break

    for start in range(1, total + 1, _WINDOW_STEP):
        end = min(total, start + _WINDOW_LINES - 1)
        content, _ = _clean_chunk_content(_slice_lines(lines, start, end))
        if content.strip():
            chunks.append(
                _Chunk(
                    symbol_name=stem[:120] if not defs else "",
                    kind="block",
                    start_line=start,
                    end_line=end,
                    signature="",
                    content=content,
                )
            )
        if len(chunks) >= _MAX_CHUNKS_PER_FILE:
            break
    return chunks[:_MAX_CHUNKS_PER_FILE], refs


def _chunk_file(source: str, rel_path: str) -> tuple[list[_Chunk], set[str], str]:
    stem = Path(rel_path).stem
    language = language_for_path(rel_path) or "text"
    if language == "python":
        chunks, refs = _python_chunks_and_refs(source, stem)
        if chunks:
            return chunks, refs, language
        # Syntax-broken Python still gets regex/sliding-window chunks for searchability.
        chunks, refs = _regex_chunks_and_refs(source, "text", stem)
        return chunks, refs, language
    chunks, refs = _regex_chunks_and_refs(source, language, stem)
    return chunks, refs, language


def _compute_pagerank(files: list[str], edges: dict[tuple[str, str], float]) -> dict[str, float]:
    n = len(files)
    if n == 0:
        return {}
    pr = {f: 1.0 / n for f in files}
    out_weight: dict[str, float] = {f: 0.0 for f in files}
    outgoing: dict[str, list[tuple[str, float]]] = {f: [] for f in files}
    for (src, dst), w in edges.items():
        if src in pr and dst in pr and src != dst and w > 0:
            outgoing[src].append((dst, w))
            out_weight[src] += w
    dangling = [f for f in files if out_weight[f] <= 0.0]
    for _ in range(_PAGERANK_ITERATIONS):
        base = (1.0 - _PAGERANK_DAMPING) / n
        dangling_mass = sum(pr[f] for f in dangling)
        new_pr = {f: base + _PAGERANK_DAMPING * dangling_mass / n for f in files}
        for src in files:
            ow = out_weight[src]
            if ow <= 0.0:
                continue
            share = _PAGERANK_DAMPING * pr[src] / ow
            for dst, w in outgoing[src]:
                new_pr[dst] += share * w
        pr = new_pr
    return pr


def _like_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _dedupe(items: Iterable[str], cap: int) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
            if len(out) >= cap:
                break
    return out


def _query_tokens(query: str) -> tuple[list[str], list[str]]:
    """Return `(fts_terms, like_tokens)` tailored for trigram FTS + bilingual LIKE fallback."""
    ascii_tokens: list[str] = []
    for m in _ASCII_TOKEN_RE.finditer(query or ""):
        raw = m.group(0)
        low = raw.lower()
        if len(low) >= 2 and low not in _ASCII_STOP:
            ascii_tokens.append(low)
        for part in raw.split("_"):
            pl = part.lower()
            if len(pl) >= 3 and pl not in _ASCII_STOP:
                ascii_tokens.append(pl)
    cjk_bigrams: list[str] = []
    cjk_trigrams: list[str] = []
    for run in _CJK_RUN_RE.findall(query or ""):
        if len(run) == 1 and run not in _CJK_STOP:
            cjk_bigrams.append(run)
        for i in range(len(run) - 1):
            bg = run[i : i + 2]
            if bg not in _CJK_STOP:
                cjk_bigrams.append(bg)
        for i in range(len(run) - 2):
            tg = run[i : i + 3]
            if tg not in _CJK_STOP:
                cjk_trigrams.append(tg)

    fts_terms: list[str] = []
    for t in ascii_tokens:
        if len(t) >= 3:
            fts_terms.append(t)
    fts_terms.extend(cjk_trigrams)
    fts_terms = _dedupe(fts_terms, 32)
    like_tokens = _dedupe([*ascii_tokens, *cjk_bigrams], 24)
    return fts_terms, like_tokens


def _make_snippet(content: str, tokens: list[str], max_chars: int = 600) -> tuple[str, int]:
    cleaned, count = redact_secrets(content or "")
    flat = re.sub(r"\s+", " ", cleaned).strip()
    if len(flat) <= max_chars:
        return flat, count
    low = flat.lower()
    pos = -1
    for tok in tokens:
        idx = low.find(tok.lower())
        if idx >= 0 and (pos < 0 or idx < pos):
            pos = idx
    if pos < 0:
        return flat[: max_chars - 1] + "…", count
    start = max(0, pos - max_chars // 4)
    if start + max_chars > len(flat):
        start = max(0, len(flat) - max_chars)
    snippet = flat[start : start + max_chars - 1]
    if start > 0:
        snippet = "…" + snippet[1:]
    if start + max_chars - 1 < len(flat):
        snippet = snippet[:-1] + "…"
    return snippet, count


class WorkspaceCodeIndex:
    """Persistent hybrid code index bound to one workspace root."""

    def __init__(self, workspace_root: Path, *, index_dir: Path | None = None) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        if index_dir is None:
            override = os.environ.get("FORGE_INDEX_DIR", "").strip()
            if override:
                index_dir = Path(override).expanduser()
            else:
                index_dir = get_app_data_dir() / "indexes"
        self.index_dir = Path(index_dir).expanduser().resolve()
        self.index_db_path = self.index_dir / f"{_sha1_workspace(self.workspace_root)}.db"

    # ------------------------------------------------------------------ connection / schema
    def exists(self) -> bool:
        try:
            return self.index_db_path.is_file() and self.index_db_path.stat().st_size > 0
        except OSError:
            return False

    def _connect(self) -> sqlite3.Connection:
        self.index_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.index_db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=NORMAL")
        self._ensure_schema(conn)
        return conn

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        conn.executescript(_BASE_TABLES_SQL)
        try:
            conn.execute(_FTS_TRIGRAM_SQL.strip())
        except sqlite3.OperationalError:
            conn.execute(_FTS_UNICODE_SQL.strip())
        conn.executescript(_FTS_TRIGGERS_SQL)

    def _inside_denied_data_dir(self, resolved: Path) -> bool:
        try:
            if resolved.is_relative_to(self.index_dir):
                return True
        except ValueError:
            pass
        try:
            app_data = get_app_data_dir().resolve()
            if resolved.is_relative_to(app_data):
                return True
        except (OSError, ValueError):
            pass
        return False

    # ------------------------------------------------------------------ incremental sync
    def sync_incremental(
        self,
        *,
        max_files: int = 2000,
        max_file_bytes: int = 256_000,
    ) -> IndexSyncStats:
        t0 = time.perf_counter()
        ws = self.workspace_root
        stats = IndexSyncStats(workspace=str(ws), index_db=str(self.index_db_path))
        if not ws.is_dir():
            stats.elapsed_ms = int((time.perf_counter() - t0) * 1000)
            return stats
        max_files = max(1, int(max_files))
        max_file_bytes = max(1024, int(max_file_bytes))

        conn = self._connect()
        try:
            from forge_agent.core.hooks import matches_denied_secret_path

            conn.execute("BEGIN IMMEDIATE")
            existing: dict[str, dict[str, Any]] = {
                str(r["rel_path"]): dict(r)
                for r in conn.execute(
                    "SELECT rel_path, mtime_ns, size_bytes, sha256, language FROM indexed_files"
                ).fetchall()
            }
            candidates: list[tuple[str, Path, str, os.stat_result]] = []
            scanned = 0
            for rel, p in iter_workspace_files(ws):
                scanned += 1
                stats.scanned_files = scanned
                try:
                    resolved = p.resolve()
                    resolved.relative_to(ws)
                except (OSError, ValueError):
                    stats.skipped_secret += 1
                    continue
                if matches_denied_secret_path(rel, resolved_path=resolved, workspace_root=ws):
                    stats.skipped_secret += 1
                    continue
                if self._inside_denied_data_dir(resolved):
                    stats.skipped_secret += 1
                    continue
                lang = language_for_path(rel)
                if lang is None:
                    stats.skipped_unsupported += 1
                    continue
                try:
                    st = p.stat()
                except OSError:
                    stats.skipped_error += 1
                    continue
                if st.st_size > max_file_bytes:
                    stats.skipped_oversize += 1
                    continue
                if len(candidates) >= max_files:
                    stats.truncated = True
                    break
                candidates.append((rel, resolved, lang, st))

            kept: set[str] = set()
            for rel, resolved, lang_hint, st in candidates:
                old = existing.get(rel)
                if (
                    old is not None
                    and int(old["mtime_ns"]) == int(st.st_mtime_ns)
                    and int(old["size_bytes"]) == int(st.st_size)
                ):
                    stats.unchanged_files += 1
                    kept.add(rel)
                    continue
                try:
                    raw = resolved.read_bytes()
                except OSError:
                    stats.skipped_error += 1
                    continue
                if b"\x00" in raw[:4096]:
                    stats.skipped_binary += 1
                    continue
                sha = hashlib.sha256(raw).hexdigest()
                now_iso = datetime.now(timezone.utc).isoformat()
                if old is not None and str(old["sha256"]) == sha:
                    conn.execute(
                        "UPDATE indexed_files SET mtime_ns = ?, size_bytes = ?, updated_at = ? WHERE rel_path = ?",
                        (int(st.st_mtime_ns), int(st.st_size), now_iso, rel),
                    )
                    stats.unchanged_files += 1
                    kept.add(rel)
                    continue
                source = raw.decode("utf-8", errors="replace")
                chunks, refs, language = _chunk_file(source, rel)
                conn.execute("DELETE FROM code_chunks WHERE rel_path = ?", (rel,))
                conn.execute("DELETE FROM file_refs WHERE rel_path = ?", (rel,))
                conn.execute(
                    "INSERT INTO indexed_files(rel_path, mtime_ns, size_bytes, sha256, language, pagerank, updated_at) "
                    "VALUES(?, ?, ?, ?, ?, 0.0, ?) "
                    "ON CONFLICT(rel_path) DO UPDATE SET mtime_ns=excluded.mtime_ns, "
                    "size_bytes=excluded.size_bytes, sha256=excluded.sha256, language=excluded.language, "
                    "updated_at=excluded.updated_at",
                    (rel, int(st.st_mtime_ns), int(st.st_size), sha, language, now_iso),
                )
                for ch in chunks:
                    conn.execute(
                        "INSERT INTO code_chunks(rel_path, symbol_name, kind, start_line, end_line, signature, content, embedding_json) "
                        "VALUES(?, ?, ?, ?, ?, ?, ?, '')",
                        (
                            rel,
                            ch.symbol_name,
                            ch.kind,
                            int(ch.start_line),
                            int(ch.end_line),
                            ch.signature,
                            ch.content,
                        ),
                    )
                    stats.chunks_written += 1
                for ref in sorted(refs):
                    conn.execute(
                        "INSERT OR IGNORE INTO file_refs(rel_path, ref) VALUES(?, ?)", (rel, ref)
                    )
                stats.reparsed_files += 1
                kept.add(rel)

            stale = set(existing) - kept
            for rel in sorted(stale):
                conn.execute("DELETE FROM code_chunks WHERE rel_path = ?", (rel,))
                conn.execute("DELETE FROM file_refs WHERE rel_path = ?", (rel,))
                conn.execute("DELETE FROM indexed_files WHERE rel_path = ?", (rel,))
                stats.deleted_files += 1

            # Rebuild symbol reference graph over all indexed files, then run 20-round PageRank.
            conn.execute("DELETE FROM symbol_edges")
            all_files = [
                str(r["rel_path"]) for r in conn.execute("SELECT rel_path FROM indexed_files").fetchall()
            ]
            def_map: dict[str, set[str]] = {}
            for r in conn.execute(
                "SELECT rel_path, symbol_name FROM code_chunks WHERE symbol_name != ''"
            ).fetchall():
                rel = str(r["rel_path"])
                name = str(r["symbol_name"])
                def_map.setdefault(name, set()).add(rel)
                base = name.split(".")[-1]
                if base and base != name:
                    def_map.setdefault(base, set()).add(rel)
            stem_map: dict[str, str] = {}
            for rel in all_files:
                stem_map.setdefault(Path(rel).stem, rel)
            edges: dict[tuple[str, str], float] = {}
            for r in conn.execute("SELECT rel_path, ref FROM file_refs").fetchall():
                src = str(r["rel_path"])
                ref = str(r["ref"])
                targets: set[str] = set()
                if ref in stem_map:
                    targets.add(stem_map[ref])
                targets.update(def_map.get(ref, ()))
                if "." in ref:
                    leaf = ref.split(".")[-1]
                    targets.update(def_map.get(leaf, ()))
                for dst in targets:
                    if dst != src:
                        edges[(src, dst)] = min(100.0, edges.get((src, dst), 0.0) + 1.0)
            for (src, dst), weight in sorted(edges.items()):
                conn.execute(
                    "INSERT INTO symbol_edges(src_path, dst_path, weight) VALUES(?, ?, ?)",
                    (src, dst, float(weight)),
                )
            pagerank = _compute_pagerank(all_files, edges)
            for rel, pr in pagerank.items():
                conn.execute("UPDATE indexed_files SET pagerank = ? WHERE rel_path = ?", (float(pr), rel))
            conn.commit()

            stats.indexed_files = len(all_files)
            stats.edges = len(edges)
            stats.pagerank_top = [
                {"path": rel, "pagerank": round(pr, 6)}
                for rel, pr in sorted(pagerank.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
            ]
        except BaseException:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            conn.close()
        stats.elapsed_ms = int((time.perf_counter() - t0) * 1000)
        return stats

    # ------------------------------------------------------------------ graph / status helpers
    def pagerank_map(self) -> dict[str, float]:
        if not self.exists():
            return {}
        try:
            conn = sqlite3.connect(str(self.index_db_path), timeout=5.0)
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute("SELECT rel_path, pagerank FROM indexed_files").fetchall()
                return {str(r["rel_path"]): float(r["pagerank"] or 0.0) for r in rows}
            finally:
                conn.close()
        except (sqlite3.Error, OSError):
            return {}

    def status(self) -> dict[str, Any]:
        base: dict[str, Any] = {
            "indexed": False,
            "db_path": str(self.index_db_path),
            "workspace": str(self.workspace_root),
            "indexed_files": 0,
            "chunks": 0,
            "edges": 0,
            "embedded_chunks": 0,
            "db_size_bytes": 0,
            "updated_at": "",
            "languages": {},
            "pagerank_top": [],
        }
        if not self.exists():
            return base
        try:
            conn = sqlite3.connect(str(self.index_db_path), timeout=5.0)
            conn.row_factory = sqlite3.Row
            try:
                files_count = int(conn.execute("SELECT COUNT(*) FROM indexed_files").fetchone()[0])
                chunks_count = int(conn.execute("SELECT COUNT(*) FROM code_chunks").fetchone()[0])
                edges_count = int(conn.execute("SELECT COUNT(*) FROM symbol_edges").fetchone()[0])
                embedded = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM code_chunks WHERE embedding_json != ''"
                    ).fetchone()[0]
                )
                updated = conn.execute("SELECT MAX(updated_at) FROM indexed_files").fetchone()[0] or ""
                langs = {
                    str(r["language"]): int(r["c"])
                    for r in conn.execute(
                        "SELECT language, COUNT(*) AS c FROM indexed_files GROUP BY language"
                    ).fetchall()
                }
                top = [
                    {"path": str(r["rel_path"]), "pagerank": round(float(r["pagerank"] or 0.0), 6)}
                    for r in conn.execute(
                        "SELECT rel_path, pagerank FROM indexed_files ORDER BY pagerank DESC, rel_path ASC LIMIT 8"
                    ).fetchall()
                ]
            finally:
                conn.close()
            base.update(
                {
                    "indexed": True,
                    "indexed_files": files_count,
                    "chunks": chunks_count,
                    "edges": edges_count,
                    "embedded_chunks": embedded,
                    "db_size_bytes": self.index_db_path.stat().st_size,
                    "updated_at": str(updated),
                    "languages": langs,
                    "pagerank_top": top,
                }
            )
        except (sqlite3.Error, OSError):
            return base
        return base

    # ------------------------------------------------------------------ optional embeddings
    def update_embeddings(self, mapping: dict[int, Iterable[float]]) -> int:
        """Persist normalized float vectors keyed by `code_chunks.id` (optional RRF vector channel)."""
        if not mapping:
            return 0
        conn = self._connect()
        updated = 0
        try:
            conn.execute("BEGIN IMMEDIATE")
            for chunk_id, vec in mapping.items():
                norm = _normalize_vector(vec)
                if not norm:
                    continue
                cur = conn.execute(
                    "UPDATE code_chunks SET embedding_json = ? WHERE id = ?",
                    (json.dumps(norm, separators=(",", ":")), int(chunk_id)),
                )
                if cur.rowcount:
                    updated += 1
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()
        return updated

    def chunks_without_embeddings(self, limit: int = 200) -> list[dict[str, Any]]:
        if not self.exists():
            return []
        try:
            conn = sqlite3.connect(str(self.index_db_path), timeout=5.0)
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT id, rel_path, symbol_name, kind, start_line, end_line, signature, content "
                    "FROM code_chunks WHERE embedding_json = '' ORDER BY id LIMIT ?",
                    (max(1, min(2000, int(limit))),),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()
        except (sqlite3.Error, OSError):
            return []

    # ------------------------------------------------------------------ hybrid search
    def search(
        self,
        query: str,
        *,
        top_k: int = 8,
        path_prefix: str = "",
        query_embedding: list[float] | None = None,
    ) -> list[CodeSearchHit]:
        q = (query or "").strip()
        if not q:
            return []
        top_k = max(1, min(50, int(top_k or 8)))
        prefix = (path_prefix or "").replace("\\", "/").strip()
        if prefix.startswith("./"):
            prefix = prefix[2:]
        if not self.exists():
            return []

        fts_terms, like_tokens = _query_tokens(q)
        conn = self._connect()
        try:
            rows_by_id: dict[int, dict[str, Any]] = {}
            fts_rank: dict[int, int] = {}
            like_rank: dict[int, int] = {}
            vec_rank: dict[int, int] = {}
            limit = max(60, top_k * 12)
            prefix_clause = ""
            prefix_params: list[Any] = []
            if prefix:
                prefix_clause = " AND c.rel_path LIKE ? ESCAPE '\\'"
                prefix_params = [_like_escape(prefix) + "%"]

            if fts_terms:
                match_expr = " OR ".join('"' + t.replace('"', '""') + '"' for t in fts_terms)
                sql = (
                    "SELECT c.id, c.rel_path, c.symbol_name, c.kind, c.start_line, c.end_line, "
                    "c.signature, c.content, f.pagerank, bm25(code_chunks_fts, 1.0, 4.0, 2.0, 1.0) AS bm "
                    "FROM code_chunks_fts "
                    "JOIN code_chunks c ON c.id = code_chunks_fts.rowid "
                    "JOIN indexed_files f ON f.rel_path = c.rel_path "
                    "WHERE code_chunks_fts MATCH ?" + prefix_clause + " ORDER BY bm LIMIT ?"
                )
                try:
                    rows = conn.execute(sql, [match_expr, *prefix_params, limit]).fetchall()
                except sqlite3.OperationalError:
                    rows = []
                for idx, r in enumerate(rows, start=1):
                    d = dict(r)
                    cid = int(d["id"])
                    rows_by_id.setdefault(cid, d)
                    fts_rank[cid] = idx

            if like_tokens:
                clauses: list[str] = []
                params: list[Any] = []
                for tok in like_tokens[:16]:
                    pat = "%" + _like_escape(tok) + "%"
                    clauses.append(
                        "(c.content LIKE ? ESCAPE '\\' OR c.symbol_name LIKE ? ESCAPE '\\' "
                        "OR c.signature LIKE ? ESCAPE '\\' OR c.rel_path LIKE ? ESCAPE '\\')"
                    )
                    params.extend([pat, pat, pat, pat])
                sql = (
                    "SELECT c.id, c.rel_path, c.symbol_name, c.kind, c.start_line, c.end_line, "
                    "c.signature, c.content, f.pagerank FROM code_chunks c "
                    "JOIN indexed_files f ON f.rel_path = c.rel_path WHERE ("
                    + " OR ".join(clauses)
                    + ")"
                    + prefix_clause
                    + " LIMIT 400"
                )
                try:
                    rows = conn.execute(sql, [*params, *prefix_params]).fetchall()
                except sqlite3.OperationalError:
                    rows = []
                scored_like: list[tuple[float, float, str, int, dict[str, Any]]] = []
                for r in rows:
                    d = dict(r)
                    hay_content = str(d.get("content") or "").lower()
                    hay_symbol = str(d.get("symbol_name") or "").lower()
                    hay_sig = str(d.get("signature") or "").lower()
                    hay_path = str(d.get("rel_path") or "").lower()
                    score = 0.0
                    matched = 0
                    for tok in like_tokens:
                        t = tok.lower()
                        c_hits = hay_content.count(t)
                        s_hits = hay_symbol.count(t)
                        sig_hits = hay_sig.count(t)
                        p_hits = hay_path.count(t)
                        if c_hits or s_hits or sig_hits or p_hits:
                            matched += 1
                            score += min(c_hits, 12) * 1.0 + s_hits * 6.0 + sig_hits * 3.0 + p_hits * 2.0
                    if score <= 0:
                        continue
                    score += matched * 0.75
                    scored_like.append((score, float(d.get("pagerank") or 0.0), str(d["rel_path"]), int(d["id"]), d))
                scored_like.sort(key=lambda x: (-x[0], -x[1], x[2], x[3]))
                for idx, (_s, _pr, _rel, cid, d) in enumerate(scored_like[:limit], start=1):
                    rows_by_id.setdefault(cid, d)
                    like_rank[cid] = idx

            if query_embedding:
                qvec = _normalize_vector(query_embedding)
                if qvec:
                    sql = (
                        "SELECT c.id, c.rel_path, c.symbol_name, c.kind, c.start_line, c.end_line, "
                        "c.signature, c.content, c.embedding_json, f.pagerank FROM code_chunks c "
                        "JOIN indexed_files f ON f.rel_path = c.rel_path "
                        "WHERE c.embedding_json != ''" + prefix_clause
                    )
                    try:
                        rows = conn.execute(sql, prefix_params).fetchall()
                    except sqlite3.OperationalError:
                        rows = []
                    sims: list[tuple[float, int, dict[str, Any]]] = []
                    for r in rows:
                        d = dict(r)
                        try:
                            emb = json.loads(str(d.get("embedding_json") or "[]"))
                        except (TypeError, json.JSONDecodeError):
                            continue
                        if not isinstance(emb, list):
                            continue
                        sim = _cosine(qvec, [float(x) for x in emb if isinstance(x, (int, float))])
                        if sim > 0:
                            sims.append((sim, int(d["id"]), d))
                    sims.sort(key=lambda x: (-x[0], x[1]))
                    for idx, (_sim, cid, d) in enumerate(sims[:limit], start=1):
                        rows_by_id.setdefault(cid, d)
                        vec_rank[cid] = idx

            if not rows_by_id:
                return []
            max_pr_row = conn.execute("SELECT COALESCE(MAX(pagerank), 0.0) FROM indexed_files").fetchone()
            max_pr = float(max_pr_row[0] or 0.0) if max_pr_row else 0.0

            ranked: list[tuple[float, float, str, int, dict[str, Any], int, int]] = []
            for cid, d in rows_by_id.items():
                r_fts = fts_rank.get(cid)
                r_like = like_rank.get(cid)
                lex_candidates = [r for r in (r_fts, r_like) if r is not None]
                lex_rank = min(lex_candidates) if lex_candidates else 0
                r_vec = vec_rank.get(cid, 0)
                if lex_rank <= 0 and r_vec <= 0:
                    continue
                pr = float(d.get("pagerank") or 0.0)
                pr_norm = (pr / max_pr) if max_pr > 0 else 0.0
                score = 0.0
                if lex_rank > 0:
                    score += 1.0 / (_RRF_K + lex_rank)
                score += _PAGERANK_WEIGHT * pr_norm
                if r_vec > 0:
                    score += 1.0 / (_RRF_K + r_vec)
                ranked.append((score, pr, str(d["rel_path"]), int(d["start_line"]), d, lex_rank, r_vec))
            ranked.sort(key=lambda x: (-x[0], -x[1], x[2], x[3]))

            hits: list[CodeSearchHit] = []
            for score, pr, rel, start, d, lex_rank, r_vec in ranked[:top_k]:
                snippet, redacted = _make_snippet(str(d.get("content") or ""), like_tokens, 600)
                hits.append(
                    CodeSearchHit(
                        rel_path=rel,
                        symbol_name=str(d.get("symbol_name") or ""),
                        kind=str(d.get("kind") or "block"),
                        start_line=int(d.get("start_line") or 1),
                        end_line=int(d.get("end_line") or start),
                        signature=str(d.get("signature") or ""),
                        snippet=snippet,
                        score=round(score, 6),
                        pagerank=round(pr, 6),
                        lexical_rank=lex_rank,
                        vector_rank=r_vec,
                        secrets_redacted=redacted,
                    )
                )
            return hits
        finally:
            conn.close()
