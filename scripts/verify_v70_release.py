#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ForgeAgent v0.70.0 release readiness gate (zero LLM, zero outbound network access).

Read-only pre-release self-check. It never calls a model, never opens a network
connection and never modifies repository files. Every check prints one
[PASS]/[FAIL]/[SKIP] line; the final line is "SUMMARY: X passed / Y failed".
Exit code 0 when no check failed, 1 otherwise.

Checks:
  1. Version consistency: forge_agent/__init__.py __version__ vs pyproject.toml,
     desktop/package.json, desktop/src-tauri/Cargo.toml, desktop/src-tauri/tauri.conf.json
     and the forge-agent entry of uv.lock. Optional --expected-version pins the value.
  2. Key deliverables exist and are non-empty.
  3. Documentation hygiene: README.md / docs/ROADMAP.md carry zero double-brace
     placeholder sequences; the V69 evaluation docs carry their evidence keywords;
     README.md mentions the current version.
  4. Secrets and hygiene: .env is not git-tracked; changed/untracked text files
     (or every tracked text file with --all-tracked) are scanned for common token
     shapes, private-key blocks, double-brace sequences and literal values from
     the repository-root .env. Findings print only file:line and rule/key names,
     never the suspected secret content itself.
  5. Optional --check-collect: run pytest collection only (no tests executed) and
     assert the expected live/deselected counts.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DELIVERABLES: tuple[str, ...] = (
    "forge_agent/core/audit.py",
    "forge_agent/core/remote_client.py",
    "forge_agent/core/scheduler.py",
    "forge_agent/core/browser_session.py",
    "forge_agent/core/code_index.py",
    "forge_agent/core/plugins.py",
    "forge_agent/core/ci_gate.py",
    "forge_agent/lsp/client.py",
    "forge_agent/lsp/manager.py",
    "scripts/summarize_harbor_run.py",
    "scripts/eval_localization_v69.py",
    "docs/EVAL_HARNESS_ABLATION_V69.md",
    "docs/EVAL_V69_LOCALIZATION.md",
    "docs/EVAL_V69_LOCALIZATION.json",
    "docs/EVAL_V69_FULL_LIVE.md",
    "docs/ARCHITECTURE.md",
    "docs/ROADMAP.md",
    "README.md",
    "docs/V68_SECURITY_REVIEW.md",
    "docs/V68_WIRING_REVIEW.md",
    "tests/test_live_api_v68_audit_auth_and_remote.py",
)

LOCALIZATION_KEYWORDS: tuple[str, ...] = ("grep_only", "code_intel", "max_steps_exceeded")
FULL_LIVE_KEYWORDS: tuple[str, ...] = ("154", "v1.0.0")
ALL_EVIDENCE_KEYWORDS: tuple[str, ...] = LOCALIZATION_KEYWORDS + FULL_LIVE_KEYWORDS

PUBLIC_DEFAULT_ENV_KEYS = frozenset({"FORGE_MODEL", "FORGE_DB_PATH", "FORGE_DOCKER_IMAGE"})
MIN_ENV_VALUE_LEN = 8

OPEN_BRACES = "{" + "{"
CLOSE_BRACES = "}" + "}"

# Sensitive shapes are assembled from fragments so this script never contains a
# matching literal itself.
SENSITIVE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sk_key", re.compile("sk" + r"-[A-Za-z0-9_-]{20,}")),
    ("github_pat", re.compile("ghp" + r"_[A-Za-z0-9]{20,}")),
    ("aws_access_key_id", re.compile("AKIA" + r"[0-9A-Z]{16}")),
    ("private_key_block", re.compile("-----BEGIN " + "[A-Z0-9 ]*" + "PRIVATE" + " KEY-----")),
)

BINARY_SUFFIXES = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".ico", ".icns", ".webp", ".pdf", ".zip", ".gz", ".tgz",
        ".7z", ".exe", ".dll", ".so", ".dylib", ".bin", ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".wasm", ".pyc", ".class", ".jar", ".mp3", ".mp4", ".wav", ".sqlite", ".db",
    }
)
MAX_SCAN_BYTES = 4 * 1024 * 1024
MAX_HITS_PER_RULE = 25
MAX_HITS_PER_FILE = 12

EXPECTED_LIVE_COLLECT_FRAGMENTS: tuple[str, ...] = ("154/", "(368 deselected)")

RESULTS: list[dict[str, str]] = []
_INIT_CACHE: dict[str, str] = {}


# ---------------------------------------------------------------------------
# Result plumbing
# ---------------------------------------------------------------------------


def record(name: str, ok: bool, detail: str, *, status: str = "") -> None:
    state = status or ("pass" if ok else "fail")
    RESULTS.append({"name": name, "status": state, "detail": detail})
    label = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}[state]
    print(f"[{label}] {name} -- {detail}", flush=True)


def run_check(name: str, fn: Callable[[], tuple[bool, str]]) -> None:
    try:
        ok, detail = fn()
    except Exception as exc:  # noqa: BLE001
        ok, detail = False, f"{type(exc).__name__}: {str(exc)[:200]}"
    record(name, bool(ok), detail)


# ---------------------------------------------------------------------------
# 1) Version consistency
# ---------------------------------------------------------------------------


def _read_text(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _parse_init_version() -> str:
    tree = ast.parse(_read_text("forge_agent/__init__.py"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and target.id == "__version__":
                value = node.value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    return value.value.strip()
    raise ValueError("__version__ string assignment not found")


def _init_version_info() -> tuple[str, str]:
    if "version" not in _INIT_CACHE:
        try:
            _INIT_CACHE["version"] = _parse_init_version()
            _INIT_CACHE["error"] = ""
        except Exception as exc:  # noqa: BLE001
            _INIT_CACHE["version"] = ""
            _INIT_CACHE["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
    return _INIT_CACHE["version"], _INIT_CACHE["error"]


def check_version_init() -> tuple[bool, str]:
    version, error = _init_version_info()
    if not version:
        return False, f"failed to parse __version__ from forge_agent/__init__.py: {error}"
    ok = bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[.\-+][0-9A-Za-z.\-]+)?", version))
    return ok, f"__version__ = {version!r}"


def check_version_pyproject() -> tuple[bool, str]:
    version, error = _init_version_info()
    if not version:
        return False, f"no reference version: {error}"
    data = tomllib.loads(_read_text("pyproject.toml"))
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    name = str(project.get("name") or "")
    found = str(project.get("version") or "")
    ok = name == "forge-agent" and found == version
    return ok, f"project.name={name!r} project.version={found!r} (expected {version!r})"


def check_version_package_json() -> tuple[bool, str]:
    version, error = _init_version_info()
    if not version:
        return False, f"no reference version: {error}"
    data = json.loads(_read_text("desktop/package.json"))
    name = str(data.get("name") or "")
    found = str(data.get("version") or "")
    ok = name == "forge-agent-desktop" and found == version
    return ok, f"name={name!r} version={found!r} (expected {version!r})"


def _cargo_package_fields(text: str) -> tuple[str, str]:
    try:
        data = tomllib.loads(text)
        pkg = data.get("package") if isinstance(data.get("package"), dict) else {}
        return str(pkg.get("name") or ""), str(pkg.get("version") or "")
    except Exception:  # noqa: BLE001
        in_pkg = False
        name = ""
        ver = ""
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                in_pkg = stripped == "[package]"
                continue
            if not in_pkg:
                continue
            m = re.match(r'^name\s*=\s*"([^"]+)"', stripped)
            if m:
                name = m.group(1)
            m = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if m:
                ver = m.group(1)
        return name, ver


def check_version_cargo_toml() -> tuple[bool, str]:
    version, error = _init_version_info()
    if not version:
        return False, f"no reference version: {error}"
    name, found = _cargo_package_fields(_read_text("desktop/src-tauri/Cargo.toml"))
    ok = name == "forge-agent-desktop" and found == version
    return ok, f"package.name={name!r} package.version={found!r} (expected {version!r})"


def check_version_tauri_conf() -> tuple[bool, str]:
    version, error = _init_version_info()
    if not version:
        return False, f"no reference version: {error}"
    data = json.loads(_read_text("desktop/src-tauri/tauri.conf.json"))
    found = str(data.get("version") or "")
    if not found and isinstance(data.get("package"), dict):
        found = str(data["package"].get("version") or "")
    ok = found == version
    return ok, f"version={found!r} (expected {version!r})"


def check_version_uv_lock() -> tuple[bool, str]:
    version, error = _init_version_info()
    if not version:
        return False, f"no reference version: {error}"
    data = tomllib.loads(_read_text("uv.lock"))
    packages = data.get("package") if isinstance(data.get("package"), list) else []
    found = [str(p.get("version") or "") for p in packages if isinstance(p, dict) and p.get("name") == "forge-agent"]
    ok = bool(found) and all(v == version for v in found)
    return ok, f"forge-agent entries={len(found)} versions={found} (expected {version!r})"


def check_version_expected(expected: str) -> tuple[bool, str]:
    version, error = _init_version_info()
    if not version:
        return False, f"no reference version: {error}"
    if expected:
        ok = version == expected
        return ok, f"__version__={version!r} expected={expected!r}"
    return True, f"unpinned; reference version {version!r} (no --expected-version given)"


# ---------------------------------------------------------------------------
# 2) Deliverables
# ---------------------------------------------------------------------------


def check_deliverable(rel: str) -> tuple[bool, str]:
    path = REPO_ROOT / rel
    if not path.is_file():
        return False, "missing"
    size = path.stat().st_size
    if size <= 0:
        return False, "empty (0 bytes)"
    return True, f"{size} bytes"


# ---------------------------------------------------------------------------
# 3) Documentation hygiene
# ---------------------------------------------------------------------------


def _brace_hits(text: str) -> list[int]:
    lines: list[int] = []
    for needle in (OPEN_BRACES, CLOSE_BRACES):
        start = 0
        while True:
            idx = text.find(needle, start)
            if idx == -1:
                break
            lines.append(text.count("\n", 0, idx) + 1)
            start = idx + 1
    return sorted(set(lines))


def check_no_double_braces(rel: str) -> tuple[bool, str]:
    path = REPO_ROOT / rel
    if not path.is_file():
        return False, f"{rel} missing"
    text = path.read_text(encoding="utf-8", errors="replace")
    hits = _brace_hits(text)
    if hits:
        shown = ", ".join(f"{rel}:{ln}" for ln in hits[:20])
        more = f" (+{len(hits) - 20} more lines)" if len(hits) > 20 else ""
        return False, f"double-brace sequences at {shown}{more}"
    return True, f"0 double-brace sequences in {rel}"


def check_evidence_keywords(rel: str, keywords: tuple[str, ...]) -> tuple[bool, str]:
    path = REPO_ROOT / rel
    if not path.is_file():
        return False, f"{rel} missing"
    text = path.read_text(encoding="utf-8", errors="replace")
    present = [k for k in keywords if k in text]
    missing = [k for k in keywords if k not in text]
    ok = not missing
    return ok, f"present={present} missing={missing}"


def check_evidence_keywords_union() -> tuple[bool, str]:
    texts: list[str] = []
    for rel in ("docs/EVAL_V69_LOCALIZATION.md", "docs/EVAL_V69_FULL_LIVE.md"):
        path = REPO_ROOT / rel
        if path.is_file():
            texts.append(path.read_text(encoding="utf-8", errors="replace"))
    combined = "\n".join(texts)
    present = [k for k in ALL_EVIDENCE_KEYWORDS if k in combined]
    missing = [k for k in ALL_EVIDENCE_KEYWORDS if k not in combined]
    ok = not missing and len(texts) == 2
    return ok, f"files_read={len(texts)} present={present} missing={missing}"


def check_readme_version() -> tuple[bool, str]:
    version, error = _init_version_info()
    if not version:
        return False, f"no reference version: {error}"
    path = REPO_ROOT / "README.md"
    if not path.is_file():
        return False, "README.md missing"
    text = path.read_text(encoding="utf-8", errors="replace")
    ok = version in text
    return ok, f"README.md contains {version!r}: {ok}"


# ---------------------------------------------------------------------------
# 4) Secrets and hygiene
# ---------------------------------------------------------------------------


def _run_git(args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", "-C", str(REPO_ROOT), *args], capture_output=True, timeout=60)


def check_env_not_tracked() -> tuple[bool, str]:
    proc = _run_git(["ls-files", "--", ".env"])
    if proc.returncode != 0:
        return False, f"git ls-files failed rc={proc.returncode}"
    tracked = [line for line in proc.stdout.decode("utf-8", errors="replace").splitlines() if line.strip()]
    exists = (REPO_ROOT / ".env").is_file()
    ok = len(tracked) == 0
    return ok, f".env tracked entries={len(tracked)}; working-tree .env present={exists}"


def _collect_scan_targets(all_tracked: bool) -> tuple[list[str], str]:
    if all_tracked:
        proc = _run_git(["ls-files", "-z"])
        if proc.returncode != 0:
            raise RuntimeError(f"git ls-files -z failed rc={proc.returncode}")
        raw = proc.stdout.split(b"\x00")
        paths = [p.decode("utf-8", errors="surrogateescape") for p in raw if p]
        label = "all-tracked"
    else:
        proc = _run_git(["status", "--porcelain=v1", "-z", "--untracked-files=all"])
        if proc.returncode != 0:
            raise RuntimeError(f"git status -z failed rc={proc.returncode}")
        tokens = [p for p in proc.stdout.split(b"\x00") if p]
        paths = []
        i = 0
        while i < len(tokens):
            tok = tokens[i].decode("utf-8", errors="surrogateescape")
            i += 1
            if len(tok) < 4:
                continue
            xy = tok[:2]
            rel = tok[3:]
            if "R" in xy or "C" in xy:
                i += 1  # rename/copy records carry the original path as the next token
            paths.append(rel)
        label = "git-status"
    seen: set[str] = set()
    unique: list[str] = []
    for rel in paths:
        norm = rel.replace("\\", "/")
        if norm == ".env" or norm in seen:
            continue
        seen.add(norm)
        unique.append(norm)
    return unique, label


def _read_text_target(rel: str) -> tuple[str | None, str]:
    path = REPO_ROOT / rel
    if not path.is_file():
        return None, "missing"
    if path.suffix.lower() in BINARY_SUFFIXES:
        return None, "binary-suffix"
    size = path.stat().st_size
    if size > MAX_SCAN_BYTES:
        return None, f"oversize({size})"
    data = path.read_bytes()
    if b"\x00" in data[:8192]:
        return None, "binary-nul"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, "non-utf8"
    return text, ""


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _scan_patterns(text: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for rule, rx in SENSITIVE_RULES:
        for m in rx.finditer(text):
            hits.append((_line_of(text, m.start()), rule))
    for needle in (OPEN_BRACES, CLOSE_BRACES):
        start = 0
        while True:
            idx = text.find(needle, start)
            if idx == -1:
                break
            hits.append((_line_of(text, idx), "double_brace"))
            start = idx + 1
    return sorted(set(hits))


def _load_env_values() -> tuple[dict[str, str], list[str], list[str]]:
    """Parse repo-root .env. Values stay in memory and are never printed."""
    path = REPO_ROOT / ".env"
    if not path.is_file():
        return {}, [], []
    compared: dict[str, str] = {}
    skipped_public: list[str] = []
    skipped_short: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("\"", "'"):
            value = value[1:-1]
        if not key or not value:
            continue
        if key in PUBLIC_DEFAULT_ENV_KEYS:
            skipped_public.append(key)
            continue
        if len(value) < MIN_ENV_VALUE_LEN:
            skipped_short.append(key)
            continue
        compared[key] = value
    return compared, skipped_public, skipped_short


def _scan_env_values(text: str, env_values: dict[str, str]) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for key, value in env_values.items():
        start = 0
        while True:
            idx = text.find(value, start)
            if idx == -1:
                break
            hits.append((_line_of(text, idx), f"env_value[{key}]"))
            start = idx + 1
    return sorted(set(hits))


class ScanContext:
    def __init__(self, all_tracked: bool) -> None:
        self.all_tracked = all_tracked
        self.targets, self.mode = _collect_scan_targets(all_tracked)
        self.texts: dict[str, str] = {}
        self.skipped: dict[str, str] = {}
        for rel in self.targets:
            text, reason = _read_text_target(rel)
            if text is None:
                self.skipped[rel] = reason
            else:
                self.texts[rel] = text
        self.env_values, self.env_public, self.env_short = _load_env_values()
        self.pattern_hits: dict[str, list[tuple[int, str]]] = {}
        self.env_hits: dict[str, list[tuple[int, str]]] = {}
        for rel, text in self.texts.items():
            ph = _scan_patterns(text)
            eh = _scan_env_values(text, self.env_values)
            if ph:
                self.pattern_hits[rel] = ph
            if eh:
                self.env_hits[rel] = eh


def check_secrets_patterns(ctx: ScanContext) -> tuple[bool, str]:
    total = sum(len(v) for v in ctx.pattern_hits.values())
    header = (
        f"mode={ctx.mode} scanned={len(ctx.texts)} text files skipped={len(ctx.skipped)} "
        f"rules={len(SENSITIVE_RULES) + 1} hits={total} files_with_hits={len(ctx.pattern_hits)}"
    )
    if total == 0:
        return True, header
    parts: list[str] = []
    rule_names = [r for r, _ in SENSITIVE_RULES] + ["double_brace"]
    for rule in rule_names:
        locs: list[str] = []
        for rel in sorted(ctx.pattern_hits):
            for ln, r in ctx.pattern_hits[rel]:
                if r == rule:
                    locs.append(f"{rel}:{ln}")
        if locs:
            shown = ", ".join(locs[:MAX_HITS_PER_RULE])
            more = f" (+{len(locs) - MAX_HITS_PER_RULE} more)" if len(locs) > MAX_HITS_PER_RULE else ""
            parts.append(f"{rule}: {shown}{more}")
    return False, header + " | " + " ; ".join(parts)


def check_secrets_env_values(ctx: ScanContext) -> tuple[bool, str]:
    total = sum(len(v) for v in ctx.env_hits.values())
    header = (
        f"mode={ctx.mode} compared_keys={sorted(ctx.env_values.keys())} "
        f"skipped_public={sorted(ctx.env_public)} skipped_short={sorted(ctx.env_short)} hits={total}"
    )
    if not ctx.env_values:
        return True, header + " (no comparable env values)"
    if total == 0:
        return True, header + f" scanned={len(ctx.texts)} text files"
    parts: list[str] = []
    for key in sorted(ctx.env_values):
        locs: list[str] = []
        for rel in sorted(ctx.env_hits):
            for ln, r in ctx.env_hits[rel]:
                if r == f"env_value[{key}]":
                    locs.append(f"{rel}:{ln}")
        if locs:
            shown = ", ".join(locs[:MAX_HITS_PER_RULE])
            more = f" (+{len(locs) - MAX_HITS_PER_RULE} more)" if len(locs) > MAX_HITS_PER_RULE else ""
            parts.append(f"env_value[{key}]: {shown}{more}")
    return False, header + " | " + " ; ".join(parts)


def check_hygiene_file(ctx: ScanContext, rel: str) -> tuple[bool, str]:
    ph = ctx.pattern_hits.get(rel, [])
    eh = ctx.env_hits.get(rel, [])
    total = len(ph) + len(eh)
    if total == 0:
        return True, f"clean ({len(ctx.texts[rel])} chars)"
    items = [f"line {ln}: {rule}" for ln, rule in ph] + [f"line {ln}: {rule}" for ln, rule in eh]
    shown = "; ".join(items[:MAX_HITS_PER_FILE])
    more = f" (+{total - MAX_HITS_PER_FILE} more)" if total > MAX_HITS_PER_FILE else ""
    return False, shown + more


# ---------------------------------------------------------------------------
# 5) Optional pytest collection count (no tests executed)
# ---------------------------------------------------------------------------


def check_collect_live() -> tuple[bool, str]:
    cmd = [sys.executable, "-m", "pytest", "--collect-only", "-q", "-m", "live", "-p", "no:cacheprovider"]
    try:
        proc = subprocess.run(
            cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300
        )
    except subprocess.TimeoutExpired:
        return False, "pytest collection timed out after 300s"
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    missing = [frag for frag in EXPECTED_LIVE_COLLECT_FRAGMENTS if frag not in combined]
    tail = " | ".join(line.strip() for line in combined.splitlines() if line.strip())[-240:]
    ok = proc.returncode == 0 and not missing
    detail = f"rc={proc.returncode} required={list(EXPECTED_LIVE_COLLECT_FRAGMENTS)} missing={missing} tail={tail!r}"
    return ok, detail


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ForgeAgent v0.70.0 release readiness gate (zero LLM, zero outbound network access)"
    )
    parser.add_argument(
        "--expected-version",
        default="",
        help="Assert forge_agent.__version__ equals this value (default: only require consistency across sources)",
    )
    parser.add_argument(
        "--all-tracked",
        action="store_true",
        help="Scan all git-tracked text files instead of only git status changed/untracked files",
    )
    parser.add_argument(
        "--check-collect",
        action="store_true",
        help="Run pytest --collect-only -q -m live -p no:cacheprovider and assert 154/ and (368 deselected)",
    )
    parser.add_argument("--json", dest="json_path", default="", help="Write machine-readable results to this path")
    args = parser.parse_args(argv)

    print("ForgeAgent v0.70.0 release readiness gate", flush=True)
    print(f"repo={REPO_ROOT}", flush=True)
    version, error = _init_version_info()
    print(f"version={version or '<unresolved>'} expected={args.expected_version or '<unpinned>'}", flush=True)

    # 1) Version consistency
    run_check("version.forge_agent.__init__", check_version_init)
    run_check("version.pyproject", check_version_pyproject)
    run_check("version.desktop.package_json", check_version_package_json)
    run_check("version.desktop.cargo_toml", check_version_cargo_toml)
    run_check("version.desktop.tauri_conf_json", check_version_tauri_conf)
    run_check("version.uv_lock", check_version_uv_lock)
    run_check("version.expected", lambda: check_version_expected(args.expected_version))

    # 2) Deliverables
    for rel in DELIVERABLES:
        run_check(f"deliverable.{rel}", lambda rel=rel: check_deliverable(rel))

    # 3) Documentation hygiene
    run_check("docs.README.no_double_braces", lambda: check_no_double_braces("README.md"))
    run_check("docs.ROADMAP.no_double_braces", lambda: check_no_double_braces("docs/ROADMAP.md"))
    run_check(
        "docs.EVAL_V69_LOCALIZATION.md.evidence_keywords",
        lambda: check_evidence_keywords("docs/EVAL_V69_LOCALIZATION.md", LOCALIZATION_KEYWORDS),
    )
    run_check(
        "docs.EVAL_V69_FULL_LIVE.md.evidence_keywords",
        lambda: check_evidence_keywords("docs/EVAL_V69_FULL_LIVE.md", FULL_LIVE_KEYWORDS),
    )
    run_check("docs.evidence_keywords_union", check_evidence_keywords_union)
    run_check("docs.README.contains_version", check_readme_version)

    # 4) Secrets and hygiene
    run_check("secrets.env_not_tracked", check_env_not_tracked)
    ctx: ScanContext | None = None
    ctx_error = ""
    try:
        ctx = ScanContext(args.all_tracked)
    except Exception as exc:  # noqa: BLE001
        ctx_error = f"{type(exc).__name__}: {str(exc)[:160]}"
    if ctx is None:
        record("secrets.scan_setup", False, f"failed to build scan context: {ctx_error}")
    else:
        run_check("secrets.patterns", lambda: check_secrets_patterns(ctx))
        run_check("secrets.env_values", lambda: check_secrets_env_values(ctx))
        for rel in sorted(ctx.texts):
            run_check(f"hygiene.{rel}", lambda rel=rel: check_hygiene_file(ctx, rel))

    # 5) Optional pytest collection count
    if args.check_collect:
        run_check("collect.live_count", check_collect_live)
    else:
        record("collect.live_count", True, "--check-collect not set; pytest collection skipped", status="skip")

    passed = sum(1 for r in RESULTS if r["status"] == "pass")
    failed = sum(1 for r in RESULTS if r["status"] == "fail")
    skipped = sum(1 for r in RESULTS if r["status"] == "skip")
    print(f"SUMMARY: {passed} passed / {failed} failed", flush=True)

    if args.json_path:
        payload: dict[str, Any] = {
            "repo": str(REPO_ROOT),
            "version": version,
            "expected_version": args.expected_version,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "results": RESULTS,
        }
        out = Path(args.json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
