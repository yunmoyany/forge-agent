"""Multi-language LSP server manager: lazy per-(workspace, language) startup, sync, breaker, idle reaping."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import time
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from forge_agent.core.redaction import redact_secrets, redact_text
from forge_agent.lsp.client import (
    BUILTIN_LSP_SPECS,
    LSPServerSpec,
    LSPResponseError,
    LSPUnavailableError,
    StdioLSPClient,
    path_to_uri,
    uri_to_path,
)
from forge_agent.mcp.client import MCPCircuitBreaker
from forge_agent.sandbox.base import resolve_safe_path

logger = logging.getLogger(__name__)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{0,119}$")
_LSP_SUFFIXES = frozenset({".py", ".pyi", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs"})
_BUSY_SLOT: ContextVar[object | None] = ContextVar("forge_lsp_busy_slot", default=None)


def _ws_key(workspace_root: Path) -> str:
    return os.path.normcase(str(Path(workspace_root).resolve()))


def _is_secret_path(
    rel_path: str,
    target: Path,
    ws: Path,
    *,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
) -> bool:
    from forge_agent.core.hooks import matches_denied_secret_path

    try:
        return bool(
            matches_denied_secret_path(
                rel_path,
                resolved_path=target,
                extra_deny_dirs=tuple(Path(p) for p in (deny_data_dirs or ())) or None,
                workspace_root=ws,
            )
        )
    except Exception:
        return True


def _hover_contents_to_text(contents: Any) -> str:
    if contents is None:
        return ""
    if isinstance(contents, str):
        return contents
    if isinstance(contents, dict):
        value = contents.get("value")
        return str(value) if value is not None else ""
    if isinstance(contents, list):
        parts: list[str] = []
        for item in contents:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("value") is not None:
                parts.append(str(item.get("value")))
        return "\n".join(parts)
    return str(contents)


@dataclass(slots=True)
class _ServerSlot:
    workspace_root: Path
    spec: LSPServerSpec
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    breaker: MCPCircuitBreaker = field(default_factory=lambda: MCPCircuitBreaker(threshold=3, cooldown_s=60.0))
    client: StdioLSPClient | None = None
    last_used_at: float = 0.0
    last_error: str = ""
    busy_count: int = 0


class LSPManager:
    """Lazily owns one stdio LSP client per `(workspace, language)` with LRU eviction and circuit breaking."""

    def __init__(
        self,
        *,
        specs: Sequence[LSPServerSpec] | None = None,
        idle_ttl_s: float = 600.0,
        max_active_servers: int = 3,
        breaker_threshold: int = 3,
        breaker_cooldown_s: float = 60.0,
    ) -> None:
        self.specs: list[LSPServerSpec] = list(specs) if specs is not None else list(BUILTIN_LSP_SPECS)
        self.idle_ttl_s = max(0.05, float(idle_ttl_s))
        self.max_active_servers = max(1, int(max_active_servers))
        self.breaker_threshold = max(1, int(breaker_threshold))
        self.breaker_cooldown_s = max(1.0, float(breaker_cooldown_s))
        self._slots: dict[tuple[str, str], _ServerSlot] = {}
        self._evict_lock = asyncio.Lock()
        self._bg_close_tasks: set[asyncio.Task[None]] = set()
        self._reaper_task: asyncio.Task[None] | None = None
        self._closed = False

    def _schedule_close(self, client: StdioLSPClient) -> None:
        try:
            task = asyncio.create_task(client.close())
        except RuntimeError:
            return
        self._bg_close_tasks.add(task)
        task.add_done_callback(self._bg_close_tasks.discard)

    # ------------------------------------------------------------------ spec selection
    def _candidates_for_suffix(self, suffix: str) -> list[LSPServerSpec]:
        sfx = suffix.lower()
        return [s for s in self.specs if sfx in {e.lower() for e in s.extensions}]

    def _pick_spec(self, suffix: str) -> LSPServerSpec | None:
        for spec in self._candidates_for_suffix(suffix):
            if shutil.which(spec.command):
                return spec
        return None

    def _slot_for_file(
        self,
        workspace_root: Path,
        rel_path: str,
        *,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> tuple[_ServerSlot, Path]:
        ws = Path(workspace_root).resolve()
        clean = (rel_path or "").strip()
        if not clean:
            raise ValueError("A relative file path is required for LSP operations.")
        target = resolve_safe_path(ws, clean)
        if not target.is_relative_to(ws):
            raise PermissionError(f"Path '{clean}' escapes workspace root.")
        if _is_secret_path(clean, target, ws, deny_data_dirs=deny_data_dirs):
            raise PermissionError(f"Blocked access to sensitive secret path '{clean}'.")
        suffix = target.suffix.lower()
        if suffix not in _LSP_SUFFIXES:
            raise LSPUnavailableError(f"No LSP server supports '{suffix or 'unknown'}' files.")
        spec = self._pick_spec(suffix)
        if spec is None:
            raise LSPUnavailableError(f"No installed LSP server found for '{suffix}' files.")
        key = (_ws_key(ws), spec.language)
        slot = self._slots.get(key)
        if slot is None or slot.spec.command != spec.command:
            if slot is not None and slot.client is not None:
                # A higher-priority binary became available; drop the old client safely with tracked task.
                old = slot.client
                slot.client = None
                self._schedule_close(old)
            slot = _ServerSlot(
                workspace_root=ws,
                spec=spec,
                breaker=MCPCircuitBreaker(threshold=self.breaker_threshold, cooldown_s=self.breaker_cooldown_s),
            )
            self._slots[key] = slot
        return slot, target

    # ------------------------------------------------------------------ client lifecycle
    async def _close_slot_client(self, slot: _ServerSlot) -> None:
        client = slot.client
        slot.client = None
        if client is not None:
            try:
                await client.close()
            except Exception:
                pass

    def _active_count(self) -> int:
        return sum(1 for s in self._slots.values() if s.client is not None and s.client.is_alive())

    async def _evict_if_needed(self, exclude: _ServerSlot) -> None:
        async with self._evict_lock:
            while True:
                active = [
                    s
                    for s in self._slots.values()
                    if s is not exclude and s.client is not None and s.client.is_alive()
                ]
                if len(active) < self.max_active_servers:
                    return
                active.sort(key=lambda s: s.last_used_at or 0.0)
                closed_any = False
                for victim in active:
                    if victim.busy_count > 0 or victim.lock.locked():
                        continue
                    # Non-blocking acquire: awaiting a busy victim's lock while holding `_evict_lock`
                    # could deadlock if that victim's in-flight request is itself inside `_ensure_client`.
                    # `busy_count` marks slots with an active or queued request (including startup/
                    # eviction), so we only acquire locks that are idle and already unlocked.
                    await victim.lock.acquire()
                    try:
                        if victim.client is not None and victim.client.is_alive():
                            await self._close_slot_client(victim)
                            closed_any = True
                    finally:
                        victim.lock.release()
                    if closed_any:
                        break
                if not closed_any:
                    # All candidates are actively serving requests; allow temporary overflow
                    # instead of killing an in-flight LSP process.
                    return

    async def _ensure_client(self, slot: _ServerSlot) -> StdioLSPClient:
        if slot.client is not None and slot.client.is_alive():
            return slot.client
        self._closed = False
        if slot.client is not None:
            await self._close_slot_client(slot)
        await self._evict_if_needed(slot)
        client = StdioLSPClient(slot.spec)
        try:
            await client.start(slot.workspace_root)
        except BaseException:
            try:
                await client.close()
            except Exception:
                pass
            raise
        slot.client = client
        slot.last_used_at = time.monotonic()
        self._ensure_reaper()
        return client

    @asynccontextmanager
    async def _slot_request(self, slot: _ServerSlot):
        """Mark a request busy before queuing on `slot.lock`, and clear it on every exit path."""
        slot.busy_count += 1
        token = _BUSY_SLOT.set(slot)
        try:
            async with slot.lock:
                yield
        finally:
            _BUSY_SLOT.reset(token)
            slot.busy_count = max(0, slot.busy_count - 1)

    async def _run_op(self, slot: _ServerSlot, operation: Any) -> Any:
        counted_by_caller = _BUSY_SLOT.get() is slot
        if not counted_by_caller:
            slot.busy_count += 1
        try:
            allowed, retry_after = slot.breaker.allow_request()
            if not allowed:
                raise LSPUnavailableError(
                    f"LSP circuit breaker is open for {slot.spec.language} (retry in {retry_after:.1f}s)."
                )
            try:
                client = await self._ensure_client(slot)
                result = await operation(client)
            except asyncio.CancelledError:
                slot.breaker.release_probe()
                raise
            except LSPResponseError:
                # A valid JSON-RPC error response proves the server is alive; close any half-open probe cleanly.
                slot.breaker.record_success()
                slot.last_used_at = time.monotonic()
                raise
            except Exception as exc:
                slot.breaker.record_failure(f"{type(exc).__name__}: {exc}")
                slot.last_error = f"{type(exc).__name__}: {exc}"
                await self._close_slot_client(slot)
                raise
            else:
                slot.breaker.record_success()
                slot.last_used_at = time.monotonic()
                slot.last_error = ""
                return result
        finally:
            if not counted_by_caller:
                slot.busy_count = max(0, slot.busy_count - 1)

    def _ensure_reaper(self) -> None:
        if self._reaper_task is not None and not self._reaper_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._reaper_task = loop.create_task(self._reaper_loop())

    async def _reaper_loop(self) -> None:
        interval = max(0.05, min(30.0, self.idle_ttl_s / 2.0))
        try:
            while not self._closed:
                await asyncio.sleep(interval)
                now = time.monotonic()
                for slot in list(self._slots.values()):
                    if slot.client is None or not slot.client.is_alive():
                        continue
                    if now - slot.last_used_at < self.idle_ttl_s:
                        continue
                    if slot.busy_count > 0 or slot.lock.locked():
                        continue
                    async with slot.lock:
                        if (
                            slot.client is not None
                            and slot.client.is_alive()
                            and slot.busy_count == 0
                            and (time.monotonic() - slot.last_used_at) >= self.idle_ttl_s
                        ):
                            slot.busy_count += 1
                            try:
                                await self._close_slot_client(slot)
                            finally:
                                slot.busy_count = max(0, slot.busy_count - 1)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug("LSP idle reaper stopped unexpectedly", exc_info=True)

    # ------------------------------------------------------------------ validation helpers
    @staticmethod
    def _validate_position(line: int, column: int) -> tuple[int, int]:
        try:
            ln = int(line)
            col = int(column)
        except (TypeError, ValueError) as exc:
            raise ValueError("'line' and 'column' must be 1-based integers.") from exc
        if ln < 1 or col < 1:
            raise ValueError("'line' and 'column' are 1-based positive integers.")
        return ln, col

    async def _sync_and_run(self, client: StdioLSPClient, target: Path, operation: Any) -> Any:
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise FileNotFoundError(str(exc)) from exc
        await client.sync_document(target, text)
        return await operation(client)

    def _normalize_location(
        self,
        loc: dict[str, Any],
        ws: Path,
        *,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> dict[str, Any] | None:
        uri = str(loc.get("uri") or "")
        path = uri_to_path(uri)
        if path is None:
            return None
        try:
            resolved = path.resolve()
        except OSError:
            return None
        if not resolved.is_relative_to(ws):
            return None
        rel = resolved.relative_to(ws).as_posix()
        if _is_secret_path(rel, resolved, ws, deny_data_dirs=deny_data_dirs):
            return None
        rng = loc.get("range") if isinstance(loc.get("range"), dict) else {}
        start = rng.get("start") if isinstance(rng.get("start"), dict) else {}
        end = rng.get("end") if isinstance(rng.get("end"), dict) else {}
        line = int(start.get("line", 0) or 0) + 1
        col = int(start.get("character", 0) or 0) + 1
        end_line = int(end.get("line", 0) or 0) + 1
        end_col = int(end.get("character", 0) or 0) + 1
        snippet = ""
        redacted_count = 0
        try:
            lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
            if 0 < line <= len(lines):
                snippet, redacted_count = redact_secrets(lines[line - 1].strip()[:240])
        except OSError:
            pass
        return {
            "path": rel,
            "uri": uri,
            "line": max(1, line),
            "col": max(1, col),
            "end_line": max(1, end_line),
            "end_col": max(1, end_col),
            "snippet": snippet,
            "secrets_redacted": redacted_count,
        }

    def _normalize_locations(
        self,
        raw_locations: list[dict[str, Any]],
        ws: Path,
        *,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for raw in raw_locations:
            if isinstance(raw, dict):
                norm = self._normalize_location(raw, ws, deny_data_dirs=deny_data_dirs)
                if norm is not None:
                    out.append(norm)
        return out

    # ------------------------------------------------------------------ public semantic API
    async def get_hover(
        self,
        ws: Path,
        rel_path: str,
        line: int,
        column: int,
        *,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> dict[str, Any] | None:
        ln, col = self._validate_position(line, column)
        slot, target = self._slot_for_file(ws, rel_path, deny_data_dirs=deny_data_dirs)
        if not target.is_file():
            raise FileNotFoundError(f"File '{rel_path}' does not exist.")
        ws_res = Path(ws).resolve()
        rel_norm = target.relative_to(ws_res).as_posix()
        async with self._slot_request(slot):
            raw = await self._run_op(
                slot, lambda c: self._sync_and_run(c, target, lambda cc: cc.hover(target, ln, col))
            )
        if raw is None:
            return None
        text = _hover_contents_to_text(raw.get("contents"))
        redacted, count = redact_secrets(text)
        return {
            "path": rel_norm,
            "line": ln,
            "column": col,
            "contents": redacted,
            "range": raw.get("range"),
            "secrets_redacted": count,
        }

    async def get_definition(
        self,
        ws: Path,
        rel_path: str,
        line: int,
        column: int,
        *,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> list[dict[str, Any]]:
        ln, col = self._validate_position(line, column)
        slot, target = self._slot_for_file(ws, rel_path, deny_data_dirs=deny_data_dirs)
        if not target.is_file():
            raise FileNotFoundError(f"File '{rel_path}' does not exist.")
        ws_res = Path(ws).resolve()
        async with self._slot_request(slot):
            raw = await self._run_op(
                slot, lambda c: self._sync_and_run(c, target, lambda cc: cc.definition(target, ln, col))
            )
        return self._normalize_locations(raw, ws_res, deny_data_dirs=deny_data_dirs)

    async def get_references(
        self,
        ws: Path,
        rel_path: str,
        line: int,
        column: int,
        *,
        include_declaration: bool = True,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> list[dict[str, Any]]:
        ln, col = self._validate_position(line, column)
        slot, target = self._slot_for_file(ws, rel_path, deny_data_dirs=deny_data_dirs)
        if not target.is_file():
            raise FileNotFoundError(f"File '{rel_path}' does not exist.")
        ws_res = Path(ws).resolve()
        async with self._slot_request(slot):
            raw = await self._run_op(
                slot,
                lambda c: self._sync_and_run(
                    c, target, lambda cc: cc.references(target, ln, col, include_declaration=include_declaration)
                ),
            )
        return self._normalize_locations(raw, ws_res, deny_data_dirs=deny_data_dirs)

    async def preview_rename(
        self,
        ws: Path,
        rel_path: str,
        line: int,
        column: int,
        new_name: str,
        *,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> dict[str, Any]:
        ln, col = self._validate_position(line, column)
        clean_new = str(new_name or "").strip()
        if not _IDENTIFIER_RE.match(clean_new):
            raise ValueError("'new_name' must be a valid identifier (letters/digits/_/$, max 120 chars).")
        slot, target = self._slot_for_file(ws, rel_path, deny_data_dirs=deny_data_dirs)
        if not target.is_file():
            raise FileNotFoundError(f"File '{rel_path}' does not exist.")
        ws_res = Path(ws).resolve()
        async with self._slot_request(slot):
            raw = await self._run_op(
                slot,
                lambda c: self._sync_and_run(
                    c, target, lambda cc: cc.prepare_and_preview_rename(target, ln, col, clean_new)
                ),
            )
        if not raw.get("applicable"):
            return {
                "applicable": False,
                "new_name": clean_new,
                "file_count": 0,
                "edit_count": 0,
                "files": [],
                "changes": {},
                "read_only": True,
            }
        changes: dict[str, list[dict[str, Any]]] = {}
        files: list[dict[str, Any]] = []
        total_edits = 0
        for uri, edits in (raw.get("changes") or {}).items():
            path = uri_to_path(uri)
            if path is None:
                raise PermissionError("rename_preview rejected: non-file edit URI outside workspace.")
            resolved = path.resolve()
            if not resolved.is_relative_to(ws_res):
                raise PermissionError(
                    f"rename_preview rejected: edit target '{path}' is outside workspace root."
                )
            rel = resolved.relative_to(ws_res).as_posix()
            if _is_secret_path(rel, resolved, ws_res, deny_data_dirs=deny_data_dirs):
                raise PermissionError(f"rename_preview rejected: edit target '{rel}' is a sensitive secret path.")
            norm_edits: list[dict[str, Any]] = []
            for edit in edits if isinstance(edits, list) else []:
                if not isinstance(edit, dict):
                    continue
                rng = edit.get("range") if isinstance(edit.get("range"), dict) else {}
                start = rng.get("start") if isinstance(rng.get("start"), dict) else {}
                end = rng.get("end") if isinstance(rng.get("end"), dict) else {}
                raw_edit_text = edit.get("newText")
                edit_text = redact_text(str(raw_edit_text)) if raw_edit_text is not None else clean_new
                norm_edits.append(
                    {
                        "start_line": int(start.get("line", 0) or 0) + 1,
                        "start_col": int(start.get("character", 0) or 0) + 1,
                        "end_line": int(end.get("line", 0) or 0) + 1,
                        "end_col": int(end.get("character", 0) or 0) + 1,
                        "new_text": edit_text,
                        "range": rng,
                        "newText": edit_text,
                    }
                )
            if not norm_edits:
                continue
            changes[rel] = norm_edits
            total_edits += len(norm_edits)
            files.append({"path": rel, "uri": uri, "edits": norm_edits})
        files.sort(key=lambda f: f["path"])
        return {
            "applicable": bool(files),
            "new_name": clean_new,
            "file_count": len(files),
            "edit_count": total_edits,
            "files": files,
            "changes": changes,
            "read_only": True,
        }

    async def get_file_diagnostics(
        self,
        ws: Path,
        rel_path: str,
        *,
        wait_ms: int = 800,
        start_if_needed: bool = True,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> list[dict[str, Any]]:
        slot, target = self._slot_for_file(ws, rel_path, deny_data_dirs=deny_data_dirs)
        if not target.is_file():
            raise FileNotFoundError(f"File '{rel_path}' does not exist.")
        if not start_if_needed and (slot.client is None or not slot.client.is_alive()):
            raise LSPUnavailableError("No active LSP client for this workspace/language.")
        timeout_s = max(0.05, min(5.0, float(wait_ms) / 1000.0))

        async def _collect(client: StdioLSPClient) -> list[dict[str, Any]]:
            try:
                text = target.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                raise FileNotFoundError(str(exc)) from exc
            seq0 = client.diagnostics_seq(target)
            changed = await client.sync_document(target, text)
            if not changed:
                doc_ver = client.document_version(target)
                pub_ver = client.published_version(target)
                if pub_ver is None or doc_ver is None or pub_ver >= doc_ver:
                    # Either the server does not version diagnostics, or its published state is current.
                    if client.diagnostics_seq(target) > 0:
                        return client.cached_diagnostics(target)
                # A newer didChange publish is still in flight: fall through and wait for it.
            diags = await client.wait_for_diagnostics(target, after_seq=seq0, timeout_s=timeout_s)
            if diags is None:
                return client.cached_diagnostics(target)
            return diags

        async with self._slot_request(slot):
            return await self._run_op(slot, _collect)

    def get_cached_workspace_diagnostics(
        self,
        ws: Path,
        *,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Return cached publishDiagnostics for all open documents inside `ws` (no process start)."""
        ws_res = Path(ws).resolve()
        key = _ws_key(ws_res)
        out: dict[str, list[dict[str, Any]]] = {}
        for (slot_key, _lang), slot in self._slots.items():
            if slot_key != key or slot.client is None or not slot.client.is_alive():
                continue
            for uri, diags in list(slot.client._diagnostics_by_uri.items()):
                path = uri_to_path(uri)
                if path is None:
                    continue
                try:
                    resolved = path.resolve()
                except OSError:
                    continue
                if not resolved.is_relative_to(ws_res):
                    continue
                rel = resolved.relative_to(ws_res).as_posix()
                if _is_secret_path(rel, resolved, ws_res, deny_data_dirs=deny_data_dirs):
                    continue
                out[rel] = [dict(d) for d in diags]
        return out

    async def notify_file_changed(
        self,
        ws: Path,
        rel_path: str,
        *,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> None:
        """Sync a freshly written file to an already-running LSP server (never spawns a new server)."""
        try:
            slot, target = self._slot_for_file(ws, rel_path, deny_data_dirs=deny_data_dirs)
        except (LSPUnavailableError, PermissionError, ValueError, OSError):
            return
        if slot.client is None or not slot.client.is_alive():
            return
        if slot.breaker.state == "open":
            return
        async with self._slot_request(slot):
            client = slot.client
            if client is None or not client.is_alive():
                return
            try:
                if not target.is_file():
                    return
                text = target.read_text(encoding="utf-8", errors="replace")
                await client.sync_document(target, text)
                slot.last_used_at = time.monotonic()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                slot.breaker.record_failure(f"{type(exc).__name__}: {exc}")
                slot.last_error = f"{type(exc).__name__}: {exc}"
                await self._close_slot_client(slot)

    # ------------------------------------------------------------------ introspection / admin
    def detect_servers(self) -> list[dict[str, Any]]:
        languages: list[str] = []
        for spec in self.specs:
            if spec.language not in languages:
                languages.append(spec.language)
        result: list[dict[str, Any]] = []
        for language in languages:
            candidates = [s for s in self.specs if s.language == language]
            picked: LSPServerSpec | None = None
            for cand in candidates:
                if shutil.which(cand.command):
                    picked = cand
                    break
            slots = [s for s in self._slots.values() if s.spec.language == language]
            active = [s for s in slots if s.client is not None and s.client.is_alive()]
            states = [s.breaker.state for s in slots]
            if picked is None:
                state = "unavailable"
            elif active:
                state = "running"
            elif "open" in states:
                state = "open"
            else:
                state = "idle"
            breaker_state = "open" if "open" in states else ("half_open" if "half_open" in states else "closed")
            chosen = picked or candidates[0]
            result.append(
                {
                    "language": language,
                    "detected": picked is not None,
                    "command": chosen.command,
                    "resolved_command": shutil.which(chosen.command) if picked is not None else "",
                    "args": list(chosen.args),
                    "extensions": list(chosen.extensions),
                    "available_servers": [
                        {"command": c.command, "detected": bool(shutil.which(c.command))} for c in candidates
                    ],
                    "state": state,
                    "active": bool(active),
                    "running_servers": len(active),
                    "breaker_state": breaker_state,
                    "last_error": next((s.last_error for s in slots if s.last_error), ""),
                    "workspaces": sorted({str(s.workspace_root) for s in slots}),
                    "pid": active[0].client.pid if active and active[0].client is not None else None,
                    "server_requests_handled": sum(
                        s.client.server_requests_handled for s in active if s.client is not None
                    ),
                }
            )
        return result

    async def restart(self, *, workspace: Path | None = None, language: str | None = None) -> int:
        ws_key = _ws_key(workspace) if workspace is not None else None
        lang = (language or "").strip().lower() or None
        count = 0
        for key, slot in list(self._slots.items()):
            if ws_key is not None and key[0] != ws_key:
                continue
            if lang is not None and slot.spec.language != lang:
                continue
            async with self._slot_request(slot):
                await self._close_slot_client(slot)
                slot.breaker = MCPCircuitBreaker(threshold=self.breaker_threshold, cooldown_s=self.breaker_cooldown_s)
                slot.last_error = ""
                count += 1
        return count

    async def close_all(self) -> None:
        self._closed = True
        reaper = self._reaper_task
        self._reaper_task = None
        if reaper is not None and not reaper.done():
            reaper.cancel()
            try:
                await asyncio.wait_for(asyncio.gather(reaper, return_exceptions=True), timeout=1.0)
            except Exception:
                pass
        # Snapshot clients without acquiring slot.lock: a wedged request may hold that lock
        # forever, and shutdown must still close (or time out) every client promptly.
        clients: list[StdioLSPClient] = []
        for slot in list(self._slots.values()):
            client = slot.client
            slot.client = None
            if client is not None:
                clients.append(client)
        self._slots.clear()

        async def _close_one(client: StdioLSPClient) -> None:
            try:
                await asyncio.wait_for(client.close(), timeout=1.0)
            except Exception:
                pass

        if clients:
            await asyncio.gather(*(_close_one(c) for c in clients), return_exceptions=True)
        if self._bg_close_tasks:
            bg = list(self._bg_close_tasks)
            try:
                await asyncio.wait_for(asyncio.gather(*bg, return_exceptions=True), timeout=1.0)
            except Exception:
                for task in bg:
                    if not task.done():
                        task.cancel()
            self._bg_close_tasks.clear()


# ---------------------------------------------------------------------------
# Process-wide default manager (factory / API lifespan / builtin tools share one instance)
# ---------------------------------------------------------------------------

_default_manager: LSPManager | None = None


def get_lsp_manager() -> LSPManager:
    global _default_manager
    if _default_manager is None:
        _default_manager = LSPManager()
    return _default_manager


def set_lsp_manager(manager: LSPManager | None) -> None:
    """Replace (or clear) the process-wide default manager; used by tests and custom hosts."""
    global _default_manager
    _default_manager = manager
