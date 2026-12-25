"""Phase 4: OpenTelemetry (GenAI Semantic Conventions) Span Exporter (JSONL + optional OTLP/HTTP)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

from forge_agent.core.redaction import redact_text, redact_value


def _trace_id_from_run(run_id: str) -> str:
    return hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:32]


def _new_span_id() -> str:
    return uuid.uuid4().hex[:16]


class OTelSpanExporter:
    """Exports ForgeAgent execution spans in OTLP-compatible JSONL format and optional OTLP/HTTP."""

    def __init__(
        self,
        jsonl_path: Path,
        otlp_endpoint: str = "",
        service_name: str = "forge-agent",
        max_file_bytes: int = 10 * 1024 * 1024,
    ) -> None:
        self.jsonl_path = jsonl_path
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.otlp_endpoint = otlp_endpoint.strip()
        self.service_name = service_name
        self.max_file_bytes = max(64 * 1024, int(max_file_bytes))
        self._file_lock = threading.Lock()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._otlp_sem: asyncio.Semaphore | None = None
        self._otlp_sem_loop: asyncio.AbstractEventLoop | None = None
        self._max_otlp_concurrency = 8
        self._max_bg_tasks = 64
        self._http_client: httpx.AsyncClient | None = None

    def build_otel_span(
        self,
        *,
        session_id: str,
        run_id: str,
        step: int,
        kind: str,
        name: str,
        status: str,
        latency_ms: int,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        end_ns = time.time_ns()
        start_ns = max(0, end_ns - max(1, latency_ms) * 1_000_000)
        is_error = status in {"error", "denied", "rejected", "failed"}

        attrs: dict[str, Any] = {
            "service.name": self.service_name,
            "forge.session_id": session_id,
            "forge.run_id": run_id,
            "forge.step": step,
            "forge.span.kind": kind,
            "forge.status": status,
        }
        if kind == "llm":
            attrs["gen_ai.request.model"] = name
            attrs["gen_ai.usage.input_tokens"] = prompt_tokens
            attrs["gen_ai.usage.output_tokens"] = completion_tokens
        elif kind in {"tool", "mcp", "skill", "subagent"}:
            attrs["gen_ai.tool.name"] = name
            if prompt_tokens:
                attrs["gen_ai.usage.input_tokens"] = prompt_tokens

        if metadata:
            safe_meta = redact_value(metadata)
            for k, v in safe_meta.items():
                if isinstance(v, str):
                    attrs[f"forge.meta.{k}"] = redact_text(v)
                elif isinstance(v, (int, float, bool)):
                    attrs[f"forge.meta.{k}"] = v

        return {
            "traceId": _trace_id_from_run(run_id),
            "spanId": _new_span_id(),
            "name": f"{kind}:{name}",
            "kind": "SPAN_KIND_CLIENT" if kind in {"llm", "mcp"} else "SPAN_KIND_INTERNAL",
            "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(end_ns),
            "durationMs": latency_ms,
            "status": {"code": "STATUS_CODE_ERROR" if is_error else "STATUS_CODE_OK"},
            "attributes": attrs,
        }

    def _rotate_if_oversized(self) -> None:
        """Rotate JSONL file when oversized (caller must hold `self._file_lock`)."""
        tmp: Path | None = None
        try:
            if not self.jsonl_path.exists():
                return
            size = self.jsonl_path.stat().st_size
            if size <= self.max_file_bytes:
                return
            keep_bytes = max(32 * 1024, self.max_file_bytes // 2)
            with self.jsonl_path.open("rb") as fh:
                fh.seek(max(0, size - keep_bytes))
                tail = fh.read()
            nl = tail.find(b"\n")
            if nl != -1:
                tail = tail[nl + 1 :]
            tmp = self.jsonl_path.with_name(f".{self.jsonl_path.name}.{uuid.uuid4().hex[:6]}.tmp")
            tmp.write_bytes(tail)
            tmp.replace(self.jsonl_path)
            tmp = None
        except OSError:
            pass
        finally:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass

    def _append_span_locked(self, span: dict[str, Any]) -> None:
        line = json.dumps(span, ensure_ascii=False) + "\n"
        with self._file_lock:
            try:
                self._rotate_if_oversized()
                self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with self.jsonl_path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
            except OSError:
                # Disk/locking errors during telemetry writes must NEVER crash an active agent run.
                pass

    @staticmethod
    def _to_otlp_attributes(attrs: dict[str, Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for k, v in attrs.items():
            if isinstance(v, bool):
                out.append({"key": k, "value": {"boolValue": v}})
            elif isinstance(v, int):
                out.append({"key": k, "value": {"intValue": str(v)}})
            elif isinstance(v, float):
                out.append({"key": k, "value": {"doubleValue": v}})
            else:
                out.append({"key": k, "value": {"stringValue": str(v)}})
        return out

    def export_span(self, **kwargs: Any) -> dict[str, Any]:
        span = self.build_otel_span(**kwargs)
        self._append_span_locked(span)

        if self.otlp_endpoint and len(self._bg_tasks) < self._max_bg_tasks:
            try:
                loop = asyncio.get_running_loop()
                task = loop.create_task(self._push_otlp(span))
                self._bg_tasks.add(task)
                task.add_done_callback(self._bg_tasks.discard)
            except RuntimeError:
                pass
        return span

    def _build_otlp_payload(self, span: dict[str, Any]) -> dict[str, Any]:
        otlp_span = {
            **span,
            "attributes": self._to_otlp_attributes(span.get("attributes") or {}),
        }
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": self.service_name}}
                        ]
                    },
                    "scopeSpans": [{"scope": {"name": "forge_agent"}, "spans": [otlp_span]}],
                }
            ]
        }

    def _get_otlp_semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._otlp_sem is None or self._otlp_sem_loop is not loop:
            self._otlp_sem = asyncio.Semaphore(self._max_otlp_concurrency)
            self._otlp_sem_loop = loop
        return self._otlp_sem

    async def _push_otlp(self, span: dict[str, Any]) -> None:
        from forge_agent.core.providers import validate_provider_url_async

        sem = self._get_otlp_semaphore()
        async with sem:
            ok_url, _ = await validate_provider_url_async(self.otlp_endpoint)
            if not ok_url:
                return
            otlp_payload = self._build_otlp_payload(span)
            try:
                if self._http_client is None or self._http_client.is_closed:
                    self._http_client = httpx.AsyncClient(timeout=3.0)
                await self._http_client.post(self.otlp_endpoint, json=otlp_payload)
            except Exception:
                # Telemetry export must never disrupt agent execution
                pass

    async def aclose(self) -> None:
        if self._bg_tasks:
            tasks = list(self._bg_tasks)
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._bg_tasks.clear()
        if self._http_client is not None and not self._http_client.is_closed:
            await self._http_client.aclose()
        self._http_client = None

    def read_recent_spans(self, limit: int = 50) -> list[dict[str, Any]]:
        want = max(1, int(limit))
        with self._file_lock:
            if not self.jsonl_path.exists():
                return []
            try:
                size = self.jsonl_path.stat().st_size
                if size == 0:
                    return []
                # Tail-read bounded bytes instead of loading arbitrarily large JSONL logs into memory
                chunk_size = min(size, max(64 * 1024, want * 4096))
                raw_bytes = b""
                with self.jsonl_path.open("rb") as fh:
                    while True:
                        offset = max(0, size - chunk_size)
                        fh.seek(offset)
                        raw_bytes = fh.read(chunk_size)
                        if offset == 0 or raw_bytes.count(b"\n") >= want + 1 or chunk_size >= 4 * 1024 * 1024:
                            break
                        chunk_size = min(size, chunk_size * 2)
                    if offset > 0:
                        nl = raw_bytes.find(b"\n")
                        if nl != -1:
                            raw_bytes = raw_bytes[nl + 1 :]
            except OSError:
                return []
        lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        out: list[dict[str, Any]] = []
        for raw in lines[-want:]:
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return out
