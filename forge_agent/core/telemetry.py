"""Phase 4: OpenTelemetry (GenAI Semantic Conventions) Span Exporter (JSONL + optional OTLP/HTTP)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

from forge_agent.core.redaction import redact_text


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
    ) -> None:
        self.jsonl_path = jsonl_path
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.otlp_endpoint = otlp_endpoint.strip()
        self.service_name = service_name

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
            for k, v in metadata.items():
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

    def export_span(self, **kwargs: Any) -> dict[str, Any]:
        span = self.build_otel_span(**kwargs)
        with self.jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(span, ensure_ascii=False) + "\n")

        if self.otlp_endpoint:
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(self._push_otlp(span))
            except RuntimeError:
                pass
        return span

    async def _push_otlp(self, span: dict[str, Any]) -> None:
        otlp_payload = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": self.service_name}}
                        ]
                    },
                    "scopeSpans": [{"scope": {"name": "forge_agent"}, "spans": [span]}],
                }
            ]
        }
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                await client.post(self.otlp_endpoint, json=otlp_payload)
        except Exception:
            # Telemetry export must never disrupt agent execution
            pass

    def read_recent_spans(self, limit: int = 50) -> list[dict[str, Any]]:
        if not self.jsonl_path.exists():
            return []
        lines = self.jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines()
        out: list[dict[str, Any]] = []
        for raw in lines[-max(1, limit) :]:
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return out
