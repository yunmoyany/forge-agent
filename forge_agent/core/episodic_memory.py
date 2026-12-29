"""v0.57 Cross-session episodic workspace memory.

Stores distilled engineering lessons (`problem_pattern -> root_cause -> solution`) in
SQLite FTS5 (with automatic LIKE fallback), recalls relevant items onto the current
user turn via `ContextManager.anchor_turn_attachment` (never mutating KV-Cache static
prefixes), and exposes a read-only `memory_recall` tool.
"""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from forge_agent.core.llm import LLMClient, estimate_llm_cost_usd
from forge_agent.core.memory import _SECRET_LIKE_RE
from forge_agent.core.redaction import redact_text, redact_value
from forge_agent.storage.store import SessionStore
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult

EPISODIC_CATEGORIES = frozenset({"bugfix", "build_cmd", "architecture", "pitfall", "convention"})
RECALL_BLOCK_HEADER = "[Recalled Workspace Experience (Cross-Session Memory)]"

_EXTRACT_SYSTEM_PROMPT = """You are ForgeAgent's Episodic Memory Extractor.
Read a solved (or partially solved) coding session and extract 0 to 3 REUSABLE project-specific lessons
that would help a FUTURE session in this SAME workspace avoid repeating the same investigation.

Include only durable engineering knowledge:
- non-obvious build/test/verification commands or required flags;
- repository-specific environment quirks, pitfalls, or workarounds;
- architectural invariants or module ownership constraints;
- concrete root causes of bugs that are likely to recur.

Do NOT extract one-off task narration, temporary filenames, generic coding advice, or credentials/secrets.
Output ONLY a valid JSON array (no Markdown fences or extra prose). Each item must have:
{
  "title": "short specific lesson title (<= 100 chars)",
  "category": "bugfix | build_cmd | architecture | pitfall | convention",
  "problem_pattern": "error signature, symptom, or trigger condition",
  "root_cause": "underlying cause (short)",
  "solution": "concrete command, workaround, or fix procedure (<= 700 chars)",
  "related_paths": ["relative/file.py"],
  "tags": ["keyword1", "keyword2"]
}
If there is no durable workspace-specific lesson worth remembering, output []."""


def _one_line(text: str, limit: int) -> str:
    clean = " ".join(str(text or "").split())
    return clean[:limit] if limit > 0 else ""


def _format_recall_line(item: dict[str, Any]) -> str:
    title = _one_line(item.get("title", ""), 120)
    category = _one_line(item.get("category", "bugfix"), 30) or "bugfix"
    symptom = _one_line(item.get("problem_pattern") or item.get("title"), 220)
    solution = " ".join(str(item.get("solution") or "").split()).strip()[:600]
    mid = str(item.get("id") or "")[:32]
    return f"- [{mid}] {title} ({category}) | {symptom} -> {solution}"


def recall_relevant_memories(
    store: SessionStore,
    workspace_root: Path,
    query: str,
    *,
    limit: int = 3,
    max_chars: int = 2400,
    exclude_ids: set[str] | None = None,
) -> tuple[str, list[str]]:
    """Search workspace experience and format a bounded recall block anchored to a user turn."""
    if max_chars <= 0 or not (query or "").strip():
        return "", []
    fetch_limit = max(1, min(20, limit)) * (4 if exclude_ids else 2)
    candidates = store.search_episodic_memories(
        workspace_root, query, limit=max(1, min(50, fetch_limit))
    )
    excluded = exclude_ids or set()
    chosen: list[dict[str, Any]] = []
    lines: list[str] = [RECALL_BLOCK_HEADER]
    used_chars = len(RECALL_BLOCK_HEADER)

    for item in candidates:
        mid = str(item.get("id") or "")
        if not mid or mid in excluded:
            continue
        line = _format_recall_line(item)
        added = len(line) + 1
        if used_chars + added > max_chars:
            remaining = max_chars - used_chars - 1
            if remaining < 80:
                break
            line = line[: max(1, remaining - 3)].rstrip() + "..."
            added = len(line) + 1
        lines.append(line)
        chosen.append(item)
        used_chars += added
        if len(chosen) >= max(1, limit):
            break

    if not chosen:
        return "", []
    block = "\n".join(lines)
    if len(block) > max_chars:
        block = block[:max_chars].rstrip()
    return block, [str(m["id"]) for m in chosen]


def build_memory_recall_tool(store: SessionStore) -> Tool:
    """Build the read-only `memory_recall` tool backed by workspace FTS5 search."""

    async def _memory_recall(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        query = str(args.get("query") or "").strip()
        category = str(args.get("category") or "").strip()
        limit = args.get("limit", 5)
        try:
            limit_int = max(1, min(10, int(limit)))
        except (TypeError, ValueError):
            limit_int = 5
        if not query:
            return ToolExecutionResult("Error: 'query' is required.", is_error=True)

        items = await asyncio.to_thread(
            store.search_episodic_memories,
            ctx.workspace_root,
            query,
            limit=limit_int,
            category=category,
        )
        if not items:
            return ToolExecutionResult(
                "No matching workspace experience found for that query.",
                metadata={"matched_ids": [], "memories": []},
            )

        ids = [str(m["id"]) for m in items]
        await asyncio.to_thread(store.touch_episodic_memories, ids)
        lines = [f"Found {len(items)} relevant workspace experience item(s):"]
        for item in items:
            entry = (
                f"- [{item['id']}] {item['title']} ({item['category']}, confidence={item['confidence']:.2f})\n"
                f"  Symptom: {_one_line(item.get('problem_pattern') or item['title'], 240)}\n"
            )
            if item.get("root_cause"):
                entry += f"  Root cause: {_one_line(item['root_cause'], 240)}\n"
            entry += f"  Solution: {' '.join(str(item['solution']).split())[:600]}"
            lines.append(entry)
        output = "\n".join(lines)[:6000]
        return ToolExecutionResult(
            output,
            metadata={
                "matched_ids": ids,
                "memories": [
                    {
                        "id": m["id"],
                        "title": m["title"],
                        "category": m["category"],
                    }
                    for m in items
                ],
            },
        )

    return Tool(
        name="memory_recall",
        description=(
            "Search this workspace's cross-session episodic experience memory (past bug root causes, "
            "project-specific build/test commands, pitfalls, and conventions). Use when encountering a "
            "familiar error or unfamiliar repository workflow."
        ),
        parameters={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Error message, symptom, command name, or topic to search for.",
                },
                "category": {
                    "type": "string",
                    "enum": sorted(EPISODIC_CATEGORIES),
                    "description": "Optional category filter.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10,
                    "default": 5,
                    "description": "Maximum number of memories to return (default 5, max 10).",
                },
            },
            "required": ["query"],
        },
        handler=_memory_recall,
        read_only=True,
    )


def _parse_json_array(raw: str) -> list[Any]:
    text = (raw or "").strip()
    if not text:
        return []
    fence = re.search(r"```(?:json)?\s*(\[.*?\])\s*```", text, re.DOTALL | re.IGNORECASE)
    candidates: list[str] = []
    if fence:
        candidates.append(fence.group(1))
    candidates.append(text)
    decoder = json.JSONDecoder()
    for cand in candidates:
        start = cand.find("[")
        while start != -1:
            try:
                obj, _ = decoder.raw_decode(cand[start:])
                if isinstance(obj, list):
                    return obj
            except json.JSONDecodeError:
                pass
            start = cand.find("[", start + 1)
    return []


def _tail_clip(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    marker = "\n...[earlier context omitted]...\n"
    keep = max(0, max_chars - len(marker))
    return marker + text[-keep:] if keep else text[-max_chars:]


class EpisodicMemoryExtractor:
    """Extract reusable workspace lessons from a session via a single no-tools LLM call."""

    def __init__(self, llm: LLMClient) -> None:
        self.llm = llm
        self.last_total_tokens: int = 0

    def _build_context_digest(self, store: SessionStore, session_id: str) -> str:
        all_msgs = store.get_messages(session_id, include_compacted=True)
        active_msgs = [m for m in all_msgs if not m.get("is_compacted")]
        summaries = [
            str(m.get("content") or "")
            for m in all_msgs
            if m.get("role") == "system" and m.get("name") == "context_compaction"
        ]
        digest_parts: list[str] = []
        if summaries:
            sum_text = "\n\n".join(redact_text(s)[:3500] for s in summaries[-3:])
            digest_parts.append("[Context Compaction Summaries]\n" + sum_text[:6000])

        msg_lines: list[str] = []
        for m in active_msgs[-24:]:
            role = str(m.get("role") or "")
            name = str(m.get("name") or "")
            content = redact_text(str(m.get("content") or "")).strip()
            tc_parts: list[str] = []
            for tc in (m.get("tool_calls") or []):
                if isinstance(tc, dict):
                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                    tc_name = str(fn.get("name") or tc.get("name") or "")
                    tc_args = str(fn.get("arguments") or tc.get("arguments") or "")
                    tc_parts.append(f"{tc_name}({redact_text(tc_args)[:400]})")
            if not content and not tc_parts:
                continue
            cap = 1000 if role in {"user", "assistant"} else 700
            line = f"[{role}{f':{name}' if name else ''}] {content[:cap]}"
            if tc_parts:
                line += "\n  tool_calls: " + "; ".join(tc_parts)
            msg_lines.append(line)
        if msg_lines:
            digest_parts.append("[Recent Session Messages]\n" + "\n\n".join(msg_lines))

        try:
            traces = store.get_traces(session_id)
        except Exception:
            traces = []
        interesting: list[str] = []
        for tr in traces[-120:]:
            if tr.get("kind") not in {"tool", "hook", "compaction"}:
                continue
            status = str(tr.get("status") or "")
            name = str(tr.get("name") or "")
            meta = tr.get("metadata") if isinstance(tr.get("metadata"), dict) else {}
            is_error = status not in {"ok", "success", "completed", ""} or bool(meta.get("is_error"))
            if is_error or name in {"run_bash", "Stop", "stop_gate"}:
                redacted_meta = redact_value(meta)
                snippet = redact_text(json.dumps(redacted_meta, ensure_ascii=False, default=str))[:500]
                interesting.append(f"- {name} status={status}: {snippet}")
        if interesting:
            digest_parts.append("[Verification & Tool Signals]\n" + "\n".join(interesting[-12:]))

        return _tail_clip("\n\n".join(digest_parts), 11_000)

    async def extract_from_session(
        self,
        store: SessionStore,
        session_id: str,
        workspace_root: Path,
    ) -> list[dict[str, Any]]:
        try:
            digest = self._build_context_digest(store, session_id)
        except Exception:
            return []
        if not digest.strip():
            return []

        user_content = (
            f"Workspace: {Path(workspace_root).name}\n"
            "Extract 0-3 reusable project experience items from the following session digest.\n\n"
            + digest
        )[:12_000]
        messages = [
            {"role": "system", "content": _EXTRACT_SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ]

        self.last_total_tokens = 0
        try:
            resp = await self.llm.complete(messages=messages, tools=[])
        except Exception:
            return []
        self.last_total_tokens = int(getattr(resp, "prompt_tokens", 0) or 0) + int(getattr(resp, "completion_tokens", 0) or 0)

        try:
            if store.get_session(session_id):
                store.add_trace(
                    session_id=session_id,
                    run_id=f"mem_extract_{session_id[:8]}",
                    step=0,
                    kind="llm",
                    name=str(getattr(resp, "model", "") or getattr(self.llm, "model", "")),
                    status="ok",
                    latency_ms=int(getattr(resp, "latency_ms", 0) or 0),
                    prompt_tokens=int(getattr(resp, "prompt_tokens", 0) or 0),
                    completion_tokens=int(getattr(resp, "completion_tokens", 0) or 0),
                    metadata={
                        "purpose": "episodic_memory_extract",
                        "model": str(getattr(resp, "model", "") or getattr(self.llm, "model", "") or ""),
                        "cached_tokens": int(getattr(resp, "cached_tokens", 0) or 0),
                        "cache_reported": bool(getattr(resp, "has_cache_usage", False)),
                        "cost_usd": float(
                            getattr(resp, "cost_usd", None)
                            if getattr(resp, "cost_usd", None) is not None
                            else estimate_llm_cost_usd(
                                str(getattr(resp, "model", "") or getattr(self.llm, "model", "") or ""),
                                int(getattr(resp, "prompt_tokens", 0) or 0),
                                int(getattr(resp, "completion_tokens", 0) or 0),
                                int(getattr(resp, "cached_tokens", 0) or 0),
                            )
                            or 0.0
                        ),
                    },
                )
        except Exception:
            pass

        parsed = _parse_json_array(str(getattr(resp, "content", "") or ""))
        saved: list[dict[str, Any]] = []
        for item in parsed[:6]:
            if len(saved) >= 3:
                break
            if not isinstance(item, dict):
                continue
            raw_fields = "\n".join(
                str(item.get(k) or "") for k in ("title", "problem_pattern", "root_cause", "solution")
            )
            if _SECRET_LIKE_RE.search(raw_fields):
                continue
            title = redact_text(str(item.get("title") or "").strip())
            solution = redact_text(str(item.get("solution") or "").strip())
            if not title or not solution:
                continue
            title = " ".join(title.splitlines()).strip()[:120]
            solution = solution[:800]
            pattern = redact_text(str(item.get("problem_pattern") or "").strip())[:1000]
            root_cause = redact_text(str(item.get("root_cause") or "").strip())[:800]
            category = str(item.get("category") or "bugfix").strip().lower()
            if category not in EPISODIC_CATEGORIES:
                category = "bugfix"
            raw_paths = item.get("related_paths")
            raw_tags = item.get("tags")
            paths: list[str] = []
            if isinstance(raw_paths, list):
                for p in raw_paths:
                    p_clean = redact_text(str(p or "").strip())[:200]
                    if p_clean and not _SECRET_LIKE_RE.search(p_clean):
                        paths.append(p_clean)
                    if len(paths) >= 20:
                        break
            tags: list[str] = []
            if isinstance(raw_tags, list):
                for t in raw_tags:
                    t_clean = redact_text(str(t or "").strip())[:40]
                    if t_clean and not _SECRET_LIKE_RE.search(t_clean):
                        tags.append(t_clean)
                    if len(tags) >= 10:
                        break
            try:
                conf = float(item.get("confidence", 0.8))
            except (TypeError, ValueError):
                conf = 0.8
            try:
                row = store.upsert_episodic_memory(
                    workspace=workspace_root,
                    source_session_id=session_id,
                    title=title,
                    category=category,
                    problem_pattern=pattern,
                    root_cause=root_cause,
                    solution=solution,
                    related_paths=paths,
                    tags=tags,
                    confidence=conf,
                )
                saved.append(row)
            except (ValueError, OSError, sqlite3.Error):
                continue
        return saved
