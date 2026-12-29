"""Provider usage and local prompt diagnostics. Signatures never contain raw messages."""

import hashlib
import json


def rate(hits: int, total: int) -> float | None:
    return round(100 * hits / total, 2) if total else None


def digest(value) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    ).hexdigest()


def _canonical_prefix_messages(msgs):
    """Strip turn-local `reasoning_content` so cross-turn cache comparison matches wire stability.

    ContextManager only keeps `reasoning_content` on assistant tool calls inside the active user
    turn and drops it once the next user turn begins; non-reasoning wire adapters also strip it.
    Hashing it made Turn 2 report a false `history` bust despite unchanged wire prefix bytes.
    """
    return [
        {k: v for k, v in m.items() if k != "reasoning_content"} if isinstance(m, dict) else m
        for m in msgs
    ]


def diagnose(previous, messages, history_length, tools, model, endpoint):
    """Compare the stable portion of successive requests. This cannot explain server eviction."""
    stable = _canonical_prefix_messages(messages[:history_length])
    signature = {
        "route": digest([model, endpoint]),
        "tools": digest(tools),
        "system": digest(messages[0]),
        "workspace": digest(messages[1]),
        "length": len(stable),
        "history": digest(stable),
    }
    if not previous:
        return signature, "cold"
    for part in ("route", "tools", "system", "workspace"):
        if previous.get(part) != signature[part]:
            return signature, part
    length = previous["length"]
    if len(stable) < length or digest(stable[:length]) != previous["history"]:
        return signature, "history"
    return signature, "stable"
