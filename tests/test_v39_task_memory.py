"""Long-session recovery across summaries, forks and rewinds."""

import pytest

from forge_agent.core.context import ContextManager
from forge_agent.core.llm import LLMResponse
from forge_agent.storage.store import SessionStore


class Condenser:
    model = "offline"

    def __init__(self):
        self.prompts = []

    async def complete(self, messages, tools):
        self.prompts.append(messages[-1]["content"])
        return LLMResponse(f"summary-{len(self.prompts)}", model=self.model)


def history(root):
    store = SessionStore(root / "tasks.db")
    sid = store.create_session(workspace=str(root))["id"]
    for i in range(26):
        text = {0: "ORIGINAL-GOAL", 18: "KEEP-BLUE"}.get(i, "turn")
        store.append_message(sid, "user" if i % 2 == 0 else "assistant", text + "a" * 800)
    return store, sid


async def test_incremental_summary_keeps_late_correction_and_goal(tmp_path):
    store, sid = history(tmp_path)
    cm = ContextManager()
    llm = Condenser()
    for i in range(3):
        await cm.maybe_compact_async(store, sid, tmp_path, "local", force=True, llm=llm)
        assert "KEEP-BLUE" in llm.prompts[-1]
        if i:
            assert f"summary-{i}" in llm.prompts[-1]
        for _ in range(5):
            store.append_message(sid, "assistant", "progress")
    active = store.get_messages(sid, include_compacted=False)
    wire = cm.to_openai_messages(active, tmp_path, "local")
    assert sum(m.get("name") == "context_compaction" for m in active) == 1
    assert "KEEP-BLUE" in wire[2]["content"]
    assert "ORIGINAL-GOAL" in wire[2]["content"]
    assert wire[2]["role"] == "user"
    assert all(len(p) < 12100 for p in llm.prompts)


def test_rewind_and_fork_reactivate_turns_before_summary(tmp_path):
    store, sid = history(tmp_path)
    ContextManager().maybe_compact(store, sid, tmp_path, "local", force=True)
    fork = store.fork_session(sid, 10)
    assert len(store.get_messages(fork["id"], include_compacted=False)) == 10
    assert len(store.get_messages(sid, include_compacted=False)) == 3
    store.rewind_session(sid, 12)
    active = store.get_messages(sid, include_compacted=False)
    assert len(active) == 12 and active[0]["content"].startswith("ORIGINAL-GOAL")


def test_stale_compaction_rolls_back_instead_of_hiding_new_messages(tmp_path):
    store, sid = history(tmp_path)
    previous = store.get_messages(sid)
    store.rewind_session(sid, 25)
    store.append_message(sid, "user", "replacement")
    with pytest.raises(ValueError, match="History changed"):
        store.commit_compaction(sid, previous, "stale")
    active = store.get_messages(sid, include_compacted=False)
    assert len(active) == 26
    assert active[-1]["content"] == "replacement"
