"""Replay a synthetic project review on a fresh local llama.cpp slot.

Run with the source checkout on PYTHONPATH. No real workspace content, API keys,
tool execution or provider calls are needed. The server must be on loopback.
"""

import argparse
import asyncio
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

import httpx

from forge_agent import __version__
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore


async def run(port: int, turns: int, root: Path, use_sdk: bool):
    ws = root / "review"
    ws.mkdir()
    cfg = Settings(_env_file=None, forge_db_path=str(root / "run.db"), forge_skills_dirs="",
                   forge_enable_explorer_subagent=True, forge_adaptive_gating_threshold=0)
    store = SessionStore(cfg.resolved_db_path())
    sid = store.create_session(workspace=str(ws), model="smollm2")["id"]
    rows = []
    url = f"http://127.0.0.1:{port}"
    client = httpx.AsyncClient(base_url=url, trust_env=False, timeout=90)
    sdk = OpenAICompatibleClient("", url + "/v1", "smollm2", temperature=0) if use_sdk else None
    try:
        for i in range(turns):
            batch, case = divmod(i, 5)
            module = f"discount_{batch}"
            if not case:
                (ws / f"{module}.py").write_text(
                    f"def discount_{batch}(price, rate):\n    return round(price * (1-rate), 2)\n")
            concern = ["zero price", "rounding", "negative rates", "a full discount", "rates above one"][case]
            store.append_message(sid, "user", f"Review {module}.py for {concern}. What should the test assert?")
            todos = [{"id": "review", "content": f"Check {module} for {concern}", "status": "in_progress"}]
            agent, _ = assemble_harness(
                cfg=cfg, llm=SimpleNamespace(model="smollm2"), sandbox=LocalSandbox(ws),
                store=store, approvals=ApprovalManager(), use_personal_context=False,
                use_user_permissions=False, use_user_post_hooks=False,
            )
            if hasattr(agent.context, "bind_session"):
                agent.context.bind_session(store, sid, ws, "local")
            messages = agent.context.to_openai_messages(store.get_messages(sid), ws, "local", active_todos=todos)
            if sdk:
                result = await sdk.complete(messages, agent.tools.to_openai_schemas())
                if not result.has_cache_usage:
                    raise ValueError("Streaming server did not provide cache usage")
                n, hits = result.prompt_tokens, result.cached_tokens
            else:
                response = await client.post("/v1/chat/completions", json={
                    "model": "smollm2", "messages": messages, "tools": agent.tools.to_openai_schemas(),
                    "max_tokens": 1, "temperature": 0, "cache_prompt": True,
                })
                if response.is_error:
                    raise RuntimeError(response.text[:400])
                data = response.json()
                usage = data["usage"]
                n = usage["prompt_tokens"]
                hits = usage.get("prompt_tokens_details", {}).get("cached_tokens")
                if hits is None:
                    hits = data.get("timings", {}).get("cache_n")
            if hits is None or not 0 <= hits <= n:
                raise ValueError("Missing or invalid cache metrics")
            if not i and hits:
                raise ValueError("Restart the server to measure a cold first request")
            rows.append({"turn": i+1, "prompt_tokens": n, "cached_tokens": hits})
            # Identical transcript for both versions, independent of generated output.
            store.append_message(sid, "assistant", f"Add a regression test for {concern} in test_{module}.py.")
    finally:
        await client.aclose()
        if sdk:
            await sdk.aclose()
    return rows


def summarize(rows):
    total = sum(r["prompt_tokens"] for r in rows)
    hits = sum(r["cached_tokens"] for r in rows)
    return dict(requests=len(rows), prompt_tokens=total, cached_tokens=hits, uncached_tokens=total-hits,
                rate_pct=round(100 * hits / total, 3), reached_95=100*hits >= 95*total)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--turns", type=int, default=40)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sdk", action="store_true", help="Use Forge streaming client. Start llama-server with -n 1.")
    args = parser.parse_args()
    if args.turns < 2:
        parser.error("Need a cold turn and at least one warm turn")
    with tempfile.TemporaryDirectory() as tmp:
        results = asyncio.run(run(args.port, args.turns, Path(tmp), args.sdk))
    report = {"version": __version__, "streaming": args.sdk, "all": summarize(results), "warm": summarize(results[1:])}
    print(json.dumps(report))
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_text(json.dumps({**report, "rows": results}, indent=2), encoding="utf-8")
