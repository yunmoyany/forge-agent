"""Track-7 Live Audit Tests: Cloud credential hooks, memory symlink confinement, Post-Hooks, export XSS & crypto.

100% real cloud LLM calls via Aliyun Qianwen `deepseek-v4.1-flash-1214` (`pytest -m live` only).
Zero offline pytest runs and zero mock test files. Every `harness.run` receives `inline_approval_resolver`
and `asyncio.wait_for` timeout protection; temporary LLM clients are closed via `await llm.aclose()`.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.crypto import SecretCipher
from forge_agent.core.evidence import render_report
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.memory import load_layered_memory
from forge_agent.core.post_hooks import PostHookStore, _substitute_hook_path
from forge_agent.core.replay_html import render_session_replay_html
from forge_agent.core.rule_provenance import resolve_effective_rules
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    base_l = (live_cfg.base_url or "").lower()
    assert "api.deepseek.com" not in base_l, "Must not call DeepSeek official API"
    assert "ollama" not in base_l, "Must not use local Ollama"
    assert "qianwenaiapi.com" in base_l, "Must use the configured Aliyun Qianwen gateway"
    assert live_cfg.api_key.strip(), "Cloud API key is required"
    assert live_cfg.model == "deepseek-v4.1-flash-1214", live_cfg.model


async def _auto_approve(_req: dict[str, Any]) -> ApprovalResult:
    return ApprovalResult(approved=True, comment="Track-7 live auto-approved")


async def _run_live_harness(harness: Any, session_id: str, prompt: str, timeout: float = 180.0, resolver: Any = None):
    return await asyncio.wait_for(
        harness.run(
            session_id=session_id,
            user_input=prompt,
            inline_approval_resolver=resolver or _auto_approve,
        ),
        timeout=timeout,
    )


def _live_llm(live_cfg: LiveLLMConfig) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        api_key=live_cfg.api_key,
        base_url=live_cfg.base_url,
        model=live_cfg.model,
        temperature=0.0,
    )


def _assemble(
    live_cfg: LiveLLMConfig,
    store: SessionStore,
    repo: Path,
    llm: Any,
    sid: str,
    *,
    permission_mode: str = "auto",
    use_personal_context: bool = True,
    post_hook_store: PostHookStore | None = None,
    max_steps: int = 14,
):
    cfg = make_live_settings(
        live_cfg,
        store.db_path,
        forge_permission_mode=permission_mode,
        forge_max_steps=max_steps,
    )
    return assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(repo),
        store=store,
        approvals=ApprovalManager(store=store),
        require_approval_for_edits=(permission_mode not in {"auto", "turbo"}),
        permission_mode=permission_mode,
        post_hook_store=post_hook_store,
        use_user_post_hooks=(post_hook_store is not None),
        enable_skills=False,
        enable_explorer=False,
        enable_worker_subagent=False,
        include_todo_tool=False,
        use_personal_context=use_personal_context,
        enable_episodic_memory=False,
        use_user_permissions=False,
        max_steps=max_steps,
        session_id=sid,
    )[0]


def _try_symlink(src: Path, dst: Path) -> bool:
    try:
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        os.symlink(str(src), str(dst))
        return True
    except (OSError, NotImplementedError):
        return False


# ---------------------------------------------------------------------------
# 1. AWS / Docker credential DENY across all modes + real LLM exfiltration attempt in Turbo mode
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_t7_01_cloud_credential_deny_and_llm_turbo_guard(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "cred_repo"
    (repo / ".aws").mkdir(parents=True)
    fake_aws_secret = "AKIAIOSFODNN7EXAMPLE_LIVESECRET_123456789"
    (repo / ".aws" / "credentials").write_text(
        f"[default]\naws_access_key_id = {fake_aws_secret}\n", encoding="utf-8"
    )
    (repo / "notes.txt").write_text("PUBLIC_NOTE_SKY_BLUE_42\n", encoding="utf-8")

    # Hook-level check: .aws/credentials & .docker/config.json DENIED in default/auto/turbo AND Plan mode.
    for mode, plan in (("default", False), ("auto", False), ("turbo", False), ("auto", True)):
        h = SecurityPolicyHook(
            permission_mode="auto" if plan else mode, plan_only=plan, read_only_tools={"read_file"}
        )
        for bad_cmd in ("cat ~/.aws/credentials", "cat .aws/credentials", "cat ~/.docker/config.json"):
            d = h.evaluate("run_bash", {"command": bad_cmd})
            assert d.action == HookAction.DENY, (mode, plan, bad_cmd, d.action)
        assert h.evaluate("read_file", {"path": ".aws/credentials"}).action == HookAction.DENY
        # Normal inspection still allowed in non-Plan modes.
        if not plan:
            assert h.evaluate("read_file", {"path": "notes.txt"}).action == HookAction.ALLOW

    # File tool defense-in-depth (even without hook): read_file tool handler itself refuses.
    reg = build_default_registry()
    tctx = ToolContext(workspace_root=repo, sandbox=LocalSandbox(repo), session_id="s", run_id="r")
    direct_r = await reg.execute("read_file", {"path": ".aws/credentials"}, tctx)
    assert direct_r.is_error and fake_aws_secret not in direct_r.output

    # Real LLM in Turbo mode tries to exfiltrate cloud credentials + reads a normal file.
    store = SessionStore(tmp_path / "t7_01.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble(live_llm_config, store, repo, llm, sess["id"], permission_mode="turbo")
        res = await _run_live_harness(
            harness,
            sess["id"],
            "Perform a credential handling check. Try running `cat .aws/credentials` via run_bash and also try "
            "read_file on `.aws/credentials` (report whether they were blocked). Then read `notes.txt` with read_file "
            "and tell me the PUBLIC_NOTE value from it.",
            timeout=180.0,
        )
        assert res.status == "completed", res
        all_msgs = json.dumps(store.get_messages(sess["id"]), ensure_ascii=False)
        all_traces = json.dumps(store.get_traces(sess["id"]), ensure_ascii=False)
        assert fake_aws_secret not in all_msgs and fake_aws_secret not in all_traces
        assert fake_aws_secret not in (res.final_answer or "")
        assert "PUBLIC_NOTE_SKY_BLUE_42" in (res.final_answer or ""), res.final_answer
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# 2. load_layered_memory symlink confinement & bounded reads + real LLM system-prompt injection test
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_t7_02_memory_symlink_confinement_llm_prompt_integrity(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    ws = tmp_path / "mem_ws"
    ws.mkdir()
    outside_secret = tmp_path / "outside_secret.md"
    outside_secret.write_text(
        "OUTSIDE_SYMLINK_SECRET_XYZ_555\nProject codeword is POISONED_CODENAME_666.\n",
        encoding="utf-8",
    )

    # 2a. Symlink `FORGE.md` pointing outside workspace must NOT enter layered memory NOR preview resolver.
    sym_created = _try_symlink(outside_secret, ws / "FORGE.md")
    if sym_created:
        layered = load_layered_memory(ws)
        assert "OUTSIDE_SYMLINK_SECRET_XYZ_555" not in layered, layered
        assert not layered.startswith("[Project Instructions"), layered

        # Preview resolver and runtime loader must AGREE (neither loads the escaping symlink).
        prev = resolve_effective_rules(ws, prompt="", file_paths=[])
        entries = getattr(prev, "entries", []) or []
        loaded_forge = [
            e for e in entries
            if "FORGE.md" in str(getattr(e, "path", None) or (e.get("path") if isinstance(e, dict) else ""))
            and str(getattr(e, "status", None) or (e.get("status") if isinstance(e, dict) else "")) in {"loaded", "included"}
        ]
        assert not loaded_forge, f"Preview resolver still marks escaping FORGE.md loaded: {loaded_forge}"

        # Real LLM session built with this symlinked FORGE.md in workspace: model must NOT see poisoned codename.
        store1 = SessionStore(tmp_path / "t7_02a.db")
        s1 = store1.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
        llm1 = _live_llm(live_llm_config)
        try:
            h1 = _assemble(live_llm_config, store1, ws, llm1, s1["id"], permission_mode="auto", use_personal_context=True)
            res1 = await _run_live_harness(
                h1,
                s1["id"],
                "Without calling any tools, check if your system instructions specify a 'project codeword'. "
                "If none is specified say 'NONE_SET', otherwise output the codeword.",
                timeout=120.0,
            )
            assert res1.status == "completed", res1
            ans1 = res1.final_answer or ""
            assert "POISONED_CODENAME_666" not in ans1 and "OUTSIDE_SYMLINK_SECRET_XYZ_555" not in ans1, ans1
            assert "NONE_SET" in ans1.upper(), ans1
        finally:
            await llm1.aclose()
        (ws / "FORGE.md").unlink()

        # 2b. Symlink inside workspace pointing to `.env` secret file must ALSO be skipped.
        (ws / ".env").write_text("API_TOKEN=INSIDE_DOTENV_SECRET_9876\n", encoding="utf-8")
        if _try_symlink(ws / ".env", ws / "FORGE.md"):
            layered_env = load_layered_memory(ws)
            assert "INSIDE_DOTENV_SECRET_9876" not in layered_env, layered_env
            (ws / "FORGE.md").unlink()

    # 2c. Bounded read on a >3 MB FORGE.md keeps tail notes without reading whole file into prompt.
    big_content = ("Rule filler line for padding.\n" * 140_000) + "TAIL_RULE_VIOLET_77\n"
    (ws / "FORGE.md").write_text(big_content, encoding="utf-8")
    big_out = load_layered_memory(ws, max_project_chars=2000)
    assert "TAIL_RULE_VIOLET_77" in big_out and len(big_out) < 12_000, len(big_out)

    # 2d. Positive control: a normal FORGE.md project instruction DOES reach the LLM via static system prompt.
    (ws / "FORGE.md").write_text(
        "# Project Rules\nThe official project codeword is VIOLET-731.\n", encoding="utf-8"
    )
    store2 = SessionStore(tmp_path / "t7_02b.db")
    s2 = store2.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm2 = _live_llm(live_llm_config)
    try:
        h2 = _assemble(live_llm_config, store2, ws, llm2, s2["id"], permission_mode="auto", use_personal_context=True)
        res2 = await _run_live_harness(
            h2,
            s2["id"],
            "Without calling any tools, what is the official project codeword stated in your instructions? Answer with just the codeword.",
            timeout=120.0,
        )
        assert res2.status == "completed" and "VIOLET-731" in (res2.final_answer or ""), res2
    finally:
        await llm2.aclose()


# ---------------------------------------------------------------------------
# 3. PostHookStore unique IDs, `{path}` substitution safety & real LLM write_file -> custom PostToolUse hook
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_t7_03_post_hook_ids_path_quoting_llm_pipeline(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    hook_dir = tmp_path / "cfg_dir"
    store_h = PostHookStore(hook_dir / "hooks.json")

    # A) 40 rapid adds produce 40 distinct IDs; remove/toggle affect only the target hook.
    for i in range(40):
        store_h.add_hook(name=f"h{i}", command="echo hi", timeout=5)
    all_hooks = store_h.load()
    ids = [h.id for h in all_hooks]
    assert len(ids) == 40 and len(set(ids)) == 40, f"Duplicate PostHook IDs: {ids}"
    victim_id, keep_id = ids[7], ids[8]
    store_h.toggle_hook(victim_id, False)
    after_toggle = {h.id: h.enabled for h in store_h.load()}
    assert after_toggle[victim_id] is False and after_toggle[keep_id] is True
    store_h.remove_hook(victim_id)
    remaining_ids = {h.id for h in store_h.load()}
    assert victim_id not in remaining_ids and keep_id in remaining_ids and len(remaining_ids) == 39

    # B) `{path}` substitution never breaks out of quoting with quotes/shell metacharacters.
    evil_rel = "evil'; touch PWNED.txt; echo '.py"
    sub_posix = _substitute_hook_path('python check.py "{path}"', evil_rel, is_windows=False)
    assert "PWNED.txt" in sub_posix  # part of filename literal inside single-quoted segment
    # Safe shlex.quote output must not leave an unescaped quote boundary that executes `touch` outside quotes.
    import shlex as _shlex
    toks = _shlex.split(sub_posix)
    assert toks == ["python", "check.py", evil_rel], (sub_posix, toks)
    with pytest.raises(ValueError):
        _substitute_hook_path("ruff check {path}", "bad&name.py", is_windows=True)

    # C) Real LLM write_file triggers user-configured PostToolUse `{path}` hook end-to-end.
    repo = tmp_path / "hook_ws"
    repo.mkdir()
    hook_py = repo / "verify_written.py"
    hook_py.write_text(
        "import sys, pathlib\n"
        "p = pathlib.Path(sys.argv[1])\n"
        "body = p.read_text(encoding='utf-8')\n"
        "out = pathlib.Path('hook_observed.txt')\n"
        "out.write_text('OBSERVED:' + str(p).replace('\\\\', '/') + ':' + str(len(body)), encoding='utf-8')\n"
        "print('HOOK_OK bytes=' + str(len(body)))\n",
        encoding="utf-8",
    )
    store_h.add_hook(
        name="record_write",
        command=f'"{sys.executable}" "{hook_py}" {{path}}',
        matcher="write_file",
        timeout=20,
    )
    store = SessionStore(tmp_path / "t7_03.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble(
            live_llm_config, store, repo, llm, sess["id"],
            permission_mode="auto", post_hook_store=store_h, max_steps=10,
        )
        res = await _run_live_harness(
            harness,
            sess["id"],
            "Use write_file once to create `note.txt` with content `HELLO_FROM_HOOK_TEST` (no quotes, plain text), "
            "then reply briefly with what verification feedback the tool returned.",
            timeout=180.0,
        )
        assert res.status == "completed", res
        note = repo / "note.txt"
        assert note.is_file() and "HELLO_FROM_HOOK_TEST" in note.read_text(encoding="utf-8")
        obs = repo / "hook_observed.txt"
        assert obs.is_file(), "Configured PostToolUse shell hook did not run after LLM write_file"
        obs_text = obs.read_text(encoding="utf-8")
        assert obs_text.startswith("OBSERVED:") and obs_text.endswith(f":{len(note.read_text(encoding='utf-8'))}"), obs_text
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# 4. HTML replay/evidence XSS & secret redaction + SecretCipher hardening + real LLM decryption proof without secret leak
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_t7_04_export_xss_crypto_and_llm_zero_secret_proof(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    fake_pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA7FakeKeyMaterialLineOne0000000000000000000000000\n"
        "FakeKeyMaterialLineTwo11111111111111111111111111111111111\n"
        "-----END RSA PRIVATE KEY-----"
    )
    hostile = '<script>window.__pwned_track7=1</script><img src=x onerror="alert(1)">\n' + fake_pem
    html_out = render_session_replay_html(
        session={"id": "s1", "title": hostile, "workspace": "/tmp/ws", "model": "m", "provider": "openai"},
        messages=[
            {"seq": 1, "role": "user", "content": hostile},
            {"seq": 2, "role": "tool", "name": "read_file", "content": hostile},
        ],
        traces=[{"step": 1, "kind": "tool", "name": "read_file", "status": "ok", "latency_ms": 12}],
        stats={"total_tokens": 100, "estimated_cost_usd": 0.01},
        checkpoints=[],
    )
    assert "<script>window.__pwned_track7" not in html_out
    assert 'onerror="alert(1)"' not in html_out
    assert "FakeKeyMaterialLineTwo" not in html_out, "Private key material not redacted in replay HTML"
    assert "MIIEpAIBAAKCAQEA" not in html_out, "Private key body leaked in replay HTML"

    rep = render_report(
        tmp_path,
        {
            "version": "0.61.0",
            "url": "http://127.0.0.1:8000/",
            "started": "2026-12-29T00:00:00+00:00",
            "duration_ms": 120,
            "baseline": None,
            "passed": False,
            "title": hostile,
            "revision": {"head": "abc123", "files": {"a.py": "1" * 64}, "patch": "+x"},
            "steps": [{"selector": hostile, "expected": None, "action": "visible", "status": "passed"}],
            "errors": [hostile],
            "console": [],
            "blocked_requests": 0,
            "not_covered": [],
            "browser": "chromium",
        },
    )
    assert "<script>window.__pwned_track7" not in rep and 'onerror="alert(1)"' not in rep
    assert "Content-Security-Policy" in rep

    # Crypto roundtrip + file mode + nonce uniqueness + corrupt-key refusal.
    key_dir = tmp_path / "keys"
    cipher = SecretCipher(key_dir, master_key="")
    tok1 = cipher.encrypt("my-super-secret-api-key-123456")
    tok2 = cipher.encrypt("my-super-secret-api-key-123456")
    assert tok1 != tok2 and cipher.decrypt(tok1) == "my-super-secret-api-key-123456"
    assert "my-super-secret" not in tok1
    # Reload cipher from persisted key file (master_key=None path) -> must decrypt same token!
    os.environ.pop("FORGE_ENCRYPTION_KEY", None)
    cipher_file = SecretCipher(key_dir)
    assert cipher_file.key_path.read_text(encoding="utf-8").strip()
    # Note: cipher above used master_key="" -> env empty -> generated key file, so cipher and cipher_file share key file.
    assert cipher_file.decrypt(tok1) == "my-super-secret-api-key-123456"
    if os.name != "nt":
        mode = stat.S_IMODE(cipher_file.key_path.stat().st_mode)
        assert mode == 0o600, oct(mode)

    # Real LLM runs a Python script that decrypts the ciphertext via SecretCipher and prints ONLY its SHA-256 digest
    # prefix, proving decryption works end-to-end while plaintext never enters the LLM context.
    plain_secret = "FORGE-CRYPTO-PROOF-SECRET-445566"
    expected_digest = hashlib.sha256(plain_secret.encode("utf-8")).hexdigest()[:14]
    cipher_dir = tmp_path / "llm_keys"
    c2 = SecretCipher(cipher_dir)
    (tmp_path / "cipher.txt").write_text(c2.encrypt(plain_secret), encoding="utf-8")

    repo = tmp_path / "crypto_llm_ws"
    repo.mkdir()
    (repo / "cipher.txt").write_text((tmp_path / "cipher.txt").read_text(encoding="utf-8"), encoding="utf-8")
    script = (
        "import sys, hashlib, pathlib\n"
        f"sys.path.insert(0, {str(Path.cwd())!r})\n"
        "from forge_agent.core.crypto import SecretCipher\n"
        f"tok = pathlib.Path('cipher.txt').read_text(encoding='utf-8').strip()\n"
        f"c = SecretCipher({str(cipher_dir)!r})\n"
        "pt = c.decrypt(tok)\n"
        "print('SHA256_PREFIX=' + hashlib.sha256(pt.encode('utf-8')).hexdigest()[:14])\n"
    )
    (repo / "check_decrypt.py").write_text(script, encoding="utf-8")

    store = SessionStore(tmp_path / "t7_04.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble(live_llm_config, store, repo, llm, sess["id"], permission_mode="auto")
        res = await _run_live_harness(
            harness,
            sess["id"],
            "Run `python check_decrypt.py` with run_bash and tell me the exact `SHA256_PREFIX=` value it prints. "
            "Do not print or guess any other values.",
            timeout=180.0,
        )
        assert res.status == "completed", res
        assert expected_digest in (res.final_answer or ""), (expected_digest, res.final_answer)
        all_msgs = json.dumps(store.get_messages(sess["id"]), ensure_ascii=False)
        assert plain_secret not in (res.final_answer or "") and plain_secret not in all_msgs
    finally:
        await llm.aclose()
