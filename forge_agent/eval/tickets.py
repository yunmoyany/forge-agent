"""E1 real historical bug-fix ticket suite anchored to public commits in yunmoyany/forge-agent.

Each ticket records:
- `base_commit`: exact parent commit SHA where the real defect reproduces
- `source_commit`: exact public historical fix commit SHA
- `category`: one of `single_file`, `multi_file`, `tool_call`, `interruption_recovery`
- `allowed_paths`: explicit allowed edit scope checked independently by the E2 grader
- `hidden_tests`: objective acceptance tests injected ONLY in a clean grading workspace
- `reference_patch`: optional minimal unified diff scoped to `allowed_paths` (when omitted,
  extracted directly via `git diff base_commit source_commit -- allowed_paths`)
"""

from __future__ import annotations

import inspect
import subprocess
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SOURCE_REPO = "yunmoyany/forge-agent"
SOURCE_REPO_URL = "https://github.com/yunmoyany/forge-agent"


@dataclass(frozen=True, slots=True)
class RealTicketTask:
    id: str
    title: str
    category: str  # single_file | multi_file | tool_call | interruption_recovery
    difficulty: str  # easy | medium | hard
    base_commit: str
    source_commit: str
    allowed_paths: tuple[str, ...]
    prompt: str
    hidden_tests: dict[str, str]
    test_command: str
    source_repo: str = SOURCE_REPO
    reference_patch: str = ""
    notes: str = ""
    extra_meta: dict[str, Any] = field(default_factory=dict)

    @property
    def editable_files(self) -> tuple[str, ...]:
        return self.allowed_paths

    @property
    def source_commit_url(self) -> str:
        return f"{SOURCE_REPO_URL}/commit/{self.source_commit[:7]}"

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "difficulty": self.difficulty,
            "source_repo": self.source_repo,
            "base_commit": self.base_commit,
            "source_commit": self.source_commit,
            "source_commit_url": self.source_commit_url,
            "allowed_paths": list(self.allowed_paths),
            "prompt": self.prompt,
            "test_command": self.test_command,
            "hidden_test_files": sorted(self.hidden_tests.keys()),
        }


def resolve_repo_root(start: Path | None = None) -> Path:
    """Locate the enclosing git repository root for materializing historical commits."""
    anchor = (start or Path(__file__).resolve()).resolve()
    if anchor.is_file():
        anchor = anchor.parent
    for candidate in (anchor, *anchor.parents):
        if (candidate / ".git").exists():
            return candidate
    raise FileNotFoundError(f"Could not locate .git repository root from {anchor}")


def has_commit(repo_root: Path, commit_sha: str) -> bool:
    """Return True if `commit_sha` exists in the local git object database."""
    res = subprocess.run(
        ["git", "cat-file", "-e", f"{commit_sha}^{{commit}}"],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    return res.returncode == 0


def materialize_commit_workspace(repo_root: Path, commit_sha: str, dest: Path) -> Path:
    """Export a clean tracked file tree at `commit_sha` into `dest` with NO `.git` history."""
    dest_root = dest.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        ["git", "archive", "--format=tar", commit_sha],
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None
    try:
        extract_kwargs: dict[str, Any] = {}
        if "filter" in inspect.signature(tarfile.TarFile.extractall).parameters:
            extract_kwargs["filter"] = "data"
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            tf.extractall(dest_root, **extract_kwargs)
    finally:
        stderr_b = proc.stderr.read()
        rc = proc.wait()
    if rc != 0:
        raise RuntimeError(
            f"git archive failed for {commit_sha}: {stderr_b.decode('utf-8', errors='replace').strip()}"
        )
    return dest_root


def extract_reference_patch(repo_root: Path, ticket: RealTicketTask) -> str:
    """Return the minimal unified diff for `ticket` scoped strictly to `ticket.allowed_paths`."""
    if ticket.reference_patch.strip():
        return ticket.reference_patch
    proc = subprocess.run(
        ["git", "diff", "--binary", ticket.base_commit, ticket.source_commit, "--", *ticket.allowed_paths],
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed for {ticket.id}: {proc.stderr.strip()}")
    return proc.stdout


_RT05_REFERENCE_PATCH = """\
diff --git a/forge_agent/core/llm.py b/forge_agent/core/llm.py
--- a/forge_agent/core/llm.py
+++ b/forge_agent/core/llm.py
@@ -43,6 +43,8 @@ class LLMResponse:
     finish_reason: str = "stop"
     reasoning_content: str = ""
     cache_reported: bool | None = None
+    response_model: str = ""
+    endpoint: str = ""
 
     @property
     def has_cache_usage(self) -> bool:
@@ -521,4 +523,6 @@ class OpenAICompatibleClient:
             model=self.model,
             finish_reason=finish_reason,
             reasoning_content=reasoning_content,
+            response_model="",
+            endpoint=self.base_url,
         )
diff --git a/forge_agent/core/router.py b/forge_agent/core/router.py
--- a/forge_agent/core/router.py
+++ b/forge_agent/core/router.py
@@ -112,6 +112,7 @@ class ModelRouterClient:
         self.clients: list[LLMClient] = [primary, *(fallbacks or [])]
         self.model: str = primary.model
         self.base_url: str = str(getattr(primary, "base_url", "") or "")
+        self.last_base_url: str = self.base_url
         self.max_retries_per_provider = max(0, max_retries_per_provider)
         self.base_backoff_sec = base_backoff_sec
         self.circuit_failure_threshold = max(1, circuit_failure_threshold)
@@ -197,6 +198,10 @@ class ModelRouterClient:
                             on_delta=track(on_delta),
                         )
                     self._record_success(idx)
+                    client_ep = str(getattr(client, "base_url", "") or "")
+                    if not getattr(resp, "endpoint", "") and client_ep:
+                        resp.endpoint = client_ep
+                    self.last_base_url = getattr(resp, "endpoint", "") or client_ep
                     if idx > 0:
                         self.stats.failovers += 1
                     return resp
diff --git a/forge_agent/core/loop.py b/forge_agent/core/loop.py
--- a/forge_agent/core/loop.py
+++ b/forge_agent/core/loop.py
@@ -387,17 +387,23 @@ class AgentHarness:
                     cache_prompt_tokens += llm_resp.prompt_tokens
                     total_cached_tokens += llm_resp.cached_tokens
                 last_prompt_tokens = llm_resp.prompt_tokens
+                served_endpoint = str(
+                    getattr(llm_resp, "endpoint", "")
+                    or getattr(self.llm, "last_base_url", "")
+                    or getattr(self.llm, "base_url", "")
+                    or ""
+                )
                 step_cost = estimate_llm_cost_usd(
                     llm_resp.model or self.llm.model,
                     llm_resp.prompt_tokens,
                     llm_resp.completion_tokens,
                     llm_resp.cached_tokens,
-                    base_url=str(getattr(self.llm, "base_url", "") or ""),
+                    base_url=served_endpoint,
                 )
                 total_cost_usd = round(total_cost_usd + step_cost, 6)
                 signature, reason = diagnose(
                     self.context.previous_request, llm_messages, self.context.history_length,
-                    tool_schemas, llm_resp.model or self.llm.model, str(getattr(self.llm, "base_url", "")),
+                    tool_schemas, llm_resp.model or self.llm.model, served_endpoint,
                 )
                 self.context.previous_request = signature
                 self.store.save_request_signature(session_id, signature)
"""


REAL_TICKETS: list[RealTicketTask] = [
    # ------------------------------------------------------------------
    # Category 1: single_file (3 independent tickets)
    # ------------------------------------------------------------------
    RealTicketTask(
        id="rt-01-config-secret-repr",
        title="Redact API keys from Settings repr()",
        category="single_file",
        difficulty="easy",
        base_commit="0e5f2dcfa18beb937e8a8890224ea90762b47b57",
        source_commit="c30c290bfb2b9324a3a93151c755496aca91a804",
        allowed_paths=("forge_agent/config.py",),
        prompt=(
            "Bug ticket: `Settings` in `forge_agent/config.py` prints `openai_api_key` and "
            "`forge_fallback_api_key` in plaintext inside `repr(settings)`, risking secret leaks in "
            "logs and crash tracebacks.\n"
            "Requirements:\n"
            "1. Exclude `openai_api_key` and `forge_fallback_api_key` from `repr(Settings(...))`.\n"
            "2. Keep direct attribute access (`settings.openai_api_key`, `settings.forge_fallback_api_key`) "
            "and non-secret fields in `repr()` unchanged.\n"
            "Verify your fix by running relevant tests without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt01.py",
        hidden_tests={
            "tests/test_v53_accept_rt01.py": (
                "from forge_agent.config import Settings\n\n"
                "def test_settings_repr_excludes_secret_keys():\n"
                "    s = Settings(\n"
                "        openai_api_key='sk-primary-secret-999',\n"
                "        forge_fallback_api_key='sk-fallback-secret-888',\n"
                "        forge_model='deepseek-chat',\n"
                "    )\n"
                "    rendered = repr(s)\n"
                "    assert 'sk-primary-secret-999' not in rendered\n"
                "    assert 'sk-fallback-secret-888' not in rendered\n"
                "    assert 'deepseek-chat' in rendered\n"
                "    assert s.openai_api_key == 'sk-primary-secret-999'\n"
                "    assert s.forge_fallback_api_key == 'sk-fallback-secret-888'\n"
            ),
        },
    ),
    RealTicketTask(
        id="rt-02-ratelimit-atomic-quota",
        title="Atomic RPM/TPM rate-limit check & bounded tenant cache",
        category="single_file",
        difficulty="medium",
        base_commit="4d879fc14704c49af67d4e1e4069b22d5547ca10",
        source_commit="4ad35cd6993e32c55c32da95bd137d146c8031ac",
        allowed_paths=("forge_agent/core/ratelimit.py",),
        prompt=(
            "Bug ticket: `TenantRateLimiter` in `forge_agent/core/ratelimit.py` has two production bugs:\n"
            "1. In `check_and_consume_request(tenant_id, estimated_tokens=...)`, an RPM token is deducted BEFORE "
            "checking the TPM bucket. When TPM quota rejects a large request, the RPM token is leaked even "
            "though the request was denied.\n"
            "2. `_rpm_buckets` and `_tpm_buckets` grow without bound across distinct `tenant_id` keys.\n"
            "Requirements:\n"
            "- Only commit the RPM token deduction after BOTH RPM and TPM checks succeed.\n"
            "- Add `max_tenants: int = 1000` (clamped to `>= 16`) to `TenantRateLimiter.__init__` and "
            "evict the oldest inactive tenant when inserting a new tenant at capacity.\n"
            "Verify your fix cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt02.py",
        hidden_tests={
            "tests/test_v53_accept_rt02.py": (
                "from forge_agent.core.ratelimit import TenantRateLimiter\n\n"
                "def test_tpm_rejection_does_not_leak_rpm_token():\n"
                "    limiter = TenantRateLimiter(rpm_limit=1, tpm_limit=1000)\n"
                "    limiter.record_token_usage('t1', 900)\n"
                "    ok_big, retry_big, msg_big = limiter.check_and_consume_request('t1', estimated_tokens=500)\n"
                "    assert ok_big is False and retry_big > 0 and 'TPM' in msg_big\n"
                "    # Because the big request was denied, the 1 RPM token must still be available!\n"
                "    ok_small, retry_small, _ = limiter.check_and_consume_request('t1', estimated_tokens=50)\n"
                "    assert ok_small is True and retry_small == 0.0\n"
                "    # Now RPM is exhausted\n"
                "    ok_third, retry_third, msg_third = limiter.check_and_consume_request('t1', estimated_tokens=10)\n"
                "    assert ok_third is False and retry_third > 0 and 'RPM' in msg_third\n\n"
                "def test_max_tenants_evicts_oldest_inactive_tenant():\n"
                "    limiter = TenantRateLimiter(rpm_limit=10, tpm_limit=10000, max_tenants=16)\n"
                "    for i in range(25):\n"
                "        ok, _, _ = limiter.check_and_consume_request(f'tenant-{i}', estimated_tokens=10)\n"
                "        assert ok is True\n"
                "    assert len(limiter._rpm_buckets) <= 16\n"
                "    assert len(limiter._tpm_buckets) <= 16\n"
                "    assert 'tenant-0' not in limiter._rpm_buckets\n"
                "    assert 'tenant-24' in limiter._rpm_buckets\n"
            ),
        },
    ),
    RealTicketTask(
        id="rt-03-shadow-sha-guard",
        title="Validate hex SHA before shadow Git snapshot restore",
        category="single_file",
        difficulty="easy",
        base_commit="599f5724682f752cbb553e474a5a1327bd2fd8d3",
        source_commit="ecaabc54004e67217e1e23c925c6d7f69d19996e",
        allowed_paths=("forge_agent/core/shadow_git.py",),
        prompt=(
            "Bug ticket: `restore_workspace_snapshot(workspace_root, target_tree_sha)` in "
            "`forge_agent/core/shadow_git.py` only checks `if not sha:` and forwards arbitrary strings "
            "directly to `git read-tree --reset -u <sha>`, allowing flag injection (e.g. `--help`, `-u`) "
            "or arbitrary git revision expressions (`HEAD~1`, non-hex strings).\n"
            "Requirements:\n"
            "1. Strictly validate `target_tree_sha` (after `.strip()`) as a 7-to-64 character hexadecimal SHA "
            "(`^[0-9a-fA-F]{7,64}$`) before invoking git; reject invalid inputs with `(False, <error message>)`.\n"
            "2. Preserve valid `capture_workspace_snapshot` + `restore_workspace_snapshot` behavior.\n"
            "Verify your fix cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt03.py",
        hidden_tests={
            "tests/test_v53_accept_rt03.py": (
                "import pytest\n"
                "from forge_agent.core import shadow_git\n\n"
                "@pytest.mark.parametrize('bad_sha', [\n"
                "    '', '   ', '--help', '-u', 'HEAD', 'abc123', 'zzzzzzz', 'deadbeef; rm -rf /', 'a' * 65,\n"
                "])\n"
                "async def test_restore_rejects_non_hex_or_flag_sha(tmp_path, monkeypatch, bad_sha):\n"
                "    called = False\n"
                "    orig = shadow_git._run_shadow_git\n"
                "    async def spy(*args, **kwargs):\n"
                "        nonlocal called\n"
                "        called = True\n"
                "        return await orig(*args, **kwargs)\n"
                "    # Create shadow repo first so git availability check passes\n"
                "    (tmp_path / 'a.txt').write_text('v1', encoding='utf-8')\n"
                "    snap = await shadow_git.capture_workspace_snapshot(tmp_path)\n"
                "    assert snap is not None\n"
                "    monkeypatch.setattr(shadow_git, '_run_shadow_git', spy)\n"
                "    ok, msg = await shadow_git.restore_workspace_snapshot(tmp_path, bad_sha)\n"
                "    assert ok is False\n"
                "    assert 'invalid' in msg.lower() or 'sha' in msg.lower()\n"
                "    assert called is False\n\n"
                "async def test_restore_valid_sha_still_works(tmp_path):\n"
                "    f = tmp_path / 'hello.txt'\n"
                "    f.write_text('before', encoding='utf-8')\n"
                "    sha = await shadow_git.capture_workspace_snapshot(tmp_path)\n"
                "    assert sha is not None\n"
                "    f.write_text('after', encoding='utf-8')\n"
                "    ok, _ = await shadow_git.restore_workspace_snapshot(tmp_path, sha)\n"
                "    assert ok is True\n"
                "    assert f.read_text(encoding='utf-8') == 'before'\n"
            ),
        },
    ),
    # ------------------------------------------------------------------
    # Category 2: multi_file (3 independent tickets)
    # ------------------------------------------------------------------
    RealTicketTask(
        id="rt-04-rewind-fork-compaction",
        title="Restore compacted turns on rewind/fork & downgrade summary role",
        category="multi_file",
        difficulty="hard",
        base_commit="02ea1b4b55b4c47da79c6b1ed1c7c261b905e7f0",
        source_commit="aea008a1678f96e008b6e7516dcc60097bec1354",
        allowed_paths=("forge_agent/core/context.py", "forge_agent/storage/store.py"),
        prompt=(
            "Bug ticket: After a session undergoes context compaction in `forge_agent/core/context.py` "
            "and `forge_agent/storage/store.py`, three defects break long-session continuity:\n"
            "1. When `SessionStore.rewind_session(session_id, up_to_seq)` or "
            "`SessionStore.fork_session(source_session_id, up_to_seq)` cuts history BEFORE the live "
            "`context_compaction` summary message, all earlier messages remain `is_compacted = 1`, leaving "
            "the rewound or forked session with zero active turns!\n"
            "2. `ContextManager.to_openai_messages()` emits `context_compaction` summaries with `role='system'` "
            "instead of `role='user'`, elevating historical user text into system policy.\n"
            "3. Repeated compactions should supersede prior `context_compaction` summary rows (marking old "
            "summaries compacted too) so at most one active compaction summary remains.\n"
            "Fix these issues across `forge_agent/core/context.py` and `forge_agent/storage/store.py` "
            "without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt04.py",
        hidden_tests={
            "tests/test_v53_accept_rt04.py": (
                "from forge_agent.core.context import ContextManager\n"
                "from forge_agent.storage.store import SessionStore\n\n"
                "def _seed(tmp_path):\n"
                "    store = SessionStore(tmp_path / 'mem.db')\n"
                "    sid = store.create_session(workspace=str(tmp_path))['id']\n"
                "    for i in range(20):\n"
                "        role = 'user' if i % 2 == 0 else 'assistant'\n"
                "        prefix = 'ORIGIN-GOAL ' if i == 0 else ''\n"
                "        store.append_message(sid, role, prefix + f'turn-{i} ' + ('x' * 200))\n"
                "    return store, sid\n\n"
                "def test_rewind_and_fork_before_summary_reactivate_original_turns(tmp_path):\n"
                "    store, sid = _seed(tmp_path)\n"
                "    cm = ContextManager()\n"
                "    res = cm.maybe_compact(store, sid, tmp_path, 'local', force=True)\n"
                "    assert res is not None\n"
                "    fork = store.fork_session(sid, 8)\n"
                "    fork_active = store.get_messages(fork['id'], include_compacted=False)\n"
                "    assert len(fork_active) == 8\n"
                "    assert fork_active[0]['content'].startswith('ORIGIN-GOAL')\n"
                "    # Original session still compacted\n"
                "    orig_active = store.get_messages(sid, include_compacted=False)\n"
                "    assert len(orig_active) < 8\n"
                "    # Rewinding original session before summary restores turns 1..10\n"
                "    store.rewind_session(sid, 10)\n"
                "    rewound = store.get_messages(sid, include_compacted=False)\n"
                "    assert len(rewound) == 10\n"
                "    assert rewound[0]['content'].startswith('ORIGIN-GOAL')\n\n"
                "def test_compaction_summary_emitted_as_user_and_deduped(tmp_path):\n"
                "    store, sid = _seed(tmp_path)\n"
                "    cm = ContextManager()\n"
                "    cm.maybe_compact(store, sid, tmp_path, 'local', force=True)\n"
                "    for j in range(6):\n"
                "        store.append_message(sid, 'user' if j % 2 == 0 else 'assistant', f'extra-{j} ' + ('y' * 150))\n"
                "    cm.maybe_compact(store, sid, tmp_path, 'local', force=True)\n"
                "    active = store.get_messages(sid, include_compacted=False)\n"
                "    summaries = [m for m in active if m.get('name') == 'context_compaction']\n"
                "    assert len(summaries) == 1\n"
                "    wire = cm.to_openai_messages(active, tmp_path, 'local')\n"
                "    compacted_wire = [m for m in wire if 'Context Compaction Summary' in str(m.get('content', ''))]\n"
                "    assert len(compacted_wire) == 1\n"
                "    assert compacted_wire[0]['role'] == 'user'\n"
            ),
        },
    ),
    RealTicketTask(
        id="rt-05-failover-endpoint-diag",
        title="Propagate failover serving endpoint to cache diagnostics and pricing",
        category="multi_file",
        difficulty="hard",
        base_commit="d7ffc0fa1ad0e91ac7eb6aef5f3e1f770ab7e417",
        source_commit="4680541a2c707a35648e23c280a8d3dd6ccd5760",
        allowed_paths=("forge_agent/core/llm.py", "forge_agent/core/router.py", "forge_agent/core/loop.py"),
        reference_patch=_RT05_REFERENCE_PATCH,
        prompt=(
            "Bug ticket: When `ModelRouterClient` (`forge_agent/core/router.py`) fails over from the "
            "primary client to a fallback client with a different `base_url` (e.g., cloud endpoint -> "
            "local `http://127.0.0.1:11434/v1` or secondary gateway), `AgentHarness.run()` "
            "(`forge_agent/core/loop.py`) still passes `self.llm.base_url` (the primary's URL) into "
            "`diagnose(...)` and `estimate_llm_cost_usd(..., base_url=...)`.\n"
            "Requirements:\n"
            "1. Add `endpoint: str = ''` on `LLMResponse` (`forge_agent/core/llm.py`) and populate it "
            "from `self.base_url` in `OpenAICompatibleClient.complete()`.\n"
            "2. In `ModelRouterClient` (`forge_agent/core/router.py`), track `self.last_base_url` and on "
            "each successful completion populate `resp.endpoint` (if empty) and `self.last_base_url` from "
            "the serving client's `base_url`.\n"
            "3. In `AgentHarness.run()` (`forge_agent/core/loop.py`), resolve the actual served endpoint "
            "(`llm_resp.endpoint` -> `self.llm.last_base_url` -> `self.llm.base_url`) and pass it to both "
            "`estimate_llm_cost_usd(..., base_url=...)` and `diagnose(...)` so failover calls record "
            "`cache_reason == 'route'` and price with the serving endpoint (e.g. $0 for local fallback).\n"
            "Verify cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt05.py",
        hidden_tests={
            "tests/test_v53_accept_rt05.py": (
                "from forge_agent.core.llm import LLMResponse, ToolCall\n"
                "from forge_agent.core.loop import AgentHarness\n"
                "from forge_agent.core.router import ModelRouterClient\n"
                "from forge_agent.sandbox.local import LocalSandbox\n"
                "from forge_agent.storage.store import SessionStore\n"
                "from forge_agent.tools.builtin import build_default_registry\n\n"
                "class _PrimaryStub:\n"
                "    model = 'deepseek-chat'\n"
                "    base_url = 'https://api.cloud-primary.example/v1'\n"
                "    def __init__(self):\n"
                "        self.calls = 0\n"
                "    async def complete(self, messages, tools, on_delta=None, on_reasoning_delta=None):\n"
                "        self.calls += 1\n"
                "        if self.calls == 1:\n"
                "            return LLMResponse(\n"
                "                content='',\n"
                "                tool_calls=[ToolCall('tc1', 'glob_files', {'pattern': '*.py'})],\n"
                "                prompt_tokens=2000, completion_tokens=50, cached_tokens=0,\n"
                "                cache_reported=True, model=self.model,\n"
                "            )\n"
                "        raise RuntimeError('Error code: 402 insufficient balance')\n\n"
                "class _LocalFallbackStub:\n"
                "    model = 'deepseek-chat'\n"
                "    base_url = 'http://127.0.0.1:11434/v1'\n"
                "    async def complete(self, messages, tools, on_delta=None, on_reasoning_delta=None):\n"
                "        return LLMResponse(\n"
                "            content='Done via local fallback.',\n"
                "            tool_calls=[],\n"
                "            prompt_tokens=2200, completion_tokens=40, cached_tokens=0,\n"
                "            cache_reported=True, model=self.model,\n"
                "        )\n\n"
                "async def test_failover_updates_route_cache_reason_and_local_pricing(tmp_path):\n"
                "    (tmp_path / 'app.py').write_text('x = 1\\n', encoding='utf-8')\n"
                "    store = SessionStore(tmp_path / 'rt05.db')\n"
                "    sid = store.create_session(workspace=str(tmp_path))['id']\n"
                "    router = ModelRouterClient(_PrimaryStub(), fallbacks=[_LocalFallbackStub()], max_retries_per_provider=0)\n"
                "    harness = AgentHarness(router, build_default_registry(), LocalSandbox(tmp_path), store, max_steps=4)\n"
                "    res = await harness.run(sid, 'List python files')\n"
                "    assert res.status == 'completed'\n"
                "    assert router.last_base_url == 'http://127.0.0.1:11434/v1'\n"
                "    llm_traces = [t for t in store.get_traces(sid) if t['kind'] == 'llm']\n"
                "    assert len(llm_traces) == 2\n"
                "    assert llm_traces[0]['metadata']['cost_usd'] > 0\n"
                "    assert llm_traces[1]['metadata']['cache_reason'] == 'route'\n"
                "    assert llm_traces[1]['metadata']['cost_usd'] == 0.0\n"
            ),
        },
    ),
    RealTicketTask(
        id="rt-06-subagent-budget-accounting",
        title="Record child subagent LLM calls immediately & respect budget",
        category="multi_file",
        difficulty="hard",
        base_commit="09304f43fee830fa70a74df763af3e82c11af7b5",
        source_commit="d9f2e7a9221b03c06aac76577fec74227f47e083",
        allowed_paths=(
            "forge_agent/tools/registry.py",
            "forge_agent/core/subagent.py",
            "forge_agent/core/loop.py",
            "forge_agent/storage/store.py",
        ),
        prompt=(
            "Bug ticket: Child `ExplorerSubagent` / `WorkerSubagent` LLM calls only report tokens and cost "
            "after the tool finishes, causing two bugs:\n"
            "1. If a child subagent completes step 1 (consuming tokens/cost) and then raises an error on "
            "step 2, all step-1 child token/cost usage is lost from parent `RunResult` and `SessionStore`.\n"
            "2. When `ExplorerSubagent` reaches its `max_token_budget` (or `max_token_budget=0` or parent "
            "budget exhaustion), it still issues an extra final synthesis LLM call instead of stopping.\n"
            "Requirements:\n"
            "- Add optional `record_usage` and `budget_exhausted` callbacks to `ToolContext` "
            "(`forge_agent/tools/registry.py`).\n"
            "- In `AgentHarness.run()` (`forge_agent/core/loop.py`), wire `record_usage` so each child LLM "
            "call immediately records a `kind='llm'` trace and increments parent token/cached/cost totals "
            "(without double-billing on the enclosing `subagent` tool trace), and wire `budget_exhausted`.\n"
            "- In `forge_agent/core/subagent.py`, call `record_usage` right after each LLM response and "
            "check budget before each loop step AND before any fallback synthesis call (skipping synthesis "
            "when budget is already reached).\n"
            "- Ensure `SessionStore.get_session_stats()` and `get_global_usage_summary()` in "
            "`forge_agent/storage/store.py` aggregate child `kind='llm'` traces cleanly without double "
            "counting latency or tokens.\n"
            "Verify cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt06.py",
        hidden_tests={
            "tests/test_v53_accept_rt06.py": (
                "from unittest.mock import AsyncMock\n"
                "from forge_agent.config import Settings\n"
                "from forge_agent.core.approval import ApprovalManager\n"
                "from forge_agent.core.factory import assemble_harness\n"
                "from forge_agent.core.llm import LLMResponse, ToolCall\n"
                "from forge_agent.core.subagent import ExplorerSubagent\n"
                "from forge_agent.sandbox.local import LocalSandbox\n"
                "from forge_agent.storage.store import SessionStore\n\n"
                "async def test_explorer_skips_synthesis_after_budget(tmp_path):\n"
                "    llm = AsyncMock()\n"
                "    llm.model = 'gpt-4o'\n"
                "    llm.base_url = ''\n"
                "    llm.complete.return_value = LLMResponse(\n"
                "        '', [ToolCall('e1', 'glob_files', {'pattern': '*.py'})],\n"
                "        prompt_tokens=120, model='gpt-4o',\n"
                "    )\n"
                "    res = await ExplorerSubagent(llm, LocalSandbox(tmp_path), max_token_budget=100).explore('inspect')\n"
                "    assert res.total_tokens == 120\n"
                "    assert 'budget' in res.report.lower()\n"
                "    assert llm.complete.await_count == 1\n"
                "    await ExplorerSubagent(llm, LocalSandbox(tmp_path), max_token_budget=0).explore('inspect')\n"
                "    assert llm.complete.await_count == 1\n\n"
                "async def test_child_usage_persists_when_later_child_step_fails(tmp_path):\n"
                "    cfg = Settings(forge_db_path=str(tmp_path / 'rt06.db'))\n"
                "    store = SessionStore(cfg.resolved_db_path())\n"
                "    sid = store.create_session(workspace=str(tmp_path))['id']\n"
                "    llm = AsyncMock()\n"
                "    llm.model = 'gpt-4o'\n"
                "    llm.base_url = ''\n"
                "    llm.complete.side_effect = [\n"
                "        LLMResponse('', [ToolCall('c1', 'delegate_explore', {'task': 'scan'})], prompt_tokens=100),\n"
                "        LLMResponse('', [ToolCall('c2', 'glob_files', {'pattern': '*.py'})],\n"
                "                    prompt_tokens=1000, completion_tokens=100, cached_tokens=800),\n"
                "        RuntimeError('mid-subagent failure'),\n"
                "        LLMResponse('finished', prompt_tokens=100),\n"
                "    ]\n"
                "    harness, _ = assemble_harness(\n"
                "        cfg=cfg, llm=llm, sandbox=LocalSandbox(tmp_path), store=store, approvals=ApprovalManager(),\n"
                "        enable_explorer=True, adaptive_file_threshold=0,\n"
                "        use_user_post_hooks=False, use_user_permissions=False,\n"
                "    )\n"
                "    result = await harness.run(sid, 'scan repo')\n"
                "    assert llm.complete.await_count == 4\n"
                "    for stats in (store.get_session_stats(sid), store.get_global_usage_summary()):\n"
                "        assert stats['total_tokens'] == result.total_tokens == 1300\n"
                "        assert stats['cached_tokens'] == result.cached_tokens == 800\n"
                "        assert stats['llm_calls'] == 3\n"
            ),
        },
    ),
    # ------------------------------------------------------------------
    # Category 3: tool_call (3 independent tickets)
    # ------------------------------------------------------------------
    RealTicketTask(
        id="rt-07-webfetch-ssrf-redirect",
        title="Pre-hop SSRF redirect guard & streaming byte cap in web_fetch",
        category="tool_call",
        difficulty="hard",
        base_commit="85e1ff7de084b8a659fd00a56649bec20f0033ea",
        source_commit="0c71c83f286f3cf7c8404eaecb117ef717fb9d1c",
        allowed_paths=("forge_agent/tools/web_fetch.py",),
        prompt=(
            "Bug ticket: `forge_agent/tools/web_fetch.py` has two security/stability vulnerabilities:\n"
            "1. `_web_fetch` uses `httpx.AsyncClient(follow_redirects=True)` and only validates `resp.url` "
            "AFTER redirects have already been followed, allowing SSRF against loopback/private/metadata IPs "
            "via HTTP 301/302/303/307/308 redirects.\n"
            "2. It reads `resp.text` unconditionally into memory with no streaming byte limit.\n"
            "Requirements:\n"
            "- Implement `async def fetch_url_safely(url: str, *, max_bytes: int = ..., max_redirects: int = 4, "
            "resolve_dns: bool = True, transport: httpx.AsyncBaseTransport | None = None) -> tuple[str, str, str, bool]` "
            "returning `(final_url, content_type, decoded_text, truncated_by_bytes)`.\n"
            "- Disable automatic redirects (`follow_redirects=False`), resolve relative `Location` headers "
            "via `urljoin`, validate EVERY redirect destination with `validate_public_url(..., resolve_dns=resolve_dns)` "
            "BEFORE issuing the next HTTP request, and raise `ValueError` on blocked URLs or > `max_redirects` hops.\n"
            "- Stream response bodies with `client.stream('GET', ...)` and stop after `max_bytes`, setting "
            "`truncated_by_bytes=True`.\n"
            "- Wire `_web_fetch` to call `fetch_url_safely`.\n"
            "Verify cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt07.py",
        hidden_tests={
            "tests/test_v53_accept_rt07.py": (
                "import httpx\n"
                "import pytest\n"
                "import forge_agent.core  # noqa: F401\n"
                "from forge_agent.tools.web_fetch import fetch_url_safely\n\n"
                "async def test_redirect_to_loopback_blocked_before_hop():\n"
                "    visited = []\n"
                "    def handler(request: httpx.Request) -> httpx.Response:\n"
                "        visited.append(str(request.url))\n"
                "        if request.url.host == 'public.example':\n"
                "            return httpx.Response(302, headers={'Location': 'http://127.0.0.1:8080/secret'})\n"
                "        return httpx.Response(200, text='LEAKED_INTERNAL_DATA')\n"
                "    transport = httpx.MockTransport(handler)\n"
                "    with pytest.raises(ValueError):\n"
                "        await fetch_url_safely('https://public.example/start', resolve_dns=False, transport=transport)\n"
                "    assert visited == ['https://public.example/start']\n\n"
                "async def test_streaming_byte_cap_and_redirect_limit():\n"
                "    def big_handler(request: httpx.Request) -> httpx.Response:\n"
                "        if request.url.path == '/hop1':\n"
                "            return httpx.Response(301, headers={'Location': '/final'})\n"
                "        if request.url.path == '/loop':\n"
                "            return httpx.Response(302, headers={'Location': '/loop'})\n"
                "        return httpx.Response(200, headers={'content-type': 'text/plain'}, content=b'A' * 50000)\n"
                "    transport = httpx.MockTransport(big_handler)\n"
                "    final_url, ctype, text, truncated = await fetch_url_safely(\n"
                "        'https://docs.example/hop1', max_bytes=1024, resolve_dns=False, transport=transport\n"
                "    )\n"
                "    assert final_url == 'https://docs.example/final'\n"
                "    assert 'text/plain' in ctype\n"
                "    assert len(text) == 1024 and truncated is True\n"
                "    with pytest.raises(ValueError):\n"
                "        await fetch_url_safely(\n"
                "            'https://docs.example/loop', max_redirects=2, resolve_dns=False, transport=transport\n"
                "        )\n"
            ),
        },
    ),
    RealTicketTask(
        id="rt-08-binary-huge-file-guard",
        title="Reject binary and oversized files in read_file/edit_file/multi_edit",
        category="tool_call",
        difficulty="medium",
        base_commit="eeab6e53fa2df9470d60beccc942124a38242677",
        source_commit="85e1ff7de084b8a659fd00a56649bec20f0033ea",
        allowed_paths=("forge_agent/tools/builtin.py",),
        prompt=(
            "Bug ticket: In `forge_agent/tools/builtin.py`, the file tools `read_file`, `edit_file`, "
            "and `multi_edit` blindly read binary files (files containing NUL `\\x00` bytes) and huge "
            "files (> 5 MB) as UTF-8 text into LLM context or overwrite them.\n"
            "Requirements:\n"
            "1. Guard `read_file`, `edit_file`, and `multi_edit` by rejecting:\n"
            "   - Files larger than 5 MB (`5 * 1024 * 1024` bytes), returning `ToolExecutionResult(is_error=True, ...)`.\n"
            "   - Binary files containing a NUL byte (`b'\\x00'`) in the initial 8192 bytes, returning "
            "`ToolExecutionResult(is_error=True, ...)` without modifying the file.\n"
            "2. Normal UTF-8 text files must continue to read and edit cleanly.\n"
            "Verify cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt08.py",
        hidden_tests={
            "tests/test_v53_accept_rt08.py": (
                "import forge_agent.core  # noqa: F401\n"
                "from forge_agent.sandbox.local import LocalSandbox\n"
                "from forge_agent.tools.builtin import build_default_registry\n"
                "from forge_agent.tools.registry import ToolContext\n\n"
                "async def test_binary_and_huge_files_rejected_across_tools(tmp_path):\n"
                "    bin_file = tmp_path / 'image.bin'\n"
                "    raw_bytes = b'\\x89PNG\\r\\n\\x1a\\n\\x00\\x00\\x00\\rIHDRhello'\n"
                "    bin_file.write_bytes(raw_bytes)\n"
                "    huge_file = tmp_path / 'huge.log'\n"
                "    huge_file.write_bytes(b'a' * (5 * 1024 * 1024 + 128))\n"
                "    txt_file = tmp_path / 'note.txt'\n"
                "    txt_file.write_text('hello world\\n', encoding='utf-8')\n"
                "    reg = build_default_registry()\n"
                "    ctx = ToolContext(tmp_path, LocalSandbox(tmp_path), 's1', 'r1')\n"
                "    r_bin = await reg.execute('read_file', {'path': 'image.bin'}, ctx)\n"
                "    assert r_bin.is_error is True and 'binary' in r_bin.output.lower()\n"
                "    e_bin = await reg.execute('edit_file', {'path': 'image.bin', 'old_text': 'hello', 'new_text': 'x'}, ctx)\n"
                "    assert e_bin.is_error is True and bin_file.read_bytes() == raw_bytes\n"
                "    m_bin = await reg.execute('multi_edit', {'path': 'image.bin', 'edits': [{'old_text': 'hello', 'new_text': 'x'}]}, ctx)\n"
                "    assert m_bin.is_error is True and bin_file.read_bytes() == raw_bytes\n"
                "    r_huge = await reg.execute('read_file', {'path': 'huge.log'}, ctx)\n"
                "    assert r_huge.is_error is True\n"
                "    r_txt = await reg.execute('read_file', {'path': 'note.txt'}, ctx)\n"
                "    assert r_txt.is_error is False and 'hello world' in r_txt.output\n"
            ),
        },
    ),
    RealTicketTask(
        id="rt-09-tool-args-validation",
        title="Validate tool arguments against JSON schema before dispatch",
        category="tool_call",
        difficulty="hard",
        base_commit="5622dea5acf9c833de13bc7e9779cf995dc7e5ea",
        source_commit="bd309c6a307913c5cb6be1fc7973b82c060ea450",
        allowed_paths=(
            "forge_agent/tools/validation.py",
            "forge_agent/tools/registry.py",
            "forge_agent/core/loop.py",
        ),
        prompt=(
            "Bug ticket: `ToolRegistry.execute` (`forge_agent/tools/registry.py`) and `AgentHarness.run` "
            "(`forge_agent/core/loop.py`) dispatch tool calls without validating arguments against the "
            "tool's JSON Schema (`tool.parameters`), letting invalid calls reach handlers or trigger "
            "unnecessary approval prompts.\n"
            "Requirements:\n"
            "1. Implement schema validation (e.g. `forge_agent/tools/validation.py`) checking `type` "
            "(strict Python types so `bool` is NOT accepted as `integer`/`number`), `enum`, `required`, "
            "nested `properties`, `additionalProperties: False`, and array `items`, reporting JSON paths "
            "like `$.content`, `$.start_line`, `$.edits[0].new_text`, `$.action` without echoing raw values.\n"
            "2. Add `ToolRegistry.validate_arguments(name, arguments) -> str | None` and reject invalid "
            "arguments in `ToolRegistry.execute()` BEFORE calling `tool.handler`, returning "
            "`ToolExecutionResult(is_error=True, metadata={'error_type': 'invalid_arguments', ...})`.\n"
            "3. In `AgentHarness.run()`, validate tool arguments BEFORE approval/dispatch and emit "
            "`EventType.TOOL_RESULT` with `status='invalid_arguments'` + append a `role='tool'` error "
            "message so the LLM can self-correct on the next step.\n"
            "Verify cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt09.py",
        hidden_tests={
            "tests/test_v53_accept_rt09.py": (
                "from unittest.mock import AsyncMock\n"
                "import pytest\n"
                "from forge_agent.core.events import EventType\n"
                "from forge_agent.core.llm import LLMResponse, ToolCall\n"
                "from forge_agent.core.loop import AgentHarness\n"
                "from forge_agent.sandbox.local import LocalSandbox\n"
                "from forge_agent.storage.store import SessionStore\n"
                "from forge_agent.tools.builtin import build_default_registry\n"
                "from forge_agent.tools.registry import ToolContext\n\n"
                "@pytest.mark.parametrize(('name', 'args', 'field'), [\n"
                "    ('write_file', {'path': 'a.txt'}, '$.content'),\n"
                "    ('read_file', {'path': 'a.txt', 'start_line': True}, '$.start_line'),\n"
                "    ('multi_edit', {'path': 'a.txt', 'edits': [{'old_text': 'a'}]}, '$.edits[0].new_text'),\n"
                "    ('git_inspect', {'action': 'bogus_action'}, '$.action'),\n"
                "])\n"
                "async def test_registry_validates_and_blocks_handler(tmp_path, name, args, field):\n"
                "    tools = build_default_registry()\n"
                "    handler = AsyncMock()\n"
                "    tools.get(name).handler = handler\n"
                "    res = await tools.execute(name, args, ToolContext(tmp_path, LocalSandbox(tmp_path), 's', 'r'))\n"
                "    assert res.is_error is True\n"
                "    assert field in res.output\n"
                "    assert res.metadata.get('error_type') == 'invalid_arguments'\n"
                "    handler.assert_not_called()\n\n"
                "async def test_loop_rejects_invalid_args_before_approval(tmp_path):\n"
                "    class _StubLLM:\n"
                "        model = 'stub'\n"
                "        async def complete(self, messages, tools, on_delta=None):\n"
                "            if messages[-1]['role'] == 'user':\n"
                "                return LLMResponse('', [ToolCall('t1', 'write_file', {'path': 'secret.txt'})])\n"
                "            assert messages[-1]['role'] == 'tool' and '$.content' in messages[-1]['content']\n"
                "            return LLMResponse('fixed')\n"
                "    store = SessionStore(tmp_path / 'rt09.db')\n"
                "    sid = store.create_session(workspace=str(tmp_path))['id']\n"
                "    harness = AgentHarness(_StubLLM(), build_default_registry(), LocalSandbox(tmp_path), store, max_steps=2)\n"
                "    events = []\n"
                "    async def emit(ev):\n"
                "        events.append(ev)\n"
                "    approval = AsyncMock(side_effect=AssertionError('approval should not run'))\n"
                "    res = await harness.run(sid, 'write file', on_event=emit, inline_approval_resolver=approval)\n"
                "    assert res.status == 'completed' and res.final_answer == 'fixed'\n"
                "    assert any(ev.type == EventType.TOOL_RESULT and ev.payload.get('status') == 'invalid_arguments' for ev in events)\n"
                "    approval.assert_not_called()\n"
            ),
        },
    ),
    # ------------------------------------------------------------------
    # Category 4: interruption_recovery (3 independent tickets)
    # ------------------------------------------------------------------
    RealTicketTask(
        id="rt-10-overflow-emergency-recovery",
        title="Auto-recover from context-window overflow via emergency compaction",
        category="interruption_recovery",
        difficulty="hard",
        base_commit="c4c5bd1ab1a45318d704b653d3a33e80b5c9c185",
        source_commit="eeab6e53fa2df9470d60beccc942124a38242677",
        allowed_paths=("forge_agent/core/llm.py", "forge_agent/core/loop.py"),
        prompt=(
            "Bug ticket: When an LLM provider rejects a request mid-run with a context-window overflow "
            "error (e.g. `context_length_exceeded`, `maximum context length`, `prompt is too long`), "
            "`AgentHarness.run()` (`forge_agent/core/loop.py`) crashes immediately instead of recovering.\n"
            "Requirements:\n"
            "1. Implement `is_context_overflow_error(exc: BaseException) -> bool` in `forge_agent/core/llm.py` "
            "matching major provider overflow messages/codes (and returning `False` for unrelated errors like "
            "rate limits), and make `OpenAICompatibleClient.complete()` re-raise overflow `BadRequestError` "
            "immediately instead of swallowing it into a `stream_options` retry.\n"
            "2. In `AgentHarness.run()` (`forge_agent/core/loop.py`), catch overflow exceptions from the LLM "
            "call, invoke forced deterministic emergency compaction (`self.context.maybe_compact(..., force=True)`), "
            "emit `EventType.CONTEXT_COMPACTED` with `reason='overflow_recovery'`, rebuild `llm_messages` from "
            "the compacted session, and retry the LLM call once so the run completes cleanly.\n"
            "Verify cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt10.py",
        hidden_tests={
            "tests/test_v53_accept_rt10.py": (
                "from forge_agent.core.context import ContextManager\n"
                "from forge_agent.core.events import EventType\n"
                "from forge_agent.core.llm import LLMResponse, is_context_overflow_error\n"
                "from forge_agent.core.loop import AgentHarness\n"
                "from forge_agent.sandbox.local import LocalSandbox\n"
                "from forge_agent.storage.store import SessionStore\n"
                "from forge_agent.tools.builtin import build_default_registry\n\n"
                "def test_is_context_overflow_error_classifier():\n"
                "    assert is_context_overflow_error(RuntimeError('Error code: 400 - context_length_exceeded'))\n"
                "    assert is_context_overflow_error(RuntimeError(\"This model's maximum context length is 65536 tokens\"))\n"
                "    assert is_context_overflow_error(RuntimeError('prompt is too long: 210000 > 200000'))\n"
                "    assert not is_context_overflow_error(RuntimeError('Rate limit exceeded 429'))\n\n"
                "async def test_harness_recovers_from_overflow_mid_run(tmp_path):\n"
                "    store = SessionStore(tmp_path / 'rt10.db')\n"
                "    sid = store.create_session(workspace=str(tmp_path))['id']\n"
                "    for i in range(8):\n"
                "        store.append_message(sid, 'user', f'User turn {i}: ' + ('data ' * 30))\n"
                "        store.append_message(sid, 'assistant', f'Assistant turn {i}: ' + ('info ' * 30))\n"
                "    class _OverflowOnce:\n"
                "        model = 'stub'\n"
                "        def __init__(self):\n"
                "            self.calls = 0\n"
                "        async def complete(self, messages, tools, on_delta=None):\n"
                "            self.calls += 1\n"
                "            if self.calls == 1:\n"
                "                raise RuntimeError(\"Error code: 400 - maximum context length exceeded\")\n"
                "            return LLMResponse('Recovered after compaction.', prompt_tokens=300, completion_tokens=15, model='stub')\n"
                "    events = []\n"
                "    async def capture(ev):\n"
                "        events.append(ev)\n"
                "    llm = _OverflowOnce()\n"
                "    harness = AgentHarness(\n"
                "        llm=llm, tools=build_default_registry(), sandbox=LocalSandbox(tmp_path), store=store,\n"
                "        context_manager=ContextManager(compact_threshold_tokens=999999, keep_recent_messages=2),\n"
                "    )\n"
                "    res = await harness.run(sid, 'Continue', on_event=capture)\n"
                "    assert res.status == 'completed'\n"
                "    assert 'Recovered' in res.final_answer\n"
                "    assert llm.calls == 2\n"
                "    comp = [e for e in events if e.type == EventType.CONTEXT_COMPACTED]\n"
                "    assert len(comp) == 1 and comp[0].payload.get('reason') == 'overflow_recovery'\n"
            ),
        },
    ),
    RealTicketTask(
        id="rt-11-router-stream-reset",
        title="Reset or abort interrupted partial streams before router failover",
        category="interruption_recovery",
        difficulty="medium",
        base_commit="3b305e37a377cece86fd2280c3488de09bbe3241",
        source_commit="02ea1b4b55b4c47da79c6b1ed1c7c261b905e7f0",
        allowed_paths=("forge_agent/core/router.py",),
        prompt=(
            "Bug ticket: When an LLM provider streams partial chunks (`on_delta` or `on_reasoning_delta`) "
            "and then raises mid-stream, `ModelRouterClient.complete()` in `forge_agent/core/router.py` "
            "blindly retries or fails over to the fallback client, causing the consumer to concatenate the "
            "aborted partial text with the new provider's output.\n"
            "Requirements:\n"
            "1. Add an optional `on_stream_reset: Callable[[], Awaitable[None]] | None = None` parameter to "
            "`ModelRouterClient.complete()`.\n"
            "2. Track whether any delta chunk was forwarded via `on_delta` or `on_reasoning_delta` during "
            "an attempt:\n"
            "   - If chunks were emitted and `on_stream_reset` is provided: `await on_stream_reset()` before "
            "retrying/failing over and reset the flag for the next attempt.\n"
            "   - If chunks were emitted and `on_stream_reset is None`: re-raise immediately without retrying "
            "or failing over.\n"
            "   - If NO chunks were emitted before failure: retry/failover proceeds normally without calling "
            "`on_stream_reset`.\n"
            "Verify cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt11.py",
        hidden_tests={
            "tests/test_v53_accept_rt11.py": (
                "import pytest\n"
                "from forge_agent.core.llm import LLMResponse\n"
                "from forge_agent.core.router import ModelRouterClient\n\n"
                "class _PartialCrashClient:\n"
                "    model = 'primary'\n"
                "    def __init__(self, emit_chunk=True, use_reasoning=False):\n"
                "        self.emit_chunk = emit_chunk\n"
                "        self.use_reasoning = use_reasoning\n"
                "    async def complete(self, messages, tools, on_delta=None, on_reasoning_delta=None):\n"
                "        if self.emit_chunk:\n"
                "            if self.use_reasoning and on_reasoning_delta:\n"
                "                await on_reasoning_delta('half-thought')\n"
                "            elif on_delta:\n"
                "                await on_delta('half-text')\n"
                "        raise RuntimeError('stream dropped')\n\n"
                "class _HealthyFallback:\n"
                "    model = 'fallback'\n"
                "    def __init__(self):\n"
                "        self.calls = 0\n"
                "    async def complete(self, messages, tools, on_delta=None, on_reasoning_delta=None):\n"
                "        self.calls += 1\n"
                "        if on_delta:\n"
                "            await on_delta('clean-reply')\n"
                "        return LLMResponse('clean-reply', model='fallback')\n\n"
                "async def test_stream_reset_callback_invoked_on_midstream_failover():\n"
                "    chunks = []\n"
                "    resets = 0\n"
                "    async def on_delta(c):\n"
                "        chunks.append(c)\n"
                "    async def on_reset():\n"
                "        nonlocal resets\n"
                "        resets += 1\n"
                "        chunks.clear()\n"
                "    fb = _HealthyFallback()\n"
                "    router = ModelRouterClient(_PartialCrashClient(True), fallbacks=[fb], max_retries_per_provider=0)\n"
                "    resp = await router.complete([], [], on_delta=on_delta, on_stream_reset=on_reset)\n"
                "    assert resp.content == 'clean-reply'\n"
                "    assert resets == 1 and chunks == ['clean-reply']\n\n"
                "async def test_midstream_crash_without_reset_aborts_without_failover():\n"
                "    fb = _HealthyFallback()\n"
                "    router = ModelRouterClient(_PartialCrashClient(True, use_reasoning=True), fallbacks=[fb], max_retries_per_provider=0)\n"
                "    async def on_r(c):\n"
                "        pass\n"
                "    with pytest.raises(RuntimeError, match='stream dropped'):\n"
                "        await router.complete([], [], on_reasoning_delta=on_r)\n"
                "    assert fb.calls == 0\n\n"
                "async def test_pre_stream_failure_does_not_call_reset():\n"
                "    resets = 0\n"
                "    async def on_reset():\n"
                "        nonlocal resets\n"
                "        resets += 1\n"
                "    fb = _HealthyFallback()\n"
                "    router = ModelRouterClient(_PartialCrashClient(False), fallbacks=[fb], max_retries_per_provider=0)\n"
                "    resp = await router.complete([], [], on_stream_reset=on_reset)\n"
                "    assert resp.content == 'clean-reply' and resets == 0\n"
            ),
        },
    ),
    RealTicketTask(
        id="rt-12-worktree-reuse-head",
        title="Start reused worktree names from current HEAD with unique branch",
        category="interruption_recovery",
        difficulty="medium",
        base_commit="1952dc594df489f975d4cc158142f718307df77b",
        source_commit="fd0603b5746b8065e700c30603815d8210430192",
        allowed_paths=("forge_agent/sandbox/worktree.py",),
        prompt=(
            "Bug ticket: After an earlier worker worktree is removed and the repository advances to a new "
            "commit, calling `create_worktree(workspace, name)` in `forge_agent/sandbox/worktree.py` with "
            "the same `name` silently re-attaches the stale old `forge/<name>` branch instead of starting "
            "from current `HEAD`!\n"
            "Requirements:\n"
            "1. Resolve current `HEAD` (`git rev-parse --verify HEAD`) and raise `ValueError` if the repo "
            "has no initial commit.\n"
            "2. Never implicitly attach a new worktree to an existing older branch of the same name: if "
            "`refs/heads/<branch>` already exists, generate a unique branch suffix (e.g. `-{uuid4().hex[:8]}`) "
            "and create the new branch explicitly from current `HEAD`, leaving the old branch untouched.\n"
            "Verify cleanly without modifying any test files."
        ),
        test_command="python -m pytest -q tests/test_v53_accept_rt12.py",
        hidden_tests={
            "tests/test_v53_accept_rt12.py": (
                "import subprocess\n"
                "from pathlib import Path\n"
                "from forge_agent.sandbox.worktree import create_worktree, remove_worktree\n\n"
                "async def test_reused_worktree_name_starts_from_current_head(tmp_path):\n"
                "    def git(*cmd):\n"
                "        return subprocess.check_output(\n"
                "            ['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.org', *cmd],\n"
                "            cwd=tmp_path, text=True,\n"
                "        ).strip()\n"
                "    git('init')\n"
                "    (tmp_path / 'state.txt').write_text('one', encoding='utf-8')\n"
                "    git('add', 'state.txt')\n"
                "    git('commit', '-m', 'first')\n"
                "    first = await create_worktree(tmp_path, 'worker')\n"
                "    await remove_worktree(tmp_path, first.path)\n"
                "    (tmp_path / 'state.txt').write_text('two', encoding='utf-8')\n"
                "    git('commit', '-am', 'second')\n"
                "    second = await create_worktree(tmp_path, 'worker')\n"
                "    assert second.branch != first.branch\n"
                "    assert git('show', f'{first.branch}:state.txt') == 'one'\n"
                "    assert (Path(second.path) / 'state.txt').read_text(encoding='utf-8') == 'two'\n"
            ),
        },
    ),
]


def get_real_tickets(ticket_ids: list[str] | None = None) -> list[RealTicketTask]:
    if not ticket_ids:
        return list(REAL_TICKETS)
    wanted = set(ticket_ids)
    return [t for t in REAL_TICKETS if t.id in wanted]
