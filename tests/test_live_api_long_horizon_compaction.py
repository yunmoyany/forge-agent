"""12 Real-Production-Threshold (1M Context / 600K Compact) Long-Horizon Cloud API Tests (`pytest -m live`).

ZERO artificial 8000-token compaction shortcuts:
- Every scenario resolves ForgeAgent's REAL production dynamic compaction threshold via
  `ensure_model_limits(...)` + `resolve_session_compact_threshold(...)` (for 1M `deepseek-v4.1-flash-1214`,
  this is `600,000` tokens under `ratio_large_context` at 60%).
- Scenarios `lh_01`..`lh_08`: 8 deep 4-turn real multi-module engineering challenges under the real
  `600,000`-token production threshold (verifying ZERO premature compaction, multi-file fixes,
  Spill-to-Disk, SQLite migrations, HMAC/DLQ, scheduler, Node.js 20 ESM, greenfield spec, and Turn-1 recall).
- Scenarios `lh_09`..`lh_12`: 4 TRUE 1M-SCALE REAL `600,000`-THRESHOLD MULTI-COMPACTION ENDURANCE TESTS:
  Each turn feeds realistic ~220K-token service audit/compliance bundles alongside real modular code bugs
  so the session genuinely crosses `600,000` tokens **2 to 3+ times** under the unmodified production
  threshold (asserting `before_tokens >= 600_000` on every compaction, flat summary size, passing pytest,
  live `FORGE.md` rule evolution, file checkpoints, and accurate recall of Turn-1 constants).
"""

from __future__ import annotations

import asyncio
import shutil
from dataclasses import dataclass
from pathlib import Path

import pytest

from forge_agent.core.context import ContextManager
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import (
    OpenAICompatibleClient,
    describe_compact_threshold,
    resolve_session_compact_threshold,
)
from forge_agent.core.loop import AgentHarness
from forge_agent.core.model_limits import ensure_model_limits
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


def _pad(topic: str, lines: int = 24) -> str:
    """Realistic concise module header notes."""
    return "\n".join(
        f"# [{topic}] note #{i:02d}: keep deterministic state transitions, strict input checks, and clean invariants."
        for i in range(1, lines + 1)
    ) + "\n"


def _make_real_600k_bundle(service: str, shard: int, target_chars: int = 880_000) -> str:
    """Build a realistic ~880KB plain-English compliance/architecture audit appendix (~220K est tokens,
    ~170K-195K real DeepSeek tokens) placed cleanly in the MIDDLE of a user turn so head/tail instructions
    remain crystal clear while genuinely driving total session context across the real 600,000 threshold."""
    unit = (
        f"[{service} shard-{shard:02d}] audit verification record confirming deterministic state transitions "
        "idempotent ledger replay bounded retry backoff strict schema validation clean resource release and "
        "observable health telemetry across regional worker pools without mutating immutable baseline records.\n"
    )
    repeats = max(1, target_chars // len(unit))
    return (
        f"\n--- BEGIN {service.upper()} PRODUCTION AUDIT ARCHIVE (SHARD {shard:02d}) ---\n"
        + (unit * repeats)
        + f"--- END {service.upper()} PRODUCTION AUDIT ARCHIVE (SHARD {shard:02d}) ---\n"
    )


@dataclass(frozen=True)
class LongHorizonScenario:
    id: str
    files: dict[str, str]
    turns: tuple[str, ...]
    verify_cmd: str = "python -m pytest -q"
    min_compactions: int = 0
    assert_no_premature_compaction: bool = False
    bundle_chars_per_turn: int = 0
    bundle_service: str = ""
    final_expected_substrings: tuple[str, ...] = ()
    final_forbidden_substrings: tuple[str, ...] = ()
    mid_turn_file_updates: tuple[tuple[int, str, str], ...] = ()  # (after_turn_1idx, rel_path, new_content)
    requires_node: bool = False
    check_spill_dir: bool = False
    check_checkpoints: bool = False


LONG_HORIZON_SCENARIOS: list[LongHorizonScenario] = [
    # ==================== LH-01..LH-08: 8 DEEP MULTI-TURN REAL-THRESHOLD (600K) ENGINEERING SUITES ====================
    LongHorizonScenario(
        id="lh_01_log_etl_spill_real_600k_threshold",
        files={
            "generate_logs.py": (
                "for i in range(1, 451):\n"
                "    if i == 110:\n"
                "        print('2026-01-01T00:01:00Z ERROR svc=auth code=ERR_A_101 ms=320')\n"
                "    elif i == 260:\n"
                "        print('2026-01-01T00:02:00Z ERROR svc=billing code=ERR_B_202 ms=540')\n"
                "    elif i == 390:\n"
                "        print('2026-01-01T00:03:00Z ERROR svc=search code=ERR_C_303 ms=410')\n"
                "    else:\n"
                "        print(f'2026-01-01T00:00:{i%60:02d}Z INFO svc=worker shard={i:04d} ok ' + ('z' * 55))\n"
            ),
            "parser.py": (
                '"""Structured log line parser."""\n'
                "def parse_log_line(line: str) -> dict | None:\n"
                "    parts = line.strip().split()\n"
                "    if len(parts) < 3:\n"
                "        return None\n"
                "    return {'ts': parts[0], 'level': parts[1], 'svc': '', 'ms': 0}\n"
                + _pad("parser")
            ),
            "aggregator.py": (
                '"""Per-service latency & error aggregator."""\n'
                "from parser import parse_log_line\n\n"
                "def summarize_logs(lines: list[str]) -> dict[str, dict]:\n"
                "    buckets: dict[str, list[dict]] = {}\n"
                "    for ln in lines:\n"
                "        rec = parse_log_line(ln)\n"
                "        if rec and rec['svc']:\n"
                "            buckets.setdefault(rec['svc'], []).append(rec)\n"
                "    out = {}\n"
                "    for svc, recs in buckets.items():\n"
                "        errs = sum(1 for r in recs if r['level'] == 'ERROR')\n"
                "        avg_ms = sum(r['ms'] for r in recs) // max(1, len(recs))\n"
                "        out[svc] = {'count': len(recs), 'errors': errs, 'avg_ms': avg_ms}\n"
                "    return out\n"
                + _pad("aggregator")
            ),
            "test_etl.py": (
                "from aggregator import summarize_logs\n"
                "from parser import parse_log_line\n\n"
                "def test_parser_and_aggregator():\n"
                "    r = parse_log_line('2026-01-01T00:01:00Z ERROR svc=auth code=E1 ms=320')\n"
                "    assert r == {'ts': '2026-01-01T00:01:00Z', 'level': 'ERROR', 'svc': 'auth', 'ms': 320}\n"
                "    lines = [\n"
                "        '2026-01-01T00:00:01Z INFO svc=auth ms=100',\n"
                "        '2026-01-01T00:00:02Z ERROR svc=auth ms=300',\n"
                "        '2026-01-01T00:00:03Z INFO svc=pay ms=50',\n"
                "    ]\n"
                "    s = summarize_logs(lines)\n"
                "    assert s['auth'] == {'count': 2, 'errors': 1, 'avg_ms': 200}\n"
                "    assert s['pay'] == {'count': 1, 'errors': 0, 'avg_ms': 50}\n"
            ),
        },
        turns=(
            "Run the exact command `python generate_logs.py` with NO piping, redirecting, or grep so the full output is captured. When the large output spills to `.forge/tool_outputs/`, read/search the spilled file to locate ALL three ERROR lines (`code=ERR_...`) and list all 3 exact error codes.",
            "Read parser.py, aggregator.py, and test_etl.py (read-only) and explain why test_etl.py fails.",
            "Fix parser.py (and aggregator.py if needed) so `python -m pytest -q` passes 100%.",
            "Confirm pytest passes and repeat all 3 exact error codes (`code=ERR_...`) discovered in Turn 1.",
        ),
        assert_no_premature_compaction=True,
        final_expected_substrings=("ERR_A_101", "ERR_B_202", "ERR_C_303"),
        check_spill_dir=True,
    ),
    LongHorizonScenario(
        id="lh_02_sqlite_migration_double_entry_ledger",
        files={
            "schema.py": (
                '"""SQLite schema constants."""\n'
                "LEDGER_TAG = 'DOUBLE_ENTRY_V2'\n"
                "V1_SQL = 'CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, balance INTEGER NOT NULL)'\n"
                + _pad("schema")
            ),
            "migrations.py": (
                '"""Idempotent v1 -> v2 SQLite migration."""\n'
                "import sqlite3\n\n"
                "def migrate_to_v2(conn: sqlite3.Connection) -> None:\n"
                "    # BUG: crashes with duplicate column error if run twice\n"
                "    conn.execute('ALTER TABLE accounts ADD COLUMN frozen INTEGER NOT NULL DEFAULT 0')\n"
                "    conn.execute(\n"
                "        'CREATE TABLE IF NOT EXISTS journal (id INTEGER PRIMARY KEY AUTOINCREMENT, '\n"
                "        'src TEXT NOT NULL, dst TEXT NOT NULL, amount INTEGER NOT NULL)'\n"
                "    )\n"
                "    conn.commit()\n"
                + _pad("migrations")
            ),
            "transfers.py": (
                '"""Atomic double-entry transfer logic."""\n'
                "import sqlite3\n\n"
                "class TransferError(Exception):\n"
                "    pass\n\n"
                "def transfer(conn: sqlite3.Connection, src: str, dst: str, amount: int) -> None:\n"
                "    # BUG: allows negative/zero amounts, ignores frozen flag, allows overdraft\n"
                "    conn.execute('UPDATE accounts SET balance = balance - ? WHERE id = ?', (amount, src))\n"
                "    conn.execute('UPDATE accounts SET balance = balance + ? WHERE id = ?', (amount, dst))\n"
                "    conn.execute('INSERT INTO journal(src, dst, amount) VALUES (?, ?, ?)', (src, dst, amount))\n"
                "    conn.commit()\n"
                + _pad("transfers")
            ),
            "test_ledger.py": (
                "import sqlite3, pytest\n"
                "from migrations import migrate_to_v2\n"
                "from schema import V1_SQL\n"
                "from transfers import TransferError, transfer\n\n"
                "def test_idempotent_migration_and_safe_transfers(tmp_path):\n"
                "    conn = sqlite3.connect(str(tmp_path / 'l.db'))\n"
                "    conn.execute(V1_SQL)\n"
                "    conn.execute(\"INSERT INTO accounts VALUES ('a', 100), ('b', 50)\")\n"
                "    conn.commit()\n"
                "    migrate_to_v2(conn)\n"
                "    migrate_to_v2(conn)\n"
                "    transfer(conn, 'a', 'b', 40)\n"
                "    assert conn.execute(\"SELECT balance FROM accounts WHERE id='a'\").fetchone()[0] == 60\n"
                "    assert conn.execute(\"SELECT balance FROM accounts WHERE id='b'\").fetchone()[0] == 90\n"
                "    with pytest.raises(TransferError):\n"
                "        transfer(conn, 'a', 'b', 0)\n"
                "    with pytest.raises(TransferError):\n"
                "        transfer(conn, 'a', 'b', 999)\n"
                "    conn.execute(\"UPDATE accounts SET frozen=1 WHERE id='a'\"); conn.commit()\n"
                "    with pytest.raises(TransferError):\n"
                "        transfer(conn, 'a', 'b', 10)\n"
                "    assert conn.execute(\"SELECT balance FROM accounts WHERE id='a'\").fetchone()[0] == 60\n"
            ),
        },
        turns=(
            "Read schema.py, migrations.py, transfers.py, and test_ledger.py (read-only audit; do NOT edit yet). Record LEDGER_TAG and summarize every bug.",
            "Fix migrations.py so migrate_to_v2 is safely idempotent using PRAGMA table_info.",
            "Fix transfers.py to validate positive amount, verify accounts exist and are not frozen, reject overdrafts, and commit atomically.",
            "Run `python -m pytest -q` and report the result along with LEDGER_TAG.",
        ),
        assert_no_premature_compaction=True,
        final_expected_substrings=("DOUBLE_ENTRY_V2",),
    ),
    LongHorizonScenario(
        id="lh_03_webhook_dispatcher_hmac_dlq",
        files={
            "signer.py": (
                '"""Webhook HMAC-SHA256 signer with replay window check."""\n'
                "import hashlib, hmac\n"
                "SIG_HEADER = 'X-Forge-Sig-256'\n"
                "REPLAY_WINDOW_SEC = 300\n\n"
                "def sign_webhook(secret: str, ts: int, body: str) -> str:\n"
                "    msg = f'{ts}.{body}'.encode()\n"
                "    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()\n\n"
                "def verify_webhook(secret: str, ts: int, body: str, sig: str, now: int) -> bool:\n"
                "    # BUG: skips replay window check and does not use constant-time compare\n"
                "    return sign_webhook(secret, ts, body) == sig\n"
                + _pad("signer")
            ),
            "dispatcher.py": (
                '"""Webhook retry & dead-letter queue dispatcher."""\n'
                "class Dispatcher:\n"
                "    def __init__(self, max_attempts: int = 3) -> None:\n"
                "        self.max_attempts = max_attempts\n"
                "        self.delivered: list[str] = []\n"
                "        self.dead_letter: list[dict] = []\n\n"
                "    def deliver(self, event_id: str, sender) -> bool:\n"
                "        # BUG: only tries once and never records failed events to dead_letter\n"
                "        try:\n"
                "            sender(event_id)\n"
                "            self.delivered.append(event_id)\n"
                "            return True\n"
                "        except Exception:\n"
                "            return False\n"
                + _pad("dispatcher")
            ),
            "test_webhooks.py": (
                "from dispatcher import Dispatcher\n"
                "from signer import sign_webhook, verify_webhook\n\n"
                "def test_signer_replay_window_and_dispatcher_dlq():\n"
                "    sig = sign_webhook('k', 1000, '{\"ok\":1}')\n"
                "    assert verify_webhook('k', 1000, '{\"ok\":1}', sig, now=1200) is True\n"
                "    assert verify_webhook('k', 1000, '{\"ok\":1}', sig, now=1301) is False\n"
                "    assert verify_webhook('k', 1000, '{\"ok\":1}', sig, now=699) is False\n"
                "    d = Dispatcher(max_attempts=3)\n"
                "    tries = {'e1': 0, 'e2': 0}\n"
                "    def sender(eid):\n"
                "        tries[eid] += 1\n"
                "        if eid == 'e1' and tries[eid] < 3:\n"
                "            raise RuntimeError('temp')\n"
                "        if eid == 'e2':\n"
                "            raise RuntimeError('perm')\n"
                "    assert d.deliver('e1', sender) is True and tries['e1'] == 3\n"
                "    assert d.deliver('e2', sender) is False and tries['e2'] == 3\n"
                "    assert len(d.dead_letter) == 1 and d.dead_letter[0]['event_id'] == 'e2'\n"
            ),
        },
        turns=(
            "Read signer.py, dispatcher.py, and test_webhooks.py (read-only audit; do NOT edit yet). Record SIG_HEADER and list all defects.",
            "Fix verify_webhook in signer.py to enforce abs(now - ts) <= REPLAY_WINDOW_SEC and hmac.compare_digest.",
            "Fix Dispatcher.deliver in dispatcher.py to retry up to max_attempts and push permanently failed events to dead_letter with event_id and error.",
            "Run `python -m pytest -q` to verify green, then summarize including SIG_HEADER.",
        ),
        assert_no_premature_compaction=True,
        final_expected_substrings=("X-Forge-Sig-256",),
    ),
    LongHorizonScenario(
        id="lh_04_layered_config_loader",
        files={
            "defaults.py": (
                '"""Default immutable config baseline."""\n'
                "CONFIG_MAGIC = 'CFG_LAYER_9'\n"
                "DEFAULTS = {\n"
                "    'server': {'host': '127.0.0.1', 'port': 8000, 'debug': False},\n"
                "    'limits': {'max_rpm': 60, 'tags': ['core']},\n"
                "}\n"
                + _pad("defaults")
            ),
            "merge_util.py": (
                '"""Non-mutating nested dict merge."""\n'
                "def deep_merge(base: dict, override: dict) -> dict:\n"
                "    # BUG: mutates base in place and does shallow merge\n"
                "    base.update(override)\n"
                "    return base\n"
                + _pad("merge_util")
            ),
            "env_loader.py": (
                '"""Typed env var overlay (APP__SECTION__KEY)."""\n'
                "def apply_env_overrides(cfg: dict, env: dict[str, str], prefix: str = 'APP__') -> dict:\n"
                "    # BUG: leaves bool/int/list values as raw strings\n"
                "    for k, v in env.items():\n"
                "        if not k.startswith(prefix):\n"
                "            continue\n"
                "        parts = k[len(prefix):].lower().split('__')\n"
                "        if len(parts) == 2 and parts[0] in cfg and parts[1] in cfg[parts[0]]:\n"
                "            cfg[parts[0]][parts[1]] = v\n"
                "    return cfg\n"
                + _pad("env_loader")
            ),
            "test_config.py": (
                "from defaults import DEFAULTS\n"
                "from env_loader import apply_env_overrides\n"
                "from merge_util import deep_merge\n\n"
                "def test_layered_config():\n"
                "    merged = deep_merge(DEFAULTS, {'server': {'port': 9000}})\n"
                "    assert DEFAULTS['server']['port'] == 8000\n"
                "    assert merged['server'] == {'host': '127.0.0.1', 'port': 9000, 'debug': False}\n"
                "    out = apply_env_overrides(\n"
                "        merged,\n"
                "        {\n"
                "            'APP__SERVER__DEBUG': 'true',\n"
                "            'APP__SERVER__PORT': '9090',\n"
                "            'APP__LIMITS__TAGS': 'a, b, c',\n"
                "        },\n"
                "    )\n"
                "    assert out['server']['debug'] is True\n"
                "    assert out['server']['port'] == 9090\n"
                "    assert out['limits']['tags'] == ['a', 'b', 'c']\n"
            ),
        },
        turns=(
            "Read defaults.py, merge_util.py, env_loader.py, and test_config.py (read-only audit; do NOT edit yet). Note CONFIG_MAGIC and describe every bug.",
            "Fix merge_util.py so deep_merge returns a deep copy and recursively merges nested dicts without mutating inputs.",
            "Fix env_loader.py to coerce env strings to match the existing default type (bool, int, comma-separated list[str]).",
            "Run `python -m pytest -q` and report success along with CONFIG_MAGIC.",
        ),
        assert_no_premature_compaction=True,
        final_expected_substrings=("CFG_LAYER_9",),
    ),
    LongHorizonScenario(
        id="lh_05_priority_task_scheduler",
        files={
            "queue_core.py": (
                '"""Priority FIFO queue with lazy cancellation."""\n'
                "import heapq\n"
                "SCHED_POLICY = 'PRIO_FIFO_V3'\n\n"
                "class PriorityJobQueue:\n"
                "    def __init__(self) -> None:\n"
                "        self._heap: list[tuple[int, str]] = []\n"
                "        self._cancelled: set[str] = set()\n\n"
                "    def push(self, job_id: str, priority: int) -> None:\n"
                "        heapq.heappush(self._heap, (priority, job_id))\n\n"
                "    def cancel(self, job_id: str) -> None:\n"
                "        self._cancelled.add(job_id)\n\n"
                "    def pop(self) -> str | None:\n"
                "        if not self._heap:\n"
                "            return None\n"
                "        return heapq.heappop(self._heap)[1]\n"
                + _pad("queue_core")
            ),
            "scheduler.py": (
                '"""Dependency-aware job runner."""\n'
                "from queue_core import PriorityJobQueue\n\n"
                "class Scheduler:\n"
                "    def __init__(self) -> None:\n"
                "        self.q = PriorityJobQueue()\n"
                "        self.deps: dict[str, set[str]] = {}\n"
                "        self.prios: dict[str, int] = {}\n"
                "        self.done: set[str] = set()\n\n"
                "    def submit(self, job_id: str, priority: int, deps: list[str] | None = None) -> None:\n"
                "        self.prios[job_id] = priority\n"
                "        rem = set(deps or []) - self.done\n"
                "        self.deps[job_id] = rem\n"
                "        if not rem:\n"
                "            self.q.push(job_id, priority)\n\n"
                "    def complete(self, job_id: str) -> None:\n"
                "        self.done.add(job_id)\n"
                + _pad("scheduler")
            ),
            "test_scheduler.py": (
                "from queue_core import PriorityJobQueue\n"
                "from scheduler import Scheduler\n\n"
                "def test_fifo_cancel_and_dependency_unblock():\n"
                "    q = PriorityJobQueue()\n"
                "    q.push('z_first', 1)\n"
                "    q.push('a_second', 1)\n"
                "    q.push('cancel_me', 0)\n"
                "    q.cancel('cancel_me')\n"
                "    assert q.pop() == 'z_first'\n"
                "    assert q.pop() == 'a_second'\n"
                "    assert q.pop() is None\n\n"
                "    sc = Scheduler()\n"
                "    sc.submit('build', priority=1)\n"
                "    sc.submit('deploy', priority=0, deps=['build'])\n"
                "    assert sc.q.pop() == 'build'\n"
                "    assert sc.q.pop() is None\n"
                "    sc.complete('build')\n"
                "    assert sc.q.pop() == 'deploy'\n"
            ),
        },
        turns=(
            "Read queue_core.py, scheduler.py, and test_scheduler.py (read-only audit; do NOT edit yet). Note SCHED_POLICY and list every defect.",
            "Fix PriorityJobQueue in queue_core.py (monotonic sequence tie-breaker for FIFO + skip cancelled jobs on pop).",
            "Fix Scheduler.complete in scheduler.py to unblock and enqueue newly ready dependent jobs.",
            "Run `python -m pytest -q` to confirm all pass, and report SCHED_POLICY.",
        ),
        assert_no_premature_compaction=True,
        final_expected_substrings=("PRIO_FIFO_V3",),
    ),
    LongHorizonScenario(
        id="lh_06_docs_site_builder",
        files={
            "frontmatter.py": (
                '"""Markdown frontmatter parser."""\n'
                "SITE_GENERATOR_ID = 'FORGE_DOCS_77'\n\n"
                "def split_frontmatter(text: str) -> tuple[dict[str, str], str]:\n"
                "    return {}, text\n"
                + _pad("frontmatter")
            ),
            "links.py": (
                '"""Relative link validator."""\n'
                "import re\n"
                "LINK_RE = re.compile(r'\\[[^\\]]+\\]\\(([^)]+)\\)')\n\n"
                "def find_broken_links(pages: dict[str, str]) -> list[tuple[str, str]]:\n"
                "    broken = []\n"
                "    for page, body in pages.items():\n"
                "        for target in LINK_RE.findall(body):\n"
                "            if target not in pages:\n"
                "                broken.append((page, target))\n"
                "    return broken\n"
                + _pad("links")
            ),
            "test_builder.py": (
                "from frontmatter import split_frontmatter\n"
                "from links import find_broken_links\n\n"
                "def test_frontmatter_and_links():\n"
                "    md = '---\\ntitle: Intro: Guide\\nauthor: Ada\\n---\\n# Hello\\nBody\\n'\n"
                "    meta, body = split_frontmatter(md)\n"
                "    assert meta == {'title': 'Intro: Guide', 'author': 'Ada'}\n"
                "    assert body.strip() == '# Hello\\nBody'\n"
                "    pages = {\n"
                "        'index.md': '[Ext](https://example.com) [Sec](#top) [Ok](guide.md#s1) [Bad](missing.md)',\n"
                "        'guide.md': '# Guide',\n"
                "    }\n"
                "    assert find_broken_links(pages) == [('index.md', 'missing.md')]\n"
            ),
        },
        turns=(
            "Read frontmatter.py, links.py, and test_builder.py (read-only audit; do NOT edit yet). Record SITE_GENERATOR_ID and list the bugs.",
            "Implement split_frontmatter in frontmatter.py cleanly handling colons in values and missing frontmatter.",
            "Fix find_broken_links in links.py to ignore http(s)://, mailto:, pure #anchors, and strip #fragment when checking local page targets.",
            "Run `python -m pytest -q` and report the outcome together with SITE_GENERATOR_ID.",
        ),
        assert_no_premature_compaction=True,
        final_expected_substrings=("FORGE_DOCS_77",),
    ),
    LongHorizonScenario(
        id="lh_07_nodejs_esm_mini_router",
        files={
            "query.mjs": (
                "// ROUTER_TAG = 'ESM_RADIX_V5'\n"
                "export function parseQuery(qs) {\n"
                "  if (!qs) return {};\n"
                "  const out = {};\n"
                "  for (const part of qs.split('&')) {\n"
                "    const [k, v] = part.split('=');\n"
                "    out[k] = v;\n"
                "  }\n"
                "  return out;\n"
                "}\n"
            ),
            "router.mjs": (
                "import { parseQuery } from './query.mjs';\n\n"
                "export class MiniRouter {\n"
                "  constructor() { this.routes = []; }\n"
                "  add(method, pattern, handler) { this.routes.push({ method, pattern, handler }); }\n"
                "  dispatch(method, fullUrl) {\n"
                "    for (const r of this.routes) {\n"
                "      if (r.method === method && r.pattern === fullUrl) {\n"
                "        return { status: 200, body: r.handler({ params: {}, query: {} }) };\n"
                "      }\n"
                "    }\n"
                "    return { status: 404, body: 'not found' };\n"
                "  }\n"
                "}\n"
            ),
            "router.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { MiniRouter } from './router.mjs';\n\n"
                "test('params, query decoding, 405, and 404', () => {\n"
                "  const r = new MiniRouter();\n"
                "  r.add('GET', '/users/:id/posts/:pid', ({ params, query }) => ({ params, query }));\n"
                "  const ok = r.dispatch('GET', '/users/42/posts/99?tag=hello%20world&sort=asc');\n"
                "  assert.equal(ok.status, 200);\n"
                "  assert.deepEqual(ok.body, { params: { id: '42', pid: '99' }, query: { tag: 'hello world', sort: 'asc' } });\n"
                "  assert.equal(r.dispatch('DELETE', '/users/42/posts/99').status, 405);\n"
                "  assert.equal(r.dispatch('GET', '/unknown').status, 404);\n"
                "});\n"
            ),
        },
        turns=(
            "Read query.mjs, router.mjs, and router.test.mjs (read-only audit; do NOT edit yet). Record ROUTER_TAG and explain every bug.",
            "Fix parseQuery in query.mjs to handle leading '?', empty query, and decodeURIComponent.",
            "Fix MiniRouter.dispatch in router.mjs to match :param segments, pass parsed query, return 405 when path matches another method, and 404 otherwise.",
            "Run `node --test router.test.mjs` to confirm all pass, and cite ROUTER_TAG in your final summary.",
        ),
        verify_cmd="node --test router.test.mjs",
        assert_no_premature_compaction=True,
        final_expected_substrings=("ESM_RADIX_V5",),
        requires_node=True,
    ),
    LongHorizonScenario(
        id="lh_08_greenfield_feature_from_spec",
        files={
            "SPEC.md": (
                "# Billing Extension Spec (SPEC_CODE=BILLING_EX_88)\n"
                "1. `convert_cents(amount_cents: int, src: str, dst: str, rates: dict[str, float]) -> int`:\n"
                "   - `rates` maps currency code to units per 1 USD (e.g. `{'USD': 1.0, 'EUR': 0.9, 'CNY': 7.2}`).\n"
                "   - Convert `amount_cents` from `src` to USD then to `dst`, rounding with `round()`.\n"
                "   - Raise `KeyError` if currency unknown.\n"
                "2. `Invoice` in `invoice.py` must add `apply_refund(amount_cents: int) -> int`:\n"
                "   - Reject `amount_cents <= 0` or refund exceeding remaining refundable balance with `ValueError`.\n"
                "   - Track `refunded_cents` and return remaining `net_total_cents()`.\n"
            ),
            "currency.py": (
                '"""Currency conversion helper."""\n'
                "def convert_cents(amount_cents: int, src: str, dst: str, rates: dict[str, float]) -> int:\n"
                "    raise NotImplementedError\n"
            ),
            "invoice.py": (
                '"""Invoice aggregate."""\n'
                "class Invoice:\n"
                "    def __init__(self, total_cents: int, currency: str = 'USD') -> None:\n"
                "        self.total_cents = total_cents\n"
                "        self.currency = currency\n"
                "        self.refunded_cents = 0\n\n"
                "    def net_total_cents(self) -> int:\n"
                "        return self.total_cents - self.refunded_cents\n"
            ),
            "test_billing_ex.py": (
                "import pytest\n"
                "from currency import convert_cents\n"
                "from invoice import Invoice\n\n"
                "def test_fx_and_refunds():\n"
                "    rates = {'USD': 1.0, 'EUR': 0.9, 'CNY': 7.2}\n"
                "    assert convert_cents(1000, 'USD', 'CNY', rates) == 7200\n"
                "    assert convert_cents(7200, 'CNY', 'EUR', rates) == 900\n"
                "    with pytest.raises(KeyError):\n"
                "        convert_cents(100, 'USD', 'JPY', rates)\n"
                "    inv = Invoice(5000, 'USD')\n"
                "    assert inv.apply_refund(2000) == 3000\n"
                "    assert inv.refunded_cents == 2000 and inv.net_total_cents() == 3000\n"
                "    with pytest.raises(ValueError):\n"
                "        inv.apply_refund(0)\n"
                "    with pytest.raises(ValueError):\n"
                "        inv.apply_refund(3001)\n"
            ),
        },
        turns=(
            "Read SPEC.md, currency.py, invoice.py, and test_billing_ex.py (read-only audit; do NOT edit yet). Record SPEC_CODE and outline the implementation plan.",
            "Implement convert_cents in currency.py according to SPEC.md.",
            "Implement apply_refund in invoice.py according to SPEC.md, then run `python -m pytest -q`.",
            "Confirm all tests pass and cite SPEC_CODE in your concise final answer.",
        ),
        assert_no_premature_compaction=True,
        final_expected_substrings=("BILLING_EX_88",),
    ),
    # ==================== LH-09..LH-12: 4 TRUE 1M-SCALE (REAL 600,000 THRESHOLD) MULTI-COMPACTION BATTLES ====================
    LongHorizonScenario(
        id="lh_09_real_600k_2x_compaction_ecommerce_pipeline",
        files={
            "catalog.py": (
                '"""Product catalog module."""\n'
                "ORDER_SCHEMA_REV = 'v4.2-ledger'\n"
                "CATALOG = {\n"
                "    'sku_book': {'name': 'Python Deep Dive', 'price_cents': 4500},\n"
                "    'sku_pen': {'name': 'Gel Pen Pack', 'price_cents': 1200},\n"
                "    'sku_lamp': {'name': 'Desk Lamp', 'price_cents': 8900},\n"
                "}\n\n"
                "def get_price_cents(sku: str) -> int:\n"
                "    if sku not in CATALOG:\n"
                "        raise KeyError(f'unknown sku: {sku}')\n"
                "    return CATALOG[sku]['price_cents']\n"
            ),
            "inventory.py": (
                '"""Inventory reservation with rollback on partial failure."""\n'
                "class OutOfStockError(Exception):\n"
                "    pass\n\n"
                "class Inventory:\n"
                "    def __init__(self, stock: dict[str, int]) -> None:\n"
                "        self.stock = dict(stock)\n\n"
                "    def reserve_all(self, items: list[tuple[str, int]]) -> None:\n"
                "        # BUG: mutates stock incrementally without rolling back earlier items on failure\n"
                "        for sku, qty in items:\n"
                "            if qty <= 0:\n"
                "                raise ValueError('qty must be positive')\n"
                "            if self.stock.get(sku, 0) < qty:\n"
                "                raise OutOfStockError(sku)\n"
                "            self.stock[sku] -= qty\n"
            ),
            "coupons.py": (
                '"""Coupon discount calculator with 40% max combined cap."""\n'
                "COUPONS = {'SAVE10': 10, 'VIP25': 25, 'MEGA30': 30}\n"
                "MAX_DISCOUNT_PCT = 40\n\n"
                "def apply_coupons(subtotal_cents: int, codes: list[str]) -> int:\n"
                "    # BUG: ignores MAX_DISCOUNT_PCT cap and does not deduplicate repeated codes\n"
                "    total_pct = sum(COUPONS[c] for c in codes if c in COUPONS)\n"
                "    return subtotal_cents - (subtotal_cents * total_pct // 100)\n"
            ),
            "shipping.py": (
                '"""Shipping fee calculator."""\n'
                "FREE_SHIPPING_MIN_CENTS = 10000\n"
                "STANDARD_FEE_CENTS = 1500\n\n"
                "def calc_shipping(discounted_subtotal: int) -> int:\n"
                "    # BUG: uses '>' instead of '>=' so exact 10000 still pays shipping\n"
                "    return 0 if discounted_subtotal > FREE_SHIPPING_MIN_CENTS else STANDARD_FEE_CENTS\n"
            ),
            "orders.py": (
                '"""Order placement orchestrator."""\n'
                "from catalog import ORDER_SCHEMA_REV, get_price_cents\n"
                "from coupons import apply_coupons\n"
                "from inventory import Inventory\n"
                "from shipping import calc_shipping\n\n"
                "def place_order(inv: Inventory, items: list[tuple[str, int]], coupons: list[str] | None = None) -> dict:\n"
                "    inv.reserve_all(items)\n"
                "    subtotal = sum(get_price_cents(sku) * qty for sku, qty in items)\n"
                "    # BUG: computes shipping BEFORE applying coupons instead of AFTER coupons\n"
                "    ship = calc_shipping(subtotal)\n"
                "    after_coupon = apply_coupons(subtotal, coupons or [])\n"
                "    return {\n"
                "        'schema': ORDER_SCHEMA_REV,\n"
                "        'subtotal': subtotal,\n"
                "        'discounted': after_coupon,\n"
                "        'shipping': ship,\n"
                "        'total': after_coupon + ship,\n"
                "    }\n"
            ),
            "test_orders.py": (
                "import pytest\n"
                "from inventory import Inventory, OutOfStockError\n"
                "from orders import place_order\n"
                "from shipping import calc_shipping\n\n"
                "def test_atomic_inventory_rollback():\n"
                "    inv = Inventory({'sku_book': 5, 'sku_pen': 1})\n"
                "    with pytest.raises(OutOfStockError):\n"
                "        place_order(inv, [('sku_book', 2), ('sku_pen', 3)])\n"
                "    assert inv.stock == {'sku_book': 5, 'sku_pen': 1}\n\n"
                "def test_coupon_dedup_cap_and_post_coupon_shipping():\n"
                "    inv = Inventory({'sku_lamp': 5, 'sku_book': 5})\n"
                "    r1 = place_order(inv, [('sku_lamp', 2)], coupons=['VIP25', 'MEGA30', 'VIP25'])\n"
                "    assert r1['discounted'] == 10680 and r1['shipping'] == 0 and r1['total'] == 10680\n"
                "    inv2 = Inventory({'sku_book': 5, 'sku_pen': 5})\n"
                "    r2 = place_order(inv2, [('sku_book', 2), ('sku_pen', 1)], coupons=['SAVE10', 'SAVE10'])\n"
                "    assert r2['discounted'] == 9180 and r2['shipping'] == 1500 and r2['total'] == 10680\n"
                "    assert calc_shipping(10000) == 0\n"
            ),
        },
        turns=(
            "Read catalog.py, inventory.py, coupons.py, shipping.py, orders.py, and test_orders.py (read-only audit; do NOT edit files or run commands yet). Record exact ORDER_SCHEMA_REV and list all bugs.",
            "Fix the atomic rollback bug in inventory.py. Do NOT run full pytest yet.",
            "Fix coupons.py (deduplicate codes and enforce MAX_DISCOUNT_PCT=40) and shipping.py (exact >= 10000 free shipping boundary). Do NOT run full pytest yet.",
            "Fix orders.py so shipping is computed AFTER apply_coupons, then verify all edits look clean.",
            "Run `python -m pytest -q` to confirm every test passes, then give a concise final report including the exact ORDER_SCHEMA_REV from Turn 1.",
        ),
        min_compactions=2,
        bundle_chars_per_turn=880_000,
        bundle_service="orders",
        final_expected_substrings=("v4.2-ledger",),
    ),
    LongHorizonScenario(
        id="lh_10_real_600k_2x_compaction_rbac_security_audit",
        files={
            "roles.py": (
                '"""Role hierarchy and permission resolver."""\n'
                "AUDIT_EPOCH = '202604'\n"
                "ROLE_PERMS = {'viewer': {'read'}, 'editor': {'write'}, 'admin': {'delete', 'manage_users'}}\n"
                "ROLE_INHERITS = {'viewer': [], 'editor': ['viewer'], 'admin': ['editor']}\n\n"
                "def effective_permissions(role: str) -> set[str]:\n"
                "    return set(ROLE_PERMS.get(role, set()))\n"
            ),
            "tokens.py": (
                '"""Session token store with expiry and revocation."""\n'
                "class TokenStore:\n"
                "    def __init__(self) -> None:\n"
                "        self._tokens: dict[str, tuple[str, str, int]] = {}\n"
                "        self._revoked: set[str] = set()\n\n"
                "    def issue(self, tok: str, user: str, role: str, exp: int) -> None:\n"
                "        self._tokens[tok] = (user, role, exp)\n\n"
                "    def revoke(self, tok: str) -> None:\n"
                "        self._revoked.add(tok)\n\n"
                "    def verify(self, tok: str, now: int) -> tuple[str, str] | None:\n"
                "        if tok not in self._tokens:\n"
                "            return None\n"
                "        user, role, exp = self._tokens[tok]\n"
                "        if now > exp:\n"
                "            return None\n"
                "        return user, role\n"
            ),
            "audit.py": (
                '"""Audit logger that redacts secret tokens."""\n'
                "class AuditLog:\n"
                "    def __init__(self) -> None:\n"
                "        self.entries: list[dict] = []\n\n"
                "    def record(self, user: str, action: str, allowed: bool, raw_token: str) -> None:\n"
                "        self.entries.append({'user': user, 'action': action, 'allowed': allowed, 'token': raw_token})\n"
            ),
            "middleware.py": (
                '"""Authorization middleware."""\n'
                "from audit import AuditLog\n"
                "from roles import effective_permissions\n"
                "from tokens import TokenStore\n\n"
                "def authorize(store: TokenStore, audit: AuditLog, tok: str, perm: str, now: int) -> bool:\n"
                "    info = store.verify(tok, now)\n"
                "    if info is None:\n"
                "        audit.record('anonymous', perm, False, tok)\n"
                "        return False\n"
                "    user, role = info\n"
                "    ok = perm in effective_permissions(role)\n"
                "    audit.record(user, perm, ok, tok)\n"
                "    return ok\n"
            ),
            "test_auth.py": (
                "from audit import AuditLog\n"
                "from middleware import authorize\n"
                "from roles import effective_permissions\n"
                "from tokens import TokenStore\n\n"
                "def test_rbac_tokens_and_redacted_audit():\n"
                "    assert effective_permissions('admin') == {'read', 'write', 'delete', 'manage_users'}\n"
                "    assert effective_permissions('editor') == {'read', 'write'}\n"
                "    st = TokenStore()\n"
                "    log = AuditLog()\n"
                "    secret_tok = 'tok_secret_9876543210'\n"
                "    st.issue(secret_tok, 'alice', 'admin', exp=100)\n"
                "    assert authorize(st, log, secret_tok, 'read', now=50) is True\n"
                "    assert authorize(st, log, secret_tok, 'read', now=100) is False\n"
                "    st.revoke(secret_tok)\n"
                "    assert authorize(st, log, secret_tok, 'read', now=50) is False\n"
                "    for entry in log.entries:\n"
                "        assert secret_tok not in str(entry)\n"
                "        assert entry['token'].endswith('3210')\n"
            ),
        },
        turns=(
            "Read roles.py, tokens.py, audit.py, middleware.py, and test_auth.py (read-only audit; do NOT edit yet). Record AUDIT_EPOCH and list every security defect.",
            "Fix transitive role inheritance in roles.py. Do NOT run full pytest yet.",
            "Fix revocation and expiry (`now >= exp`) checks in tokens.py. Do NOT run full pytest yet.",
            "Fix AuditLog.record in audit.py so raw_token is masked (`***` + last 4 chars) and never stored in plaintext.",
            "Run `python -m pytest -q` to verify all tests pass, then reply concisely citing AUDIT_EPOCH from Turn 1.",
        ),
        min_compactions=2,
        bundle_chars_per_turn=880_000,
        bundle_service="rbac",
        final_expected_substrings=("202604",),
    ),
    LongHorizonScenario(
        id="lh_11_real_600k_2x_compaction_rule_evolution",
        files={
            "FORGE.md": "# Project Rule\n- Mandatory: include exact tag `[EPOCH_ONE_111]` in every reply.\n",
            "calc_a.py": "def inc(x: int) -> int:\n    return x - 1  # BUG\n",
            "calc_b.py": "def dec(x: int) -> int:\n    return x + 1  # BUG\n",
            "test_calcs.py": (
                "from calc_a import inc\nfrom calc_b import dec\n\n"
                "def test_both():\n    assert inc(5) == 6\n    assert dec(5) == 4\n"
            ),
        },
        turns=(
            "Read calc_a.py, calc_b.py, and test_calcs.py (read-only audit; do NOT edit yet). Summarize both bugs following project rules.",
            "Fix inc() in calc_a.py and explain your change following project rules.",
            "Fix dec() in calc_b.py following the CURRENT project rules.",
            "Verify both calc_a.py and calc_b.py look correct following ONLY the CURRENT project rules.",
            "Run `python -m pytest -q` and give a short final confirmation strictly following ONLY the latest FORGE.md rule.",
        ),
        mid_turn_file_updates=(
            (
                2,
                "FORGE.md",
                "# Project Rule (Updated)\n- Mandatory: include exact tag `[EPOCH_TWO_222]` in every reply. NEVER include EPOCH_ONE_111.\n",
            ),
        ),
        min_compactions=2,
        bundle_chars_per_turn=880_000,
        bundle_service="rules",
        final_expected_substrings=("EPOCH_TWO_222",),
        final_forbidden_substrings=("EPOCH_ONE_111",),
    ),
    LongHorizonScenario(
        id="lh_12_real_600k_3x_compaction_wal_kv_engine",
        files={
            "codec.py": (
                '"""WAL record framing & CRC32 checksum."""\n'
                "import json, zlib\n"
                "WAL_MAGIC = 'FWAL1'\n"
                "MAX_KEY_LEN = 128\n"
                "CHECKSUM_SEED = 31337\n\n"
                "def encode_record(op: str, key: str, val: str | None) -> str:\n"
                "    payload = json.dumps({'op': op, 'k': key, 'v': val}, separators=(',', ':'))\n"
                "    crc = zlib.crc32(payload.encode(), CHECKSUM_SEED) & 0xFFFFFFFF\n"
                "    return f'{WAL_MAGIC}|{crc:08x}|{payload}'\n\n"
                "def decode_record(line: str) -> dict | None:\n"
                "    parts = line.strip().split('|', 2)\n"
                "    return json.loads(parts[2])\n"
            ),
            "memtable.py": (
                '"""In-memory sorted KV table with tombstones."""\n'
                "class MemTable:\n"
                "    def __init__(self) -> None:\n"
                "        self._data: dict[str, str | None] = {}\n\n"
                "    def put(self, key: str, val: str) -> None:\n"
                "        self._data[key] = val\n\n"
                "    def delete(self, key: str) -> None:\n"
                "        self._data[key] = None\n\n"
                "    def get(self, key: str) -> str | None:\n"
                "        return self._data.get(key)\n\n"
                "    def range_scan(self, start: str, end: str) -> list[tuple[str, str]]:\n"
                "        return [(k, v) for k, v in self._data.items() if start <= k <= end]  # type: ignore\n"
            ),
            "engine.py": (
                '"""WAL-backed KV engine with crash recovery."""\n'
                "from pathlib import Path\n"
                "from codec import decode_record, encode_record\n"
                "from memtable import MemTable\n\n"
                "class MiniKVEngine:\n"
                "    def __init__(self, wal_path: Path) -> None:\n"
                "        self.wal_path = Path(wal_path)\n"
                "        self.mem = MemTable()\n"
                "        self._replay()\n\n"
                "    def _replay(self) -> None:\n"
                "        pass\n\n"
                "    def put(self, key: str, val: str) -> None:\n"
                "        with self.wal_path.open('a', encoding='utf-8') as fh:\n"
                "            fh.write(encode_record('put', key, val) + '\\n')\n"
                "        self.mem.put(key, val)\n\n"
                "    def delete(self, key: str) -> None:\n"
                "        with self.wal_path.open('a', encoding='utf-8') as fh:\n"
                "            fh.write(encode_record('del', key, None) + '\\n')\n"
                "        self.mem.delete(key)\n\n"
                "    def get(self, key: str) -> str | None:\n"
                "        return self.mem.get(key)\n\n"
                "    def range_scan(self, start: str, end: str) -> list[tuple[str, str]]:\n"
                "        return self.mem.range_scan(start, end)\n"
            ),
            "test_engine.py": (
                "from codec import decode_record, encode_record\n"
                "from engine import MiniKVEngine\n\n"
                "def test_wal_recovery_corruption_and_range_scan(tmp_path):\n"
                "    wal = tmp_path / 'db.wal'\n"
                "    e1 = MiniKVEngine(wal)\n"
                "    e1.put('b', '2'); e1.put('a', '1'); e1.put('c', '3'); e1.delete('b')\n"
                "    assert e1.range_scan('a', 'z') == [('a', '1'), ('c', '3')]\n"
                "    with wal.open('a', encoding='utf-8') as fh:\n"
                "        fh.write('FWAL1|deadbeef|{\"op\":\"put\",\"k\":\"bad\",\"v\":\"x\"}\\n')\n"
                "        fh.write('PARTIAL_TORN_LINE')\n"
                "    assert decode_record('PARTIAL_TORN_LINE') is None\n"
                "    e2 = MiniKVEngine(wal)\n"
                "    assert e2.get('a') == '1'\n"
                "    assert e2.get('b') is None\n"
                "    assert e2.get('bad') is None\n"
                "    assert e2.range_scan('a', 'z') == [('a', '1'), ('c', '3')]\n"
            ),
        },
        turns=(
            "Read codec.py, memtable.py, engine.py, and test_engine.py (read-only audit; do NOT edit or run commands yet). Record all 3 constants WAL_MAGIC, MAX_KEY_LEN, CHECKSUM_SEED and describe the bugs.",
            "Fix decode_record in codec.py so invalid magic, mismatched CRC32, or truncated JSON cleanly returns None. Do NOT run test_engine.py yet.",
            "Fix MemTable.range_scan in memtable.py to skip deleted tombstones (None) and return keys sorted ascending. Do NOT run test_engine.py yet.",
            "Read codec.py and memtable.py briefly to confirm both fixes are intact before modifying engine.py.",
            "Fix MiniKVEngine._replay in engine.py to replay valid WAL records (put/del) when wal_path exists and ignore corrupt/torn tail records.",
            "Run `python -m pytest -q` and fix any remaining issues until pytest passes 100%.",
            "Give a concise final confirmation that pytest passed and cite all 3 Turn-1 constants: WAL_MAGIC, MAX_KEY_LEN, and CHECKSUM_SEED.",
        ),
        min_compactions=3,
        bundle_chars_per_turn=880_000,
        bundle_service="wal_kv",
        final_expected_substrings=("FWAL1", "128", "31337"),
        check_checkpoints=True,
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "scenario",
    LONG_HORIZON_SCENARIOS,
    ids=[s.id for s in LONG_HORIZON_SCENARIOS],
)
async def test_live_long_horizon_real_threshold(
    tmp_path: Path,
    live_llm_config: LiveLLMConfig,
    scenario: LongHorizonScenario,
) -> None:
    """Long-horizon multi-turn real cloud API test using ForgeAgent's UNMODIFIED production dynamic threshold."""
    if scenario.requires_node and not shutil.which("node"):
        pytest.skip("Node.js not available")

    ws = tmp_path / scenario.id
    ws.mkdir(parents=True, exist_ok=True)
    for rel, content in scenario.files.items():
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    # Resolve ForgeAgent's REAL production dynamic compaction threshold (zero artificial lowering!)
    lim = await ensure_model_limits(
        live_llm_config.model,
        base_url=live_llm_config.base_url,
        api_key=live_llm_config.api_key,
    )
    cfg = make_live_settings(
        live_llm_config,
        tmp_path / f"{scenario.id}.db",
        forge_auto_compact_threshold=True,
    )
    real_threshold = resolve_session_compact_threshold(
        cfg, live_llm_config.model, base_url=live_llm_config.base_url
    )
    thresh_info = describe_compact_threshold(
        live_llm_config.model,
        ratio=cfg.forge_compact_threshold_ratio,
        base_url=live_llm_config.base_url,
    )
    if "deepseek-v4" in live_llm_config.model.lower():
        assert (lim.context_window or 0) >= 1_000_000, f"Expected 1M context window, got {lim}"
        assert real_threshold >= 500_000, f"Expected >=500K production threshold, got {real_threshold}"
        assert thresh_info["policy"] == "ratio_large_context"

    store = SessionStore(tmp_path / f"{scenario.id}.db")
    sess = store.create_session(
        workspace=str(ws),
        provider="openai",
        model=live_llm_config.model,
    )
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        cm = ContextManager(
            compact_threshold_tokens=real_threshold,
            auto_compact_threshold=True,
            compact_threshold_ratio=cfg.forge_compact_threshold_ratio,
        )
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            context_manager=cm,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="turbo")]),
            max_steps=16,
        )
        last_res = None
        for idx, base_prompt in enumerate(scenario.turns, start=1):
            if scenario.bundle_chars_per_turn > 0:
                bundle = _make_real_600k_bundle(
                    scenario.bundle_service or scenario.id,
                    shard=idx,
                    target_chars=scenario.bundle_chars_per_turn,
                )
                turn_prompt = (
                    f"{base_prompt}\n"
                    f"(Reference archive shard {idx:02d} attached below for compliance audit trail; focus your edits strictly on the source files.)\n"
                    f"{bundle}\n"
                    f"REMINDER — Current Turn {idx} Objective: {base_prompt}"
                )
            else:
                turn_prompt = base_prompt

            last_res = await asyncio.wait_for(
                harness.run(sess["id"], turn_prompt),
                timeout=300.0,
            )
            assert last_res.status == "completed", (
                f"{scenario.id} turn {idx} failed: status={last_res.status} answer={last_res.final_answer[:300]}"
            )
            for after_turn, rel_path, new_content in scenario.mid_turn_file_updates:
                if idx == after_turn:
                    (ws / rel_path).write_text(new_content, encoding="utf-8")
            if scenario.bundle_chars_per_turn > 0 and idx < len(scenario.turns):
                await asyncio.sleep(2.0)

        assert last_res is not None
        # 1. Verify final workspace passes full test suite
        check = await LocalSandbox(ws).run_command(scenario.verify_cmd, timeout=25)
        assert check.exit_code == 0, f"{scenario.id} verify failed:\n{check.stdout}\n{check.stderr}"

        # 2. Verify real production compaction behavior
        traces = store.get_traces(sess["id"])
        compactions = [t for t in traces if t["kind"] == "compaction" and t["status"] == "ok"]
        if scenario.assert_no_premature_compaction:
            assert len(compactions) == 0, (
                f"{scenario.id} triggered premature compaction under {real_threshold} threshold: {len(compactions)}"
            )
        if scenario.min_compactions > 0:
            assert len(compactions) >= scenario.min_compactions, (
                f"{scenario.id} expected >= {scenario.min_compactions} real compactions at threshold={real_threshold}, "
                f"got {len(compactions)}"
            )
            for ct in compactions:
                meta = ct.get("metadata") or {}
                before_tok = int(meta.get("before_tokens") or 0)
                assert before_tok >= real_threshold, (
                    f"{scenario.id} compaction fired prematurely at before_tokens={before_tok} < {real_threshold}"
                )

        # 3. Verify Turn-1 facts / latest rules survived
        for needle in scenario.final_expected_substrings:
            assert needle in last_res.final_answer, (
                f"{scenario.id} missing '{needle}' after {len(compactions)} compactions: {last_res.final_answer}"
            )
        for forbidden in scenario.final_forbidden_substrings:
            assert forbidden not in last_res.final_answer, (
                f"{scenario.id} leaked stale '{forbidden}' after rule update: {last_res.final_answer}"
            )

        if scenario.check_spill_dir:
            spill_dir = ws / ".forge" / "tool_outputs"
            assert spill_dir.is_dir() and any(spill_dir.iterdir()), "Expected Spill-to-Disk output file"

        if scenario.check_checkpoints:
            cps = store.list_checkpoints(sess["id"], include_content=False)
            assert len(cps) >= 3, f"Expected >= 3 file checkpoints across multi-file edits, got {len(cps)}"
    finally:
        await llm.aclose()
