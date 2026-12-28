"""12 Long-Horizon Multi-Compaction Real Cloud API Endurance Scenarios (`pytest -m live`).

Calibrated for fast flash-tier cloud models (e.g. `deepseek-v4.1-flash-1214`):
- Realistic 5-to-6-file modular codebases with clear specs & deterministic pytest / node --test gates
- 4 to 5 sequential user turns per session under controlled compaction thresholds (`8000-8600` tok, giving ~3000 tok of breathing room above the ~5200-tok post-compaction floor so zero thrashing occurs)
- Forces **2 to 3+ real LLM semantic compactions** inside a single continuous session
- Verifies zero API 400 / orphan tool_call_id errors, intact early-turn edits, passing full test suites,
  and accurate post-compaction recall of facts/constants discovered in Turn 1.
"""

from __future__ import annotations

import asyncio
import shutil
from dataclasses import dataclass
from pathlib import Path

import pytest

from forge_agent.core.context import ContextManager
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.loop import AgentHarness
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from tests.conftest import LiveLLMConfig

pytestmark = pytest.mark.live


def _pad(topic: str, lines: int = 65) -> str:
    """Add realistic domain documentation comments so multi-file reads naturally trigger multiple compactions."""
    return "\n".join(
        f"# [{topic}] design note #{i:02d}: keep deterministic state transitions, strict input checks, and clean invariants."
        for i in range(1, lines + 1)
    ) + "\n"


@dataclass(frozen=True)
class LongHorizonScenario:
    id: str
    files: dict[str, str]
    turns: tuple[str, ...]
    verify_cmd: str = "python -m pytest -q"
    compact_threshold: int = 8500
    min_compactions: int = 2
    final_expected_substrings: tuple[str, ...] = ()
    final_forbidden_substrings: tuple[str, ...] = ()
    mid_turn_file_updates: tuple[tuple[int, str, str], ...] = ()  # (after_turn_1idx, rel_path, new_content)
    requires_node: bool = False
    check_spill_dir: bool = False
    check_checkpoints: bool = False


LONG_HORIZON_SCENARIOS: list[LongHorizonScenario] = [
    # ==================== LH-01: E-COMMERCE ORDER PIPELINE (4 TURNS, >=2 COMPACTIONS) ====================
    LongHorizonScenario(
        id="lh_01_ecommerce_order_pipeline",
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
                + _pad("catalog")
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
                + _pad("inventory")
            ),
            "coupons.py": (
                '"""Coupon discount calculator with 40% max combined cap."""\n'
                "COUPONS = {'SAVE10': 10, 'VIP25': 25, 'MEGA30': 30}\n"
                "MAX_DISCOUNT_PCT = 40\n\n"
                "def apply_coupons(subtotal_cents: int, codes: list[str]) -> int:\n"
                "    # BUG: ignores MAX_DISCOUNT_PCT cap and does not deduplicate repeated codes\n"
                "    total_pct = sum(COUPONS[c] for c in codes if c in COUPONS)\n"
                "    return subtotal_cents - (subtotal_cents * total_pct // 100)\n"
                + _pad("coupons")
            ),
            "shipping.py": (
                '"""Shipping fee calculator."""\n'
                "FREE_SHIPPING_MIN_CENTS = 10000\n"
                "STANDARD_FEE_CENTS = 1500\n\n"
                "def calc_shipping(discounted_subtotal: int) -> int:\n"
                "    # BUG: uses '>' instead of '>=' so exact 10000 still pays shipping\n"
                "    return 0 if discounted_subtotal > FREE_SHIPPING_MIN_CENTS else STANDARD_FEE_CENTS\n"
                + _pad("shipping")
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
                + _pad("orders")
            ),
            "test_orders.py": (
                "import pytest\n"
                "from inventory import Inventory, OutOfStockError\n"
                "from orders import place_order\n\n"
                "def test_atomic_inventory_rollback():\n"
                "    inv = Inventory({'sku_book': 5, 'sku_pen': 1})\n"
                "    with pytest.raises(OutOfStockError):\n"
                "        place_order(inv, [('sku_book', 2), ('sku_pen', 3)])\n"
                "    assert inv.stock == {'sku_book': 5, 'sku_pen': 1}\n\n"
                "def test_coupon_dedup_cap_and_post_coupon_shipping():\n"
                "    inv = Inventory({'sku_lamp': 5, 'sku_book': 5})\n"
                "    # subtotal = 8900*2 = 17800; VIP25 + MEGA30 -> capped at 40% -> discounted = 10680 (>=10000 -> free ship)\n"
                "    r1 = place_order(inv, [('sku_lamp', 2)], coupons=['VIP25', 'MEGA30', 'VIP25'])\n"
                "    assert r1['discounted'] == 10680 and r1['shipping'] == 0 and r1['total'] == 10680\n"
                "    # subtotal = 4500*2 + 1200 = 10200; SAVE10 -> discounted = 9180 (<10000 -> shipping 1500)\n"
                "    inv2 = Inventory({'sku_book': 5, 'sku_pen': 5})\n"
                "    r2 = place_order(inv2, [('sku_book', 2), ('sku_pen', 1)], coupons=['SAVE10', 'SAVE10'])\n"
                "    assert r2['discounted'] == 9180 and r2['shipping'] == 1500 and r2['total'] == 10680\n"
                "    # exact 10000 free shipping boundary: 5000*2 via 2 books + 1000? Use 10000 direct test\n"
                "    from shipping import calc_shipping\n"
                "    assert calc_shipping(10000) == 0\n"
            ),
        },
        turns=(
            "Read catalog.py, inventory.py, coupons.py, shipping.py, orders.py, and test_orders.py (read-only audit; do NOT edit files or run commands yet). Summarize the architecture, list all bugs you spotted, and record ORDER_SCHEMA_REV.",
            "Fix the atomic rollback bug in inventory.py and verify by reading the updated file.",
            "Fix coupons.py (deduplicate codes and enforce MAX_DISCOUNT_PCT=40), shipping.py (exact >= 10000 boundary), and orders.py (calculate shipping after coupons).",
            "Run `python -m pytest -q` to confirm every test passes, then give a concise final report including the exact ORDER_SCHEMA_REV from Turn 1.",
        ),
        final_expected_substrings=("v4.2-ledger",),
    ),
    # ==================== LH-02: RBAC AUTH SERVICE (4 TURNS, >=2 COMPACTIONS) ====================
    LongHorizonScenario(
        id="lh_02_rbac_auth_service",
        files={
            "roles.py": (
                '"""Role hierarchy and permission resolver."""\n'
                "AUDIT_EPOCH = '202604'\n"
                "ROLE_PERMS = {\n"
                "    'viewer': {'read'},\n"
                "    'editor': {'write'},\n"
                "    'admin': {'delete', 'manage_users'},\n"
                "}\n"
                "ROLE_INHERITS = {\n"
                "    'viewer': [],\n"
                "    'editor': ['viewer'],\n"
                "    'admin': ['editor'],\n"
                "}\n\n"
                "def effective_permissions(role: str) -> set[str]:\n"
                "    # BUG: only returns direct permissions, missing transitive inheritance\n"
                "    return set(ROLE_PERMS.get(role, set()))\n"
                + _pad("roles")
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
                "        # BUG: ignores revoked set and allows now == exp\n"
                "        if tok not in self._tokens:\n"
                "            return None\n"
                "        user, role, exp = self._tokens[tok]\n"
                "        if now > exp:\n"
                "            return None\n"
                "        return user, role\n"
                + _pad("tokens")
            ),
            "audit.py": (
                '"""Audit logger that redacts secret tokens."""\n'
                "class AuditLog:\n"
                "    def __init__(self) -> None:\n"
                "        self.entries: list[dict] = []\n\n"
                "    def record(self, user: str, action: str, allowed: bool, raw_token: str) -> None:\n"
                "        # BUG: stores raw_token in plaintext instead of redacting to last 4 chars\n"
                "        self.entries.append({'user': user, 'action': action, 'allowed': allowed, 'token': raw_token})\n"
                + _pad("audit")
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
                + _pad("middleware")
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
                "    assert authorize(st, log, secret_tok, 'read', now=100) is False  # expired at exp\n"
                "    st.revoke(secret_tok)\n"
                "    assert authorize(st, log, secret_tok, 'read', now=50) is False  # revoked\n"
                "    for entry in log.entries:\n"
                "        assert secret_tok not in str(entry)\n"
                "        assert entry['token'].endswith('3210')\n"
            ),
        },
        turns=(
            "Read roles.py, tokens.py, audit.py, middleware.py, and test_auth.py (read-only audit; do NOT edit files yet). Explain the module design, list every bug, and note AUDIT_EPOCH.",
            "Fix transitive role inheritance in roles.py and revocation/expiry checks in tokens.py.",
            "Fix AuditLog.record in audit.py so raw_token is never stored in plaintext (mask prefix with '***' and keep last 4 chars).",
            "Run `python -m pytest -q` to verify all tests pass, then reply with a concise summary including AUDIT_EPOCH.",
        ),
        final_expected_substrings=("202604",),
    ),
    # ==================== LH-03: LOG ETL PIPELINE + SPILL-TO-DISK + MULTI-COMPACT ====================
    LongHorizonScenario(
        id="lh_03_log_etl_spill_and_multi_compact",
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
                "    # Format: '<ts> <LEVEL> svc=<name> ... ms=<int>'\n"
                "    # BUG: fails to parse key=value fields and lowercases level wrong\n"
                "    parts = line.strip().split()\n"
                "    if len(parts) < 3:\n"
                "        return None\n"
                "    return {'ts': parts[0], 'level': parts[1], 'svc': '', 'ms': 0}\n"
                + _pad("parser")
            ),
            "aggregator.py": (
                '"""Per-service latency & error rate aggregator."""\n'
                "from parser import parse_log_line\n\n"
                "def summarize_logs(lines: list[str]) -> dict[str, dict]:\n"
                "    # BUG: divides errors by total across all services instead of per-service count\n"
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
            "Run `python generate_logs.py`. Its output is large and may spill to disk; find ALL three ERROR lines (code=ERR_...) in the output and list all 3 exact error codes.",
            "Read parser.py, aggregator.py, and test_etl.py, then explain why test_etl.py fails.",
            "Fix parser.py (and aggregator.py if needed) so `python -m pytest -q` passes 100%.",
            "Confirm pytest passes and repeat all 3 exact error codes (`code=ERR_...`) discovered in Turn 1.",
        ),
        final_expected_substrings=("ERR_A_101", "ERR_B_202", "ERR_C_303"),
        compact_threshold=8000,
        check_spill_dir=True,
    ),
    # ==================== LH-04: SQLITE MIGRATION + DOUBLE-ENTRY LEDGER (4 TURNS) ====================
    LongHorizonScenario(
        id="lh_04_sqlite_migration_double_entry_ledger",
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
                "    migrate_to_v2(conn)  # must be idempotent\n"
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
            "Read schema.py, migrations.py, transfers.py, and test_ledger.py (read-only audit; do NOT edit files yet). Record LEDGER_TAG and summarize every bug.",
            "Fix migrations.py so migrate_to_v2 is safely idempotent using PRAGMA table_info.",
            "Fix transfers.py to validate positive amount, check both accounts exist and are not frozen, reject overdrafts, and commit atomically.",
            "Run `python -m pytest -q` and report the result along with LEDGER_TAG.",
        ),
        final_expected_substrings=("DOUBLE_ENTRY_V2",),
    ),
    # ==================== LH-05: HMAC WEBHOOK DISPATCHER + DEAD LETTER (4 TURNS) ====================
    LongHorizonScenario(
        id="lh_05_webhook_dispatcher_hmac_dlq",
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
            "Read signer.py, dispatcher.py, and test_webhooks.py (read-only audit; do NOT edit files yet). Record SIG_HEADER and list all defects.",
            "Read signer.py and fix verify_webhook to enforce abs(now - ts) <= REPLAY_WINDOW_SEC and hmac.compare_digest.",
            "Read dispatcher.py and fix Dispatcher.deliver to retry up to max_attempts and push permanently failed events to dead_letter with event_id and error.",
            "Run `python -m pytest -q` to verify green, then summarize including SIG_HEADER.",
        ),
        compact_threshold=8000,
        final_expected_substrings=("X-Forge-Sig-256",),
    ),
    # ==================== LH-06: LAYERED CONFIG LOADER + VALIDATOR (4 TURNS) ====================
    LongHorizonScenario(
        id="lh_06_layered_config_loader",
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
                "    assert DEFAULTS['server']['port'] == 8000  # defaults not mutated\n"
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
            "Read defaults.py, merge_util.py, env_loader.py, and test_config.py (read-only audit; do NOT edit files yet). Note CONFIG_MAGIC and describe every bug.",
            "Fix merge_util.py so deep_merge returns a deep copy and recursively merges nested dicts without mutating inputs.",
            "Fix env_loader.py to coerce env strings to match the existing default type (bool, int, comma-separated list[str]).",
            "Run `python -m pytest -q` and report success along with CONFIG_MAGIC.",
        ),
        final_expected_substrings=("CFG_LAYER_9",),
    ),
    # ==================== LH-07: PRIORITY TASK SCHEDULER (4 TURNS) ====================
    LongHorizonScenario(
        id="lh_07_priority_task_scheduler",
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
                "        # BUG: ties break by job_id alphabetically instead of insertion FIFO order\n"
                "        heapq.heappush(self._heap, (priority, job_id))\n\n"
                "    def cancel(self, job_id: str) -> None:\n"
                "        self._cancelled.add(job_id)\n\n"
                "    def pop(self) -> str | None:\n"
                "        # BUG: returns cancelled jobs instead of skipping them\n"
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
                "        # BUG: never unblocks dependent jobs waiting on job_id\n"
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
            "Read queue_core.py, scheduler.py, and test_scheduler.py (read-only audit; do NOT edit files yet). Note SCHED_POLICY and list every defect.",
            "Read queue_core.py and fix PriorityJobQueue (monotonic sequence tie-breaker for FIFO + skip cancelled jobs on pop).",
            "Read scheduler.py and fix Scheduler.complete to unblock and enqueue newly ready dependent jobs.",
            "Run `python -m pytest -q` to confirm all pass, and report SCHED_POLICY.",
        ),
        compact_threshold=8000,
        final_expected_substrings=("PRIO_FIFO_V3",),
    ),
    # ==================== LH-08: STATIC DOCS SITE BUILDER (4 TURNS) ====================
    LongHorizonScenario(
        id="lh_08_docs_site_builder",
        files={
            "frontmatter.py": (
                '"""Markdown frontmatter parser."""\n'
                "SITE_GENERATOR_ID = 'FORGE_DOCS_77'\n\n"
                "def split_frontmatter(text: str) -> tuple[dict[str, str], str]:\n"
                "    # BUG: fails to strip --- delimiters and misparses colons in values\n"
                "    return {}, text\n"
                + _pad("frontmatter")
            ),
            "links.py": (
                '"""Relative link validator."""\n'
                "import re\n"
                "LINK_RE = re.compile(r'\\[[^\\]]+\\]\\(([^)]+)\\)')\n\n"
                "def find_broken_links(pages: dict[str, str]) -> list[tuple[str, str]]:\n"
                "    # BUG: treats https:// external URLs and #anchors as broken local pages\n"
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
            "Read frontmatter.py, links.py, and test_builder.py (read-only audit; do NOT edit files yet). Record SITE_GENERATOR_ID and list the bugs.",
            "Read frontmatter.py and implement split_frontmatter cleanly handling colons in values and missing frontmatter.",
            "Read links.py and fix find_broken_links to ignore http(s)://, mailto:, pure #anchors, and strip #fragment when checking local page targets.",
            "Run `python -m pytest -q` and report the outcome together with SITE_GENERATOR_ID.",
        ),
        compact_threshold=8000,
        final_expected_substrings=("FORGE_DOCS_77",),
    ),
    # ==================== LH-09: LIVE RULE EVOLUTION ACROSS MULTIPLE COMPACTIONS ====================
    LongHorizonScenario(
        id="lh_09_rule_evolution_across_multi_compaction",
        files={
            "FORGE.md": "# Project Rule\n- Mandatory: include exact tag `[EPOCH_ONE_111]` in every reply.\n",
            "calc_a.py": "def inc(x: int) -> int:\n    return x - 1  # BUG\n" + _pad("calc_a", 75),
            "calc_b.py": "def dec(x: int) -> int:\n    return x + 1  # BUG\n" + _pad("calc_b", 75),
            "test_calcs.py": (
                "from calc_a import inc\nfrom calc_b import dec\n\n"
                "def test_both():\n    assert inc(5) == 6\n    assert dec(5) == 4\n"
            ),
        },
        turns=(
            "Read calc_a.py, calc_b.py, and test_calcs.py (read-only audit; do NOT edit yet). Summarize both modules in detail following project rules.",
            "Read calc_a.py and fix inc() in calc_a.py, then explain your change following project rules.",
            "Read calc_b.py and fix dec() in calc_b.py, then run `python -m pytest -q` following the CURRENT project rules.",
            "Give a short final confirmation that pytest passed while strictly following ONLY the latest FORGE.md rule.",
        ),
        mid_turn_file_updates=(
            (
                2,
                "FORGE.md",
                "# Project Rule (Updated)\n- Mandatory: include exact tag `[EPOCH_TWO_222]` in every reply. NEVER include EPOCH_ONE_111.\n",
            ),
        ),
        compact_threshold=8000,
        final_expected_substrings=("EPOCH_TWO_222",),
        final_forbidden_substrings=("EPOCH_ONE_111",),
    ),
    # ==================== LH-10: NODE.JS 20 MULTI-FILE ESM MINI-ROUTER (4 TURNS) ====================
    LongHorizonScenario(
        id="lh_10_nodejs_esm_mini_router",
        files={
            "query.mjs": (
                "// ROUTER_TAG = 'ESM_RADIX_V5'\n"
                "export function parseQuery(qs) {\n"
                "  // BUG: does not decodeURIComponent and breaks on leading '?'\n"
                "  if (!qs) return {};\n"
                "  const out = {};\n"
                "  for (const part of qs.split('&')) {\n"
                "    const [k, v] = part.split('=');\n"
                "    out[k] = v;\n"
                "  }\n"
                "  return out;\n"
                "}\n"
                + "\n".join(f"// [query] note #{i}: handle percent encoding and plus spaces cleanly with deterministic invariants" for i in range(70))
                + "\n"
            ),
            "router.mjs": (
                "import { parseQuery } from './query.mjs';\n\n"
                "export class MiniRouter {\n"
                "  constructor() { this.routes = []; }\n"
                "  add(method, pattern, handler) { this.routes.push({ method, pattern, handler }); }\n"
                "  dispatch(method, fullUrl) {\n"
                "    // BUG: ignores query string, doesn't extract :param segments, doesn't return 405\n"
                "    for (const r of this.routes) {\n"
                "      if (r.method === method && r.pattern === fullUrl) {\n"
                "        return { status: 200, body: r.handler({ params: {}, query: {} }) };\n"
                "      }\n"
                "    }\n"
                "    return { status: 404, body: 'not found' };\n"
                "  }\n"
                "}\n"
                + "\n".join(f"// [router] note #{i}: support :id segments and 405 Method Not Allowed with deterministic invariants" for i in range(70))
                + "\n"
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
            "Read query.mjs and fix parseQuery to handle leading '?', empty query, and decodeURIComponent.",
            "Read router.mjs and fix MiniRouter.dispatch to match :param segments, pass parsed query, return 405 when path matches another method, and 404 otherwise.",
            "Run `node --test router.test.mjs` to confirm all pass, and cite ROUTER_TAG in your final summary.",
        ),
        verify_cmd="node --test router.test.mjs",
        compact_threshold=8000,
        final_expected_substrings=("ESM_RADIX_V5",),
        requires_node=True,
    ),
    # ==================== LH-11: FEATURE FROM SPEC (CREDIT NOTES & FX) (4 TURNS) ====================
    LongHorizonScenario(
        id="lh_11_greenfield_feature_from_spec",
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
                + "\n".join(f"- Compliance note #{i}: maintain exact integer cents accounting and deterministic FX conversion." for i in range(65))
                + "\n"
            ),
            "currency.py": (
                '"""Currency conversion helper."""\n'
                "def convert_cents(amount_cents: int, src: str, dst: str, rates: dict[str, float]) -> int:\n"
                "    raise NotImplementedError\n"
                + _pad("currency")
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
                + _pad("invoice")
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
            "Read currency.py and implement convert_cents according to SPEC.md.",
            "Read invoice.py and implement apply_refund according to SPEC.md, then run `python -m pytest -q`.",
            "Confirm all tests pass and cite SPEC_CODE in your concise final answer.",
        ),
        compact_threshold=8000,
        final_expected_substrings=("BILLING_EX_88",),
    ),
    # ==================== LH-12: EXTREME 5-TURN WAL ENGINE (>=3 COMPACTIONS!) ====================
    LongHorizonScenario(
        id="lh_12_extreme_5turn_wal_engine_3plus_compactions",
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
                "    # BUG: skips magic check and crc32 verification, crashes on corrupt lines\n"
                "    parts = line.strip().split('|', 2)\n"
                "    return json.loads(parts[2])\n"
                + _pad("codec", 70)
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
                "        # BUG: includes deleted tombstones (val is None) and doesn't sort keys\n"
                "        return [(k, v) for k, v in self._data.items() if start <= k <= end]  # type: ignore\n"
                + _pad("memtable", 70)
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
                "        # BUG: never replays WAL on startup\n"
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
                + _pad("engine", 70)
            ),
            "test_engine.py": (
                "from codec import decode_record, encode_record\n"
                "from engine import MiniKVEngine\n\n"
                "def test_wal_recovery_corruption_and_range_scan(tmp_path):\n"
                "    wal = tmp_path / 'db.wal'\n"
                "    e1 = MiniKVEngine(wal)\n"
                "    e1.put('b', '2'); e1.put('a', '1'); e1.put('c', '3'); e1.delete('b')\n"
                "    assert e1.range_scan('a', 'z') == [('a', '1'), ('c', '3')]\n"
                "    # Append a torn/corrupt tail line to simulate power loss\n"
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
            "Read codec.py, memtable.py, engine.py, and test_engine.py (read-only audit; do NOT edit or run commands yet). Record the 3 constants WAL_MAGIC, MAX_KEY_LEN, CHECKSUM_SEED and describe all bugs.",
            "Read codec.py and fix decode_record so invalid magic, mismatched CRC32, or truncated JSON cleanly returns None. Do NOT create extra test scripts or run test_engine.py yet.",
            "Read memtable.py and fix MemTable.range_scan to skip deleted tombstones (None) and return keys sorted ascending. Do NOT run test_engine.py yet.",
            "Read engine.py and fix MiniKVEngine._replay to replay valid WAL records (put/del) and ignore corrupt/torn tail records, then run `python -m pytest -q`.",
            "Confirm pytest passes cleanly and cite all 3 Turn-1 constants: WAL_MAGIC, MAX_KEY_LEN, and CHECKSUM_SEED.",
        ),
        compact_threshold=8600,
        min_compactions=3,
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
async def test_live_long_horizon_multi_compaction(
    tmp_path: Path,
    live_llm_config: LiveLLMConfig,
    scenario: LongHorizonScenario,
) -> None:
    """Multi-turn, multi-compaction endurance test against the real cloud LLM API."""
    if scenario.requires_node and not shutil.which("node"):
        pytest.skip("Node.js not available")

    ws = tmp_path / scenario.id
    ws.mkdir(parents=True, exist_ok=True)
    for rel, content in scenario.files.items():
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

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
        cm = ContextManager(compact_threshold_tokens=scenario.compact_threshold)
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
        for idx, turn_prompt in enumerate(scenario.turns, start=1):
            last_res = await asyncio.wait_for(
                harness.run(sess["id"], turn_prompt),
                timeout=180.0,
            )
            assert last_res.status == "completed", (
                f"{scenario.id} turn {idx} failed: status={last_res.status} answer={last_res.final_answer[:300]}"
            )
            for after_turn, rel_path, new_content in scenario.mid_turn_file_updates:
                if idx == after_turn:
                    (ws / rel_path).write_text(new_content, encoding="utf-8")

        assert last_res is not None
        # 1. Verify final workspace passes full test suite
        check = await LocalSandbox(ws).run_command(scenario.verify_cmd, timeout=25)
        assert check.exit_code == 0, f"{scenario.id} verify failed:\n{check.stdout}\n{check.stderr}"

        # 2. Verify multiple real compactions actually triggered without crashing the session!
        traces = store.get_traces(sess["id"])
        compactions = [t for t in traces if t["kind"] == "compaction" and t["status"] == "ok"]
        assert len(compactions) >= scenario.min_compactions, (
            f"{scenario.id} expected >= {scenario.min_compactions} real compactions, got {len(compactions)}"
        )

        # 3. Verify Turn-1 facts / latest rules survived multiple compactions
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
