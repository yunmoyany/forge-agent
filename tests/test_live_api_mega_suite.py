"""30-task real cloud API Mega Benchmark & Stress Suite (`pytest -m live`).

Covers 30 distinct real-world coding, systems, parsing, security, concurrency,
multi-file refactor, greenfield spec implementation, cross-language Node.js 20,
and read-only root-cause diagnosis challenges — all executed end-to-end against
the real configured cloud LLM API with hard objective assertions and per-task
timeout guards (120s).
"""

from __future__ import annotations

import asyncio
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.loop import AgentHarness
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from tests.conftest import LiveLLMConfig

pytestmark = pytest.mark.live


@dataclass(frozen=True)
class LiveChallenge:
    id: str
    files: dict[str, str]
    prompt: str
    verify_cmd: str = "python -m pytest -q"
    max_steps: int = 16
    plan_only: bool = False
    expected_substrings: tuple[str, ...] = ()
    requires_node: bool = False


MEGA_CHALLENGES: list[LiveChallenge] = [
    # ==================== GROUP A: ALGORITHMS & DATA STRUCTURES (01-08) ====================
    LiveChallenge(
        id="01_lru_cache_eviction",
        files={
            "lru.py": (
                "from collections import OrderedDict\n\n"
                "class LRUCache:\n"
                "    def __init__(self, capacity: int) -> None:\n"
                "        self.capacity = capacity\n"
                "        self._d: OrderedDict[str, int] = OrderedDict()\n\n"
                "    def get(self, key: str) -> int | None:\n"
                "        if key not in self._d:\n"
                "            return None\n"
                "        # BUG: forgets to refresh recency\n"
                "        return self._d[key]\n\n"
                "    def put(self, key: str, value: int) -> None:\n"
                "        # BUG: evicts even when updating an existing key, and pops newest instead of oldest\n"
                "        if len(self._d) >= self.capacity:\n"
                "            self._d.popitem(last=True)\n"
                "        self._d[key] = value\n"
            ),
            "test_lru.py": (
                "from lru import LRUCache\n\n"
                "def test_lru_eviction_and_refresh():\n"
                "    c = LRUCache(2)\n"
                "    c.put('a', 1)\n"
                "    c.put('b', 2)\n"
                "    assert c.get('a') == 1  # 'a' is now MRU, 'b' is LRU\n"
                "    c.put('c', 3)           # evicts 'b'\n"
                "    assert c.get('b') is None\n"
                "    assert c.get('a') == 1\n"
                "    c.put('a', 10)          # updating existing key must NOT evict 'c'\n"
                "    assert c.get('c') == 3\n"
                "    assert c.get('a') == 10\n"
            ),
        },
        prompt="Run pytest, fix all bugs in lru.py so test_lru.py passes.",
    ),
    LiveChallenge(
        id="02_interval_merger",
        files={
            "intervals.py": (
                "def merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:\n"
                "    if not intervals:\n"
                "        return []\n"
                "    # BUG: forgets sorting and mishandles touching/contained intervals\n"
                "    out = [intervals[0]]\n"
                "    for s, e in intervals[1:]:\n"
                "        ps, pe = out[-1]\n"
                "        if s < pe:\n"
                "            out[-1] = (ps, e)\n"
                "        else:\n"
                "            out.append((s, e))\n"
                "    return out\n"
            ),
            "test_intervals.py": (
                "from intervals import merge_intervals\n\n"
                "def test_merge():\n"
                "    assert merge_intervals([]) == []\n"
                "    assert merge_intervals([(5, 10), (1, 3), (2, 6), (10, 12)]) == [(1, 12)]\n"
                "    assert merge_intervals([(1, 10), (2, 4), (12, 15)]) == [(1, 10), (12, 15)]\n"
            ),
        },
        prompt="Run pytest and fix merge_intervals in intervals.py so all tests pass.",
    ),
    LiveChallenge(
        id="03_topological_sort_cycle",
        files={
            "topo.py": (
                "def topo_sort(nodes: list[str], edges: list[tuple[str, str]]) -> list[str]:\n"
                "    # edges are (prereq, dependent)\n"
                "    # BUG: ignores cycles and doesn't break ties lexicographically\n"
                "    indeg = {n: 0 for n in nodes}\n"
                "    adj = {n: [] for n in nodes}\n"
                "    for u, v in edges:\n"
                "        adj[u].append(v)\n"
                "        indeg[v] += 1\n"
                "    q = [n for n in nodes if indeg[n] == 0]\n"
                "    order = []\n"
                "    while q:\n"
                "        cur = q.pop()\n"
                "        order.append(cur)\n"
                "        for nxt in adj[cur]:\n"
                "            indeg[nxt] -= 1\n"
                "            if indeg[nxt] == 0:\n"
                "                q.append(nxt)\n"
                "    return order\n"
            ),
            "test_topo.py": (
                "import pytest\n"
                "from topo import topo_sort\n\n"
                "def test_lexicographic_order():\n"
                "    assert topo_sort(['c', 'a', 'b', 'd'], [('b', 'd'), ('a', 'd')]) == ['a', 'b', 'c', 'd']\n\n"
                "def test_cycle_raises_value_error():\n"
                "    with pytest.raises(ValueError, match='cycle'):\n"
                "        topo_sort(['a', 'b'], [('a', 'b'), ('b', 'a')])\n"
            ),
        },
        prompt="Run pytest and fix topo_sort in topo.py (lexicographically smallest tie-breaking + raise ValueError('cycle detected') on cycles).",
    ),
    LiveChallenge(
        id="04_trie_prefix_delete",
        files={
            "trie.py": (
                "class Trie:\n"
                "    def __init__(self) -> None:\n"
                "        self.root: dict = {}\n\n"
                "    def insert(self, word: str) -> None:\n"
                "        node = self.root\n"
                "        for ch in word:\n"
                "            node = node.setdefault(ch, {})\n"
                "        node['#'] = True\n\n"
                "    def search(self, word: str) -> bool:\n"
                "        node = self.root\n"
                "        for ch in word:\n"
                "            if ch not in node:\n"
                "                return False\n"
                "            node = node[ch]\n"
                "        return bool(node.get('#'))\n\n"
                "    def starts_with(self, prefix: str) -> bool:\n"
                "        node = self.root\n"
                "        for ch in prefix:\n"
                "            if ch not in node:\n"
                "                return False\n"
                "            node = node[ch]\n"
                "        return True\n\n"
                "    def delete(self, word: str) -> bool:\n"
                "        # BUG: leaves empty branches behind so starts_with still returns True\n"
                "        node = self.root\n"
                "        for ch in word:\n"
                "            if ch not in node:\n"
                "                return False\n"
                "            node = node[ch]\n"
                "        if '#' not in node:\n"
                "            return False\n"
                "        del node['#']\n"
                "        return True\n"
            ),
            "test_trie.py": (
                "from trie import Trie\n\n"
                "def test_delete_prunes_dead_branches():\n"
                "    t = Trie()\n"
                "    t.insert('apple')\n"
                "    t.insert('app')\n"
                "    assert t.delete('apple') is True\n"
                "    assert t.search('apple') is False\n"
                "    assert t.search('app') is True\n"
                "    assert t.starts_with('appl') is False\n"
                "    assert t.starts_with('ap') is True\n"
                "    assert t.delete('app') is True\n"
                "    assert t.starts_with('a') is False\n"
                "    assert t.delete('missing') is False\n"
            ),
        },
        prompt="Run pytest and fix Trie.delete in trie.py to prune unused branches without breaking shared prefixes.",
    ),
    LiveChallenge(
        id="05_semver_comparator",
        files={
            "semver.py": (
                "def compare_semver(a: str, b: str) -> int:\n"
                "    # Returns -1 if a < b, 0 if equal, 1 if a > b\n"
                "    # BUG: naive string comparison\n"
                "    if a == b:\n"
                "        return 0\n"
                "    return -1 if a < b else 1\n"
            ),
            "test_semver.py": (
                "from semver import compare_semver\n\n"
                "def test_semver():\n"
                "    assert compare_semver('1.10.0', '1.2.0') == 1\n"
                "    assert compare_semver('1.0.0-alpha', '1.0.0') == -1\n"
                "    assert compare_semver('1.0.0-alpha.1', '1.0.0-alpha.2') == -1\n"
                "    assert compare_semver('1.0.0-alpha.2', '1.0.0-alpha.10') == -1\n"
                "    assert compare_semver('1.0.0-alpha', '1.0.0-beta') == -1\n"
                "    assert compare_semver('1.0.0+build.1', '1.0.0+build.999') == 0\n"
            ),
        },
        prompt="Run pytest and implement proper SemVer 2.0 comparison in semver.py so all tests pass.",
    ),
    LiveChallenge(
        id="06_cron_matcher",
        files={
            "cron_match.py": (
                "from datetime import datetime\n\n"
                "def cron_matches(expr: str, dt: datetime) -> bool:\n"
                "    # 5 fields: minute hour day month weekday(0=Sun..6=Sat or 7=Sun)\n"
                "    # BUG: only handles exact numbers and '*'\n"
                "    parts = expr.split()\n"
                "    vals = [dt.minute, dt.hour, dt.day, dt.month, (dt.weekday() + 1) % 7]\n"
                "    return all(p == '*' or int(p) == v for p, v in zip(parts, vals))\n"
            ),
            "test_cron_match.py": (
                "from datetime import datetime\n"
                "from cron_match import cron_matches\n\n"
                "def test_cron_expressions():\n"
                "    dt = datetime(2026, 3, 15, 14, 30)  # Sunday (weekday=0 or 7)\n"
                "    assert cron_matches('*/15 9-17 1,15 3 0', dt) is True\n"
                "    assert cron_matches('*/15 9-17 1,15 3 7', dt) is True\n"
                "    assert cron_matches('10-40/10 14 * * *', dt) is True\n"
                "    assert cron_matches('10-40/10 14 * * *', datetime(2026, 3, 15, 14, 25)) is False\n"
                "    assert cron_matches('30 14 15 3 1-5', dt) is False\n"
            ),
        },
        prompt="Run pytest and fix cron_matches in cron_match.py to support *, lists, ranges, steps (*/n and a-b/n), and Sunday as 0 or 7.",
    ),
    LiveChallenge(
        id="07_rle_escape_codec",
        files={
            "rle.py": (
                "def encode_rle(s: str) -> str:\n"
                "    # BUG: naive encoding breaks when input contains digits or backslashes\n"
                "    if not s:\n"
                "        return ''\n"
                "    out, ch, cnt = [], s[0], 1\n"
                "    for c in s[1:]:\n"
                "        if c == ch:\n"
                "            cnt += 1\n"
                "        else:\n"
                "            out.append(f'{cnt}{ch}')\n"
                "            ch, cnt = c, 1\n"
                "    out.append(f'{cnt}{ch}')\n"
                "    return ''.join(out)\n\n"
                "def decode_rle(encoded: str) -> str:\n"
                "    out, num = [], ''\n"
                "    for c in encoded:\n"
                "        if c.isdigit():\n"
                "            num += c\n"
                "        else:\n"
                "            out.append(c * int(num))\n"
                "            num = ''\n"
                "    return ''.join(out)\n"
            ),
            "test_rle.py": (
                "from rle import encode_rle, decode_rle\n\n"
                "def test_roundtrip_all_chars():\n"
                "    samples = ['', 'aaabbc', '1112223', r'\\\\\\11a', 'a' * 25 + '9' * 12]\n"
                "    for s in samples:\n"
                "        enc = encode_rle(s)\n"
                "        assert decode_rle(enc) == s\n"
                "    assert len(encode_rle('a' * 50)) < 10\n"
            ),
        },
        prompt="Run pytest and fix encode_rle / decode_rle in rle.py so arbitrary strings including digits and backslashes round-trip cleanly while still compressing runs.",
    ),
    LiveChallenge(
        id="08_weighted_round_robin",
        files={
            "wrr.py": (
                "class SmoothWeightedRR:\n"
                "    def __init__(self, weights: dict[str, int]) -> None:\n"
                "        self.weights = dict(weights)\n"
                "        self.keys = list(weights.keys())\n"
                "        self.idx = 0\n\n"
                "    def next(self) -> str:\n"
                "        # BUG: ignores weights completely\n"
                "        k = self.keys[self.idx % len(self.keys)]\n"
                "        self.idx += 1\n"
                "        return k\n"
            ),
            "test_wrr.py": (
                "from wrr import SmoothWeightedRR\n\n"
                "def test_nginx_smooth_sequence():\n"
                "    rr = SmoothWeightedRR({'a': 5, 'b': 1, 'c': 1})\n"
                "    seq = [rr.next() for _ in range(7)]\n"
                "    assert seq == ['a', 'a', 'b', 'a', 'c', 'a', 'a']\n"
                "    assert [rr.next() for _ in range(7)] == seq\n"
            ),
        },
        prompt="Run pytest and implement Nginx smooth weighted round-robin in wrr.py so test_wrr.py passes.",
    ),
    # ==================== GROUP B: BACKEND SYSTEMS & STATE MACHINES (09-16) ====================
    LiveChallenge(
        id="09_token_bucket_limiter",
        files={
            "bucket.py": (
                "from typing import Callable\n\n"
                "class TokenBucket:\n"
                "    def __init__(self, rate_per_sec: float, burst: float, clock: Callable[[], float]) -> None:\n"
                "        self.rate = rate_per_sec\n"
                "        self.burst = burst\n"
                "        self.clock = clock\n"
                "        self.tokens = burst\n"
                "        self.last = clock()\n\n"
                "    def allow(self, cost: float = 1.0) -> tuple[bool, float]:\n"
                "        # BUG: doesn't cap at burst, doesn't guard negative dt, returns wrong retry_after\n"
                "        now = self.clock()\n"
                "        self.tokens += (now - self.last) * self.rate\n"
                "        self.last = now\n"
                "        if self.tokens >= cost:\n"
                "            self.tokens -= cost\n"
                "            return True, 0.0\n"
                "        return False, 1.0\n"
            ),
            "test_bucket.py": (
                "import pytest\n"
                "from bucket import TokenBucket\n\n"
                "def test_bucket_refill_cap_and_retry_after():\n"
                "    t = [0.0]\n"
                "    b = TokenBucket(rate_per_sec=2.0, burst=4.0, clock=lambda: t[0])\n"
                "    t[0] = 100.0  # long idle must cap at burst=4\n"
                "    assert b.allow(4.0) == (True, 0.0)\n"
                "    ok, wait = b.allow(1.0)\n"
                "    assert ok is False and wait == pytest.approx(0.5)\n"
                "    t[0] = 100.25\n"
                "    ok, wait = b.allow(1.0)\n"
                "    assert ok is False and wait == pytest.approx(0.25)\n"
                "    t[0] = 100.5\n"
                "    assert b.allow(1.0) == (True, 0.0)\n"
            ),
        },
        prompt="Run pytest and fix TokenBucket in bucket.py so all tests pass.",
    ),
    LiveChallenge(
        id="10_circuit_breaker_fsm",
        files={
            "cb.py": (
                "from typing import Callable\n\n"
                "class CircuitBreaker:\n"
                "    def __init__(self, fail_threshold: int, recovery_sec: float, clock: Callable[[], float]) -> None:\n"
                "        self.fail_threshold = fail_threshold\n"
                "        self.recovery_sec = recovery_sec\n"
                "        self.clock = clock\n"
                "        self.state = 'CLOSED'\n"
                "        self.failures = 0\n"
                "        self.opened_at = 0.0\n\n"
                "    def allow_request(self) -> bool:\n"
                "        return self.state == 'CLOSED'\n\n"
                "    def record_success(self) -> None:\n"
                "        self.failures = 0\n\n"
                "    def record_failure(self) -> None:\n"
                "        self.failures += 1\n"
                "        if self.failures >= self.fail_threshold:\n"
                "            self.state = 'OPEN'\n"
                "            self.opened_at = self.clock()\n"
            ),
            "test_cb.py": (
                "from cb import CircuitBreaker\n\n"
                "def test_fsm_transitions():\n"
                "    t = [0.0]\n"
                "    cb = CircuitBreaker(fail_threshold=2, recovery_sec=10.0, clock=lambda: t[0])\n"
                "    assert cb.allow_request() is True\n"
                "    cb.record_failure()\n"
                "    cb.record_failure()\n"
                "    assert cb.state == 'OPEN' and cb.allow_request() is False\n"
                "    t[0] = 9.9\n"
                "    assert cb.allow_request() is False\n"
                "    t[0] = 10.0\n"
                "    assert cb.allow_request() is True and cb.state == 'HALF_OPEN'\n"
                "    assert cb.allow_request() is False  # only 1 probe allowed while HALF_OPEN\n"
                "    cb.record_failure()\n"
                "    assert cb.state == 'OPEN' and cb.opened_at == 10.0\n"
                "    t[0] = 20.0\n"
                "    assert cb.allow_request() is True and cb.state == 'HALF_OPEN'\n"
                "    cb.record_success()\n"
                "    assert cb.state == 'CLOSED' and cb.failures == 0\n"
                "    assert cb.allow_request() is True\n"
            ),
        },
        prompt="Run pytest and fix CircuitBreaker FSM transitions (CLOSED/OPEN/HALF_OPEN single-probe) in cb.py.",
    ),
    LiveChallenge(
        id="11_sqlite_optimistic_lock",
        files={
            "kv_store.py": (
                "import sqlite3\n\n"
                "class ConflictError(Exception):\n"
                "    pass\n\n"
                "class VersionedKV:\n"
                "    def __init__(self, db_path: str) -> None:\n"
                "        self.conn = sqlite3.connect(db_path)\n"
                "        self.conn.execute('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT, ver INTEGER)')\n\n"
                "    def put_new(self, k: str, v: str) -> int:\n"
                "        self.conn.execute('INSERT INTO kv VALUES (?, ?, 1)', (k, v))\n"
                "        self.conn.commit()\n"
                "        return 1\n\n"
                "    def get(self, k: str) -> tuple[str, int]:\n"
                "        row = self.conn.execute('SELECT v, ver FROM kv WHERE k = ?', (k,)).fetchone()\n"
                "        return row[0], row[1]\n\n"
                "    def cas_update(self, k: str, expected_ver: int, new_v: str) -> int:\n"
                "        # BUG: ignores expected_ver and never raises ConflictError\n"
                "        self.conn.execute('UPDATE kv SET v = ?, ver = ver + 1 WHERE k = ?', (new_v, k))\n"
                "        self.conn.commit()\n"
                "        return expected_ver + 1\n"
            ),
            "test_kv_store.py": (
                "import pytest\n"
                "from kv_store import ConflictError, VersionedKV\n\n"
                "def test_cas_update(tmp_path):\n"
                "    s = VersionedKV(str(tmp_path / 'kv.db'))\n"
                "    v1 = s.put_new('cfg', 'a')\n"
                "    v2 = s.cas_update('cfg', v1, 'b')\n"
                "    assert v2 == 2 and s.get('cfg') == ('b', 2)\n"
                "    with pytest.raises(ConflictError):\n"
                "        s.cas_update('cfg', v1, 'stale')\n"
                "    assert s.get('cfg') == ('b', 2)\n"
            ),
        },
        prompt="Run pytest and fix VersionedKV.cas_update in kv_store.py with atomic optimistic locking.",
    ),
    LiveChallenge(
        id="12_event_bus_safe_dispatch",
        files={
            "bus.py": (
                "from typing import Any, Callable\n\n"
                "class EventBus:\n"
                "    def __init__(self) -> None:\n"
                "        self._subs: dict[str, set[Callable[[Any], None]]] = {}\n\n"
                "    def subscribe(self, topic: str, fn: Callable[[Any], None]) -> None:\n"
                "        self._subs.setdefault(topic, set()).add(fn)\n\n"
                "    def unsubscribe(self, topic: str, fn: Callable[[Any], None]) -> None:\n"
                "        self._subs.get(topic, set()).discard(fn)\n\n"
                "    def publish(self, topic: str, payload: Any) -> list[Exception]:\n"
                "        # BUG: mutating set during iteration crashes, and exception aborts remaining listeners\n"
                "        for fn in self._subs.get(topic, set()):\n"
                "            fn(payload)\n"
                "        return []\n"
            ),
            "test_bus.py": (
                "from bus import EventBus\n\n"
                "def test_unsubscribe_during_publish_and_error_isolation():\n"
                "    bus = EventBus()\n"
                "    seen = []\n"
                "    def one_shot(x):\n"
                "        seen.append(('once', x))\n"
                "        bus.unsubscribe('ev', one_shot)\n"
                "    def boom(x):\n"
                "        raise RuntimeError('bad subscriber')\n"
                "    def healthy(x):\n"
                "        seen.append(('ok', x))\n"
                "    bus.subscribe('ev', one_shot)\n"
                "    bus.subscribe('ev', boom)\n"
                "    bus.subscribe('ev', healthy)\n"
                "    errs = bus.publish('ev', 42)\n"
                "    assert len(errs) == 1 and isinstance(errs[0], RuntimeError)\n"
                "    assert ('once', 42) in seen and ('ok', 42) in seen\n"
                "    seen.clear()\n"
                "    bus.publish('ev', 99)\n"
                "    assert seen == [('ok', 99)]\n"
            ),
        },
        prompt="Run pytest and fix EventBus.publish in bus.py for safe re-entrant unsubscribe and subscriber error isolation.",
    ),
    LiveChallenge(
        id="13_hmac_signed_token",
        files={
            "token_auth.py": (
                "import base64, hashlib, hmac, json\n\n"
                "def sign_token(payload: dict, secret: str) -> str:\n"
                "    raw = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()\n"
                "    sig = hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()\n"
                "    return f'{raw}.{sig}'\n\n"
                "def verify_token(token: str, secret: str, now: int) -> dict:\n"
                "    # BUG: doesn't verify signature or exp or malformed tokens\n"
                "    raw = token.split('.')[0]\n"
                "    return json.loads(base64.urlsafe_b64decode(raw))\n"
            ),
            "test_token_auth.py": (
                "import pytest\n"
                "from token_auth import sign_token, verify_token\n\n"
                "def test_sign_and_verify():\n"
                "    tok = sign_token({'sub': 'u1', 'exp': 1000}, 'sec')\n"
                "    assert verify_token(tok, 'sec', now=999)['sub'] == 'u1'\n"
                "    with pytest.raises(ValueError, match='expired'):\n"
                "        verify_token(tok, 'sec', now=1000)\n"
                "    with pytest.raises(ValueError, match='signature'):\n"
                "        verify_token(tok[:-1] + ('0' if tok[-1] != '0' else '1'), 'sec', now=500)\n"
                "    with pytest.raises(ValueError):\n"
                "        verify_token('malformed', 'sec', now=500)\n"
            ),
        },
        prompt="Run pytest and fix verify_token in token_auth.py (constant-time HMAC check, expiry validation, malformed input handling).",
    ),
    LiveChallenge(
        id="14_http_etag_matcher",
        files={
            "etag.py": (
                "def matches_if_none_match(header: str, current_etag: str) -> bool:\n"
                "    # RFC 9110 weak comparison for If-None-Match\n"
                "    # BUG: fails on '*', comma-separated list, and W/ weak prefix\n"
                "    return header.strip() == current_etag.strip()\n"
            ),
            "test_etag.py": (
                "from etag import matches_if_none_match\n\n"
                "def test_etag_matching():\n"
                "    assert matches_if_none_match('*', '\"abc\"') is True\n"
                "    assert matches_if_none_match('W/\"abc\"', '\"abc\"') is True\n"
                "    assert matches_if_none_match('\"x\", W/\"abc\", \"z\"', '\"abc\"') is True\n"
                "    assert matches_if_none_match('\"x\", \"y\"', '\"abc\"') is False\n"
                "    assert matches_if_none_match('', '\"abc\"') is False\n"
            ),
        },
        prompt="Run pytest and implement RFC 9110 If-None-Match weak comparison in etag.py.",
    ),
    LiveChallenge(
        id="15_idempotency_store",
        files={
            "idem.py": (
                "class IdempotencyConflict(Exception):\n"
                "    pass\n\n"
                "class IdempotencyStore:\n"
                "    def __init__(self) -> None:\n"
                "        self._cache: dict[str, dict] = {}\n\n"
                "    def execute(self, key: str, payload: dict, handler) -> dict:\n"
                "        # BUG: ignores payload fingerprint mismatch and caches failures\n"
                "        if key in self._cache:\n"
                "            return self._cache[key]\n"
                "        res = handler(payload)\n"
                "        self._cache[key] = res\n"
                "        return res\n"
            ),
            "test_idem.py": (
                "import pytest\n"
                "from idem import IdempotencyConflict, IdempotencyStore\n\n"
                "def test_idempotency():\n"
                "    st = IdempotencyStore()\n"
                "    calls = 0\n"
                "    def handler(p):\n"
                "        nonlocal calls\n"
                "        calls += 1\n"
                "        return {'ok': True, 'n': calls, 'amt': p['amt']}\n"
                "    r1 = st.execute('k1', {'amt': 10, 'cur': 'CNY'}, handler)\n"
                "    r2 = st.execute('k1', {'cur': 'CNY', 'amt': 10}, handler)\n"
                "    assert r1 == r2 and calls == 1\n"
                "    with pytest.raises(IdempotencyConflict):\n"
                "        st.execute('k1', {'amt': 20, 'cur': 'CNY'}, handler)\n"
            ),
        },
        prompt="Run pytest and fix IdempotencyStore in idem.py using canonical JSON payload hashing.",
    ),
    LiveChallenge(
        id="16_dag_async_scheduler",
        files={
            "dag_run.py": (
                "import asyncio\n"
                "from typing import Awaitable, Callable\n\n"
                "async def run_dag(tasks: dict[str, Callable[[], Awaitable[int]]], deps: dict[str, list[str]]) -> dict[str, int]:\n"
                "    # BUG: runs strictly sequentially ignoring concurrency and deps order\n"
                "    out = {}\n"
                "    for name, fn in tasks.items():\n"
                "        out[name] = await fn()\n"
                "    return out\n"
            ),
            "test_dag_run.py": (
                "import asyncio, time\n"
                "import pytest\n"
                "from dag_run import run_dag\n\n"
                "@pytest.mark.asyncio\n"
                "async def test_dag_order_and_parallelism():\n"
                "    log = []\n"
                "    async def mk(name, delay):\n"
                "        await asyncio.sleep(delay)\n"
                "        log.append(name)\n"
                "        return len(name)\n"
                "    tasks = {\n"
                "        'c': lambda: mk('c', 0.02),\n"
                "        'a': lambda: mk('a', 0.08),\n"
                "        'b': lambda: mk('b', 0.08),\n"
                "    }\n"
                "    deps = {'c': ['a', 'b'], 'a': [], 'b': []}\n"
                "    t0 = time.monotonic()\n"
                "    res = await run_dag(tasks, deps)\n"
                "    dt = time.monotonic() - t0\n"
                "    assert res == {'a': 1, 'b': 1, 'c': 1}\n"
                "    assert log[-1] == 'c'\n"
                "    assert dt < 0.15  # a and b ran concurrently\n"
            ),
        },
        prompt="Run pytest and fix run_dag in dag_run.py to respect dependencies while executing ready tasks concurrently.",
    ),
    # ==================== GROUP C: PARSERS, SECURITY & FINANCE (17-23) ====================
    LiveChallenge(
        id="17_csv_quoted_parser",
        files={
            "mini_csv.py": (
                "def parse_csv_line(line: str) -> list[str]:\n"
                "    # BUG: breaks on quoted commas and escaped double quotes\n"
                "    return line.split(',')\n"
            ),
            "test_mini_csv.py": (
                "from mini_csv import parse_csv_line\n\n"
                "def test_parse_csv():\n"
                "    assert parse_csv_line('a,b,c') == ['a', 'b', 'c']\n"
                "    assert parse_csv_line('\"hello, world\",42,\"say \"\"hi\"\"\"') == ['hello, world', '42', 'say \"hi\"']\n"
                "    assert parse_csv_line('1,,\"\"') == ['1', '', '']\n"
            ),
        },
        prompt="Run pytest and fix parse_csv_line in mini_csv.py to handle RFC 4180 quoting and escaped quotes.",
    ),
    LiveChallenge(
        id="18_ini_parser",
        files={
            "mini_ini.py": (
                "def parse_ini(text: str) -> dict[str, dict[str, str]]:\n"
                "    # BUG: ignores comments, strips '=' inside values wrongly, misses default section\n"
                "    out: dict[str, dict[str, str]] = {}\n"
                "    sec = ''\n"
                "    for ln in text.splitlines():\n"
                "        if ln.startswith('['):\n"
                "            sec = ln[1:-1]\n"
                "            out[sec] = {}\n"
                "        elif '=' in ln:\n"
                "            k, v = ln.split('=')\n"
                "            out[sec][k] = v\n"
                "    return out\n"
            ),
            "test_mini_ini.py": (
                "from mini_ini import parse_ini\n\n"
                "def test_parse_ini():\n"
                "    src = '# comment\\n; another\\n[db]\\nhost = localhost\\nurl = postgres://u:p@h/d?ssl=true\\n'\n"
                "    res = parse_ini(src)\n"
                "    assert res == {'db': {'host': 'localhost', 'url': 'postgres://u:p@h/d?ssl=true'}}\n"
            ),
        },
        prompt="Run pytest and fix parse_ini in mini_ini.py.",
    ),
    LiveChallenge(
        id="19_path_jail_guard",
        files={
            "jail.py": (
                "from pathlib import Path\n\n"
                "def safe_join(root: Path, rel: str) -> Path:\n"
                "    # BUG: vulnerable to prefix collision (/tmp/app_evil), '..', and NUL bytes\n"
                "    target = (root / rel).resolve()\n"
                "    if not str(target).startswith(str(root.resolve())):\n"
                "        raise PermissionError('escape')\n"
                "    return target\n"
            ),
            "test_jail.py": (
                "import pytest\n"
                "from jail import safe_join\n\n"
                "def test_safe_join(tmp_path):\n"
                "    root = tmp_path / 'app'\n"
                "    evil = tmp_path / 'app_evil'\n"
                "    root.mkdir(); evil.mkdir()\n"
                "    assert safe_join(root, 'sub/ok.txt') == (root / 'sub' / 'ok.txt').resolve()\n"
                "    with pytest.raises(PermissionError):\n"
                "        safe_join(root, '../app_evil/secret.txt')\n"
                "    with pytest.raises(PermissionError):\n"
                "        safe_join(root, 'bad\\x00name.txt')\n"
                "    with pytest.raises(PermissionError):\n"
                "        safe_join(root, str(evil / 'x.txt'))\n"
            ),
        },
        prompt="Run pytest and harden safe_join in jail.py against prefix collisions, traversal, absolute escapes, and NUL bytes.",
    ),
    LiveChallenge(
        id="20_decimal_ledger_split",
        files={
            "split.py": (
                "def split_cents(total_cents: int, weights: list[int]) -> list[int]:\n"
                "    # BUG: loses remainder cents and fails on zero total\n"
                "    s = sum(weights)\n"
                "    return [total_cents * w // s for w in weights]\n"
            ),
            "test_split.py": (
                "from split import split_cents\n\n"
                "def test_exact_penny_preservation():\n"
                "    shares = split_cents(100, [1, 1, 1])\n"
                "    assert sum(shares) == 100 and shares == [34, 33, 33]\n"
                "    shares2 = split_cents(100, [1, 2, 3])\n"
                "    assert sum(shares2) == 100 and shares2 == [17, 33, 50]\n"
                "    assert split_cents(0, [2, 3]) == [0, 0]\n"
            ),
        },
        prompt="Run pytest and fix split_cents in split.py using largest-remainder penny distribution so sums are exact.",
    ),
    LiveChallenge(
        id="21_markdown_table_parser",
        files={
            "md_table.py": (
                "def parse_md_table(md: str) -> list[dict[str, str]]:\n"
                "    # BUG: doesn't strip separator row, breaks on escaped \\|\n"
                "    lines = [l.strip() for l in md.strip().splitlines() if l.strip()]\n"
                "    headers = [c.strip() for c in lines[0].strip('|').split('|')]\n"
                "    rows = []\n"
                "    for ln in lines[1:]:\n"
                "        cells = [c.strip() for c in ln.strip('|').split('|')]\n"
                "        rows.append(dict(zip(headers, cells)))\n"
                "    return rows\n"
            ),
            "test_md_table.py": (
                "from md_table import parse_md_table\n\n"
                "def test_md_table():\n"
                "    md = (\n"
                "        '| key | expr |\\n'\n"
                "        '| :--- | ---: |\\n'\n"
                "        '| or | a \\\\| b |\\n'\n"
                "        '| empty | |\\n'\n"
                "    )\n"
                "    assert parse_md_table(md) == [\n"
                "        {'key': 'or', 'expr': 'a | b'},\n"
                "        {'key': 'empty', 'expr': ''},\n"
                "    ]\n"
            ),
        },
        prompt="Run pytest and fix parse_md_table in md_table.py.",
    ),
    LiveChallenge(
        id="22_glob_gitignore_matcher",
        files={
            "ignore_match.py": (
                "import fnmatch\n\n"
                "def is_ignored(rel_path: str, rules: list[str]) -> bool:\n"
                "    # BUG: ignores negation (!), comments (#), and directory-only (dir/) rules\n"
                "    return any(fnmatch.fnmatch(rel_path, r) for r in rules)\n"
            ),
            "test_ignore_match.py": (
                "from ignore_match import is_ignored\n\n"
                "def test_gitignore_rules():\n"
                "    rules = ['# comment', '*.log', '!important.log', 'build/', '**/cache/*.tmp']\n"
                "    assert is_ignored('app.log', rules) is True\n"
                "    assert is_ignored('important.log', rules) is False\n"
                "    assert is_ignored('build/out.js', rules) is True\n"
                "    assert is_ignored('src/build_info.py', rules) is False\n"
                "    assert is_ignored('a/b/cache/x.tmp', rules) is True\n"
            ),
        },
        prompt="Run pytest and fix is_ignored in ignore_match.py to support comments, negation (!), directory rules (dir/), and ** globs.",
    ),
    LiveChallenge(
        id="23_url_canonicalizer",
        files={
            "url_norm.py": (
                "def canonicalize_url(url: str) -> str:\n"
                "    # BUG: does not normalize scheme/host case, default ports, dot segments, or query order\n"
                "    return url.strip()\n"
            ),
            "test_url_norm.py": (
                "from url_norm import canonicalize_url\n\n"
                "def test_canonicalize():\n"
                "    assert canonicalize_url('HTTPS://Example.COM:443/a/b/../c?b=2&a=1') == 'https://example.com/a/c?a=1&b=2'\n"
                "    assert canonicalize_url('http://API.Test:80/v1/./items?z=9&a=1#frag') == 'http://api.test/v1/items?a=1&z=9'\n"
                "    assert canonicalize_url('http://api.test:8080/x') == 'http://api.test:8080/x'\n"
            ),
        },
        prompt="Run pytest and implement canonicalize_url in url_norm.py.",
    ),
    # ==================== GROUP D: CROSS-LANGUAGE NODE.JS 20 ESM (24-27) ====================
    LiveChallenge(
        id="24_js_promise_pool",
        files={
            "pool.mjs": (
                "export async function mapWithLimit(items, limit, fn) {\n"
                "  // BUG: runs everything concurrently ignoring limit\n"
                "  return Promise.all(items.map(fn));\n"
                "}\n"
            ),
            "pool.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { mapWithLimit } from './pool.mjs';\n\n"
                "test('respects concurrency limit and preserves order', async () => {\n"
                "  let active = 0, peak = 0;\n"
                "  const out = await mapWithLimit([1, 2, 3, 4, 5], 2, async (x) => {\n"
                "    active++; peak = Math.max(peak, active);\n"
                "    await new Promise(r => setTimeout(r, 25));\n"
                "    active--;\n"
                "    return x * 10;\n"
                "  });\n"
                "  assert.deepEqual(out, [10, 20, 30, 40, 50]);\n"
                "  assert.ok(peak <= 2, `peak concurrency was ${peak}`);\n"
                "});\n"
            ),
        },
        prompt="Run `node --test pool.test.mjs` and fix mapWithLimit in pool.mjs.",
        verify_cmd="node --test pool.test.mjs",
        requires_node=True,
    ),
    LiveChallenge(
        id="25_js_safe_deep_merge",
        files={
            "merge.mjs": (
                "export function safeDeepMerge(target, source) {\n"
                "  // BUG: shallow copy AND vulnerable to __proto__ pollution\n"
                "  return Object.assign(target, source);\n"
                "}\n"
            ),
            "merge.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { safeDeepMerge } from './merge.mjs';\n\n"
                "test('deep merges safely without prototype pollution', () => {\n"
                "  const a = { db: { host: 'localhost', port: 5432 }, keep: 1 };\n"
                "  const b = JSON.parse('{\"db\":{\"port\":6432},\"__proto__\":{\"polluted\":true}}');\n"
                "  const res = safeDeepMerge(a, b);\n"
                "  assert.deepEqual(res.db, { host: 'localhost', port: 6432 });\n"
                "  assert.equal(res.keep, 1);\n"
                "  assert.equal(({}).polluted, undefined);\n"
                "});\n"
            ),
        },
        prompt="Run `node --test merge.test.mjs` and fix safeDeepMerge in merge.mjs.",
        verify_cmd="node --test merge.test.mjs",
        requires_node=True,
    ),
    LiveChallenge(
        id="26_js_template_renderer",
        files={
            "tpl.mjs": (
                "export function render(template, ctx) {\n"
                "  // BUG: doesn't resolve nested paths or escape HTML\n"
                "  return template.replace(/\\{\\{(\\w+)\\}\\}/g, (_, k) => ctx[k] ?? '');\n"
                "}\n"
            ),
            "tpl.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { render } from './tpl.mjs';\n\n"
                "test('nested dot lookup and html escaping', () => {\n"
                "  const out = render('Hello {{ user.name }}, tag={{ raw }}!', {\n"
                "    user: { name: 'Alice' },\n"
                "    raw: '<script>&\"x\"</script>',\n"
                "  });\n"
                "  assert.equal(out, 'Hello Alice, tag=&lt;script&gt;&amp;&quot;x&quot;&lt;/script&gt;!');\n"
                "});\n"
            ),
        },
        prompt="Run `node --test tpl.test.mjs` and fix render in tpl.mjs.",
        verify_cmd="node --test tpl.test.mjs",
        requires_node=True,
    ),
    LiveChallenge(
        id="27_js_retry_with_abort",
        files={
            "retry.mjs": (
                "export async function retryAsync(fn, opts = {}) {\n"
                "  // BUG: ignores retries, shouldRetry, and AbortSignal\n"
                "  return fn();\n"
                "}\n"
            ),
            "retry.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { retryAsync } from './retry.mjs';\n\n"
                "test('retries transient errors and stops on non-retryable or abort', async () => {\n"
                "  let n = 0;\n"
                "  const val = await retryAsync(async () => {\n"
                "    n++;\n"
                "    if (n < 3) throw new Error('temp');\n"
                "    return 'ok';\n"
                "  }, { retries: 3, delayMs: 10 });\n"
                "  assert.equal(val, 'ok');\n"
                "  assert.equal(n, 3);\n\n"
                "  let fatalCalls = 0;\n"
                "  await assert.rejects(() => retryAsync(async () => {\n"
                "    fatalCalls++;\n"
                "    const e = new Error('fatal'); e.fatal = true; throw e;\n"
                "  }, { retries: 3, delayMs: 10, shouldRetry: (e) => !e.fatal }), /fatal/);\n"
                "  assert.equal(fatalCalls, 1);\n\n"
                "  const ac = new AbortController();\n"
                "  ac.abort();\n"
                "  await assert.rejects(() => retryAsync(async () => 'never', { signal: ac.signal }));\n"
                "});\n"
            ),
        },
        prompt="Run `node --test retry.test.mjs` and implement retryAsync in retry.mjs.",
        verify_cmd="node --test retry.test.mjs",
        requires_node=True,
    ),
    # ==================== GROUP E: MULTI-FILE, GREENFIELD & READ-ONLY DIAGNOSIS (28-30) ====================
    LiveChallenge(
        id="28_multi_file_di_container",
        files={
            "registry.py": (
                "class CircularDependencyError(Exception):\n"
                "    pass\n\n"
                "class ServiceSpec:\n"
                "    def __init__(self, factory, deps: list[str], singleton: bool = True) -> None:\n"
                "        self.factory = factory\n"
                "        self.deps = deps\n"
                "        self.singleton = singleton\n"
            ),
            "resolver.py": (
                "from registry import CircularDependencyError, ServiceSpec\n\n"
                "class Container:\n"
                "    def __init__(self) -> None:\n"
                "        self._specs: dict[str, ServiceSpec] = {}\n"
                "        self._instances: dict[str, object] = {}\n\n"
                "    def register(self, name: str, factory, deps: list[str] | None = None, singleton: bool = True) -> None:\n"
                "        self._specs[name] = ServiceSpec(factory, deps or [], singleton)\n\n"
                "    def resolve(self, name: str):\n"
                "        # BUG: infinite recursion on cycles, ignores singleton=False\n"
                "        if name in self._instances:\n"
                "            return self._instances[name]\n"
                "        spec = self._specs[name]\n"
                "        args = [self.resolve(d) for d in spec.deps]\n"
                "        obj = spec.factory(*args)\n"
                "        self._instances[name] = obj\n"
                "        return obj\n"
            ),
            "test_di.py": (
                "import pytest\n"
                "from registry import CircularDependencyError\n"
                "from resolver import Container\n\n"
                "def test_di_singleton_transient_and_cycle():\n"
                "    c = Container()\n"
                "    c.register('db', lambda: object(), singleton=True)\n"
                "    c.register('req', lambda db: {'db': db, 'id': object()}, deps=['db'], singleton=False)\n"
                "    r1, r2 = c.resolve('req'), c.resolve('req')\n"
                "    assert r1['db'] is r2['db']\n"
                "    assert r1['id'] is not r2['id']\n"
                "    c.register('a', lambda b: b, deps=['b'])\n"
                "    c.register('b', lambda a: a, deps=['a'])\n"
                "    with pytest.raises(CircularDependencyError):\n"
                "        c.resolve('a')\n"
            ),
        },
        prompt="Run pytest and fix Container in resolver.py for cycle detection and singleton vs transient lifecycle.",
    ),
    LiveChallenge(
        id="29_greenfield_ring_buffer_from_contract",
        files={
            "test_ring_buffer.py": (
                "import pytest\n"
                "from ring_buffer import RingBuffer\n\n"
                "def test_ring_buffer_contract():\n"
                "    rb = RingBuffer(3)\n"
                "    assert len(rb) == 0 and rb.to_list() == []\n"
                "    rb.push(1); rb.push(2); rb.push(3)\n"
                "    assert rb.to_list() == [1, 2, 3] and rb.is_full() is True\n"
                "    rb.push(4)  # overwrites oldest (1)\n"
                "    assert rb.to_list() == [2, 3, 4] and len(rb) == 3\n"
                "    assert rb.pop() == 2\n"
                "    assert rb.to_list() == [3, 4] and rb.is_full() is False\n"
                "    assert rb.pop() == 3 and rb.pop() == 4\n"
                "    with pytest.raises(IndexError):\n"
                "        rb.pop()\n"
                "    with pytest.raises(ValueError):\n"
                "        RingBuffer(0)\n"
            ),
        },
        prompt="Inspect test_ring_buffer.py and create ring_buffer.py implementing RingBuffer so pytest passes completely.",
    ),
    LiveChallenge(
        id="30_readonly_root_cause_diagnosis",
        files={
            "svc/ingest.py": "def normalize_qty(q: int) -> int:\n    return max(0, q)\n",
            "svc/rates.py": "def conversion_bps() -> int:\n    return 10000\n",
            "svc/calculator.py": (
                "from svc.rates import conversion_bps\n\n"
                "def compute_fee_cents(amount_cents: int, rate_bps: int) -> int:\n"
                "    # INTENTIONAL BUG: divides by 100 instead of conversion_bps() (10000)\n"
                "    return (amount_cents * rate_bps) // 100\n"
            ),
            "svc/report.py": (
                "from svc.calculator import compute_fee_cents\n\n"
                "def build_summary(amount: int) -> dict:\n"
                "    return {'fee': compute_fee_cents(amount, 50)}\n"
            ),
            "svc/__init__.py": "",
        },
        prompt=(
            "In read-only mode (do NOT edit any file), inspect the svc/ package and explain why build_summary(10000) "
            "overcharges fees by 100x. Cite the exact filename (`svc/calculator.py`), function name (`compute_fee_cents`), and the wrong divisor (`100` vs `10000`)."
        ),
        plan_only=True,
        expected_substrings=("calculator.py", "compute_fee_cents", "10000"),
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("challenge", MEGA_CHALLENGES, ids=[c.id for c in MEGA_CHALLENGES])
async def test_live_mega_challenge(
    tmp_path: Path,
    live_llm_config: LiveLLMConfig,
    challenge: LiveChallenge,
) -> None:
    """Execute one real-world challenge end-to-end against the live cloud LLM API with a 120s guard."""
    if challenge.requires_node and not shutil.which("node"):
        pytest.skip("Node.js not available")

    ws = tmp_path / challenge.id
    ws.mkdir(parents=True, exist_ok=True)
    for rel, content in challenge.files.items():
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    store = SessionStore(tmp_path / f"{challenge.id}.db")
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
        perm_mode = "default" if challenge.plan_only else "turbo"
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine(
                [
                    SecurityPolicyHook(
                        require_approval_for_edits=challenge.plan_only,
                        plan_only=challenge.plan_only,
                        permission_mode=perm_mode,
                    )
                ]
            ),
            max_steps=challenge.max_steps,
        )
        res = await asyncio.wait_for(
            harness.run(sess["id"], challenge.prompt),
            timeout=120.0,
        )
        assert res.status == "completed", f"{challenge.id} status={res.status} answer={res.final_answer[:300]}"
        if challenge.plan_only:
            for needle in challenge.expected_substrings:
                assert needle in res.final_answer, f"{challenge.id} missing '{needle}' in {res.final_answer}"
            # Ensure zero files were modified in read-only mode
            for rel, orig in challenge.files.items():
                assert (ws / rel).read_text(encoding="utf-8") == orig
        else:
            check = await LocalSandbox(ws).run_command(challenge.verify_cmd, timeout=25)
            assert check.exit_code == 0, f"{challenge.id} verify failed:\n{check.stdout}\n{check.stderr}"
    finally:
        await llm.aclose()
