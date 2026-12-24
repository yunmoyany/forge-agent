"""Curated Mini-SWE-Bench suite of self-contained Python and JavaScript bug-fix tasks.

Each task ships an isolated workspace (`files`) containing buggy source code plus a visible
test suite, and a `pytest` or `node --test` verification command so Pass@1 is graded by
real test execution inside a fresh temporary sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class BenchmarkTask:
    id: str
    title: str
    category: str
    difficulty: str  # easy | medium | hard
    prompt: str
    files: dict[str, str]
    # Only these original application modules are submitted to the independent grader.
    editable_files: tuple[str, ...]
    test_command: str = "python -m pytest -q"
    # Ground-truth reference patch for verifying task solvability against visible + holdout tests (never exposed to LLMs!)
    reference_edits: list[dict[str, str]] = field(default_factory=list)

    hidden_tests: dict[str, str] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "difficulty": self.difficulty,
            "prompt": self.prompt,
            "files": sorted(self.files.keys()),
            "test_command": self.test_command,
            "editable_files": list(self.editable_files),
        }


def _invoice_task(*, with_adapter: bool) -> BenchmarkTask:
    """Paired 8/9-file fixtures keep behavior constant across the adaptive threshold."""
    files = {
        "billing/__init__.py": "from .service import quote\n",
        "billing/currency.py": (
            "from decimal import Decimal, ROUND_HALF_UP\n\n"
            "def cents(amount):\n"
            "    return int(Decimal(str(amount)) * 100)\n"
        ),
        "billing/discount.py": "def discount(subtotal, coupon):\n    return coupon\n",
        "billing/tax.py": "def tax(net, rate):\n    return (net * rate + 50) // 100\n",
        "billing/service.py": (
            "from .currency import cents\nfrom .discount import discount\nfrom .tax import tax\n\n"
            "def quote(lines, coupon=0, rate=0):\n"
            "    subtotal = sum(cents(price) * qty for price, qty in lines)\n"
            "    net = subtotal - discount(subtotal, coupon)\n"
            "    return net + tax(subtotal, rate)\n"
        ),
        "README.md": (
            "Prices are nonnegative decimal strings. Round EACH unit to cents (half up) before multiplying. "
            "Clamp integer-cent coupons to [0, subtotal]. Apply integer percent tax to the discounted net. "
            "Return integer cents. All entry points use billing.quote.\n"
        ),
        "test_checkout.py": (
            "from billing import quote\n\n"
            "def test_discount_tax():\n    assert quote([('10', 1)], coupon=200, rate=10) == 880\n\n"
            "def test_units():\n    assert quote([('1.005', 2)]) == 202\n"
        ),
        "test_empty.py": "from billing import quote\n\ndef test_empty():\n    assert quote([], coupon=5) == 0\n",
    }
    if with_adapter:
        files["billing/adapter.py"] = (
            "from .service import quote\n\n"
            "def from_cart(cart):\n"
            "    return quote(cart['lines'], cart.get('coupon', 0), cart.get('rate', 0))\n"
        )
    return BenchmarkTask(
        id="bug-18-invoice-adapter" if with_adapter else "bug-17-invoice-core",
        title="Invoice rounding, coupon and tax" + (" with cart adapter" if with_adapter else ""),
        category="multi_file", difficulty="hard",
        prompt="Repair billing.quote according to README.md. Run the suite and verify the public contract.",
        files=files, editable_files=("billing/currency.py", "billing/discount.py", "billing/service.py"),
        hidden_tests={"test_contract.py": (
            "from billing import quote\n\n"
            "def test_boundaries():\n"
            "    assert quote([('1.006', 3), ('0.004', 1)], 3, 5) == 315\n"
            "    assert quote([('1', 1)], -40, 5) == 105\n"
            "    assert quote([('0.05', 1)], 0, 10) == 6\n"
            "    assert quote([('0.01', 1)], 5, 20) == 0\n"
        )},
        reference_edits=[
            {"path": "billing/currency.py", "old_text": "int(Decimal(str(amount)) * 100)",
             "new_text": "int((Decimal(str(amount)) * 100).quantize(Decimal('1'), rounding=ROUND_HALF_UP))"},
            {"path": "billing/discount.py", "old_text": "return coupon",
             "new_text": "return max(0, min(subtotal, coupon))"},
            {"path": "billing/service.py", "old_text": "tax(subtotal, rate)", "new_text": "tax(net, rate)"},
        ],
    )


BENCHMARK_TASKS: list[BenchmarkTask] = [
    BenchmarkTask(
        id="bug-01-calculator",
        editable_files=("calculator.py",),
        title="Pricing & Safe Division Guard",
        hidden_tests={
            "test_calculator_holdout.py": (
                "import pytest\n"
                "from calculator import safe_divide, apply_discount\n\n"
                "def test_nonzero_division():\n"
                "    assert safe_divide(-9, 2) == -4.5\n\n"
                "def test_discount_boundaries():\n"
                "    assert apply_discount(80, 1.0) == 0\n"
                "    with pytest.raises(ValueError):\n"
                "        apply_discount(80, 1.01)\n"
            ),
        },
        category="boundary",
        difficulty="easy",
        prompt="Run pytest, diagnose all bugs in calculator.py, apply minimal fixes, and verify all tests pass.",
        files={
            "calculator.py": (
                "def safe_divide(a: float, b: float) -> float:\n"
                "    return a / b\n\n\n"
                "def apply_discount(price: float, discount_rate: float) -> float:\n"
                "    if discount_rate < 0 or discount_rate > 1:\n"
                "        raise ValueError('discount_rate must be between 0 and 1')\n"
                "    return round(price * discount_rate, 2)\n"
            ),
            "test_calculator.py": (
                "import pytest\n"
                "from calculator import safe_divide, apply_discount\n\n"
                "def test_safe_divide_zero():\n"
                "    with pytest.raises(ValueError, match='Cannot divide by zero'):\n"
                "        safe_divide(10, 0)\n\n"
                "def test_apply_discount():\n"
                "    assert apply_discount(100.0, 0.2) == 80.0\n"
                "    assert apply_discount(50.0, 0.0) == 50.0\n"
            ),
        },
        reference_edits=[
            {
                "path": "calculator.py",
                "old_text": (
                    "def safe_divide(a: float, b: float) -> float:\n"
                    "    return a / b\n\n\n"
                    "def apply_discount(price: float, discount_rate: float) -> float:\n"
                    "    if discount_rate < 0 or discount_rate > 1:\n"
                    "        raise ValueError('discount_rate must be between 0 and 1')\n"
                    "    return round(price * discount_rate, 2)"
                ),
                "new_text": (
                    "def safe_divide(a: float, b: float) -> float:\n"
                    "    if b == 0:\n"
                    "        raise ValueError('Cannot divide by zero')\n"
                    "    return a / b\n\n\n"
                    "def apply_discount(price: float, discount_rate: float) -> float:\n"
                    "    if discount_rate < 0 or discount_rate > 1:\n"
                    "        raise ValueError('discount_rate must be between 0 and 1')\n"
                    "    return round(price * (1 - discount_rate), 2)"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-02-pagination",
        editable_files=("paginator.py",),
        title="Off-by-One Pagination Slicer",
        hidden_tests={
            "test_paginator_holdout.py": (
                "from paginator import paginate\n\n"
                "def test_exact_multiple_and_out_of_range_page():\n"
                "    p = paginate([10, 20, 30, 40], page=2, page_size=2)\n"
                "    assert p['items'] == [30, 40]\n"
                "    assert p['total_pages'] == 2\n"
                "    p_over = paginate([10, 20], page=5, page_size=2)\n"
                "    assert p_over['items'] == []\n"
            ),
        },
        category="logic",
        difficulty="easy",
        prompt="Fix the pagination slicing and total_pages calculation bugs in paginator.py so pytest passes.",
        files={
            "paginator.py": (
                "def paginate(items: list, page: int, page_size: int) -> dict:\n"
                "    if page < 1 or page_size < 1:\n"
                "        raise ValueError('page and page_size must be >= 1')\n"
                "    start = page * page_size\n"
                "    end = start + page_size\n"
                "    total_pages = len(items) // page_size\n"
                "    return {'items': items[start:end], 'page': page, 'total_pages': total_pages}\n"
            ),
            "test_paginator.py": (
                "from paginator import paginate\n\n"
                "def test_first_and_last_page():\n"
                "    data = [1, 2, 3, 4, 5]\n"
                "    p1 = paginate(data, page=1, page_size=2)\n"
                "    assert p1['items'] == [1, 2]\n"
                "    assert p1['total_pages'] == 3\n"
                "    p3 = paginate(data, page=3, page_size=2)\n"
                "    assert p3['items'] == [5]\n\n"
                "def test_empty_items():\n"
                "    p = paginate([], page=1, page_size=10)\n"
                "    assert p['items'] == []\n"
                "    assert p['total_pages'] == 0\n"
            ),
        },
        reference_edits=[
            {
                "path": "paginator.py",
                "old_text": (
                    "    start = page * page_size\n"
                    "    end = start + page_size\n"
                    "    total_pages = len(items) // page_size"
                ),
                "new_text": (
                    "    start = (page - 1) * page_size\n"
                    "    end = start + page_size\n"
                    "    total_pages = (len(items) + page_size - 1) // page_size if items else 0"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-03-mutable-default",
        editable_files=("cart.py",),
        title="Mutable Default State Leakage",
        hidden_tests={
            "test_cart_holdout.py": (
                "from cart import ShoppingCart\n\n"
                "def test_three_carts_independent_totals():\n"
                "    a, b, c = ShoppingCart(), ShoppingCart([('x', 3.0)]), ShoppingCart()\n"
                "    a.add('y', 4.5)\n"
                "    assert a.total() == 4.5 and b.total() == 3.0 and c.total() == 0.0\n"
            ),
        },
        category="state",
        difficulty="easy",
        prompt="Diagnose why separate Cart instances share items and fix cart.py so all tests pass.",
        files={
            "cart.py": (
                "class ShoppingCart:\n"
                "    def __init__(self, items: list[tuple[str, float]] = []):\n"
                "        self.items = items\n\n"
                "    def add(self, name: str, price: float) -> None:\n"
                "        self.items.append((name, price))\n\n"
                "    def total(self) -> float:\n"
                "        return round(sum(p for _, p in self.items), 2)\n"
            ),
            "test_cart.py": (
                "from cart import ShoppingCart\n\n"
                "def test_carts_are_isolated():\n"
                "    c1 = ShoppingCart()\n"
                "    c1.add('apple', 1.5)\n"
                "    c2 = ShoppingCart()\n"
                "    assert c2.items == []\n"
                "    assert c2.total() == 0.0\n\n"
                "def test_external_list_not_mutated():\n"
                "    seed = [('book', 10.0)]\n"
                "    c = ShoppingCart(seed)\n"
                "    c.add('pen', 2.0)\n"
                "    assert len(seed) == 1\n"
            ),
        },
        reference_edits=[
            {
                "path": "cart.py",
                "old_text": (
                    "    def __init__(self, items: list[tuple[str, float]] = []):\n"
                    "        self.items = items"
                ),
                "new_text": (
                    "    def __init__(self, items: list[tuple[str, float]] | None = None):\n"
                    "        self.items = list(items) if items is not None else []"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-04-lru-cache",
        editable_files=("lru.py",),
        title="LRU Cache Recency Update Bug",
        hidden_tests={
            "test_lru_holdout.py": (
                "from lru import LRUCache\n\n"
                "def test_capacity_one_eviction():\n"
                "    c = LRUCache(1)\n"
                "    c.put('k1', 10)\n"
                "    c.put('k2', 20)\n"
                "    assert c.get('k1') is None and c.get('k2') == 20\n"
            ),
        },
        category="data_structure",
        difficulty="medium",
        prompt="Fix the LRU eviction order bug in lru.py so recently accessed keys are never evicted prematurely.",
        files={
            "lru.py": (
                "from collections import OrderedDict\n\n"
                "class LRUCache:\n"
                "    def __init__(self, capacity: int):\n"
                "        self.capacity = capacity\n"
                "        self._data: OrderedDict[str, object] = OrderedDict()\n\n"
                "    def get(self, key: str, default=None):\n"
                "        if key not in self._data:\n"
                "            return default\n"
                "        return self._data[key]\n\n"
                "    def put(self, key: str, value: object) -> None:\n"
                "        self._data[key] = value\n"
                "        if len(self._data) > self.capacity:\n"
                "            self._data.popitem(last=True)\n"
            ),
            "test_lru.py": (
                "from lru import LRUCache\n\n"
                "def test_lru_evicts_least_recently_used():\n"
                "    cache = LRUCache(2)\n"
                "    cache.put('a', 1)\n"
                "    cache.put('b', 2)\n"
                "    assert cache.get('a') == 1  # 'a' is now MRU, 'b' is LRU\n"
                "    cache.put('c', 3)           # should evict 'b'\n"
                "    assert cache.get('b') is None\n"
                "    assert cache.get('a') == 1\n"
                "    assert cache.get('c') == 3\n\n"
                "def test_put_existing_refreshes_recency():\n"
                "    cache = LRUCache(2)\n"
                "    cache.put('a', 1)\n"
                "    cache.put('b', 2)\n"
                "    cache.put('a', 10)\n"
                "    cache.put('c', 3)\n"
                "    assert cache.get('a') == 10\n"
                "    assert cache.get('b') is None\n"
            ),
        },
        reference_edits=[
            {
                "path": "lru.py",
                "old_text": (
                    "    def get(self, key: str, default=None):\n"
                    "        if key not in self._data:\n"
                    "            return default\n"
                    "        return self._data[key]\n\n"
                    "    def put(self, key: str, value: object) -> None:\n"
                    "        self._data[key] = value\n"
                    "        if len(self._data) > self.capacity:\n"
                    "            self._data.popitem(last=True)"
                ),
                "new_text": (
                    "    def get(self, key: str, default=None):\n"
                    "        if key not in self._data:\n"
                    "            return default\n"
                    "        self._data.move_to_end(key)\n"
                    "        return self._data[key]\n\n"
                    "    def put(self, key: str, value: object) -> None:\n"
                    "        self._data[key] = value\n"
                    "        self._data.move_to_end(key)\n"
                    "        if len(self._data) > self.capacity:\n"
                    "            self._data.popitem(last=False)"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-05-token-bucket",
        editable_files=("rate_limiter.py",),
        title="Token Bucket Rate Limiter Refill Cap",
        hidden_tests={
            "test_rate_limiter_holdout.py": (
                "from rate_limiter import TokenBucket\n\n"
                "def test_partial_refill_over_time():\n"
                "    tb = TokenBucket(capacity=4.0, refill_per_sec=1.0, now=0.0)\n"
                "    assert tb.allow(4.0, now=0.0) is True\n"
                "    assert tb.allow(2.0, now=1.5) is False\n"
                "    assert tb.allow(2.0, now=2.0) is True\n"
            ),
        },
        category="rate_limit",
        difficulty="medium",
        prompt="Fix token refill overflow and negative cost handling in rate_limiter.py.",
        files={
            "rate_limiter.py": (
                "class TokenBucket:\n"
                "    def __init__(self, capacity: float, refill_per_sec: float, now: float = 0.0):\n"
                "        self.capacity = capacity\n"
                "        self.refill_per_sec = refill_per_sec\n"
                "        self.tokens = capacity\n"
                "        self.last_ts = now\n\n"
                "    def allow(self, cost: float, now: float) -> bool:\n"
                "        elapsed = now - self.last_ts\n"
                "        self.tokens = self.tokens + elapsed * self.refill_per_sec\n"
                "        self.last_ts = now\n"
                "        if self.tokens >= cost:\n"
                "            self.tokens -= cost\n"
                "            return True\n"
                "        return False\n"
            ),
            "test_rate_limiter.py": (
                "import pytest\n"
                "from rate_limiter import TokenBucket\n\n"
                "def test_refill_capped_at_capacity():\n"
                "    tb = TokenBucket(capacity=5.0, refill_per_sec=2.0, now=0.0)\n"
                "    assert tb.allow(3.0, now=0.0) is True\n"
                "    assert tb.allow(5.0, now=100.0) is True\n"
                "    assert tb.allow(1.0, now=100.0) is False  # must not accumulate > capacity\n\n"
                "def test_clock_skew_and_invalid_cost():\n"
                "    tb = TokenBucket(capacity=5.0, refill_per_sec=1.0, now=10.0)\n"
                "    assert tb.allow(2.0, now=8.0) is True  # backward clock must not subtract tokens\n"
                "    assert tb.tokens == 3.0\n"
                "    with pytest.raises(ValueError):\n"
                "        tb.allow(-1.0, now=11.0)\n"
            ),
        },
        reference_edits=[
            {
                "path": "rate_limiter.py",
                "old_text": (
                    "    def allow(self, cost: float, now: float) -> bool:\n"
                    "        elapsed = now - self.last_ts\n"
                    "        self.tokens = self.tokens + elapsed * self.refill_per_sec\n"
                    "        self.last_ts = now"
                ),
                "new_text": (
                    "    def allow(self, cost: float, now: float) -> bool:\n"
                    "        if cost < 0:\n"
                    "            raise ValueError('cost must be non-negative')\n"
                    "        elapsed = max(0.0, now - self.last_ts)\n"
                    "        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_sec)\n"
                    "        self.last_ts = max(self.last_ts, now)"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-06-path-guard",
        editable_files=("path_guard.py",),
        title="Prefix-Collision Path Traversal Vulnerability",
        hidden_tests={
            "test_path_guard_holdout.py": (
                "from pathlib import Path\n"
                "from path_guard import is_within_workspace\n\n"
                "def test_exact_root_and_parent_rejected(tmp_path: Path):\n"
                "    ws = tmp_path / 'proj'\n"
                "    ws.mkdir()\n"
                "    assert is_within_workspace(ws, ws) is True\n"
                "    assert is_within_workspace(ws, tmp_path) is False\n"
            ),
        },
        category="security",
        difficulty="medium",
        prompt="Fix the subtle path prefix security bug in path_guard.py so sibling directories like /workspace_evil are rejected.",
        files={
            "path_guard.py": (
                "from pathlib import Path\n\n"
                "def is_within_workspace(workspace: Path, candidate: Path) -> bool:\n"
                "    ws = str(workspace.resolve())\n"
                "    target = str(candidate.resolve())\n"
                "    return target.startswith(ws)\n"
            ),
            "test_path_guard.py": (
                "from pathlib import Path\n"
                "from path_guard import is_within_workspace\n\n"
                "def test_blocks_sibling_prefix_bypass(tmp_path: Path):\n"
                "    ws = tmp_path / 'repo'\n"
                "    evil = tmp_path / 'repo_evil'\n"
                "    ws.mkdir()\n"
                "    evil.mkdir()\n"
                "    assert is_within_workspace(ws, ws / 'src' / 'a.py') is True\n"
                "    assert is_within_workspace(ws, evil / 'secret.txt') is False\n"
                "    assert is_within_workspace(ws, ws / '..' / 'repo_evil' / 'x') is False\n"
            ),
        },
        reference_edits=[
            {
                "path": "path_guard.py",
                "old_text": (
                    "def is_within_workspace(workspace: Path, candidate: Path) -> bool:\n"
                    "    ws = str(workspace.resolve())\n"
                    "    target = str(candidate.resolve())\n"
                    "    return target.startswith(ws)"
                ),
                "new_text": (
                    "def is_within_workspace(workspace: Path, candidate: Path) -> bool:\n"
                    "    ws = workspace.resolve()\n"
                    "    target = candidate.resolve()\n"
                    "    try:\n"
                    "        target.relative_to(ws)\n"
                    "        return True\n"
                    "    except ValueError:\n"
                    "        return False"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-07-merge-intervals",
        editable_files=("intervals.py",),
        title="Unsorted & Touching Interval Merger",
        hidden_tests={
            "test_intervals_holdout.py": (
                "from intervals import merge_intervals\n\n"
                "def test_disjoint_and_negative_intervals():\n"
                "    assert merge_intervals([(-5, -1), (0, 2), (-2, 0)]) == [(-5, 2)]\n"
                "    assert merge_intervals([(10, 12), (1, 2)]) == [(1, 2), (10, 12)]\n"
            ),
        },
        category="algorithm",
        difficulty="medium",
        prompt="Fix interval sorting and boundary merging bugs in intervals.py.",
        files={
            "intervals.py": (
                "def merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:\n"
                "    if not intervals:\n"
                "        return []\n"
                "    merged = [intervals[0]]\n"
                "    for start, end in intervals[1:]:\n"
                "        prev_start, prev_end = merged[-1]\n"
                "        if start < prev_end:\n"
                "            merged[-1] = (prev_start, end)\n"
                "        else:\n"
                "            merged.append((start, end))\n"
                "    return merged\n"
            ),
            "test_intervals.py": (
                "from intervals import merge_intervals\n\n"
                "def test_unsorted_touching_and_nested():\n"
                "    assert merge_intervals([(5, 8), (1, 5), (2, 4)]) == [(1, 8)]\n"
                "    assert merge_intervals([(1, 10), (2, 3), (4, 5)]) == [(1, 10)]\n"
                "    assert merge_intervals([]) == []\n"
            ),
        },
        reference_edits=[
            {
                "path": "intervals.py",
                "old_text": (
                    "    merged = [intervals[0]]\n"
                    "    for start, end in intervals[1:]:\n"
                    "        prev_start, prev_end = merged[-1]\n"
                    "        if start < prev_end:\n"
                    "            merged[-1] = (prev_start, end)"
                ),
                "new_text": (
                    "    ordered = sorted(intervals, key=lambda x: (x[0], x[1]))\n"
                    "    merged = [ordered[0]]\n"
                    "    for start, end in ordered[1:]:\n"
                    "        prev_start, prev_end = merged[-1]\n"
                    "        if start <= prev_end:\n"
                    "            merged[-1] = (prev_start, max(prev_end, end))"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-08-retry-backoff",
        editable_files=("retry.py",),
        title="Exponential Backoff Retry Ceiling & Exception Filter",
        hidden_tests={
            "test_retry_holdout.py": (
                "import pytest\n"
                "from retry import execute_with_retry\n\n"
                "def test_exhausted_retries_raises_last_error():\n"
                "    sleeps = []\n"
                "    def always_fail():\n"
                "        raise RuntimeError('boom')\n"
                "    with pytest.raises(RuntimeError, match='boom'):\n"
                "        execute_with_retry(always_fail, max_attempts=3, base_delay=1.0, max_delay=1.5, sleep_fn=sleeps.append)\n"
                "    assert sleeps == [1.0, 1.5]\n"
            ),
        },
        category="resilience",
        difficulty="medium",
        prompt="Fix retry attempt counting, max_delay clamping, and non-retryable exception propagation in retry.py.",
        files={
            "retry.py": (
                "from typing import Callable, TypeVar\n\n"
                "T = TypeVar('T')\n\n"
                "def execute_with_retry(\n"
                "    fn: Callable[[], T],\n"
                "    max_attempts: int = 3,\n"
                "    base_delay: float = 1.0,\n"
                "    max_delay: float = 5.0,\n"
                "    retry_on: tuple[type[Exception], ...] = (RuntimeError,),\n"
                "    sleep_fn: Callable[[float], None] = lambda _d: None,\n"
                ") -> T:\n"
                "    for attempt in range(max_attempts):\n"
                "        try:\n"
                "            return fn()\n"
                "        except Exception:\n"
                "            if attempt == max_attempts - 1:\n"
                "                raise\n"
                "            sleep_fn(base_delay * (2 ** attempt))\n"
                "    raise RuntimeError('unreachable')\n"
            ),
            "test_retry.py": (
                "import pytest\n"
                "from retry import execute_with_retry\n\n"
                "def test_backoff_clamped_and_succeeds():\n"
                "    delays = []\n"
                "    calls = {'n': 0}\n"
                "    def flaky():\n"
                "        calls['n'] += 1\n"
                "        if calls['n'] < 4:\n"
                "            raise RuntimeError('transient')\n"
                "        return 'ok'\n"
                "    res = execute_with_retry(flaky, max_attempts=4, base_delay=2.0, max_delay=5.0, sleep_fn=delays.append)\n"
                "    assert res == 'ok'\n"
                "    assert delays == [2.0, 4.0, 5.0]\n\n"
                "def test_non_retryable_propagates_immediately():\n"
                "    calls = {'n': 0}\n"
                "    def bad():\n"
                "        calls['n'] += 1\n"
                "        raise ValueError('fatal')\n"
                "    with pytest.raises(ValueError):\n"
                "        execute_with_retry(bad, max_attempts=3, retry_on=(RuntimeError,))\n"
                "    assert calls['n'] == 1\n"
            ),
        },
        reference_edits=[
            {
                "path": "retry.py",
                "old_text": (
                    "        except Exception:\n"
                    "            if attempt == max_attempts - 1:\n"
                    "                raise\n"
                    "            sleep_fn(base_delay * (2 ** attempt))"
                ),
                "new_text": (
                    "        except retry_on:\n"
                    "            if attempt == max_attempts - 1:\n"
                    "                raise\n"
                    "            sleep_fn(min(max_delay, base_delay * (2 ** attempt)))"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-09-multifile-ledger",
        editable_files=("rates.py", "ledger.py"),
        title="Multi-File Ledger Rounding & Currency Aggregation",
        hidden_tests={
            "test_ledger_holdout.py": (
                "from ledger import summarize_usd\n\n"
                "def test_empty_ledger():\n"
                "    res = summarize_usd([])\n"
                "    assert res['by_account'] == {}\n"
                "    assert res['total_usd'] == 0.0\n"
            ),
        },
        category="multi_file",
        difficulty="hard",
        prompt=(
            "This multi-file billing project fails pytest. Explore the modules (consider using delegate_explore "
            "or grep_search) to trace where currency conversion and rounding break, fix the root cause, and verify."
        ),
        files={
            "rates.py": (
                "RATES_TO_USD = {\n"
                "    'USD': 1.0,\n"
                "    'EUR': 1.1,\n"
                "    'CNY': 0.14,\n"
                "}\n\n"
                "def to_usd(amount: float, currency: str) -> float:\n"
                "    code = currency.upper()\n"
                "    if code not in RATES_TO_USD:\n"
                "        raise ValueError(f'Unsupported currency: {currency}')\n"
                "    return amount / RATES_TO_USD[code]\n"
            ),
            "ledger.py": (
                "from rates import to_usd\n\n"
                "def summarize_usd(entries: list[dict]) -> dict:\n"
                "    total = 0.0\n"
                "    by_account: dict[str, float] = {}\n"
                "    for e in entries:\n"
                "        usd = to_usd(float(e['amount']), str(e['currency']))\n"
                "        acc = str(e['account'])\n"
                "        by_account[acc] = round(by_account.get(acc, 0.0) + usd, 2)\n"
                "        total += usd\n"
                "    return {'total_usd': round(total, 2), 'by_account': by_account}\n"
            ),
            "test_ledger.py": (
                "from ledger import summarize_usd\n\n"
                "def test_multi_currency_summary():\n"
                "    entries = [\n"
                "        {'account': 'eng', 'amount': 100, 'currency': 'EUR'},\n"
                "        {'account': 'eng', 'amount': 100, 'currency': 'CNY'},\n"
                "        {'account': 'ops', 'amount': 50, 'currency': 'USD'},\n"
                "    ]\n"
                "    res = summarize_usd(entries)\n"
                "    assert res['by_account']['eng'] == 124.0\n"
                "    assert res['by_account']['ops'] == 50.0\n"
                "    assert res['total_usd'] == 174.0\n"
            ),
        },
        reference_edits=[
            {
                "path": "rates.py",
                "old_text": "    return amount / RATES_TO_USD[code]",
                "new_text": "    return amount * RATES_TO_USD[code]",
            }
        ],
    ),
    BenchmarkTask(
        id="bug-10-event-dedup",
        editable_files=("storage.py", "processor.py"),
        title="Multi-File Async Event Window Deduplicator",
        hidden_tests={
            "test_dedup_holdout.py": (
                "from processor import EventProcessor\n\n"
                "def test_distinct_ids_accepted_simultaneously():\n"
                "    p = EventProcessor(ttl_sec=5.0)\n"
                "    assert p.ingest('e1', now=1.0) is True\n"
                "    assert p.ingest('e2', now=1.0) is True\n"
                "    assert p.ingest('e1', now=5.9) is False\n"
                "    assert p.ingest('e1', now=6.1) is True\n"
            ),
        },
        category="multi_file",
        difficulty="hard",
        prompt=(
            "Investigate why duplicate webhook events slip through or valid events expire wrongly across "
            "storage.py and processor.py. Fix the root cause and verify with pytest."
        ),
        files={
            "storage.py": (
                "class WindowStore:\n"
                "    def __init__(self, ttl_sec: float):\n"
                "        self.ttl_sec = ttl_sec\n"
                "        self._seen: dict[str, float] = {}\n\n"
                "    def is_duplicate(self, event_id: str, now: float) -> bool:\n"
                "        ts = self._seen.get(event_id)\n"
                "        if ts is not None and (now - ts) > self.ttl_sec:\n"
                "            return True\n"
                "        self._seen[event_id] = now\n"
                "        return False\n"
            ),
            "processor.py": (
                "from storage import WindowStore\n\n"
                "class EventProcessor:\n"
                "    def __init__(self, ttl_sec: float = 60.0):\n"
                "        self.store = WindowStore(ttl_sec)\n"
                "        self.accepted: list[str] = []\n\n"
                "    def ingest(self, event_id: str, now: float) -> bool:\n"
                "        if self.store.is_duplicate(event_id, now):\n"
                "            return False\n"
                "        self.accepted.append(event_id)\n"
                "        return True\n"
            ),
            "test_processor.py": (
                "from processor import EventProcessor\n\n"
                "def test_dedup_within_ttl_and_accept_after_expiry():\n"
                "    p = EventProcessor(ttl_sec=10.0)\n"
                "    assert p.ingest('evt-1', now=100.0) is True\n"
                "    assert p.ingest('evt-1', now=105.0) is False  # duplicate inside 10s window\n"
                "    assert p.ingest('evt-1', now=111.0) is True   # expired after 10s, accept again\n"
                "    assert p.accepted == ['evt-1', 'evt-1']\n"
            ),
        },
        reference_edits=[
            {
                "path": "storage.py",
                "old_text": "        if ts is not None and (now - ts) > self.ttl_sec:\n            return True",
                "new_text": "        if ts is not None and (now - ts) <= self.ttl_sec:\n            return True",
            }
        ],
    ),
    BenchmarkTask(
        id="bug-11-microservice-order",
        editable_files=(
            "models/__init__.py", "models/product.py", "models/order.py", "models/customer.py",
            "config/__init__.py", "config/regions.py", "config/coupons.py",
            "utils/__init__.py", "utils/currency.py", "utils/audit.py", "utils/validators.py",
            "services/__init__.py", "services/inventory.py", "services/notifications.py",
            "services/pricing.py", "services/tax.py", "services/checkout.py",
        ),
        title="18-File Microservice Order Coupon Stacking Bug",
        hidden_tests={
            "test_checkout_holdout.py": (
                "from models.order import LineItem, Order\n"
                "from models.product import Product\n"
                "from services.checkout import calculate_checkout\n\n"
                "def test_single_coupon_no_negative_total():\n"
                "    p = Product(sku='M-1', name='Mouse', unit_price=10.0)\n"
                "    order = Order(order_id='o-h', region='ZERO', items=[LineItem(p, 1)], coupons=['FLAT15'])\n"
                "    res = calculate_checkout(order)\n"
                "    assert res['total'] == 0.0\n"
            ),
        },
        category="large_repo",
        difficulty="hard",
        prompt=(
            "This 18-file order-processing microservice fails pytest in tests/test_checkout.py. "
            "Use grep_search or delegate_explore to locate the exact discount/tax calculation bug across modules, "
            "apply the minimal fix, and verify all tests pass."
        ),
        files={
            "models/__init__.py": "",
            "models/product.py": (
                "from dataclasses import dataclass\n\n"
                "@dataclass\n"
                "class Product:\n"
                "    sku: str\n"
                "    name: str\n"
                "    unit_price: float\n"
            ),
            "models/order.py": (
                "from dataclasses import dataclass, field\n"
                "from models.product import Product\n\n"
                "@dataclass\n"
                "class LineItem:\n"
                "    product: Product\n"
                "    qty: int\n\n"
                "    def subtotal(self) -> float:\n"
                "        return round(self.product.unit_price * self.qty, 2)\n\n"
                "@dataclass\n"
                "class Order:\n"
                "    order_id: str\n"
                "    region: str\n"
                "    items: list[LineItem] = field(default_factory=list)\n"
                "    coupons: list[str] = field(default_factory=list)\n"
            ),
            "models/customer.py": (
                "from dataclasses import dataclass\n\n"
                "@dataclass\n"
                "class Customer:\n"
                "    user_id: str\n"
                "    tier: str = 'standard'\n"
            ),
            "config/__init__.py": "",
            "config/regions.py": (
                "TAX_RATES = {'US': 0.08, 'EU': 0.20, 'JP': 0.10, 'ZERO': 0.0}\n\n"
                "def get_tax_rate(region: str) -> float:\n"
                "    return TAX_RATES.get(region.upper(), 0.08)\n"
            ),
            "config/coupons.py": (
                "COUPON_TABLE = {\n"
                "    'SAVE10': ('percent', 0.10),\n"
                "    'SAVE20': ('percent', 0.20),\n"
                "    'FLAT15': ('fixed', 15.0),\n"
                "}\n"
            ),
            "utils/__init__.py": "",
            "utils/currency.py": (
                "def round_money(value: float) -> float:\n"
                "    return round(float(value) + 1e-9, 2)\n"
            ),
            "utils/audit.py": (
                "def format_audit_event(order_id: str, total: float) -> str:\n"
                "    return f'order={order_id} total={total:.2f}'\n"
            ),
            "utils/validators.py": (
                "def validate_qty(qty: int) -> None:\n"
                "    if qty <= 0:\n"
                "        raise ValueError('qty must be positive')\n"
            ),
            "services/__init__.py": "",
            "services/inventory.py": (
                "class InventoryClient:\n"
                "    def reserve(self, sku: str, qty: int) -> bool:\n"
                "        return qty > 0 and bool(sku)\n"
            ),
            "services/notifications.py": (
                "class Notifier:\n"
                "    def send_receipt(self, user_id: str, summary: str) -> bool:\n"
                "        return bool(user_id and summary)\n"
            ),
            "services/pricing.py": (
                "from config.coupons import COUPON_TABLE\n"
                "from utils.currency import round_money\n\n"
                "def apply_coupons(subtotal: float, coupons: list[str]) -> float:\n"
                "    amount = subtotal\n"
                "    for code in coupons:\n"
                "        spec = COUPON_TABLE.get(code.upper())\n"
                "        if not spec:\n"
                "            continue\n"
                "        kind, val = spec\n"
                "        if kind == 'percent':\n"
                "            amount = amount - (subtotal * val)\n"
                "        elif kind == 'fixed':\n"
                "            amount = amount - val\n"
                "    return round_money(amount)\n"
            ),
            "services/tax.py": (
                "from config.regions import get_tax_rate\n"
                "from utils.currency import round_money\n\n"
                "def compute_tax(taxable_amount: float, region: str) -> float:\n"
                "    return round_money(taxable_amount * get_tax_rate(region))\n"
            ),
            "services/checkout.py": (
                "from models.order import Order\n"
                "from services.pricing import apply_coupons\n"
                "from services.tax import compute_tax\n"
                "from utils.currency import round_money\n\n"
                "def calculate_checkout(order: Order) -> dict:\n"
                "    raw_subtotal = round_money(sum(i.subtotal() for i in order.items))\n"
                "    discounted = apply_coupons(raw_subtotal, order.coupons)\n"
                "    tax = compute_tax(discounted, order.region)\n"
                "    grand_total = round_money(discounted + tax)\n"
                "    return {\n"
                "        'subtotal': raw_subtotal,\n"
                "        'discounted': discounted,\n"
                "        'tax': tax,\n"
                "        'total': grand_total,\n"
                "    }\n"
            ),
            "tests/test_checkout.py": (
                "from models.order import LineItem, Order\n"
                "from models.product import Product\n"
                "from services.checkout import calculate_checkout\n\n"
                "def test_compound_percent_coupons_and_floor_at_zero():\n"
                "    # $100 -> SAVE10 ($90) -> SAVE20 compounded ($72), NOT 100 - 10 - 20 = $70\n"
                "    p = Product(sku='KB-1', name='Keyboard', unit_price=50.0)\n"
                "    order = Order(order_id='o-1', region='ZERO', items=[LineItem(p, 2)], coupons=['SAVE10', 'SAVE20'])\n"
                "    res = calculate_checkout(order)\n"
                "    assert res['discounted'] == 72.0\n"
                "    assert res['total'] == 72.0\n\n"
                "def test_fixed_coupon_never_goes_negative():\n"
                "    p = Product(sku='USB-1', name='Cable', unit_price=10.0)\n"
                "    order = Order(order_id='o-2', region='US', items=[LineItem(p, 1)], coupons=['FLAT15'])\n"
                "    res = calculate_checkout(order)\n"
                "    assert res['discounted'] == 0.0\n"
                "    assert res['tax'] == 0.0\n"
                "    assert res['total'] == 0.0\n"
            ),
        },
        reference_edits=[
            {
                "path": "services/pricing.py",
                "old_text": (
                    "        if kind == 'percent':\n"
                    "            amount = amount - (subtotal * val)\n"
                    "        elif kind == 'fixed':\n"
                    "            amount = amount - val\n"
                    "    return round_money(amount)"
                ),
                "new_text": (
                    "        if kind == 'percent':\n"
                    "            amount = amount * (1.0 - val)\n"
                    "        elif kind == 'fixed':\n"
                    "            amount = amount - val\n"
                    "    return round_money(max(0.0, amount))"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-12-noisy-pipeline-spill",
        editable_files=("pipeline.py",),
        title="Large Log Spill-to-Disk Parser Failure",
        hidden_tests={
            "test_pipeline_holdout.py": (
                "from pipeline import aggregate_metrics\n\n"
                "def test_negative_and_zero_values_summed():\n"
                "    assert aggregate_metrics(['k, 5', 'k, -2', 'k, 0', 'malformed']) == {'k': 3}\n"
            ),
        },
        category="context_spill",
        difficulty="hard",
        prompt=(
            "Running pytest prints massive diagnostic logs (which may spill to .forge/tool_outputs/). "
            "Diagnose the CSV metric aggregation bug in pipeline.py and verify pytest passes."
        ),
        files={
            "pipeline.py": (
                "def aggregate_metrics(rows: list[str]) -> dict[str, int]:\n"
                "    totals: dict[str, int] = {}\n"
                "    for raw in rows:\n"
                "        line = raw.strip()\n"
                "        if not line or line.startswith('#'):\n"
                "            continue\n"
                "        parts = line.split(',')\n"
                "        if len(parts) != 2:\n"
                "            continue\n"
                "        key, val = parts[0].strip(), int(parts[1].strip())\n"
                "        totals[key] = val\n"
                "    return totals\n"
            ),
            "test_pipeline.py": (
                "from pipeline import aggregate_metrics\n\n"
                "def test_aggregate_sums_duplicate_keys_and_ignores_invalid():\n"
                "    # Emit realistic noisy batch log (~42,800 chars) to exercise tool output truncation / spill-to-disk under the 30k default\n"
                "    for idx in range(400):\n"
                "        print(f'[PIPELINE-DEBUG] batch_chunk={idx:03d} status=processed payload=' + 'x' * 48)\n"
                "    rows = [\n"
                "        '# comment',\n"
                "        'api.ok, 10',\n"
                "        'api.ok, 15',\n"
                "        'api.err, 2',\n"
                "        'bad_number, not_an_int',\n"
                "        'api.err, 3',\n"
                "    ]\n"
                "    res = aggregate_metrics(rows)\n"
                "    assert res == {'api.ok': 25, 'api.err': 5}\n"
            ),
        },
        reference_edits=[
            {
                "path": "pipeline.py",
                "old_text": (
                    "        key, val = parts[0].strip(), int(parts[1].strip())\n"
                    "        totals[key] = val"
                ),
                "new_text": (
                    "        key = parts[0].strip()\n"
                    "        try:\n"
                    "            val = int(parts[1].strip())\n"
                    "        except ValueError:\n"
                    "            continue\n"
                    "        totals[key] = totals.get(key, 0) + val"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-13-js-rate-window",
        editable_files=("rate_window.mjs",),
        title="[JS] Sliding Window Rate Limiter Boundary Bug",
        category="javascript",
        difficulty="medium",
        test_command="node --test",
        prompt=(
            "Run `node --test`, diagnose the sliding-window boundary bug in "
            "`rate_window.mjs`, apply a minimal fix, and verify all tests pass."
        ),
        files={
            "rate_window.mjs": (
                "export class SlidingWindowLimiter {\n"
                "  constructor(limit, windowMs) {\n"
                "    this.limit = limit;\n"
                "    this.windowMs = windowMs;\n"
                "    this.hits = new Map();\n"
                "  }\n\n"
                "  allow(key, nowMs) {\n"
                "    const cutoff = nowMs - this.windowMs;\n"
                "    const list = (this.hits.get(key) || []).filter((ts) => ts >= cutoff);\n"
                "    if (list.length > this.limit) {\n"
                "      this.hits.set(key, list);\n"
                "      return false;\n"
                "    }\n"
                "    list.push(nowMs);\n"
                "    this.hits.set(key, list);\n"
                "    return true;\n"
                "  }\n"
                "}\n"
            ),
            "rate_window.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { SlidingWindowLimiter } from './rate_window.mjs';\n\n"
                "test('enforces exact limit and expires timestamps at exact window edge', () => {\n"
                "  const lim = new SlidingWindowLimiter(2, 1000);\n"
                "  assert.equal(lim.allow('u1', 0), true);\n"
                "  assert.equal(lim.allow('u1', 500), true);\n"
                "  assert.equal(lim.allow('u1', 600), false);\n"
                "  assert.equal(lim.allow('u1', 1000), true);\n"
                "});\n"
            ),
        },
        hidden_tests={
            "rate_window_holdout.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { SlidingWindowLimiter } from './rate_window.mjs';\n\n"
                "test('isolates tenants independently', () => {\n"
                "  const lim = new SlidingWindowLimiter(1, 500);\n"
                "  assert.equal(lim.allow('a', 10), true);\n"
                "  assert.equal(lim.allow('a', 20), false);\n"
                "  assert.equal(lim.allow('b', 20), true);\n"
                "});\n"
            ),
        },
        reference_edits=[
            {
                "path": "rate_window.mjs",
                "old_text": (
                    "    const list = (this.hits.get(key) || []).filter((ts) => ts >= cutoff);\n"
                    "    if (list.length > this.limit) {"
                ),
                "new_text": (
                    "    const list = (this.hits.get(key) || []).filter((ts) => ts > cutoff);\n"
                    "    if (list.length >= this.limit) {"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-14-js-query-parser",
        editable_files=("query_parser.mjs",),
        title="[JS] URL Query String Multi-Value & Encoding Parser",
        hidden_tests={
            "query_parser_holdout.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { parseQuery } from './query_parser.mjs';\n\n"
                "test('handles empty input and triple repeated keys', () => {\n"
                "  assert.deepEqual(parseQuery(''), {});\n"
                "  assert.deepEqual(parseQuery('a=1&a=2&a=3'), { a: ['1', '2', '3'] });\n"
                "});\n"
            ),
        },
        category="javascript",
        difficulty="medium",
        test_command="node --test",
        prompt=(
            "Run `node --test`, fix the query parsing bugs in `query_parser.mjs` "
            "(leading `?`, `+` spaces, and repeated keys), and verify tests pass."
        ),
        files={
            "query_parser.mjs": (
                "export function parseQuery(raw) {\n"
                "  const out = {};\n"
                "  if (!raw) return out;\n"
                "  for (const pair of raw.split('&')) {\n"
                "    if (!pair) continue;\n"
                "    const idx = pair.indexOf('=');\n"
                "    const key = decodeURIComponent(idx >= 0 ? pair.slice(0, idx) : pair);\n"
                "    const val = idx >= 0 ? decodeURIComponent(pair.slice(idx + 1)) : '';\n"
                "    out[key] = val;\n"
                "  }\n"
                "  return out;\n"
                "}\n"
            ),
            "query_parser.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { parseQuery } from './query_parser.mjs';\n\n"
                "test('strips leading question mark, decodes plus spaces, and collects repeated keys', () => {\n"
                "  assert.deepEqual(parseQuery('?q=hello+world&tag=ai&tag=agent'), {\n"
                "    q: 'hello world',\n"
                "    tag: ['ai', 'agent'],\n"
                "  });\n"
                "});\n"
            ),
        },
        reference_edits=[
            {
                "path": "query_parser.mjs",
                "old_text": (
                    "  for (const pair of raw.split('&')) {\n"
                    "    if (!pair) continue;\n"
                    "    const idx = pair.indexOf('=');\n"
                    "    const key = decodeURIComponent(idx >= 0 ? pair.slice(0, idx) : pair);\n"
                    "    const val = idx >= 0 ? decodeURIComponent(pair.slice(idx + 1)) : '';\n"
                    "    out[key] = val;\n"
                    "  }"
                ),
                "new_text": (
                    "  const trimmed = raw.startsWith('?') ? raw.slice(1) : raw;\n"
                    "  for (const pair of trimmed.split('&')) {\n"
                    "    if (!pair) continue;\n"
                    "    const idx = pair.indexOf('=');\n"
                    "    const rawKey = idx >= 0 ? pair.slice(0, idx) : pair;\n"
                    "    const rawVal = idx >= 0 ? pair.slice(idx + 1) : '';\n"
                    "    const key = decodeURIComponent(rawKey.replace(/\\+/g, ' '));\n"
                    "    const val = decodeURIComponent(rawVal.replace(/\\+/g, ' '));\n"
                    "    if (Object.prototype.hasOwnProperty.call(out, key)) {\n"
                    "      out[key] = Array.isArray(out[key]) ? [...out[key], val] : [out[key], val];\n"
                    "    } else {\n"
                    "      out[key] = val;\n"
                    "    }\n"
                    "  }"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-15-async-race-cache",
        editable_files=("async_cache.py",),
        title="[Py] Async Single-Flight Coalescing Cache & Error Recovery",
        category="concurrency",
        difficulty="hard",
        test_command="python -m pytest -q",
        prompt=(
            "Run `python -m pytest -q`, diagnose the async single-flight stampede and error-poisoning "
            "bugs in `async_cache.py`, apply a clean minimal fix, and verify all tests pass."
        ),
        files={
            "async_cache.py": (
                "from __future__ import annotations\n\n"
                "import asyncio\n"
                "from typing import Awaitable, Callable, TypeVar\n\n"
                "T = TypeVar('T')\n\n\n"
                "class AsyncCoalescingCache:\n"
                "    \"\"\"TTL cache that should coalesce concurrent misses for the same key into one upstream call.\"\"\"\n\n"
                "    def __init__(self, ttl_sec: float = 5.0, clock: Callable[[], float] | None = None) -> None:\n"
                "        self.ttl_sec = ttl_sec\n"
                "        self._clock = clock or (lambda: asyncio.get_running_loop().time())\n"
                "        self._values: dict[str, tuple[float, object]] = {}\n"
                "        self._inflight: dict[str, asyncio.Future[object]] = {}\n\n"
                "    async def get_or_load(self, key: str, loader: Callable[[], Awaitable[T]]) -> T:\n"
                "        now = self._clock()\n"
                "        cached = self._values.get(key)\n"
                "        if cached is not None and cached[0] > now:\n"
                "            return cached[1]  # type: ignore[return-value]\n\n"
                "        # Bug 1: does not register an in-flight Future before awaiting loader(), causing cache stampede\n"
                "        # Bug 2: does not clean up _inflight on loader failure or cancel\n"
                "        value = await loader()\n"
                "        self._values[key] = (self._clock() + self.ttl_sec, value)\n"
                "        return value\n"
            ),
            "test_async_cache.py": (
                "import asyncio\n"
                "import pytest\n"
                "from async_cache import AsyncCoalescingCache\n\n\n"
                "def test_coalesces_concurrent_same_key_misses() -> None:\n"
                "    async def run() -> None:\n"
                "        now = [100.0]\n"
                "        cache = AsyncCoalescingCache(ttl_sec=10.0, clock=lambda: now[0])\n"
                "        calls = 0\n\n"
                "        async def load() -> str:\n"
                "            nonlocal calls\n"
                "            calls += 1\n"
                "            await asyncio.sleep(0.03)\n"
                "            return f'val-{calls}'\n\n"
                "        res = await asyncio.gather(*(cache.get_or_load('k1', load) for _ in range(5)))\n"
                "        assert calls == 1\n"
                "        assert res == ['val-1'] * 5\n\n"
                "    asyncio.run(run())\n\n\n"
                "def test_failed_loader_does_not_poison_subsequent_retries() -> None:\n"
                "    async def run() -> None:\n"
                "        cache = AsyncCoalescingCache(ttl_sec=10.0, clock=lambda: 100.0)\n"
                "        attempt = 0\n\n"
                "        async def flaky() -> str:\n"
                "            nonlocal attempt\n"
                "            attempt += 1\n"
                "            await asyncio.sleep(0.01)\n"
                "            if attempt == 1:\n"
                "                raise RuntimeError('upstream 503')\n"
                "            return 'recovered'\n\n"
                "        with pytest.raises(RuntimeError, match='upstream 503'):\n"
                "            await cache.get_or_load('k2', flaky)\n"
                "        assert await cache.get_or_load('k2', flaky) == 'recovered'\n"
                "        assert attempt == 2\n\n"
                "    asyncio.run(run())\n"
            ),
        },
        hidden_tests={
            "test_async_cache_holdout.py": (
                "import asyncio\n"
                "import pytest\n"
                "from async_cache import AsyncCoalescingCache\n\n\n"
                "def test_concurrent_waiters_receive_error_and_ttl_expiry_reloads() -> None:\n"
                "    async def run() -> None:\n"
                "        now = [10.0]\n"
                "        cache = AsyncCoalescingCache(ttl_sec=5.0, clock=lambda: now[0])\n"
                "        calls = 0\n\n"
                "        async def fail_once() -> str:\n"
                "            nonlocal calls\n"
                "            calls += 1\n"
                "            await asyncio.sleep(0.02)\n"
                "            if calls == 1:\n"
                "                raise ValueError('boom')\n"
                "            return f'ok-{calls}'\n\n"
                "        r = await asyncio.gather(\n"
                "            cache.get_or_load('x', fail_once),\n"
                "            cache.get_or_load('x', fail_once),\n"
                "            return_exceptions=True,\n"
                "        )\n"
                "        assert calls == 1\n"
                "        assert all(isinstance(item, ValueError) for item in r)\n\n"
                "        assert await cache.get_or_load('x', fail_once) == 'ok-2'\n"
                "        assert await cache.get_or_load('x', fail_once) == 'ok-2'\n"
                "        assert calls == 2\n\n"
                "        now[0] = 15.1\n"
                "        assert await cache.get_or_load('x', fail_once) == 'ok-3'\n"
                "        assert calls == 3\n\n"
                "    asyncio.run(run())\n"
            ),
        },
        reference_edits=[
            {
                "path": "async_cache.py",
                "old_text": (
                    "        # Bug 1: does not register an in-flight Future before awaiting loader(), causing cache stampede\n"
                    "        # Bug 2: does not clean up _inflight on loader failure or cancel\n"
                    "        value = await loader()\n"
                    "        self._values[key] = (self._clock() + self.ttl_sec, value)\n"
                    "        return value"
                ),
                "new_text": (
                    "        existing = self._inflight.get(key)\n"
                    "        if existing is not None:\n"
                    "            return await asyncio.shield(existing)  # type: ignore[return-value]\n\n"
                    "        loop = asyncio.get_running_loop()\n"
                    "        fut: asyncio.Future[object] = loop.create_future()\n"
                    "        self._inflight[key] = fut\n"
                    "        try:\n"
                    "            value = await loader()\n"
                    "            self._values[key] = (self._clock() + self.ttl_sec, value)\n"
                    "            if not fut.done():\n"
                    "                fut.set_result(value)\n"
                    "            return value\n"
                    "        except BaseException as exc:\n"
                    "            if not fut.done():\n"
                    "                fut.set_exception(exc)\n"
                    "            raise\n"
                    "        finally:\n"
                    "            if self._inflight.get(key) is fut:\n"
                    "                self._inflight.pop(key, None)"
                ),
            }
        ],
    ),
    BenchmarkTask(
        id="bug-16-js-workflow-state",
        editable_files=("transitions.mjs", "engine.mjs"),
        title="[JS] Multi-File Workflow State Machine Atomic Transition & Guard Bug",
        category="javascript",
        difficulty="hard",
        test_command="node --test",
        prompt=(
            "Run `node --test`, diagnose the multi-file state transition table and atomic guard "
            "bugs across `transitions.mjs` and `engine.mjs`, apply a clean fix, and verify all tests pass."
        ),
        files={
            "transitions.mjs": (
                "export const TRANSITIONS = {\n"
                "  draft: ['review', 'cancelled'],\n"
                "  review: ['approved', 'draft'],\n"
                "  approved: ['published'],\n"
                "  published: [],\n"
                "  cancelled: [],\n"
                "};\n\n"
                "export function canTransition(fromState, toState) {\n"
                "  const allowed = TRANSITIONS[fromState];\n"
                "  if (!allowed) return false;\n"
                "  return allowed.includes(toState);\n"
                "}\n"
            ),
            "engine.mjs": (
                "import { canTransition } from './transitions.mjs';\n\n"
                "export class WorkflowEngine {\n"
                "  constructor(initialState = 'draft') {\n"
                "    this.state = initialState;\n"
                "    this.history = [initialState];\n"
                "  }\n\n"
                "  transition(nextState, { guard } = {}) {\n"
                "    if (!canTransition(this.state, nextState)) {\n"
                "      throw new Error(`Invalid transition: ${this.state} -> ${nextState}`);\n"
                "    }\n"
                "    // Bug: mutates state and history BEFORE running guard, corrupting state when guard fails!\n"
                "    this.state = nextState;\n"
                "    this.history.push(nextState);\n"
                "    if (typeof guard === 'function' && !guard(this.state, nextState)) {\n"
                "      throw new Error(`Guard rejected transition to ${nextState}`);\n"
                "    }\n"
                "    return this.state;\n"
                "  }\n"
                "}\n"
            ),
            "workflow.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { WorkflowEngine } from './engine.mjs';\n\n"
                "test('supports cancelling an approved workflow and preserves atomic state on guard failure', () => {\n"
                "  const wf = new WorkflowEngine('draft');\n"
                "  wf.transition('review');\n"
                "  wf.transition('approved');\n"
                "  assert.throws(\n"
                "    () => wf.transition('published', { guard: (from, to) => from === 'approved' && false }),\n"
                "    /Guard rejected/\n"
                "  );\n"
                "  // State and history must remain unchanged after rejected guard\n"
                "  assert.equal(wf.state, 'approved');\n"
                "  assert.deepEqual(wf.history, ['draft', 'review', 'approved']);\n"
                "  // Approved workflow must be allowed to transition to cancelled\n"
                "  assert.equal(wf.transition('cancelled'), 'cancelled');\n"
                "  assert.deepEqual(wf.history, ['draft', 'review', 'approved', 'cancelled']);\n"
                "});\n"
            ),
        },
        hidden_tests={
            "workflow_holdout.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { WorkflowEngine } from './engine.mjs';\n\n"
                "test('passes previous state to guard and preserves state if guard throws', () => {\n"
                "  const wf = new WorkflowEngine('draft');\n"
                "  let seen = null;\n"
                "  wf.transition('review', {\n"
                "    guard: (from, to) => {\n"
                "      seen = [from, to];\n"
                "      return true;\n"
                "    },\n"
                "  });\n"
                "  assert.deepEqual(seen, ['draft', 'review']);\n"
                "  assert.throws(() => {\n"
                "    wf.transition('approved', {\n"
                "      guard: () => {\n"
                "        throw new Error('guard crash');\n"
                "      },\n"
                "    });\n"
                "  }, /guard crash/);\n"
                "  assert.equal(wf.state, 'review');\n"
                "  assert.deepEqual(wf.history, ['draft', 'review']);\n"
                "});\n"
            ),
        },
        reference_edits=[
            {
                "path": "transitions.mjs",
                "old_text": "  approved: ['published'],",
                "new_text": "  approved: ['published', 'cancelled'],",
            },
            {
                "path": "engine.mjs",
                "old_text": (
                    "    // Bug: mutates state and history BEFORE running guard, corrupting state when guard fails!\n"
                    "    this.state = nextState;\n"
                    "    this.history.push(nextState);\n"
                    "    if (typeof guard === 'function' && !guard(this.state, nextState)) {\n"
                    "      throw new Error(`Guard rejected transition to ${nextState}`);\n"
                    "    }"
                ),
                "new_text": (
                    "    if (typeof guard === 'function' && !guard(this.state, nextState)) {\n"
                    "      throw new Error(`Guard rejected transition to ${nextState}`);\n"
                    "    }\n"
                    "    this.state = nextState;\n"
                    "    this.history.push(nextState);"
                ),
            },
        ],
    ),
    _invoice_task(with_adapter=False),
    _invoice_task(with_adapter=True),
]


def get_tasks(task_ids: list[str] | None = None) -> list[BenchmarkTask]:
    if not task_ids:
        return list(BENCHMARK_TASKS)
    wanted = set(task_ids)
    return [t for t in BENCHMARK_TASKS if t.id in wanted]


def select_rotating_tasks(
    count: int = 3,
    *,
    state_path: str | Path | None = None,
    language: str | None = None,
    difficulty: str | None = None,
    seed: int | None = None,
) -> list[BenchmarkTask]:
    """Select `count` non-repeating benchmark tasks across consecutive runs (full-pool rotation).

    Persists visited task IDs in `state_path` (default `.forge/eval_rotation.json`) so repeated test
    or eval runs continuously rotate through different bugs and never repeat until the entire pool
    has been exercised.
    """
    import json
    import random
    from pathlib import Path as _Path

    pool = list(BENCHMARK_TASKS)
    if language:
        lang = language.strip().lower()
        if lang in {"js", "javascript", "node"}:
            pool = [t for t in pool if t.category == "javascript"]
        elif lang in {"py", "python"}:
            pool = [t for t in pool if t.category != "javascript"]
    if difficulty:
        diff = difficulty.strip().lower()
        pool = [t for t in pool if t.difficulty == diff]
    if not pool:
        return []

    want = max(1, min(int(count), len(pool)))
    s_path = _Path(state_path) if state_path is not None else (_Path(".forge") / "eval_rotation.json")
    bucket_key = f"{language or 'all'}:{difficulty or 'all'}"
    state: dict[str, Any] = {}
    if s_path.is_file():
        try:
            loaded = json.loads(s_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state = loaded
        except (OSError, json.JSONDecodeError):
            state = {}

    seen_ids = set(state.get(bucket_key, []))
    unseen = [t for t in pool if t.id not in seen_ids]
    rng = random.Random(seed)

    picked: list[BenchmarkTask] = []
    if len(unseen) >= want:
        rng.shuffle(unseen)
        picked = unseen[:want]
        new_seen = list(seen_ids | {t.id for t in picked})
    else:
        # Exhaust remaining unseen tasks first, then start a fresh cycle for the remainder
        rng.shuffle(unseen)
        picked.extend(unseen)
        remainder_pool = [t for t in pool if t.id not in {p.id for p in picked}]
        rng.shuffle(remainder_pool)
        extra = remainder_pool[: max(0, want - len(picked))]
        picked.extend(extra)
        new_seen = [t.id for t in extra]

    if len(new_seen) >= len(pool):
        new_seen = []

    state[bucket_key] = new_seen
    try:
        s_path.parent.mkdir(parents=True, exist_ok=True)
        s_path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return picked
