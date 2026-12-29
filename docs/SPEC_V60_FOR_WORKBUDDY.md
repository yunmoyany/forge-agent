# ForgeAgent v0.60.0 强约束开发规格书（WorkBuddy 执行专用）

> **当前主线基线**：`v0.59.0`（commit `54338ec`，已完成 v0.52～v0.59，真实阿里云 `@pytest.mark.live` 题库共 **98 题**，全部已在本地与腾讯云 `tx4c4g` 实测通过）。  
> **本版本目标**：交付 **`v0.60.0`（全局工程观测台 + 腾讯云测试服回归对比引擎 + 102 题真实云端 API 验收 + README/文档刷新）**。  
> **执行守则**：本文档是 **强约束工程契约**。请先通读第 0 节红线与第 1 节文件白名单，**所有接口签名、SQL 字段名、HTTP 状态码、路由顺序、XSS 守卫与验收测试必须严格遵守**，完成后会由审校模型逐行复审并抽跑边界用例。

---

## 0. 绝对红线与硬限制（违背任一条即判验收不通过）

### 0.1 测试与 API 调用红线
1. **只走真实云端 API 验收，严禁离线回归**：
   - **严禁运行** `pytest -m "not live"` 或不带 `-m live` 的全仓离线回归；
   - **严禁新建**离线 Mock 测试文件（例如禁止创建 `tests/test_v60_*.py`）；
   - **严禁**在 `docs/ROADMAP.md`、Commit Message 或汇报中引用任何离线测试通过数。
2. **模型与网关唯一合法来源**：
   - 统一使用 `.env` 中配置的**阿里云千问 OpenAI 兼容网关**（`maas.qianwenaiapi.com/compatible-mode/v1`，模型 `deepseek-v4.1-flash-1214`）；
   - **严禁调用** DeepSeek 官方端点（`api.deepseek.com` / `DEEPSEEK_API_KEY`）或本地 `ollama`。
3. **禁止审批死锁与僵尸进程**：
   - 凡在 `@pytest.mark.live` 测试中直接调用 `harness.run(...)`，**必须**同时传入 `inline_approval_resolver`（自动放行回调）并用 `asyncio.wait_for(..., timeout=180.0)` 包裹，严禁出现无回调审批永久卡死！
   - 验收结束前必须确认无残留 `pytest` 后台进程。

### 0.2 腾讯云 `tx4c4g` 正在运行任务的保护红线（极重要！）
> 当前腾讯云 `tx4c4g`（4C4G 内存）后台正在跑干净隔离版 Terminal-Bench 30 题评测（`forge_tb30_clean_v2`，Harbor 进程 + 3 个 Docker 容器，且 `/root/bench/integrations` 软链指向 `/root/forge-agent/integrations`）。

1. **严禁修改或删除**：`integrations/`、`eval_results/`、`docs/EVAL_TERMINAL_BENCH_30.md`、`scripts/summarize_harbor_run.py`、`tests/test_harbor_bridge.py`、`tests/test_summarize_harbor_run.py`。
2. **严禁操作**：`tx4c4g` 上的任何 Docker 容器、`/root/bench/*` 目录、`harbor` / `run_tb30_clean_v2.sh` 进程与本地 `18765` HTTP 镜像服务。
3. **腾讯云测试触发限制**：同步代码至 `tx4c4g` 并重启 `forge-test-runner.service` 后，**仅拉起本次新增的 4 题**（`target="tests/test_live_api_v60_observability_and_compare.py"`，`suite="live"`）；**严禁在 `forge_tb30_clean_v2` 尚未结束时拉起全量 102 题 `suite="live"`**，避免抢占 4C4G 内存导致 TB30 容器 OOM！

### 0.3 架构、安全与代码卫生红线
1. **KV-Cache 静态前缀 0 击穿**：不得改动 `messages[0]`、`messages[1]` 与 `tools` Schema 冻结机制；本版本**不新增任何 Agent 工具**，无需改动 `hooks.py` / `factory.py`。
2. **安全与资源释放**：
   - 所有带 `workspace` 或路径参数的 REST 接口，若经 `resolve_safe_path` 校验，必须捕获 `PermissionError` 返回 `HTTP 403`（绝不漏出 500）；
   - 所有在测试或路由中创建的临时 LLM 客户端必须在 `finally:` 中 `await llm.aclose()`；
   - **严禁打印、记录或提交** `.env`、API Key、`/root/forge-agent/.forge/runner_token` 或 `.workbuddy/`。
3. **Web UI 安全与离线原则**：
   - 本版本所有新增 HTML / JS 代码（含 `forge_agent/web/index.html` 与 `scripts/test_runner_server.py` 的 `_DASHBOARD_HTML`）：
     - **严禁使用内联 `onclick="..."` / `onchange="..."`**，统一使用 `addEventListener` 或 `data-action` 事件委托；
     - 所有动态渲染字段必须经 `esc(...)` 转义（或使用 `textContent`）；
     - **严禁引入任何外部 CDN 脚本或样式**（`<script src="http...">` / `<link href="http...">`），图表必须使用纯原生 SVG / HTML 进度条实现，确保桌面端完全离线渲染。

---

## 1. 允许改动的文件白名单（Scope Guard）

除下表文件外，**不要擅自修改其他模块**：

| 操作 | 文件路径 | 用途 |
| --- | --- | --- |
| 修改 | `forge_agent/storage/store.py` | 新增 `SessionStore.get_observability_overview(days=30, workspace="")` |
| 修改 | `forge_agent/api/server.py` | 新增 `GET /api/observability/overview` |
| 修改 | `scripts/test_runner_server.py` | 新增 `_parse_pytest_case_outcomes`、`compare_run_records`、`GET /api/test-runs/compare`、`create_runner_app(..., runs_dir=...)` 与暗色面板「版本对比」UI |
| 修改 | `forge_agent/web/index.html` | 新增顶部「观测台」入口按钮 + 离线原生 SVG 观测弹窗 `#observabilityModal` + 快捷命令 `/observability` |
| 新建 | `tests/test_live_api_v60_observability_and_compare.py` | 4 道阿里云 `deepseek-v4.1-flash-1214` 真 API 验收用例（98 → 102 题） |
| 修改 | `pyproject.toml`、`forge_agent/__init__.py`、`uv.lock`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json` | 统一升版至 `0.60.0` |
| 修改 | `README.md`、`docs/ARCHITECTURE.md`、`docs/ROADMAP.md` | 更新版本徽章、v0.56–v0.60 能力总览与 v0.60.0 云端验收记录 |

---

## 2. 数据聚合层详细设计（`forge_agent/storage/store.py`）

### 2.1 已核实的 SQLite 现有表与精确字段（禁止猜测列名！）
- `usage_ledger`：`trace_id`, `kind`, `model`, `calls`, `prompt_tokens`, `completion_tokens`, `cached_tokens`, `cost_usd`, `price_revision`, `cache_reported` (0/1), `cache_warm` (0/1), `created_at` (ISO-8601 UTC)
- `traces`：`id`, `session_id`, `run_id`, `step`, `kind`, `name`, `status`, `latency_ms`, `prompt_tokens`, `completion_tokens`, `metadata_json`, `created_at`
  - `kind='llm'` 的 `metadata_json` 含：`cache_reason`（`"stable"` / `"system"` / `"workspace"` / `"tools"` / `"route"` / `"history"` / `"first"` / `"compacted"`）、`cache_reported`、`cache_warm`
  - `kind='compaction'` 的 `metadata_json` 含：`before_tokens`、`after_tokens`、`compaction_mode`（含 `"llm"` 或 `"semantic"` 视为语义压缩，否则视为规则回退）
  - `kind='pipeline' AND name='review_self_heal'` 的 `metadata_json` 含：`converged` (bool)、`initial_verdict`、`final_verdict`、`rounds`
- `code_reviews`：`id`, `session_id`, `run_id`, `handoff_id`, `diff_hash`, `verdict`, `blocking_count`, `summary`, `findings_json`, `files_reviewed_json`, `model`, `total_tokens`, `cost_usd`, `latency_ms`, `created_at`
- `worker_handoffs`：`id`, `session_id`, `main_workspace`, `status`（`pending`/`adopted`/`undone`/`rejected`）, `acceptance_status`（`verified`/`failed`/`stale`/`rejected`）, `created_at`, `updated_at`
- `episodic_memories`：`id`, `workspace_key`, `title`, `category`, `hit_count`, `last_used_at`, `created_at`, `updated_at`

### 2.2 方法签名与精确返回契约

```python
def get_observability_overview(
    self,
    *,
    days: int = 30,
    workspace: str | Path | None = None,
) -> dict[str, Any]:
```

**计算规则（必须严格遵守）**：
1. `window_days = max(1, min(365, int(days or 30)))`；计算 `cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=window_days)).isoformat()`。
2. 当 `workspace` 非空时：
   - 计算规范化键 `ws_key = _episodic_workspace_key(workspace)`，按该工作区对应的 `sessions.id` 集合过滤 `traces` / `usage_ledger`（经 `JOIN traces t ON t.id = usage_ledger.trace_id`）/ `code_reviews` / `worker_handoffs`，并按 `workspace_key = ws_key` 过滤 `episodic_memories`。
   - 当 `workspace` 为空时聚合全库数据。
3. **空库安全**：所有比率分母为 0 时一律返回 `0.0`，严禁 `ZeroDivisionError` 或 `NaN`。
4. **精确返回 JSON 结构（所有键必须存在）**：

```json
{
  "window_days": 30,
  "workspace": "",
  "generated_at": "2026-12-29T00:00:00+00:00",
  "sessions": {
    "total": 0,
    "active_in_window": 0
  },
  "cache": {
    "total_calls": 0,
    "warm_calls": 0,
    "total_prompt_tokens": 0,
    "total_cached_tokens": 0,
    "total_completion_tokens": 0,
    "cache_reported_prompt_tokens": 0,
    "warm_prompt_tokens": 0,
    "warm_cached_tokens": 0,
    "overall_cache_hit_rate": 0.0,
    "warm_cache_hit_rate": 0.0,
    "prefix_bust_counts": {
      "system": 0,
      "workspace": 0,
      "tools": 0,
      "route": 0,
      "history": 0
    },
    "by_model": [
      {
        "model": "deepseek-v4.1-flash-1214",
        "calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cached_tokens": 0,
        "hit_rate": 0.0,
        "warm_hit_rate": 0.0,
        "cost_usd": 0.0
      }
    ]
  },
  "compaction": {
    "total_events": 0,
    "semantic_count": 0,
    "rule_fallback_count": 0,
    "avg_reduction_ratio": 0.0
  },
  "reviews": {
    "total_reviews": 0,
    "approve_count": 0,
    "request_changes_count": 0,
    "comment_count": 0,
    "blocking_rate": 0.0,
    "self_heal_runs": 0,
    "self_heal_converged": 0,
    "self_heal_convergence_rate": 0.0
  },
  "handoffs": {
    "total": 0,
    "pending": 0,
    "adopted": 0,
    "undone": 0,
    "rejected": 0,
    "verified_count": 0
  },
  "episodic_memory": {
    "total_items": 0,
    "total_hits": 0,
    "top_memories": [
      {
        "id": "...",
        "title": "...",
        "category": "bugfix",
        "hit_count": 0,
        "last_used_at": null
      }
    ]
  },
  "cost": {
    "total_cost_usd": 0.0,
    "daily_series": [
      {
        "date": "2026-12-29",
        "calls": 0,
        "prompt_tokens": 0,
        "cached_tokens": 0,
        "completion_tokens": 0,
        "hit_rate": 0.0,
        "cost_usd": 0.0
      }
    ]
  }
}
```

**聚合口径补充**：
- `overall_cache_hit_rate`：使用 `cached_tokens / cache_reported_prompt_tokens`（仅对 `cache_reported=1` 的行计算，与现有 `_summarize_calls` 口径一致；四舍五入 4 位小数）；`warm_cache_hit_rate` 同理取 `cache_warm=1 AND cache_reported=1` 行；
- `prefix_bust_counts`：遍历窗口内 `traces` 中 `kind='llm'` 的 `metadata_json`，统计 `cache_reason` 命中 `{"system", "workspace", "tools", "route", "history"}` 的精确次数（`"stable"` / `"first"` / `"compacted"` 不算击穿）；
- `compaction.avg_reduction_ratio`：对窗口内 `kind='compaction'` 且 `before_tokens > 0` 的事件计算 `max(0.0, (before_tokens - after_tokens) / before_tokens)` 的均值（保留 4 位小数）；
- `cost.daily_series`：按 `substr(created_at, 1, 10)` 升序输出最近有记录的日期（最多 30 条）。

---

## 3. FastAPI 路由设计（`forge_agent/api/server.py`）

新增只读端点：
```python
@app.get("/api/observability/overview")
async def get_observability_overview_api(
    days: int = 30,
    workspace: str = "",
) -> dict[str, Any]:
```
- `safe_days = max(1, min(365, int(days or 30)))`；
- 若 `workspace.strip()` 非空，调用 `_resolve_workspace_dir(workspace)`（不合法则按既有逻辑抛 `HTTP 400/403`）；
- 使用 `await asyncio.to_thread(store.get_observability_overview, days=safe_days, workspace=ws_or_none)` 返回字典（不阻塞事件循环）。

---

## 4. 腾讯云测试服回归对比接口与面板（`scripts/test_runner_server.py`）

### 4.1 强制测试隔离支持
- 扩展 `create_runner_app(*, require_write_token: str = "", require_read_token: bool = False, runs_dir: Path | None = None) -> FastAPI`：
  - 内部元数据和日志读写使用 `active_runs_dir = runs_dir or RUNS_DIR`（默认行为 100% 向后兼容）；
  - 这样在测试中传入 `tmp_path / "runs"`，绝不污染真实 `.forge/test_runs/`！

### 4.2 逐题日志解析与对比函数
1. `_parse_pytest_case_outcomes(log_text: str) -> dict[str, str]`：
   - 解析 `pytest -v` 行，支持参数化用例名（如 `tests/test_live_api_mega_suite.py::test_live_mega[01_foo] PASSED [ 10%]`）、Windows/Linux 路径分隔符归一化为 `/`、以及 `PASSED` / `FAILED` / `ERROR` / `SKIPPED`（忽略 `XFAIL`/`XPASS` 或归一化为小写状态）；
   - 同一用例多次出现（如 summary 重打印）以最后一次有效状态为准。
2. `compare_run_records(base_id: str, head_id: str, *, runs_dir: Path | None = None) -> dict[str, Any]`：
   - `base_id` 或 `head_id` 非法或对应 `.meta.json` 不存在时抛 `KeyError`（路由映射为 `HTTP 404`）；
   - 读取双方 meta + log，解析 `base_cases` 与 `head_cases`；
   - 计算并排序返回：
     - `base_run`: `{run_id, status, git_commit, model, duration_s, summary, counts, pass_rate}`
     - `head_run`: 同上
     - `newly_failed`: 在 `base` 中为 `passed`、在 `head` 中为 `failed`/`error` 的用例列表（升序）
     - `newly_fixed`: 在 `base` 中为 `failed`/`error`、在 `head` 中为 `passed` 的用例列表（升序）
     - `still_failed`: 双方均为 `failed`/`error` 的用例列表（升序）
     - `still_passed_count`: 双方均 `passed` 的数量
     - `added_cases`: 仅在 `head` 出现的用例列表（升序）
     - `removed_cases`: 仅在 `base` 出现的用例列表（升序）
     - `duration_delta_s`: `round(head_dur - base_dur, 2)`（缺任一耗时返回 `None`）
     - `pass_rate_delta`: `round(head_rate - base_rate, 4)`（`pass_rate = passed / (passed + failed + errors)`，分母为 0 取 `0.0`）

### 4.3 路由注册顺序关键陷阱（必看！）
- **必须**把 `@app.get("/api/test-runs/compare")` 注册在 **`@app.get("/api/test-runs/{run_id}")` 之前**（紧挨在 `/api/test-runs/latest` 后面）！否则 FastAPI 会把 `"compare"` 匹配成 `run_id="compare"` 并永远返回 404！
- 参数：`base: str = Query(..., min_length=4, max_length=64)`、`head: str = Query(..., min_length=4, max_length=64)`；
- 必须走 `_check_auth(request, authorization, x_forge_token, is_write=False)`；`KeyError` → `404`，`ValueError` → `400`。

### 4.4 `_DASHBOARD_HTML` 暗色面板新增「版本对比」
- 在主面板顶部或侧栏上方新增紧凑对比条：两个 `<select id="cmpBaseSelect">` / `<select id="cmpHeadSelect">`（自动填充最近运行记录）+ 按钮 `<button id="cmpRunBtn" type="button">对比两版</button>` + 折叠结果区 `<div id="cmpResultBox">`；
- 点击后调用 `/api/test-runs/compare?base=...&head=...`，展示通过率变化、耗时差、`newly_failed`（红标）、`newly_fixed`（绿标）、`still_failed`；
- 所有内容用 `textContent` 或 `escHtml(...)` 渲染，通过 `addEventListener` 绑定，**零内联 `onclick`**。

---

## 5. Web UI 全局观测台（`forge_agent/web/index.html`）

1. **入口设计**：
   - 在 `topbar-right` 中（`#exportChatBtn` 附近）新增图标按钮 `#openObservabilityBtn`（`type="button"`，`title="全局工程观测台（KV-Cache / 费用 / 审查 / 记忆）"`，`data-action="open-observability"`），并在命令面板快捷操作列表新增 `{ group: '快捷操作', label: '打开全局工程观测台', sub: '/observability', run: () => openObservabilityModal() }`。
2. **弹窗主体 `#observabilityModal`（离线原生，零外部 CDN）**：
   - 头部：标题「全局工程观测台」+ 时间窗口切换按钮组（`7天` / `30天` / `90天`，`data-action="set-obs-days"`）+ 范围切换（当前工作区 / 全部工作区）+ 刷新与关闭按钮；
   - **区域 A · 4 张 KPI 卡片**：
     1. 热缓存命中率（主值 `warm_cache_hit_rate * 100%`，副值 `overall_cache_hit_rate` + 总调用次数）；
     2. 估算 API 总费用（`$total_cost_usd`，副值总 Prompt / Cached / Completion Token）；
     3. AI 审查与自愈（总审查数 + 拦截率 + `self_heal_converged / self_heal_runs` 收敛率）；
     4. 跨会话情景记忆与交接（记忆条数 + 总命中次数 + Worker 交接已采纳/已验收数）。
   - **区域 B · 前缀击穿监控条 & 压缩统计**：
     - 展示 `system` / `workspace` / `tools` / `route` / `history` 击穿次数（全 0 显示绿色「零静态前缀击穿」徽章）；
     - 展示压缩总次数、语义压缩 vs 规则回退占比、平均压缩降幅（`avg_reduction_ratio * 100%`）。
   - **区域 C · 纯原生 SVG 每日趋势图（`daily_series`）**：
     - 用原生 `<svg viewBox="0 0 640 160">` 绘制每日 Prompt Token（浅色底柱）与 Cached Token（高对比高亮柱）对比柱状图 + 日期刻度，空数据时显示友好占位提示。
   - **区域 D · 按模型聚合表（`by_model`）& Top 10 情景记忆复用榜（`top_memories`）**：
     - 全部动态字符串必须经过 `esc(...)` 转义；所有交互通过 `addEventListener` 或 `data-action` 委托，**新增代码零内联 `onclick`**。

---

## 6. 阿里云真 API 验收测试规格（`tests/test_live_api_v60_observability_and_compare.py`，4 题）

文件顶部必须声明 `pytestmark = pytest.mark.live`，包含 `_guard_target`（禁 `api.deepseek.com`）、`_auto_approve` + `_run_live_harness(..., timeout=180.0)`：

1. **`test_live_v60_01_observability_overview_aggregates_live_cache_review_memory`**：
   - 创建临时 Git 仓库 + 预置 1 条跨会话记忆 + 留 1 处未提交 Diff；
   - 启动 FastAPI `create_app(cfg)`，用真实 `deepseek-v4.1-flash-1214` 跑 2 轮 `harness.run`（命中记忆 + 产生 warm cache 步）并调用 `POST /api/sessions/{sid}/review` 执行 1 次真实只读审查；
   - 调用 `GET /api/observability/overview?days=7` 与带 `workspace` 过滤的请求，断言：
     - `cache["total_calls"] >= 2`、`cache["total_prompt_tokens"] > 0`、`cache["by_model"]` 含当前模型；
     - `reviews["total_reviews"] >= 1`；
     - `episodic_memory["total_items"] >= 1`、`episodic_memory["total_hits"] >= 1`、`top_memories` 非空；
     - `cost["daily_series"]` 含今日日期且 `total_cost_usd >= 0`；
     - 空库新实例返回全 0 且无除零异常。
2. **`test_live_v60_02_observability_self_heal_and_handoff_metrics_live`**：
   - 在同一 FastAPI `SessionStore` 中真实运行 `ReviewSelfHealPipeline`（修复 1 个除零/校验 Bug 并收敛到 `approve`）+ 运行双并行 Worktree `ParallelWorkerOrchestrator` 并调用 `batch_adopt_worker_handoffs`；
   - 调用 `GET /api/observability/overview?days=30`，断言：
     - `reviews["self_heal_runs"] >= 1`、`reviews["self_heal_converged"] >= 1`、`reviews["self_heal_convergence_rate"] > 0`；
     - `handoffs["total"] >= 2`、`handoffs["adopted"] >= 2`；
     - `reviews["total_reviews"] >= 2`。
3. **`test_live_v60_03_test_runner_compare_endpoint_live_diff`**：
   - 使用 `create_runner_app(require_write_token="tok_v60", require_read_token=True, runs_dir=tmp_path / "runs")` 构造隔离测试服；
   - 在隔离目录写入两份真实 `pytest -v` 输出格式记录（`tr_base` 有 `test_a PASSED`、`test_b FAILED`、`test_c FAILED`；`tr_head` 有 `test_a FAILED`、`test_b PASSED`、`test_c FAILED`、`test_d[param1] PASSED`），同时真实跑 1 次轻量云端 LLM 调用验证实测链路；
   - 验证：
     - 未带 Token 访问 `/api/test-runs/compare` 返回 `401`；
     - 带 Token 访问 `/api/test-runs/compare?base=tr_base&head=tr_head` 返回 `200`，且 `newly_failed == ["tests/test_sample.py::test_a"]`、`newly_fixed == ["tests/test_sample.py::test_b"]`、`still_failed == ["tests/test_sample.py::test_c"]`、`added_cases == ["tests/test_sample.py::test_d[param1]"]`、`pass_rate_delta` 与 `duration_delta_s` 数值精确；
     - 不存在的 `run_id` 返回 `404`（确认路由未被 `/{run_id}` 劫持！）。
4. **`test_live_v60_04_web_ui_observability_endpoint_and_xss_safety`**：
   - 用真实 FastAPI `create_app(cfg)` 写入含 `<script>alert(1)</script>` 的恶意标题跨会话记忆，并用真实云端 LLM 在该会话中运行 1 轮触发记忆召回；
   - 请求 `GET /` 验证首页 HTML 包含 `openObservabilityBtn`、`observabilityModal`、`/api/observability/overview`，且**新增观测台区块零内联 `onclick=`、整页零外部 CDN `<script src="http` / `<link href="http`**；
   - 请求 `GET /api/observability/overview?days=30` 验证返回 JSON 正确序列化该记忆，同时请求 `create_runner_app()` 首页 HTML 验证包含 `cmpBaseSelect` / `cmpHeadSelect` / `/api/test-runs/compare` 且新增对比区块零内联 `onclick=`。

---

## 7. 交付前强制自检清单（WorkBuddy 逐项核对后才可提交）

- [ ] **只修改了第 1 节白名单内的文件**；`git status` 零未跟踪垃圾文件（无 `.workbuddy/`、无离线测试 `test_v60_*.py`、未动 `integrations/` 与 `eval_results/` 与 `docs/EVAL_TERMINAL_BENCH_30.md`）。
- [ ] **版本号统一升至 `0.60.0`**（`pyproject.toml`、`forge_agent/__init__.py`、`uv.lock`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`README.md`、`docs/ARCHITECTURE.md`）。
- [ ] **本地阿里云真 API 验收全绿**：`.\.venv\Scripts\python.exe -m pytest -v --tb=short -m live tests/test_live_api_v60_observability_and_compare.py` → **4/4 PASSED**；确认 `pytest --collect-only -q -m live` 总数为 **102 题**。
- [ ] **推送 GitHub `origin/main` 并同步腾讯云 `tx4c4g`**：
  - `git bundle` 同步至 `/root/forge-agent`（不触碰 `/root/bench/*` 和运行中的 Docker/Harbor）；
  - 重启 `forge-test-runner.service` 为 `active`；
  - 仅拉起本次 4 题云端验证：`{"suite":"live","target":"tests/test_live_api_v60_observability_and_compare.py","timeout_s":1200}`，等待并拿到 **4/4 PASSED** 的 `run_id`；
  - 将 `run_id` 与结果写入 `docs/ROADMAP.md` 并推送。
- [ ] **确认本地无任何残留挂起 `pytest` 进程**。

---

## 8. 给 WorkBuddy 的直接启动提示词（复制即用）

```text
请严格按照仓库中的 docs/SPEC_V60_FOR_WORKBUDDY.md 实现 ForgeAgent v0.60.0。

动手前必须先通读 docs/SPEC_V60_FOR_WORKBUDDY.md 的第 0 节红线与第 1 节文件白名单，并严格遵守：
1. 严禁运行离线回归（pytest -m "not live"），严禁创建任何离线 mock 测试文件，只编写并实跑 tests/test_live_api_v60_observability_and_compare.py（4 道 @pytest.mark.live 阿里云 deepseek-v4.1-flash-1214 真实 API 测试，总题库 98 -> 102 题）；
2. 严禁使用 DeepSeek 官方 API 或 ollama；所有测试内 harness.run 必须带 inline_approval_resolver 和 asyncio.wait_for 超时保护；
3. 腾讯云 tx4c4g 当前正在跑干净隔离版 TB30 评测（forge_tb30_clean_v2），严禁修改 integrations/、eval_results/、docs/EVAL_TERMINAL_BENCH_30.md，严禁动服务器上的 Docker / Harbor / /root/bench/*，且在云端只跑本次新增的 4 道 v0.60 live 测试，不要拉起全量 102 题；
4. scripts/test_runner_server.py 中 /api/test-runs/compare 必须注册在 /api/test-runs/{run_id} 之前，且 create_runner_app 支持 runs_dir 参数；
5. Web UI 与测试服 Dashboard 新增代码严禁内联 onclick、严禁外部 CDN，全部动态字段经 esc() 或 textContent 转义；
6. 完成后逐项完成第 7 节自检清单，将版本号统一升至 0.60.0，更新 docs/ROADMAP.md（记录本地与腾讯云 4/4 run_id，不写任何离线计数），推送 GitHub origin/main 并同步到腾讯云验证通过后向我汇报。
```
