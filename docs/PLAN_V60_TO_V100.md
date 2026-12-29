# ForgeAgent 下一阶段详细开发与收口计划（v0.60.0 → v1.0.0 · 跨模型可执行工程规格书）

> **当前基线**：`v0.59.0`（已完成 v0.52～v0.59 主线 + Harbor/Terminal-Bench 30 题全隔离 Docker 评测与内核修补；全量真实阿里云 `@pytest.mark.live` 题库已达 **98 题**）。  
> **前序文档**：[PLAN_V57_TO_V60.md](PLAN_V57_TO_V60.md)（v0.57–v0.59 已全部落地；本文承接并深化 v0.60，并规划至 **v1.0.0 正式发布**）；每次版本更新对应的外部权威真题查表见 [EXTERNAL_BENCHMARK_PLAYBOOK.md](EXTERNAL_BENCHMARK_PLAYBOOK.md)。  
> **编写目标**：精确到**模块路径、SQLite 查询/DDL、函数签名、REST 契约、权限与 KV-Cache 约束、阿里云真 API 验收用例与 Harbor 第三方基准实验方案**，任何 AI 模型或开发者拿到后均可直接按步开发并验收，无需反问上下文。

---

## 0. 全局工程铁律（不可突破）

1. **只用真实云端 API 验收，严禁离线 Mock 回归**：
   - 严禁运行 `pytest -m "not live"` 作为验收门禁，严禁将离线测试通过数写入 ROADMAP 或报告。
   - 严禁调用 DeepSeek 官方端点（`api.deepseek.com` / `DEEPSEEK_API_KEY`）或本地 `ollama`。
   - 所有新增端到端验收测试必须打 `@pytest.mark.live`，走 `.env` 中配置的**阿里云千问 OpenAI 兼容网关**（`maas.qianwenaiapi.com/compatible-mode/v1`，模型 `deepseek-v4.1-flash-1214`），并统一配置 `inline_approval_resolver` 与 `asyncio.wait_for` 超时护栏防止审批死锁。
2. **禁止伪造低压缩阈值**：
   - `deepseek-v4.1-flash-1214` 真实窗口为 1M（`1,048,576` 输入 / `384K` 输出），动态压缩阈值由 `ensure_model_limits()` + `resolve_session_compact_threshold()` 解析（`<512K` 走高水位 85%，`≥512K` 走 60% 即 `600,000`）。
3. **KV-Cache 静态前缀 0 击穿**：
   - `messages[0]`、`messages[1]` 与 `tools` JSON Schema 在会话期内逐字节冻结；跨轮变化信息一律走 `ContextManager.anchor_turn_attachment(seq, block)` 或消息尾部（且注意避免连续 `[user, user]` 违例）。
   - `effective_budget_tokens()` 默认不计入缓存命中 Token（`budget_counts_cached_tokens=False`），避免 98% 高缓存命中长任务被误判超预算。
4. **权限与安全红线**：
   - 新工具必须在 `forge_agent/core/hooks.py` 的 `SecurityPolicyHook.evaluate()` 显式分类（只读 vs 变更），并在 `forge_agent/core/factory.py` 遵守会话工具集锁定；
   - 任何 REST 路径参数经 `resolve_safe_path` 后必须 `except PermissionError -> HTTP 403`；
   - 任何临时创建的 `llm` 客户端必须在 `finally:` 中 `await llm.aclose()`；
   - Web UI（`forge_agent/web/index.html`）严禁未转义 HTML 拼装与内联 `onclick`，统一 `esc(...)` + `data-action` 事件委托，零外部 CDN 依赖；
   - 严禁泄露或提交 `.env`、API Key、服务器 `/root/forge-agent/.forge/runner_token` 或 `.workbuddy/`。
5. **外部基准实验诚信原则**：
   - 跑 Harbor / Terminal-Bench 时必须使用**零宿主挂载隔离**（`compose-overlay-isolated.yaml` + `--ve` 仅 Verifier 阶段注入镜像），Agent 阶段不可见任何宿主机路径或参考解；
   - 严格按 `通过题数 / 全部题目数` 统计统一 Pass@1，单独标注超时/预算中止，绝不把定向失败复测混入统一 Pass@1。

---

## 1. v0.60.0 · 全局工程观测台、云端回归对比与干净基准收口

> **WorkBuddy 强约束独立执行规格书**：[SPEC_V60_FOR_WORKBUDDY.md](SPEC_V60_FOR_WORKBUDDY.md)（含已核实的 SQLite 精确字段、文件改动白名单、`/api/test-runs/compare` 路由顺序避坑、正在运行的 TB30 保护红线与可直接复制的启动提示词）。

### 1.1 业务目标
把 ForgeAgent 已沉淀在 SQLite 与腾讯云测试服中的全部硬核指标（KV-Cache 热命中率、前缀击穿次数、估算节省费用、压缩比、AI 审查拦截/自愈收敛率、多 Worker 交接采纳/撤销率、跨会话情景记忆命中排行、云端回归版本差异）做成**开箱即用的可视化观测台**，同时完成 `forge_tb30_clean_v2` 干净 30 题报告落盘与 98+ 题全量真 API 大通关。

### 1.2 数据聚合层（扩展 `forge_agent/storage/store.py`）
新增方法：
```python
def get_observability_overview(self, *, days: int = 30) -> dict[str, Any]:
```
基于 `traces`、`usage_ledger`、`code_reviews`、`worker_handoffs`、`episodic_memories` 在单次只读事务中聚合返回：
- `window_days`: `int`（钳制 `1..365`）
- `cache`:
  - `total_calls`: 主循环 + 子代理 `kind='llm'` 次数
  - `warm_calls`: `cache_reason == 'stable'` 或 `step > 1` 次数
  - `total_prompt_tokens`, `total_cached_tokens`, `total_completion_tokens`
  - `overall_cache_hit_rate`: `round(total_cached_tokens / total_prompt_tokens, 4)`（分母为 0 返回 `0.0`）
  - `prefix_bust_counts`: `{"system": int, "workspace": int, "tools": int, "route": int, "history": int}`
  - `by_model`: `[ {model, calls, prompt_tokens, cached_tokens, hit_rate, cost_usd} ]`
- `compaction`:
  - `total_events`, `semantic_count`, `rule_fallback_count`, `avg_reduction_ratio`
- `reviews`:
  - `total_reviews`, `approve_count`, `request_changes_count`, `comment_count`, `blocking_rate`
  - `self_heal_runs`, `self_heal_converged`, `self_heal_convergence_rate`（统计 `kind='pipeline', name='review_self_heal'`）
- `handoffs`:
  - `total`, `pending`, `adopted`, `undone`, `rejected`, `verified_count`
- `episodic_memory`:
  - `total_items`, `total_hits`, `top_memories`: Top 10（`id, title, category, hit_count, last_used_at`）
- `cost`:
  - `total_cost_usd`, `daily_series`: 最近 `min(days, 30)` 天每日 `{date, calls, prompt_tokens, cached_tokens, cost_usd}`

### 1.3 FastAPI & 腾讯云测试服接口
1. **`forge_agent/api/server.py`**：
   - 新增 `GET /api/observability/overview?days=30`（`asyncio.to_thread(store.get_observability_overview, days=safe_days)`）。
2. **`scripts/test_runner_server.py`**：
   - 新增日志解析辅助函数 `_parse_pytest_case_outcomes(log_text: str) -> dict[str, str]`（从 `pytest -v` 日志提取每条 `tests/...::test_...` 的 `PASSED` / `FAILED` / `ERROR` / `SKIPPED`）。
   - 新增 `GET /api/test-runs/compare?base=<run_id>&head=<run_id>`：
     - 返回 `{base_run, head_run, newly_failed, newly_fixed, still_failed, added_cases, removed_cases, duration_delta_s, pass_rate_delta}`；任意 `run_id` 不存在返回 `404`。
   - 在 `scripts/test_runner_server.py` 内置暗色 Dashboard HTML 中新增「版本对比」下拉框（选 `base` 与 `head`，调用 `/api/test-runs/compare` 展示新增失败/新增修复清单，全转义防 XSS）。

### 1.4 Web UI 全局观测视图（扩展 `forge_agent/web/index.html`）
- 在侧栏/顶部导航新增「观测台」标签页（零外部图表 CDN，使用纯原生 SVG / HTML 进度条，保证桌面端离线 100% 可渲染）：
  1. 4 张核心 KPI 卡片：总热缓存命中率、估算 API 总费用、AI 审查拦截与自愈收敛率、跨会话记忆命中总数；
  2. 原生 SVG 折线/柱状图：近 14/30 天 Token 消耗与缓存命中率趋势；
  3. 前缀击穿诊断条（`system` / `workspace` / `tools` 击穿次数，0 击穿绿标）；
  4. 按模型聚合表格 + Top 10 跨会话经验复用榜。

### 1.5 干净基准收口与文档升级
- 拉取腾讯云 `forge_tb30_clean_v2` 完整 30 题结果，验证 `hook_errs == 0`、`denied == 0`、`mount_hits == 0`，更新 [EVAL_TERMINAL_BENCH_30.md](EVAL_TERMINAL_BENCH_30.md) 为干净隔离正式数据；
- 全面刷新 [README.md](../README.md) 与 [ARCHITECTURE.md](ARCHITECTURE.md)（展示 v0.52–v0.60 完整架构图、真实 100+ 题云端实测与 Terminal-Bench 干净隔离成绩）；
- 在 `tx4c4g` 跑一次完整 `suite="live"` 全量连续大通关并留存脱敏报告 `docs/EVAL_V60.md`。

### 1.6 v0.60.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v60_observability_and_compare.py`，4 题 → 98 → **102 题**）
1. `test_live_v60_01_observability_overview_aggregates_live_cache_review_memory`：真实会话跑 2 轮（命中跨会话记忆 + 触发 1 次只读 `review_diff`）→ 调 `GET /api/observability/overview?days=7` 验证缓存命中率、模型分组、审查计数、记忆命中与每日序列全准确。
2. `test_live_v60_02_observability_self_heal_and_handoff_metrics_live`：在单库内跑真实 `ReviewSelfHealPipeline` 与 `batch_adopt_worker_handoffs` → 验证 `overview["reviews"]["self_heal_converged"] >= 1`、`overview["handoffs"]["adopted"] >= 2`。
3. `test_live_v60_03_test_runner_compare_endpoint_live_diff`：通过 `TestRunnerServer` ASGI/HTTP 客户端对两次真实格式 pytest 日志调用 `GET /api/test-runs/compare?base=...&head=...` → 精确检出 `newly_fixed`、`newly_failed`、`pass_rate_delta` 与不存在 ID 的 `404`。
4. `test_live_v60_04_web_ui_observability_endpoint_and_xss_safety`：验证首页 HTML 含观测台容器、零内联 `onclick`、零外部 CDN 脚本引用，且含 `<script>` 的记忆标题经接口落库并在观测台返回数据中安全隔离。

---

## 2. v0.61.0 · Harness 消融实证与长程自主容错增强（Terminal-Bench 实战驱动）

### 2.1 业务目标
基于 Terminal-Bench 30 题真实 Docker 战报暴露的两大瓶颈（1. 缺少「裸 ReAct vs 完整 Harness」同题消融对照；2. `gcode-to-text` 等难感知/反复试错题在 80 步内缺乏结构化失败复盘与多策略切换），打造**可量化证明 Harness 增益的消融评测引擎**与**结构化失败反思护栏（Failure Reflexion）**。

### 2.2 核心模块设计
1. **结构化失败反思器（扩展 `forge_agent/core/recovery.py` & `forge_agent/core/loop.py`）**：
   - 当 `StuckDetector` 触发 Nudge 或同一测试命令连续失败 3 次（相同退出码/报错签名）时，不再只给一句泛泛提醒，而是注入结构化 `[Failure Reflexion Guard]`（append-only，保持 KV-Cache 前缀 0 击穿，并登记进 `_SYNTHETIC_USER_NAMES`）：
     - 汇总最近 3 次失败的命令、退出码与关键错误行；
     - 强制要求模型先用 2 句话写清**“已证伪的假设是什么”**与**“下一条完全不同的技术路线是什么”**，禁止重复相同编辑/渲染套路；
     - 临近预算上限（`step_budget_guard`）时额外列出任务提示中提到的目标交付文件路径，强制保底落盘。
2. **多模型分级路由策略（扩展 `forge_agent/core/runtime_config.py` & `forge_agent/core/factory.py`）**：
   - 支持按角色绑定不同模型/档位（例如：`main_model` 主推理、`explorer_model` / `reviewer_model` 轻量快速模型、`compactor_model` 专用长上下文摘要模型），全部经 `ensure_model_limits()` 独立探测真实上下文窗口，互不干扰。
3. **Harbor 同题消融评测脚手架（扩展 `integrations/harbor_bridge/forge_harbor_agent.py` & `scripts/summarize_harbor_run.py`）**：
   - `ForgeAgentHarborAgent` 新增 `--ak harness_profile=baseline_react | minimal | full_harness` 参数：
     - `baseline_react`：仅 `run_bash` + 基础文件工具，关闭动态压缩/Stuck/Reflexion/Todo/Diagnostics；
     - `full_harness`：开启全部 ForgeAgent 生产能力（动态压缩 + Post-Edit Diagnostics + Stuck/Reflexion + Step Budget Guard + RepoMap/Symbols）；
   - `summarize_harbor_run.py` 新增 `--compare-json <baseline.json> <harness.json>` 模式，自动生成成对消融表（每题通过差异、总成本对比、缓存命中率差异、步数差异），产出 `docs/EVAL_HARNESS_ABLATION_V61.md`。

### 2.3 v0.61.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v61_reflexion_and_routing.py`，4 题 → 102 → **106 题**）
1. `test_live_v61_01_failure_reflexion_breaks_repeated_wrong_approach`：构造故意诱导陷入死路的调试题，验证连续失败后触发 `[Failure Reflexion Guard]` 且零前缀击穿，模型切换思路并修通测试。
2. `test_live_v61_02_role_based_model_routing_independent_limits`：配置主模型 + 独立 `reviewer_model` / `explorer_model` 路由，验证各自独立探测窗口、准确分摊费用台账且 `aclose()` 零泄漏。
3. `test_live_v61_03_harbor_profile_switching_baseline_vs_full_harness`：在真实容器/Mock-exec 桥接上验证 `harness_profile="baseline_react"` vs `"full_harness"` 正确切换工具集与护栏并完成真实 LLM 任务。
4. `test_live_v61_04_ablation_report_comparator_live_end_to_end`：基于真实运行产物验证 `summarize_harbor_run.py --compare-json` 输出零泄露、分母严格一致的消融对照 Markdown。

---

## 3. v0.62.0 · 无头 CI / GitHub PR 自动化机器人与 MCP 插件治理

### 3.1 业务目标
把 ForgeAgent 从“交互式 IDE/桌面助手”扩展为**可嵌入 GitHub Actions / CI 流水线的无头代码审查与自动修复引擎**，并补强 MCP 外部工具的超时熔断、配额隔离与权限审计。

### 3.2 核心模块设计
1. **无头 CI CLI 子命令（扩展 `forge_agent/cli.py`）**：
   - `forge ci review --base origin/main --format json|markdown --fail-on high|critical`：
     - 零交互运行 `ReviewerSubagent` 审查分支 Diff；
     - 输出 GitHub PR Comment 友好的 Markdown + 机器可读 JSON；
     - 存在达到 `--fail-on` 级别的阻塞项时以非零退出码（`exit 2`）直接卡住 CI 门禁！
   - `forge ci autofix --verify-cmd "pytest -q" --max-fix-rounds 2 --format json`：
     - 无头运行 `ReviewSelfHealPipeline`，自动修复阻塞项并在验证通过后退出 `0`，不通过退出 `2`。
2. **GitHub Actions 模板（新增 `.github/workflows/forge-pr-review.yml.example`）**：
   - 提供开箱即用的 PR 自动只读审查工作流模板（零硬编码密钥，走 GitHub Secrets + 脱敏输出）。
3. **MCP 工具韧性与治理加固（扩展 `forge_agent/mcp/client.py` & `forge_agent/core/hooks.py`）**：
   - 为每个 MCP Server 增加健康状态与熔断器（连续超时/崩溃 3 次自动隔离并降级，不拖死主循环）；
   - 按 MCP Server 粒度支持 `read_only` / `require_approval` / `deny` 策略配置并在 Web UI 展示每个 MCP 工具的调用延迟与失败率。

### 3.3 v0.62.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v62_headless_ci_and_mcp.py`，4 题 → 106 → **110 题**）
1. `test_live_v62_01_cli_ci_review_blocks_buggy_diff_exit_2`：在临时 Git 仓库执行 `forge ci review --fail-on high`，验证真实 `ds-1214` 检出安全缺陷并返回 `exit_code == 2` 与合法 JSON。
2. `test_live_v62_02_cli_ci_autofix_heals_and_exits_0`：对同一缺陷仓库运行 `forge ci autofix --verify-cmd "... pytest -q"`，验证自动修复收敛、复审通过并以 `exit_code == 0` 退出。
3. `test_live_v62_03_mcp_circuit_breaker_isolates_failing_server`：接入一个故障本地 MCP 进程 + 正常工具，验证连续失败触发熔断后主 Agent 不卡死且仍用真实 LLM 完成编码任务。
4. `test_live_v62_04_mcp_policy_enforcement_and_redaction`：验证受限 MCP 工具在 Plan 模式拒绝、Default 模式触发审批，且工具返回中的凭据经 `redact_text` 彻底脱敏。

---

## 4. v1.0.0 · 正式版发布、双端打包终验与公开基准白皮书

### 4.1 准出标准（1.0 Release Gate）
1. **代码与文档定稿**：
   - 版本号统一升至 `1.0.0`（`pyproject.toml`、`forge_agent/__init__.py`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`uv.lock`、`README.md`、`docs/ARCHITECTURE.md`、`docs/ROADMAP.md`）。
   - 公开完整架构与基准白皮书 `docs/BENCHMARKS_V1.md`（整合 v0.52 缓存报告、v0.53 84 条真工单报告、Terminal-Bench 30 题干净隔离报告 + Harness 消融对照、v1.0.0 110+ 题全量真 API 单次连续通关报告）。
2. **全量真云端 API 终极通关**：
   - 在腾讯云 `tx4c4g` 上执行 `suite="live"` 全量 **110+ 题单次连续实测**，通过率 ≥ 98%（允许极个别模型随机步数波动并单列复测说明），零安全回归、零 KV-Cache 静态前缀击穿。
3. **跨平台桌面端与 PyPI 包终验**：
   - 执行 `scripts/verify_desktop_v55.py` 完成 Windows 11（NSIS/MSI + Sidecar）与 Linux（AppImage + Sidecar）全链路打包安装/启动/零残留退出验收；
   - `uv build` 构建 `sdist` + `wheel`，在全新虚拟环境安装并实跑 `forge --version` 与 `forge ci review`。
4. **发布交付**：
   - 打 Git Tag `v1.0.0` 推送 GitHub，触发 `.github/workflows/release.yml` 自动发布 Release 资产与校验和（SHA-256）。

---

## 5. 交给其他 AI 模型直接执行的标准启动提示词（复制即用）

将下面这段直接发给任何其他 AI 编程模型（将 `v0.60.0` 替换为目标版本号即可）：

```text
请先阅读仓库里的 docs/PLAN_V60_TO_V100.md（特别是第 0 节全局工程铁律）和 docs/ROADMAP.md，
然后严格按照文档中 v0.60.0（可替换为 v0.61.0 / v0.62.0 / v1.0.0）的规格书逐项实现：

必须遵守的硬性约束：
1. 验收只走真实云端 API（@pytest.mark.live，阿里云千问网关 deepseek-v4.1-flash-1214），
   严禁运行离线回归（pytest -m "not live"）或把离线 mock 测试作为验收依据；
2. 严禁使用官方 DeepSeek API (api.deepseek.com / DEEPSEEK_API_KEY) 或 ollama；
3. 严禁破坏 KV-Cache 静态前缀冻结（messages[0]/messages[1]/tools），动态上下文只走 anchor_turn_attachment 或消息尾部；
4. 所有新工具必须在 forge_agent/core/hooks.py 明确分类权限并在 factory.py 遵守工具集锁定；
   所有带路径参数的 REST 接口必须捕获 PermissionError 返回 403；所有临时 LLM 客户端在 finally 中 aclose()；
5. Web UI 严禁未转义 HTML 拼装、内联 onclick 与外部 CDN 脚本；
6. 严禁打印或提交 .env、API Key、runner_token、.workbuddy/；
7. 完成后统一升版（Python + desktop 清单 + docs/ROADMAP.md），推送 GitHub main，
   同步到腾讯云 tx4c4g (/root/forge-agent)，重启 forge-test-runner.service 并以 suite="live" 拉起云端真 API 实测验证。
```
