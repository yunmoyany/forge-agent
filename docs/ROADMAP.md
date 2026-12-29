# ForgeAgent 开发路线与任务清单

**状态：v0.52–v0.61 工程主线全部完成（[v0.52.0 · 4680541](https://github.com/yunmoyany/forge-agent/commit/4680541)、[v0.53.0 · ae3ff71](https://github.com/yunmoyany/forge-agent/commit/ae3ff71)、[v0.54.0 · de5dd5f](https://github.com/yunmoyany/forge-agent/commit/de5dd5f)、[v0.55.0 · af6cc9e](https://github.com/yunmoyany/forge-agent/commit/af6cc9e)、[v0.56.0 · 8b43314](https://github.com/yunmoyany/forge-agent/commit/8b43314)、[v0.57.0 · af459d3](https://github.com/yunmoyany/forge-agent/commit/af459d3)、[v0.58.0 · 037f35e](https://github.com/yunmoyany/forge-agent/commit/037f35e)、Harbor/TB30 修复 [0428890](https://github.com/yunmoyany/forge-agent/commit/0428890)、`v0.59.0`、[v0.60.0 · ec85430](https://github.com/yunmoyany/forge-agent/commit/ec85430)、`v0.61.0`）。下一阶段 `v0.62.0–v1.0.0` 跨模型可执行级详细规格书见 [PLAN_V60_TO_V100.md](PLAN_V60_TO_V100.md)（前序规划 [PLAN_V57_TO_V60.md](PLAN_V57_TO_V60.md)）。** 历史对照基线为 [v0.51.0 · a4754cb](https://github.com/yunmoyany/forge-agent/commit/a4754cb)。以下版本号用于安排工作顺序。

> **验收口径（2026-12-29 起严格执行）**：后续里程碑**只走真实云端 API（`@pytest.mark.live`）与第三方外部权威基准检验**，不运行离线回归、不引用离线通过率；每次版本更新对应的外部真题选型与 4C4G 执行规范详见 [EXTERNAL_BENCHMARK_PLAYBOOK.md](EXTERNAL_BENCHMARK_PLAYBOOK.md)。早期误建的离线测试 `test_v57_episodic_memory.py` 已删除，相关摘要中的离线计数表述已清理。

下一阶段先回答一个问题：在真实仓库里连续读文件、改代码、跑测试时，ForgeAgent 能否维持 **95% 的热缓存命中率**，同时减少完成一个任务所需的费用？

## 现状与优先级

| 建议版本 | 优先级 | 需要解决的问题 | 预期交付 |
| --- | --- | --- | --- |
| v0.52 | P0（已完成） | 固定回放达标后，真实开发中还有哪些缓存损失？ | [真实开发缓存报告](CACHE_V52.md) 与 [逐轮脱敏数据](cache-v52.csv) |
| v0.53 | P0（已完成） | 修复是否一次通过，失败和重试花了多少钱？ | [真实工单评测报告](EVAL_V53.md) 与 [84 条脱敏数据](eval-v53.csv) |
| v0.54 | P1（已完成） | Worker 的成果接回主工作区时，如何保护用户已有改动？ | 可预览、可选择、可撤销的交接流程（[worker_handoff.py](../forge_agent/core/worker_handoff.py)、[test_v54_worker_handoff.py](../tests/test_v54_worker_handoff.py)） |
| v0.55 | P1（已完成） | 项目规则是否生效，意外中断后能否安全恢复？ | 规则来源视图（[rule_provenance.py](../forge_agent/core/rule_provenance.py)）、恢复检查（[recovery.py](../forge_agent/core/recovery.py)）与[桌面端验收记录](DESKTOP_ACCEPTANCE_V55.md) |
| v0.56 | P1（已完成） | 如何并行调度多 Worktree Worker 并在采纳前自动代码审查？ | 只读审查代理（[reviewer.py](../forge_agent/core/reviewer.py)）、并行多 Worker DAG 编排器（[orchestrator.py](../forge_agent/core/orchestrator.py)）与 82 题全量真实云端 API 实测（[test_live_api_v56_multi_agent_review.py](../tests/test_live_api_v56_multi_agent_review.py)） |
| v0.57 | P1（已完成） | 新会话如何自动复用过往排错经验且零击穿 KV-Cache？ | SQLite FTS5 跨会话情景记忆（[episodic_memory.py](../forge_agent/core/episodic_memory.py)）、`memory_recall` 工具、`EpisodicMemoryExtractor` 与 4 题真 API 实测（[test_live_api_v57_episodic_memory.py](../tests/test_live_api_v57_episodic_memory.py)） |
| v0.58 | P1（已完成） | 如何写盘当下发现低级错误并提前看清跨文件调用影响面？ | 增量诊断引擎（[diagnostics.py](../forge_agent/core/diagnostics.py)）、调用影响面图谱（[symbols.py](../forge_agent/core/symbols.py)）与 4 题真 API 实测（[test_live_api_v58_diagnostics_and_impact.py](../tests/test_live_api_v58_diagnostics_and_impact.py)） |
| v0.59 | P1（已完成） | 审查打回如何自动修到绿，多 Worker 如何一键无冲突合并？ | 审查-修复自愈闭环（[delivery_pipeline.py](../forge_agent/core/delivery_pipeline.py)）、原子批量采纳（[worker_handoff.py](../forge_agent/core/worker_handoff.py)）与 4 题真 API 实测（[test_live_api_v59_review_self_heal_and_batch_merge.py](../tests/test_live_api_v59_review_self_heal_and_batch_merge.py)） |
| v0.60 | P1（观测台、回归对比与 TB30 干净隔离收官已完成；全量 106 题云端同跑可择机执行） | 如何可视化全部缓存/费用/审查指标并完成跨版本回归对比与干净 TB30 收口？ | 全局观测聚合与原生 SVG 观测弹窗、`GET /api/test-runs/compare` 逐题回归对比与暗色对比面板、TB30 干净隔离正式报告（**28/30 = 93.3%**，98.32% KV-Cache，0 误报/0 泄露，见 [EVAL_TERMINAL_BENCH_30.md](EVAL_TERMINAL_BENCH_30.md)）与 102 题真 API 题库 |
| v0.61 | P1（已完成） | 如何量化证明 Harness 增益并减少长程任务反复试错？ | 结构化 `Failure Reflexion` 反思、按角色多模型分级路由、Harbor 消融档位切换与 `--compare-json` 成对对比引擎、106 题真 API 题库（[test_live_api_v61_reflexion_and_routing.py](../tests/test_live_api_v61_reflexion_and_routing.py)） |
| v0.62 | P2（已规划） | 如何无缝嵌入 GitHub Actions CI 门禁并加固 MCP 容错？ | `forge ci review/autofix` 无头命令、PR 审查模板与 MCP 熔断治理（详见 [PLAN_V60_TO_V100.md](PLAN_V60_TO_V100.md#3-v0620--无头-ci--github-pr-自动化机器人与-mcp-插件治理)） |
| v1.0.0 | P0（已规划） | 如何完成 1.0 正式版发布、双端打包与完整基准白皮书？ | 110+ 题全量云端大通关、Win/Linux 双端终验与 Release 正式发布（详见 [PLAN_V60_TO_V100.md](PLAN_V60_TO_V100.md#4-v100--正式版发布双端打包终验与公开基准白皮书)） |

**已有证据**　[v0.53 真实工单评测报告](EVAL_V53.md)与[84 条脱敏数据](eval-v53.csv)记录了 12 道公开历史真实工单（72 条）与 8/9 文件发票阈值对照（12 条）在 `deepseek-v4.1-flash-1214` 下的 `baseline_react` vs `adaptive_harness` 成对三轮实测，以及将遗留静态 `16k` 压缩阈值修复为按模型上下文窗口动态 `60% / 512k` 后的全量复测前后对照（`adaptive_harness` 严格通过由 14/36=38.9% 升至 **23/36=63.9%**、未命中降 **50.1%**、三轮均通过达 **7/12=58.3%** 反超 `baseline_react` 4/12=33.3%，`baseline_react` 严格通过 24/36=66.7%）。[v0.52 真实开发缓存报告](CACHE_V52.md)与[逐轮脱敏数据](cache-v52.csv)记录了冻结提交 `a4754cb` 上 4 类真实开发场景 × 3 轮的 `v0.51.0` vs `v0.52.0` 云端对照（`deepseek-v4.1-flash-1214` 连续开发热缓存由 94.378% 升至 **96.409%** 达标，`qwen4-35b-a3b` 达 100% 零客户端前缀失效且费用降 20.3%，因 256-token 服务端分页粒度停在 94.526%）。此前[本地缓存报告](CACHE.md)记录了 40 轮固定回放（热缓存 96.014%），另有一份 [14 题历史评测](BENCHMARK_REPORT.md)。各组条件不同，分开保留。

## v0.52 · 真实开发中的缓存表现

- [x] **C1　冻结对照条件。** 提交 [4680541](https://github.com/yunmoyany/forge-agent/commit/4680541) · 已冻结 `yunmoyany/forge-agent @ a4754cb`、20 项排序工具列表（SHA-256 记录）、上下文上限（常规 `64k` / 压缩 `11k`）、串行 `concurrency=1` 与成本护栏（单试验 `$0.25` / 单组 `$1.50`），并以独立子进程保留 `v0.51.0` 对照；详见 [benchmark_cache_real.py](../scripts/benchmark_cache_real.py) 与 [CACHE_V52.md](CACHE_V52.md#c1--冻结对照条件)。
- [x] **C2　准备四类任务。** 提交 [4680541](https://github.com/yunmoyany/forge-agent/commit/4680541) · 已覆盖短问答（`short_qa`）、连续读写与测试（`continuous_dev`）、跨会话重启续跑（`cross_session_resume`）与触发上下文压缩（`compaction_trigger`），逐轮记录输入/命中/输出/延迟/客观成功判定，经 [summarize_cache_v52.py](../scripts/summarize_cache_v52.py) 校验零源码与零凭据泄露后导出至 [cache-v52.csv](cache-v52.csv)。
- [x] **C3　按供应商复测。** 提交 [4680541](https://github.com/yunmoyany/forge-agent/commit/4680541) · 已在阿里云千问 OpenAI 兼容网关完成双模型各 4 场景 × 3 轮前后实测（`deepseek-v4.1-flash-1214` 与 `qwen4-35b-a3b`，分开统计 `first_main`、`warm_main`、`subagent`、`compaction`）；探活无缓存读数的 `qwen3-coder-flash-2025-07-28` 标记为数据不足；DeepSeek 官方端点因余额不足（HTTP 402）且改用阿里云网关，仅保留部分基线并标为待补充。
- [x] **C4　定位并修正损失。** 提交 [4680541](https://github.com/yunmoyany/forge-agent/commit/4680541) · 按未命中 Token 排序并修复了 7 项损失源（`todo_write` 重复尾部/用户注入归零、Tier-1 批量水位线防滑动裁剪、压缩防抖与保留工作区基线、非推理模型线上传回 `reasoning_content` 瘦身与 400 回退、路由切换端点追踪、`@file` 回合锚定、自适应工具集按会话锁定），全量 48 组试验总未命中降低 **38.6%**（`774,613 → 475,411`），新增 [test_v52_cache_hardening.py](../tests/test_v52_cache_hardening.py) 与 [test_v52_report_summary.py](../tests/test_v52_report_summary.py)。

**验收结果**　详见 [CACHE_V52.md](CACHE_V52.md#c3--分模型对照结果与验收判定)：`deepseek-v4.1-flash-1214` 连续开发后续主请求覆盖率 **100%**、未四舍五入命中率 **96.409%**（达标 ≥95%），未命中降 31.1%，单成功成本由 `$0.07672` 降至 `$0.07386`；`qwen4-35b-a3b` 已实现 100% 零客户端失效且未命中降 19.5%、总费用降 20.3%、单成功成本降至 `$0.04003`，因服务端 256-token 分页粒度与更小分母未达 95%（94.526%），已在报告单列说明并保留基线对照；短问答与压缩场景均已单列（压缩场景未命中分别降 54.8% 与 43.5%）。

## v0.53 · 真实工单评测

- [x] **E1　选取至少 12 个独立工单。** 提交 [ae3ff71](https://github.com/yunmoyany/forge-agent/commit/ae3ff71) · 从 `yunmoyany/forge-agent` 12 个互不重叠的公开历史修复提交构建 [tickets.py](../forge_agent/eval/tickets.py)（单文件/多文件联动/工具调用/中断恢复 4 类各 3 题），逐题记录 40 位 `base_commit`、`source_commit`、`allowed_paths` 与隐藏验收测试，以 `git archive` 无 `.git` 导出防历史泄露。
- [x] **E2　建立独立判分。** 提交 [ae3ff71](https://github.com/yunmoyany/forge-agent/commit/ae3ff71) · 在 [grader.py](../forge_agent/eval/grader.py) 实现 `clean-patch-v2` 独立判分与 `verify_ticket_integrity`，在干净工作区确认 12/12 基线复现缺陷、12/12 参考补丁通过；评测时仅将允许范围候选补丁应用于干净基线，单独拦截并记录范围外改动与测试文件篡改（详见 [test_v53_real_tickets.py](../tests/test_v53_real_tickets.py)）。
- [x] **E3　运行成对对照。** 提交 [ae3ff71](https://github.com/yunmoyany/forge-agent/commit/ae3ff71) · 通过 [eval_tickets_v53.py](../scripts/eval_tickets_v53.py) 在阿里云 `deepseek-v4.1-flash-1214` 同模型同预算下完成 12 题 × 2 策略 × 3 轮 = 72 条真实工单交错对照，另列 8 文件 `bug-17-invoice-core` 与 9 文件 `bug-18-invoice-adapter` 阈值对照 12 条（合计 84 条）；并据此发现及修复 `adaptive_harness` 静态 `16k` 压缩阈值缺陷为按模型上下文窗口动态 `60% / 512k`，全量复测验证前后跃升。
- [x] **E4　公开逐题结果。** 提交 [ae3ff71](https://github.com/yunmoyany/forge-agent/commit/ae3ff71) · 在 [EVAL_V53.md](EVAL_V53.md) 与 [eval-v53.csv](eval-v53.csv) 完整公开逐题首轮通过率、三轮均通过率、人工返工（仅清理/需重修）、超时、重试、未命中 Token、失败类型、未知价格单列及含失败/重试开销的单成功成本（0 成功题明确标为 `无法计算`）。

**验收结果**　共 84 条可追溯记录（72 条真实工单 + 12 条 8/9 文件发票对照，均通过零凭据/零源码泄露校验）；`baseline_react` 严格通过 **24/36 (66.7%)**（首轮 50.0%，三轮均通过 4/12=33.3%，缓存 92.33%，超时 2）；修复动态 `60% / 512k` 压缩阈值后的 `adaptive_harness` 严格通过 **23/36 (63.9%)**（由 16k 修复前的 14/36=38.9% 提升 +25.0pp，未命中降 50.1%，缓存升至 **92.77%**，超时 0，首轮 **66.7%** 与三轮均通过 **7/12=58.3%** 均反超基线）。

## v0.54 · Worker 交接与改动保护

- [x] **W1　保存交接基线。** 提交 [de5dd5f](https://github.com/yunmoyany/forge-agent/commit/de5dd5f) · 在 [worktree.py](../forge_agent/sandbox/worktree.py) 记录 40 位 `base_commit`，在 [store.py](../forge_agent/storage/store.py) 新增 `worker_handoffs` 表，由 [worker_handoff.py](../forge_agent/core/worker_handoff.py) 与 [subagent.py](../forge_agent/core/subagent.py) 自动持久化 Worker 改动路径、LF 规范化 SHA-256、Unified Diff 补丁及验证结果，返回主工作区时实时重检。
- [x] **W2　展示冲突预览。** 提交 [de5dd5f](https://github.com/yunmoyany/forge-agent/commit/de5dd5f) · 在 [worker_handoff.py](../forge_agent/core/worker_handoff.py) 与 [diff_hunks.py](../forge_agent/core/diff_hunks.py) 实现 `preview_id` 内容与 `workspace_revision` 绑定预览，区分 `clean`/`conflict`/`deleted`/`renamed`（含 `git mv` 与文件系统改名）/`already_applied`/`blocked`，支持按文件或按修改块（Hunk）选择；已在 [server.py](../forge_agent/api/server.py) 与 [index.html](../forge_agent/web/index.html) 接入 6 项 REST 接口与无内联 XSS 预览弹窗。
- [x] **W3　支持撤销和复验。** 提交 [de5dd5f](https://github.com/yunmoyany/forge-agent/commit/de5dd5f) · 采纳前自动保存 Shadow Git 快照与受影响文件前后哈希，原子写回且零触碰未选文件与 `.git/index`；采纳后立即标记旧 Worktree 验收为 `stale`，在最终主工作区执行约定 Stop 复验并绑定最新 `workspace_revision`；撤销前校验文件未遭二次编辑，拒绝静默覆盖。
- [x] **W4　覆盖混合工作区。** 提交 [de5dd5f](https://github.com/yunmoyany/forge-agent/commit/de5dd5f) · 在 [test_v54_worker_handoff.py](../tests/test_v54_worker_handoff.py) 中针对同时含暂存改动、未暂存改动与未跟踪草稿的 Git 仓库全链路验证采纳、拒绝、冲突 `409`、过期预览 `409`、撤销、重试（`retry_of`）与复验。

**验收结果**　Worker 交接混合工作区场景（[test_v54_worker_handoff.py](../tests/test_v54_worker_handoff.py) 4/4）与安全校验覆盖下：静默覆盖 = 0、误提交 = 0、重复计费 = 0；未选文件及 `.git/index` 暂存状态保持不变；最终验收严格绑定当前主工作区版本并在外部编辑后自动失效。

## v0.55 · 规则透明与故障恢复

- [x] **R1　展示规则来源。** 提交 [af6cc9e](https://github.com/yunmoyany/forge-agent/commit/af6cc9e) · 新增 [rule_provenance.py](../forge_agent/core/rule_provenance.py)，统一按加载顺序（`#1..#N`）解析 `~/.forge/FORGE.md`、项目根 `FORGE.md > AGENTS.md`、`.forge/rules/*.md`（常驻/条件）与子目录 `<dir>/FORGE.md > AGENTS.md`，精确展示生效范围、注入位置（静态前缀/动态尾部）、字符预算及跳过/截断原因；已在 [server.py](../forge_agent/api/server.py) 与 [index.html](../forge_agent/web/index.html) 提供 `/api/workspace/rules/provenance` 接口与「规则来源与生效解释」面板。
- [x] **R2　检查规则更新。** 提交 [af6cc9e](https://github.com/yunmoyany/forge-agent/commit/af6cc9e) · 在 [loop.py](../forge_agent/core/loop.py) 每轮发送前核对实际发送的 `llm_messages`（`rules_context_verified`），对比前后脱敏规则快照并在缓存诊断与 Trace 瀑布图中解释变化（`workspace_rules` 静态前缀重建 vs `tail_rules_updated` 静态前缀保持稳定仅更新尾部）；已在 [test_v55_rules_and_recovery.py](../tests/test_v55_rules_and_recovery.py) 验证新增、修改、删除与 `AGENTS.md ↔ FORGE.md` 切换。
- [x] **R3　验证异常恢复。** 提交 [af6cc9e](https://github.com/yunmoyany/forge-agent/commit/af6cc9e) · 在 [store.py](../forge_agent/storage/store.py) 持久化 `approval_requests` 表，在 [approval.py](../forge_agent/core/approval.py)、[recovery.py](../forge_agent/core/recovery.py)、[context.py](../forge_agent/core/context.py) 与 [loop.py](../forge_agent/core/loop.py) 实现等待审批、写入文件后、测试/Stop 返回后三种中断（含真实子进程 `kill` 硬杀）重启审计：列出已完成动作（附检查点磁盘一致核对）与不确定项，旧审批失效（重放返回 `409`），草稿与队列原样保留不自动续跑，恢复运行启用重复写入守卫避免重复写入。
- [x] **R4　完成桌面端实际验收。** 提交 [af6cc9e](https://github.com/yunmoyany/forge-agent/commit/af6cc9e) · 新增跨平台验收脚本 [verify_desktop_v55.py](../scripts/verify_desktop_v55.py) 并接入 [release.yml](../.github/workflows/release.yml) 双端自动门禁；已在 Windows 11（NSIS 静默安装/原生 WebView2 窗口启动/正常关闭零残留进程/静默卸载 + MSI 解包 + 本地 `v0.55.0` Sidecar 全 5 步 + 独立 wheel）与 Linux Ubuntu 26.04 WSL2/WSLg（`.AppImage` GUI 启动 + Linux Sidecar 全 5 步 + `.deb` 依赖检查）完成实测，修复 Linux [lib.rs](../desktop/src-tauri/src/lib.rs) `kill_pid_tree` 子进程清理，完整平台支持范围与限制见 [DESKTOP_ACCEPTANCE_V55.md](DESKTOP_ACCEPTANCE_V55.md)。

**验收结果**　规则来源与异常恢复专项（[test_v55_rules_and_recovery.py](../tests/test_v55_rules_and_recovery.py) 6/6，覆盖真实子进程 `kill` 恢复、XSS 与打包测试）验证下：界面可直接逐条解释每条规则加载顺序与生效/跳过/截断原因；三种中断场景均可安全恢复且零重复写入；桌面端已在 [DESKTOP_ACCEPTANCE_V55.md](DESKTOP_ACCEPTANCE_V55.md) 按实测列出支持范围（Windows 11 实测通过，Linux AppImage/Sidecar 受限支持、`.deb` 需 `apt` 解析 `libwebkit2gtk-4.1-0`）。

## v0.56 · 多代理并行 Worktree 编排与自动代码审查闭环

- [x] **M1　独立只读代码审查代理（`ReviewerSubagent` / `review_diff`）。** 新增 [reviewer.py](../forge_agent/core/reviewer.py)，物理隔离只读工具集（零写盘/零 Shell），支持审查工作区未提交 `git diff` 或任意 `worker_handoff` 补丁，输出结构化 `ReviewReport`（`approve` / `request_changes` / `comment` + 严重度分级 + 行级修复建议 + `diff_hash` 绑定），存在 `critical`/`high` 缺陷时确定性拦截通过，并在 [store.py](../forge_agent/storage/store.py) 持久化 `code_reviews` 表。
- [x] **M2　并行多 Worker DAG 编排器（`ParallelWorkerOrchestrator` / `delegate_workers_parallel`）。** 新增 [orchestrator.py](../forge_agent/core/orchestrator.py)，支持单次派发 2～6 个隔离 Git Worktree Worker 并按 `depends_on` 拓扑波次并发执行（信号量限流 + 上游失败自动跳过），自动捕获全部 `worker_handoff`、执行跨 Worker 文件重叠冲突预检（`overlapping_paths`），并支持 `auto_review=true` 自动并行调用 `ReviewerSubagent` 审查全部产出交接。
- [x] **M3　全端接入（SecurityPolicy / Factory / FastAPI / CLI / Web UI）。** 在 [hooks.py](../forge_agent/core/hooks.py) 与 [factory.py](../forge_agent/core/factory.py) 完成只读/写权限分级与自适应工具集 KV-Cache 锁定；在 [server.py](../forge_agent/api/server.py) 新增 `/api/sessions/{id}/review`、`/api/sessions/{id}/reviews`、`/api/sessions/{id}/handoffs/{hid}/review`；在 [cli.py](../forge_agent/cli.py) 新增 `/review` 终端命令；在 [index.html](../forge_agent/web/index.html) Worker 交接栏新增无 XSS「AI 审查」弹窗。
- [x] **M4　全量真实云端 API 实测（82 题）。** 提交 [8b43314](https://github.com/yunmoyany/forge-agent/commit/8b43314) · 在 [test_live_api_v56_multi_agent_review.py](../tests/test_live_api_v56_multi_agent_review.py) 新增 4 道阿里云 `deepseek-v4.1-flash-1214` 真实 API E2E 实测（SQL 注入拦截→修复放行、双隔离 Worktree 并行修复+自动审查+合并采纳、跨 Worker 文件重叠检出+DAG 依赖波次、FastAPI & CLI `/review` 全链路），总真实云端 API 题库扩充至 **82 题**（含 1M 真 `600,000` 阈值多压缩耐力压测）。

**验收结果**　阿里云千问 `deepseek-v4.1-flash-1214` 真实 API 本地实测 **4/4 PASSED**，腾讯云 4C4G5M 远程测试服（`tx4c4g`）实测记录 `tr_20261229_014339_ff0358` **4/4 PASSED（77.40s）**；无离线 Mock 替代，只读审查代理零写盘越权，多 Worktree 并行调度与冲突矩阵实测通过。

## v0.57 · 跨会话情景记忆与 FTS5 经验自学习（Episodic Memory）

- [x] **E1　FTS5 经验存储与检索守卫。** 在 [store.py](../forge_agent/storage/store.py) 新增 `episodic_memories` 表、FTS5 虚拟表与 `idx_episodic_workspace` 索引，实现 `upsert_episodic_memory`（同工作区同名合并）、`search_episodic_memories`（FTS5 BM25 + 置信度/命中加权，FTS5 不可用或查询异常时自动回退 `LIKE` 加权检索）、`touch_episodic_memories`、`list_episodic_memories` 与 `delete_episodic_memory`；写入前执行秘钥正则拦截、`redact_text` 脱敏与长度上限校验。
- [x] **E2　零击穿召回与 `memory_recall` 工具。** 新增 [episodic_memory.py](../forge_agent/core/episodic_memory.py)（`recall_relevant_memories` 严格受 `max_chars=2400` 约束）；在 [loop.py](../forge_agent/core/loop.py) 按会话已注入 ID 去重后经 `anchor_turn_attachment` 挂到当前用户轮次并落 `kind="memory", name="episodic_recall"` Trace；在 [hooks.py](../forge_agent/core/hooks.py) 与 [factory.py](../forge_agent/core/factory.py) 完成只读分类、工具注册与工具 Schema 锁定（`enable_episodic_memory=False` 仅经 Hook 拒绝），评测隔离模式（`use_personal_context=False`）自动关闭工具与自动注入。
- [x] **E3　会话提炼器与全端接入。** `EpisodicMemoryExtractor` 单次 `tools=[]` LLM 调用提炼 0～3 条可复用经验并记录用量 Trace；提供 `GET/POST /api/workspace/memories`、`DELETE /api/workspace/memories/{id}`、`POST /api/sessions/{id}/extract-memories`（受 `_session_exclusive` 保护且 `finally` 关闭客户端），CLI `/memories`、`/learn` 与 Web「跨会话项目经验」面板（全 `esc` 转义、`data-action` 委托）。
- [x] **E4　真机验收与存量错误解析修复。** 新增 [test_live_api_v57_episodic_memory.py](../tests/test_live_api_v57_episodic_memory.py) 4 道阿里云 `deepseek-v4.1-flash-1214` 真 API 用例；顺带修复 [llm.py](../forge_agent/core/llm.py) `is_context_overflow_error` 中存量缩进错误导致的 `raw`/`err` 未绑定异常。同步将 Python 与桌面端各清单版本统一升至 `0.57.0`。

**验收结果**（修订版，仅云端 API 证据）　阿里云 `deepseek-v4.1-flash-1214` 真实 API 4 题全绿：Session A 提炼经验并被 FTS5 召回且零秘钥泄露（另含 BM25 负值单调方向校验与中文长句「怎么修复数据库连接超时」命中短标题「数据库连接超时」）；Session B 通过**两次 `harness.run` 真实两轮**验证 Turn 1 工具调用后 Step 与 Turn 2 首个请求的 `cache_reason` 均为 `stable`、`system`/`workspace`/`tools` 与 Turn 1 用户附件跨轮逐字节不变（同时修复 `diagnose()` 误把跨轮丢弃的内部 `reasoning_content` 计入历史哈希的诊断误报）；Plan 模式真实调用 `memory_recall`（中英文双查询）成功、三类秘钥拒绝；FastAPI CRUD/提炼与 CLI `/memories` `/learn` 全链路通过。早期离线测试文件已删除。真实云端题库 **86 题**。

## v0.58 · 编辑后毫秒级增量诊断闭环与跨文件影响面分析

- [x] **D1　快速单文件增量诊断。** 在 [diagnostics.py](../forge_agent/core/diagnostics.py) 新增 `run_fast_file_diagnostics`（默认 1.5s 外部超时保护）与 `DiagnosticReport.format_compact_feedback(max_items=8)`（≤1,200 字符）：Python AST 语法/未定义名/重复定义 + 可选 `ruff`；`node --check` 解析 `.js/.mjs/.cjs` 行号；受限 `tsc`（需 `tsconfig.json`）；`json.loads` 与 `yaml.safe_load` 精确行列错误。
- [x] **D2　写入工具写盘即时反馈。** 在 [builtin.py](../forge_agent/tools/builtin.py) 的 `write_file`、`edit_file`、`multi_edit`、`apply_patch` 写盘成功后接入 `ToolContext.post_edit_diagnostics`（默认开启）；仅 `error_count > 0` 时追加 `[Post-Edit Diagnostics: N error(s) detected in '<path>']` 与 `metadata["diagnostics"]`，干净写入原输出与 metadata 完全不变。
- [x] **D3　调用方与影响面图谱。** 在 [symbols.py](../forge_agent/core/symbols.py) 新增 `find_callers` 与 `trace_symbol_impact`（AST `Call` 识别 + 外层函数/类 `scope`、2 跳 BFS、关联测试文件与紧凑树文本）；`code_symbols` 在保留原 `action` 兼容的同时支持 `mode`（`definitions/references/all/callers/impact`）；新增 `GET /api/workspace/symbols/impact`（见 [server.py](../forge_agent/api/server.py)）。`code_symbols` 原有只读权限分类不变。
- [x] **D4　真 API 端到端验收。** 新增 [test_live_api_v58_diagnostics_and_impact.py](../tests/test_live_api_v58_diagnostics_and_impact.py) 4 道阿里云 `deepseek-v4.1-flash-1214` 用例（全部经真实 LLM 工具调用完成任务，测试内统一配置审批解析器与总超时保护）。

**验收结果**（修订版，仅云端 API 证据）　阿里云 `deepseek-v4.1-flash-1214` 真实 API 4 题全绿——`edit_file`/`multi_edit`/`apply_patch` 错误即时反馈与干净写入零噪声、`.mjs` 与 `.json`/YAML 写盘行列诊断及真实 LLM 修通 `node --test`（`tsc` 改为遵循 `tsconfig.json` 的项目模式且超时安全降级；`@property` 的 `.setter`/`.deleter` 不再误报 F811）；影响面测试覆盖**全跳数关联测试**（`test_handler.py` 仅引用 Hop 2 函数仍被识别）、**单次磁盘扫描内存索引**（3 跳扩展实测遍历计数 = 1）、`path`/`subpath` 与 REST `path` 过滤生效，随后 LLM 用 `code_symbols(mode='impact')` 完成全链路（含外部目录调用方）必填参数重构并通过 AST 审计与 pytest；FastAPI 影响面接口驱动真实 LLM 定点回归全绿。真实云端题库由 **86 → 90 题**（v0.57+v0.58 共 8 题本地同批实测 `8 passed in 112.15s`；腾讯云 `tx4c4g` 以 `suite="live"` 实测记录 `tr_20261229_033738_f8864d` **8/8 PASSED，81.20s**，commit `e2fc3b4`）。

## v0.59 · 审查-修复全自动自愈闭环与多 Worker 原子批量无冲突合并

- [x] **S1　审查-修复自愈流水线（`ReviewSelfHealPipeline`）。** 新增 [delivery_pipeline.py](../forge_agent/core/delivery_pipeline.py)（`ReviewFixRound`、`ReviewFixPipelineReport`、`ReviewSelfHealPipeline`）：第 1 轮调用只读 `ReviewerSubagent` 审查未提交 Diff；存在阻塞项时将结构化 findings 组装为定点任务并派发受限 `WorkerSubagent`（默认 `max_steps=10`）修复及执行 `verify_cmd`；变更后复审直至收敛 `approve` 或达到 `max_fix_rounds`（上限 3）确定性终止，防刷 Token 死循环，并在 `traces` 记录 `kind="pipeline", name="review_self_heal"`。
- [x] **S2　多 Worker 原子批量无冲突采纳（`batch_adopt_worker_handoffs`）。** 扩展 [worker_handoff.py](../forge_agent/core/worker_handoff.py)，新增 `BatchHandoffConflictError` 与 `batch_adopt_worker_handoffs`：校验全部交接属同一会话且可采纳 → 跨 Handoff 路径重叠预检（含改名/删除 `old_path`，重叠即抛 `409 Conflict` 且一字节不动）→ 逐文件 Live Preview 校验 `clean` → 采集整批前置 Shadow Git 快照（`batch_snapshot_id`）→ 原子写盘（中途异常自动整批回滚且零触碰未跟踪草稿与 `.git/index`）→ **仅统一执行一次** Stop 复验并将最终 `acceptance_status` 与 `final_revision` 回写全部参与交接。
- [x] **S3　FastAPI 与 Web UI 全端接入。** 在 [schemas.py](../forge_agent/api/schemas.py) 与 [server.py](../forge_agent/api/server.py) 新增 `POST /api/sessions/{id}/review-and-fix`（受 `_session_exclusive` 保护且 `finally` 释放 LLM）与 `POST /api/sessions/{id}/handoffs/batch-adopt`（重叠冲突返回 `409` 及结构化 `overlapping_paths`）；在 [index.html](../forge_agent/web/index.html) 审查报告弹窗（`blocking_count > 0`）新增「按审查意见自动修复」按钮，在待采纳交接 `≥ 2` 份时展示「批量无冲突采纳」按钮（全 `esc` 转义 + `data-action` 委托）。
- [x] **S4　阿里云真 API 端到端验收（总题库 94 → 98 题）。** 新增 [test_live_api_v59_review_self_heal_and_batch_merge.py](../tests/test_live_api_v59_review_self_heal_and_batch_merge.py) 4 道阿里云 `deepseek-v4.1-flash-1214` 真 API 用例（越权+除零缺陷审查打回→自修→复审收敛 `approve`、双并行 Worktree 无重叠原子批量采纳+单次 Stop 复验+未跟踪草稿零触碰、双并行 Worker 同改 `shared.py` 重叠冲突拦截、FastAPI `/review-and-fix` & `/handoffs/batch-adopt` 与 `409` 全链路）；同步将 Python 与桌面端清单统一升版至 `0.59.0`。

**验收结果**（仅云端 API 证据）　本地阿里云 `deepseek-v4.1-flash-1214` 真实 API **4/4 PASSED**（`v59_01`～`v59_03` 首跑全绿，`v59_04` 31.79s 全绿）；腾讯云 `tx4c4g` 以 `suite="live"` 实测记录 `tr_20261229_054123_a01517` **4/4 PASSED（98.58s，commit `54338ec`）**；真实云端 `@pytest.mark.live` 题库由 **94 题**（含 Harbor/TB30 专项修复 [0428890](https://github.com/yunmoyany/forge-agent/commit/0428890) 4 题）扩充至 **98 题**。

## v0.60 · 全局工程观测台与云端测试服回归对比（102 题真 API 题库）

- [x] **S1　观测聚合层与 FastAPI 接口。** `SessionStore.get_observability_overview(days=30, workspace=None)` 按时间窗口与工作区聚合会话活跃数、总体/热缓存命中率与 `cache_reported`/`cache_warm` 口径、五类静态前缀击穿计数、语义压缩 vs 规则回退与平均压缩降幅、AI 审查结论分布与 `review_self_heal` 收敛率、Worker 交接状态与验收数、跨会话经验 Top 10 以及按日 Token/费用序列（最多 30 天，空库零除零异常）；新增 `GET /api/observability/overview`（`asyncio.to_thread` 非阻塞执行，非法路径/权限异常映射 400/403）。
- [x] **S2　工作台原生离线观测弹窗。** `index.html` 顶栏新增 `#openObservabilityBtn` 与 `#observabilityModal`，支持 7/30/90 天窗口、当前/全部工作区切换、4 张 KPI 卡片、前缀击穿徽章与压缩统计、纯原生 `<svg viewBox="0 0 640 160">` 每日 Prompt/Cached 柱状趋势图、按模型聚合表与 Top 10 经验复用榜；接入 `/observability` 斜杠命令与 `Ctrl+K` 命令面板；新增区块零内联 `onclick`/`onchange`、零外部 CDN、动态内容全走 `textContent`。
- [x] **S3　测试服逐题对比引擎与暗色对比面板。** `scripts/test_runner_server.py` 的 `create_runner_app(..., runs_dir=None)` 支持完全隔离元数据/日志目录；新增 `_parse_pytest_case_outcomes`（参数化用例名、反斜杠路径归一、`PASSED/FAILED/ERROR/SKIPPED` 末次状态优先、忽略 XFAIL/XPASS）与 `compare_run_records`；`GET /api/test-runs/compare` 紧挨 `/api/test-runs/latest` 之后、`/api/test-runs/{run_id}` 之前注册，支持 Token 鉴权与 401/400/404 错误语义；暗色 Dashboard 新增 `#cmpBaseSelect`/`#cmpHeadSelect`/`#cmpRunBtn`/`#cmpResultBox` 对比条，移除面板内联 `onclick` 并改用 `addEventListener` + `textContent`。
- [x] **S4　阿里云真 API 端到端验收（总题库 98 → 102 题）。** 新增 [test_live_api_v60_observability_and_compare.py](../tests/test_live_api_v60_observability_and_compare.py) 4 道阿里云 `deepseek-v4.1-flash-1214` 真 API 用例（两轮记忆命中缓存 + 真实只读审查驱动全局/工作区观测聚合、自愈收敛 `approve` + 双并行 Worktree 批量采纳指标、隔离 `runs_dir` 对比接口鉴权/路由优先级/精确差值 + 真实云端调用、恶意 `<script>` 标题记忆召回与双页面 XSS/零 CDN 安全），全部 `harness.run` 均带 `inline_approval_resolver` 与 180s `asyncio.wait_for` 保护；统一升版至 `0.60.0`。

**验收结果**（仅云端 API 证据）　本地阿里云 `deepseek-v4.1-flash-1214` 单批次实测 **4/4 PASSED（60.34s）**，`pytest --collect-only -q -m live` 实测收集 **102 题**。腾讯云 `tx4c4g` 同步 commit `ec85430b` 并重启测试服务后，仅以 `suite="live"`、`target="tests/test_live_api_v60_observability_and_compare.py"`、`timeout_s=1200` 单独拉起本版本 4 题（遵守 `forge_tb30_clean_v2` 运行期间的 4C4G 内存保护红线，未在远端拉起全量 102 题），运行 ID **`tr_20261229_061044_de0b22`** 实测 **`4 passed in 43.43s`**（status=`passed`，exit_code=`0`）；测试前后 TB30（`run_tb30_clean_v2.sh` / Harbor 进程）持续正常运行未受干扰。

## v0.61 · Harness 消融实证、结构化失败反思与按角色多模型路由（106 题真 API 题库）

- [x] **R1　结构化失败反思护栏（`Failure Reflexion Guard`）。** 扩展 [recovery.py](../forge_agent/core/recovery.py)、[context.py](../forge_agent/core/context.py) 与 [loop.py](../forge_agent/core/loop.py)：新增 `extract_failure_signature`、`extract_requested_deliverable_paths`、`build_failure_reflexion_prompt`、`build_step_budget_guard_prompt`，将 `failure_reflexion` 与 `[Failure Reflexion Guard]` 注册进全部 `_SYNTHETIC_USER_NAMES` / `_SYNTHETIC_USER_PREFIXES`；同一失败签名或连续工具失败达阈值（默认 3 次）或 `StuckDetector` 触发 Nudge 时，在消息尾部 append-only 注入结构化反思提示（零 KV-Cache 静态前缀击穿、零连续 `[user, user]`），并落 `kind="guard", name="failure_reflexion"` Trace；`step_budget_guard` 自动附加任务目标交付路径提醒。
- [x] **R2　按角色多模型分级路由。** 扩展 [config.py](../forge_agent/config.py)、[runtime_config.py](../forge_agent/core/runtime_config.py)、[factory.py](../forge_agent/core/factory.py)、[reviewer.py](../forge_agent/core/reviewer.py)、[orchestrator.py](../forge_agent/core/orchestrator.py)、[schemas.py](../forge_agent/api/schemas.py) 与 [server.py](../forge_agent/api/server.py)：支持 `explorer_model` / `reviewer_model` / `worker_model` / `compactor_model` 独立绑定、持久化与 `GET/POST /api/config/settings` 管理；`RuntimeLLMConfig.build_role_client` / `build_role_clients` 按 `(base_url, model)` 自动共享连接池并独立触发 `ensure_model_limits()`，`ReviewerSubagent` 将评审 LLM 消耗准确记入 `traces` 与 `usage_ledger`，配合 `close_llm_clients` 确保零 HTTP 连接池泄漏。
- [x] **R3　Harbor 消融档位切换与成对对比引擎。** 扩展 [forge_harbor_agent.py](../integrations/harbor_bridge/forge_harbor_agent.py) 支持 `--ak harness_profile=baseline_react | minimal | full_harness`（默认 `minimal` 保持 100% 兼容在跑 TB30/TB43 基准，`baseline_react` 仅保留基础 4 工具并关闭压缩/反思/步数护栏/诊断，`full_harness` 开启全部护栏与容器内写盘即时语法诊断，顺带修复 `_py_command` 复用探活 `caps.python_bin` 与 heredoc 换行）；扩展 [summarize_harbor_run.py](../scripts/summarize_harbor_run.py) 支持 `--compare-json BASE HARNESS` 成对消融对比（强制分母一致性校验、`FIXED/REGRESSED/BOTH_PASS/BOTH_FAIL` 翻转矩阵、缓存/有效 Token/费用/步数差值与零凭据泄露脱敏）；同步优化 [test_runner_server.py](../scripts/test_runner_server.py) `_parse_pytest_case_outcomes` 支持参数化 `[...]` 含空格用例名。
- [x] **R4　阿里云真 API 端到端验收（总题库 102 → 106 题）。** 新增 [test_live_api_v61_reflexion_and_routing.py](../tests/test_live_api_v61_reflexion_and_routing.py) 4 道阿里云 `deepseek-v4.1-flash-1214` 真 API 用例（3 连败触发 `Failure Reflexion` 零前缀击穿并换路线修通 pytest；多角色模型路由配置持久化、独立窗口探测、Reviewer 记入 `usage_ledger` 与连接池关闭；Harbor `baseline_react` vs `full_harness` 双档位实跑与容器内诊断开关；`summarize_harbor_run.py` 兼容旧单跑模式与 `--compare-json` 成对消融、分母校验和零密钥泄露）；统一升版至 `0.61.0`。

**验收结果**（仅云端 API 证据）　本地阿里云 `deepseek-v4.1-flash-1214` 单批次实测 **4/4 PASSED（166.44s）**，`pytest --collect-only -q -m live` 实测收集 **106 题**。腾讯云 `tx4c4g` 同步 commit `1f85822d` 并以 `suite="live"`、`target="tests/test_live_api_v61_reflexion_and_routing.py"`、`timeout_s=1200` 单独拉起本版本 4 题，运行 ID **`tr_20261229_063554_713ddf`** 实测 **`4 passed in 53.75s`**（`status="passed"`，`exit_code=0`）；测试前后在跑的干净隔离 `TB30`（`29/30`、通过 `27/29 = 93.1%`）与排队中的 `TB43` 接力守护进程零干扰。

## 下一阶段规划（v0.62.0 → v1.0.0）

已整理为跨模型可直接执行的工程规格书：[docs/PLAN_V60_TO_V100.md](PLAN_V60_TO_V100.md)（含全局工程铁律、SQLite 聚合查询、REST 契约、原生 SVG 观测台、Harbor 消融对照、无头 CI/PR 机器人、1.0 准出标准与可直接复制给其他 AI 模型执行的启动提示词）。

- [x] **v0.57.0　跨会话情景记忆与 FTS5 经验自学习（Episodic Memory）**（82 → 86 题真 API）
- [x] **v0.58.0　编辑后毫秒级增量诊断闭环与跨文件影响面分析**（86 → 90 题真 API）
- [x] **v0.59.0　审查-修复全自动自愈闭环与多 Worker 批量无冲突合并**（94 → 98 题真 API）
- [x] **v0.60.0　全局观测台与云端回归对比**（98 → 102 题真 API 扩容与 4/4 云端验收完成；全量 102 题同跑受 TB30 4C4G 内存红线约束留待 TB30 结束后执行）
- [x] **v0.61.0　Harness 消融实证、结构化失败反思与按角色多模型路由**（102 → 106 题真 API）
- [ ] **v0.62.0　无头 CI / GitHub PR 自动化机器人与 MCP 熔断治理**（106 → 110 题真 API）
- [ ] **v1.0.0　1.0 正式版发布、双端打包终验与公开基准白皮书**（110+ 题单次连续大通关）

## 进度维护

每个版本独立提交。完成任务后，在对应条目补上提交链接与验收证据，再勾选。若某项受阻，记录阻塞原因和仍缺少的证据。完成 v0.53 的对照评测后，再决定是否投入更多自动审查和多代理功能。
