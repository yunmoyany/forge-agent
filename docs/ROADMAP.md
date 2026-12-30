# ForgeAgent 开发路线与任务清单

**状态：v0.52–v0.70 工程主线与 35+ 隐性缺陷加固波次全部完成（[v0.52.0 · 4680541](https://github.com/yunmoyany/forge-agent/commit/4680541)、[v0.53.0 · ae3ff71](https://github.com/yunmoyany/forge-agent/commit/ae3ff71)、[v0.54.0 · de5dd5f](https://github.com/yunmoyany/forge-agent/commit/de5dd5f)、[v0.55.0 · af6cc9e](https://github.com/yunmoyany/forge-agent/commit/af6cc9e)、[v0.56.0 · 8b43314](https://github.com/yunmoyany/forge-agent/commit/8b43314)、[v0.57.0 · af459d3](https://github.com/yunmoyany/forge-agent/commit/af459d3)、[v0.58.0 · 037f35e](https://github.com/yunmoyany/forge-agent/commit/037f35e)、Harbor/TB30 修复 [0428890](https://github.com/yunmoyany/forge-agent/commit/0428890)、`v0.59.0`、[v0.60.0 · ec85430](https://github.com/yunmoyany/forge-agent/commit/ec85430)、`v0.61.0` + 8 路全栈安全加固、`v0.62.0` + 35+ 隐性缺陷加固 `c4311d3`、`v0.63.0` + 5 处 P1/2 处 P2 审查修复 `4173c7a`、`v0.64.0`、`v0.65.0`、`v0.66.0`、`v0.67.0`、`v0.68.0`、`v0.69.0`、`v0.70.0`）。`v0.69.0` 跨模型可直接执行级详细规格书见 [PLAN_V63_TO_V69.md](PLAN_V63_TO_V69.md)（`v1.0.0` 正式发布准出规格见 [PLAN_V60_TO_V100.md](PLAN_V60_TO_V100.md#4-v100--正式版发布双端打包终验与公开基准白皮书)）。** 历史对照基线为 [v0.51.0 · a4754cb](https://github.com/yunmoyany/forge-agent/commit/a4754cb)。以下版本号用于安排工作顺序。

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
| v0.62 | P2（已完成） | 如何无缝嵌入 GitHub Actions CI 门禁并加固 MCP 容错？ | `forge ci review/autofix` 无头门禁、PR 审查模板、MCP 熔断器/遥测/分服务策略与 130 题真 API 题库（[test_live_api_v62_headless_ci_and_mcp.py](../tests/test_live_api_v62_headless_ci_and_mcp.py)） |
| v0.63 | P1（已完成） | 如何突破 AST/正则局限，拥有真多语言类型签名、精准跳转与重命名预览？ | 异步真 LSP JSON-RPC 2.0 引擎（`forge_agent/lsp/`）与 `code_symbols`/`lsp_diagnostics` 升级，134 题真 API（见 [PLAN_V63_TO_V69.md](PLAN_V63_TO_V69.md#1-v0630--真-lsp-协议客户端与多语言语义引擎130--134-题真-api)） |
| v0.64 | P1（已完成） | 如何在大仓库里兼顾概念语义召回与调用图核心度排序？ | SQLite 增量 AST 分块索引 + FTS5 BM25 + PageRank 符号图谱 + `codebase_search`，138 题真 API（见 [PLAN_V63_TO_V69.md](PLAN_V63_TO_V69.md#2-v0640--混合代码库索引与-pagerank-符号图谱134--138-题真-api)） |
| v0.65 | P1（已完成） | 如何让 Agent 调试前端时主动看 Console/Network 报错并截图自查？ | 本地同源受限 `browser_inspect` 交互式多模态浏览器调试工具，142 题真 API（见 [PLAN_V63_TO_V69.md](PLAN_V63_TO_V69.md#3-v0650--交互式前端浏览器自查与多模态调试工具138--142-题真-api)） |
| v0.66 | P2（已完成） | 如何把 Skills/Modes/Commands/Recipes/MCP/Hooks 一键打包分发与安全审计？ | `forge-plugin.json` 插件包规范、`forge plugin` CLI、安全门禁与插件中心，146 题真 API（见 [PLAN_V63_TO_V69.md](PLAN_V63_TO_V69.md#4-v0660--统一插件包体系与安全审计门禁plugin-bundles142--146-题真-api)） |
| v0.67 | P2（已完成） | 如何支持无人值守 Cron 巡检与预算硬熔断？ | SQLite 持久化定时调度器（`forge_agent/core/scheduler.py`）+ `forge schedule` + Web 面板，150 题真 API（见 [PLAN_V63_TO_V69.md](PLAN_V63_TO_V69.md#5-v0670--持久化定时自治调度器与后台作业引擎scheduler146--150-题真-api)） |
| v0.68 | P2（已完成） | 如何满足团队云端部署的合规审计、鉴权与远程接入？ | 防篡改哈希链 `audit_log`、Bearer 鉴权、租户日预算熔断与 `forge --remote`，154 题真 API（见 [PLAN_V63_TO_V69.md](PLAN_V63_TO_V69.md#6-v0680--企业级哈希链审计日志bearer-鉴权与远程守护模式150--154-题真-api)） |
| v0.69 | P0（已完成） | 如何用硬核消融与全量实测数据为 v1.0.0 正式发布背书？ | 15 题 × 2 档 Harbor 成对消融（13/15 vs 13/15，FIXED 1 / REGRESSED 1，KV-Cache +0.86pp，有效 Token -1.2%，单成功成本 -2.0%，见 [EVAL_HARNESS_ABLATION_V69.md](EVAL_HARNESS_ABLATION_V69.md)）+ 6 题 × 2 臂本地定位对比（见 [EVAL_V69_LOCALIZATION.md](EVAL_V69_LOCALIZATION.md)）；154 题单次连续大通关登记为 v1.0.0 门禁（见 [EVAL_V69_FULL_LIVE.md](EVAL_V69_FULL_LIVE.md)） |
| v0.70 | P0（已完成） | 如何完成 v1.0.0 发布前收口并固化发布就绪门禁？ | 版本 `0.70.0` 六处一致；发布就绪门禁脚本 `scripts/verify_v70_release.py` 103 passed / 0 failed；[V70_RELEASE_READINESS.md](V70_RELEASE_READINESS.md) 登记全部真实证据与遗留门禁；未 push / 未合并 main / 未打 tag |
| v1.0.0 | P0（已规划） | 如何完成 1.0 正式版发布、双端打包与完整基准白皮书？ | 154+ 题终验、Win/Linux 双端与 wheel 终验、白皮书与 Release Tag 发布（详见 [PLAN_V60_TO_V100.md](PLAN_V60_TO_V100.md#4-v100--正式版发布双端打包终验与公开基准白皮书)） |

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

## v0.61 后续深度审计修复加固波次（106 → 110 题真 API）

在 `v0.61.0` 角色路由与失败反思基础上，结合 TB30 干净隔离复跑（`forge_tb30_clean_v2` 30/30 正常完赛，`28 PASS / 2 FAIL = 93.3%`）的审查结论与 4 路全仓代码审计结果，集中修复了 60+ 处安全、KV-Cache、并发、恢复与工具边界缺陷（基线提交 `2eeeb50` 已含首轮 4 处 CLI/自愈角色路由与 `repeat_action` 反思联动修复）：

- **安全与凭证防泄露**：修复压缩探活在 `ModelRouterClient` 主备切换后把主供应商 API Key 发往备用供应商 `/models` 的跨源泄露；`reviewer.py` 非跟踪文件 Diff 采集跳过软链接与秘钥文件，审查子代理工具调用接入 `SecurityPolicyHook` 与 `redact_secrets` 并拦截跨会话 `handoff_id` 读取；`worker_handoff.py` 统一 `matches_denied_secret_path` 覆盖 `.env::$DATA` 与 `.forge./...` 尾点绕过；`ReviewSelfHealPipeline` `verify_cmd` 接入安全策略门禁（`DENY` 命令如读 `.env`/`rm -rf /` 拒绝执行且不泄露内容），且验证命令未通过时绝不误判 `converged=True`；`test_runner_server.py` 拦截 pytest `target` 中的 `..` 路径穿越、`/health` 在开启读令牌时强制鉴权、Dashboard `fetch` 去除 URL 查询串 Token 防访问日志泄露、日志流采用增量 UTF-8 解码器按行脱敏消除跨 4096 字节边界秘钥漏脱敏。
- **KV-Cache 稳定与消息序列**：`context.py` 将 `compaction_notes` 合并入首条保留 user 消息并对连续 `role="user"` 做合并（消除严格交替角色网关 HTTP 400），修复压缩后图片回退错挂摘要/守卫消息、任务清单临时注入改为 `anchor_turn_attachment` 持久锚定消除 Turn 2 `history` 击穿；`pruned_tool_min_chars` 持久化到 `session_prefix` 并跨 `commit_compaction` 与跨 `scope` 模式切换持续继承；`scoped_rules` 追加遇尾部合成 user 消息改为附件锚定，`stop_gate` 补 `name="stop_gate"`，预算耗尽/达最大步数前不再残留孤立 `user` 守卫消息。
- **并发、计费与多代理韧性**：`ensure_model_limits` 共享探测任务改为 `asyncio.shield` 防单调用方超时误取消全部并发会话并支持跨事件循环，`observe_runtime_usage` 不再把已知 1M `api_probe` 窗口误降级为观测 prompt_tokens；`ReviewSelfHealPipeline` 与 `ParallelWorkerOrchestrator` 为 Worker LLM 补齐 `record_usage` 落盘（`traces` + `usage_ledger`），`orchestrator` 规范化 DAG 任务 `id`/`depends_on` 空白与重复依赖、向自动审查透传 `parent_ctx` 预算并对单次审查异常做隔离不丢全部交接；`runtime_config.py` `build_role_clients` 提前校验全部角色凭据、池键纳入 `completions_path` 与 `api_key`、`update_full_settings` 在任何内存修改前完成全部 URL 校验。
- **回滚快照、恢复、诊断与规则边界**：`shadow_git` 回滚新建文件拆分为 `restore` + 删除文件并支持无操作恢复；`checkpoints` 拒绝 `existed=True` 但 `before_content=None` 的损坏检查点避免误删文件、补偿循环单文件失败不阻断其余补偿；`recovery.py` 移除已消费检查点兜底复用且失败/被拒绝写入不计入 `completed_actions`；`symbols.py` 修复链式调用去重键、NUL 字节文件 `ValueError` 与越界软链读取；`diagnostics.py` 支持多文档 YAML `safe_load_all`、`TryStar`（`except*`）与 `except`/`match` 块注解不误报 F821、空消息 `splitlines()` 防 `IndexError`；`rules.py` 非法字符范围 `[user-id]` 回退字面匹配；`rule_provenance.py` 拦截 `FORGE.md` 软链接逃逸并统一记忆预算默认值；`episodic_memory.py` 对 `tags`/`related_paths`/Trace 元数据做值级脱敏与秘钥拒绝、提取 Trace 补全 `model`/`cost_usd` 计费元数据；`store.py` FTS5 写索引仅在缺失模块时降级（瞬时锁回滚防索引漂移）且观测台 `IN` 查询按 400 分批防 SQLite 变量上限。

**验收结果**（仅真实云端 API 证据，模型 `deepseek-v4.1-flash-1214`）　新增 [test_live_api_v61_audit_hardening.py](../tests/test_live_api_v61_audit_hardening.py) 4 道真 API 用例（`harness.run` 全部带 `inline_approval_resolver` + `asyncio.wait_for` 180s 超时）：本地单批次实测 **4/4 PASSED（115.34s）**；既有 v0.59（自愈与批量交接）、v0.57（情景记忆）、v0.58（增量诊断与影响面）三套真 API 回归实测 **12/12 PASSED（195.59s）**，v0.61 既有 `v61_01`/`v61_02` 真 API 用例通过（`v61_04` 内含 POSIX Harbor 模拟任务在 Windows 按测试内置条件跳过，放到 Linux `tx4c4g` 实测）。`pytest --collect-only -q -m live` 实测收集 **110 题**（106 → 110）。腾讯云 `tx4c4g`（Linux）同步 commit `d788c92f` 后以 `suite="live"`、`target="tests/test_live_api_v61_audit_hardening.py,tests/test_live_api_v61_reflexion_and_routing.py"`、`timeout_s=1800` 实跑 8 题（含在 Windows 跳过而在 Linux 真实执行 `v61_03`/`v61_04` Harbor `full_harness` 与消融报告云端任务），运行 ID **`tr_20261229_095015_70143c`** 实测 **`8 passed in 108.49s`**（status=`passed`，exit_code=`0`）。

## 第 5 路专项深查：沙箱 Docker、web_fetch 与 MCP 安全加固（110 → 114 题真 API）

**背景**　补齐前序深查审计中因模型配额中断而缺失的第 5 路审计范围（Docker/本地沙箱、`web_fetch` SSRF 与网络边界、MCP 客户端与后台进程管理），全程仅使用真实云端 API（阿里云 `deepseek-v4.1-flash-1214`）验收，不运行任何离线回归。

**核心修复**
1. **`web_fetch`（`forge_agent/tools/web_fetch.py`）**：强制 `trust_env=False` 忽略宿主环境代理（防止代理代为请求内网/云元数据 IP 绕过 DNS 固定 SSRF 防护）；新增 `total_timeout`（默认 45s，范围 1～180s）整链重定向+下载墙钟总超时，切断慢速滴流挂起；真实流式响应改用 `aiter_raw()` 配合 `zlib.decompressobj().decompress(..., max_length)` 有界解压（消除 gzip/deflate 解压炸弹单块内存放大）；兜底未知 `charset`（`codecs.lookup` 回退 UTF-8）并拒绝内嵌 `user:pass@` 凭据的 URL。
2. **Docker 沙箱（`forge_agent/sandbox/docker_sandbox.py`）**：修复 `ensure_started()` 失败/超时无条件 `docker rm -f` 同名容器导致误删外部进程容器的缺陷——容器统一打 `forge.agent.sandbox=true` 与 `forge.agent.session` 标签，只有实例自身启动成功并持有归属（或经 `docker inspect` 校验标签）时才清理；`docker run -d` 名称冲突失败绝不删除既有容器。新增镜像引用、内存、CPU、PID 配额格式校验（阻止前导 `-` 参数注入与非法资源值），并在 `update_full_settings` 中提前拒绝非法 `docker_image`；加入 `--init`（回收容器内僵尸进程）与 `--stop-timeout=2`；`DockerSandboxPool` 持有并等待替换容器的后台清理任务，`close_all()` 统一收敛。
3. **本地/后台沙箱与 Worktree（`local.py`、`process_manager.py`、`worktree.py`）**：新增 `build_scrubbed_env()` 泛化秘钥环境变量清理（覆盖 `_TOKEN`/`_API_KEY`/`_SECRET`/`_PASSWORD` 等后缀与常见云密钥名），修复仅按 21 个固定变量名脱敏导致宿主 `EDITOR_SDK_TOKEN`、`AWS_SECRET_ACCESS_KEY`、代理/插件 Token 泄露给 `run_bash` 子进程的问题；后台进程日志行统一 `redact_text` 脱敏与单条长度上限；`remove_worktree` 拒绝删除 `.forge/worktrees` 管理根目录本身。
4. **MCP 客户端（`forge_agent/mcp/client.py`）**：stdio MCP 子进程默认使用脱敏后的环境变量（仅显式 `config.env` 叠加），杜绝第三方 MCP 服务读取全部宿主模型密钥；POSIX 建立独立进程组、Windows 接入 Job Object，`close()` 优雅 SIGTERM 后通过 `kill_process_tree` 清理整棵子进程树，`connect()` 失败自动回收子进程；HTTP MCP 客户端设置 `trust_env=False`、响应 JSON-RPC `id` 严格匹配（不返回其他 id 的 SSE 帧）、总读流截止时间与非 dict 响应保护。

**验收结果**（仅云端 API 证据）　新增 `tests/test_live_api_v61_sandbox_and_web_fetch.py`（4 道 `@pytest.mark.live`，`pytest --collect-only -q -m live` 实测收集 **114 题**，110 → 114）。本地 Windows 环境实测 **3 passed, 1 skipped**（Docker 用例因本机 Docker 守护进程未启动按条件跳过，20.41s），同时前序 `test_live_api_v61_audit_hardening.py` 4 题本地真 API 回归 **4 passed in 94.77s**；腾讯云 `tx4c4g` Linux 真实 Docker 守护进程环境下以 `suite="live"`、`target="tests/test_live_api_v61_sandbox_and_web_fetch.py"` 完整实跑本文件 4 题（Docker 题 0 跳过，含外部同名容器保护、CapEff=0、`--network=none` 隔离、超时清理与容器内 LLM `run_bash`），运行 ID **`tr_20261229_103214_55428c`**，commit `32a134d8`，结果 **`4 passed in 46.96s`**（`exit_code=0`）。真实云端题库由 **110 → 114 题**。

## 第 6 路专项深查：Git 工具参数/外部命令注入、HITL 审批状态机、模型流式/路由与限流结算（114 → 118 题真 API）

**背景**　在前 5 路（主循环/上下文、Harbor/测试服、多代理/编排、快照/规则/诊断、沙箱/`web_fetch`/MCP）之外，对尚未地毯式审计的交叉面做专项深查：Git/补丁工具外部命令与参数注入、HITL 审批持久化状态机、OpenAI 兼容流式连接释放与 `ModelRouterClient` 故障切换一致性、多租户限流器结算与 FastAPI 配额/审批端点。全程仅用真实云端 API（阿里云 `deepseek-v4.1-flash-1214`）验收。

**核心缺陷（前两项已在本机临时仓库中实证复现）与修复**
1. **P1 `git_inspect` 只读工具外部命令 RCE（已复现）**：`forge_agent/tools/builtin.py` 的 `_git_inspect` 执行 `git diff` / `git show --patch` 时未传 `--no-ext-diff --no-textconv`，`.git/config` 的 `diff.external` / `textconv` 配置的任意外部脚本会在 Plan 只读模式、零审批情况下被直接执行（实测 marker 文件被外部脚本写入）。修复后强制加 `--no-ext-diff --no-textconv`，同时加 `--no-pager`（阻止外部 pager 执行）和 `--no-optional-locks`（只读工具不再写 `.git/index.lock`）；原有 `ref` 前导 `-` 与秘钥路径拦截保持不变。
2. **P1 HITL 已失效审批可被迟到的 `resolve` 覆盖为 `approved` 并执行（已复现）**：原 `ApprovalManager.resolve` 先把内存 Future 设为通过、再写库，且 `store.update_approval_status` 的 SQL 只有 `WHERE id = ?` 没有 `status='pending'` 条件，已 `expired` 的审批被迟到点击直接改回 `approved`（实测返回 True、Future 得到 approved=True、DB 变 approved）。修复：`update_approval_status` 改为原子 CAS（`WHERE id = ? AND status = 'pending'`）；`record_approval_request` 改用普通 `INSERT` 避免 `OR REPLACE` 覆盖已有状态行；`resolve` 在写库前检查 `fut.done()`/`cancelled()`、先读库确认仍为 `pending` 再执行 CAS，CAS 失败或 DB 已终态时清理 `_pending` 并将原 Future 以 `approved=False` 唤醒（保证工具不会执行），不写库时同步拒绝已完成的 Future；`loop.py` 的 `finally` 增加 `self.approvals.cancel_for_run(run_id)` 兜底，确保 `run()` 以任意路径退出后都不会残留内存或数据库中的 `pending` 审批。
3. **P2 `llm.py` 流式连接取消时未显式关闭**：流消费块原先没有 `try/finally`，调用方取消任务、`wait_for` 超时或 `on_delta` 回调抛错时 `stream` 不会被关闭，底层 SSE/httpx 连接泄漏。现用 `try...finally` 包裹流消费与返回段，`finally` 中 `await stream.close()` 释放响应连接回连接池。
4. **P2 `ModelRouterClient` 故障切换后 `model` 与端点/密钥不一致**：切到备用客户端成功时只更新了 `raw_base_url` 和 `_api_key` 却保留主模型的 `self.model`。现在成功响应时用服务模型的名称同步 `self.model`，与 `raw_base_url`/`_api_key` 保持一致。
5. **P2 `TenantRateLimiter.record_token_usage` 事后结算制造幽灵桶并错配溢出预留**：事后记账原来调用 `_get_buckets` 会新建或驱逐桶；当租户在溢出桶（`_overflow_tpm`）中预留 TPM 后，事后结算却拿到新建的常规桶导致溢出预留无人结算、新桶被误扣款。现事后记账只做只读查找（无预留直接返回，绝不建桶/驱逐桶），并为每个溢出租户维护独立 FIFO 预留队列，精确扣回/退回对应的 `_overflow_tpm`。

**验收结果**（仅云端 API 证据）　新增 `tests/test_live_api_v61_gateway_hitl_git_tenant.py`（4 道 `@pytest.mark.live`，`pytest --collect-only -q -m live` 实测收集 **118 题**，114 → 118）。本地阿里云 `deepseek-v4.1-flash-1214` 单批次实测 **4 passed in 18.30s**（覆盖真实外部 diff/textconv 脚本注入拦截 + Plan 模式 LLM Diff 分析、真实 HTTP 审批 REST 暂停/恢复 + 重复点击/过期点击 409/CAS 拒绝 + 崩溃零残留、真实流取消触发 `stream.close()` + 连接池恢复请求 + 真实模型 404/400 触发 Router Failover 一致性、溢出桶结算与 FastAPI `X-Tenant-Id` 规范化配额下真实 LLM 运行）；既有 v0.57 + v0.58 共 8 题本地真 API 回归 **8 passed in 125.90s**（8/8 全绿）。腾讯云 `tx4c4g` 以 `suite="live"`、`target="tests/test_live_api_v61_gateway_hitl_git_tenant.py"` 复验，commit `1fce64cd`，运行 ID **`tr_20261229_104739_07ed81`**，结果 **`4 passed in 19.45s`**（`exit_code=0`）。真实云端题库由 **114 → 118 题**。

## 第 7 路专项深查：云凭据 Shell 绕过、项目记忆软链逃逸与 Post-Hook ID 冲突（118 → 122 题真 API）

**背景**　针对权限策略引擎与规则优先级、`load_skill` 资源与记忆文件边界、自定义 Post-Hook 引擎、HTML 回放/证据报告导出与密钥加密存储进行专项深查。`load_skill` 资源目录软链、`PostHookStore` 的 `{path}` 引号替换、`replay_html.py`/`evidence.py` HTML 转义与 `SecretCipher` 密钥文件 `0o600`/`O_EXCL` 经实测确认已有防护有效，未做破坏性改动。全程仅用真实云端 API（阿里云 `deepseek-v4.1-flash-1214`）验收。

**确认的缺陷与修复**
1. **P1 云凭据路径 Shell `cat` 全模式免审批放行**：`SecurityPolicyHook` 的 `DENY_PATH_PATTERNS` 未包含云/镜像仓库凭据文件，而 `cat` 属于 `SAFE_BASH_PREFIXES`（仅检查 glob 和 `.forge`），实测 `cat ~/.aws/credentials`、`cat ~/.docker/config.json` 在 `default`、`auto`、`turbo` 乃至 Plan 只读模式下全部返回 `ALLOW`（零审批直接读入模型上下文）。现已将 `.aws/credentials` 与 `.docker/config.json` 加入 `DENY_PATH_PATTERNS`：Shell `cat` 与 `read_file`/`write_file` 等文件工具（共用 `matches_denied_secret_path`）在所有权限模式下统一 `DENY`。
2. **P1 项目记忆 `FORGE.md` 软链逃逸注入静态系统提示词 + 无上限整文件读取（Linux 实证复现）**：Track 4 修复了规则预览 `rule_provenance.py` 的软链拦截，但真正拼入 `messages[0]` 的 `memory.py:load_layered_memory` 仍直接 `candidate.read_text()`——在 Linux 上实测指向工作区外秘密文件的 `FORGE.md` 软链内容原样进入 `load_layered_memory`（预览显示拦截、运行时却注入），且超大文件会先一次性读入全部内存。现修复：项目 `FORGE.md`/`AGENTS.md` 必须 `resolve()` 后落在 `workspace_root` 内，且解析后目标不能命中秘钥文件规则（拦截指向工作区内 `.env` 的软链）；全局与项目记忆统一通过 `_read_text_bounded` 按字节预算读取（超限只读头尾各半块保留最新尾部规则，绝不整文件无上限读入）。
3. **P2 自定义 Post-Hook ID 时间戳取模冲突**：`PostHookStore.add_hook` 用 `int(time.time()*1000) % 1000000` 生成 ID（约 16.7 分钟循环、同毫秒并发必撞），导致 `remove_hook`/`toggle_hook` 误删或误切同 ID 的另一条钩子。改为带现有 ID 冲突重试的 `uuid4` 短随机 ID。

**验收结果**（仅云端 API 证据）　新增 `tests/test_live_api_v61_hooks_memory_export_crypto.py`（4 道 `@pytest.mark.live`，`pytest --collect-only -q -m live` 实测收集 **122 题**，118 → 122）。本地阿里云 `deepseek-v4.1-flash-1214` 干净单批次实测 **4 passed in 24.86s**（覆盖全模式云凭据拒绝与 Turbo 模式真实 LLM 外泄尝试拦截、记忆边界/大文件尾部保留与真实 LLM 静态提示词指令正反向验证、Post-Hook 40 并发式连建唯一 ID/引号安全/真实 LLM `write_file` 触发 `{path}` 钩子端到端、HTML 回放与报告 XSS 转义+PEM 脱敏、AES-256-GCM 密钥落盘权限与真实 LLM 脚本解密只输出 SHA-256 摘要且明文零入模型上下文）；腾讯云 `tx4c4g` Linux 含真实软链逃逸拦截与真实 LLM 提示词防污染分支的完整复验（`suite="live"`，commit `bd7d4fac`）结果 **`4 passed in 19.56s`**（`exit_code=0`），运行 ID **`tr_20261229_111619_8133c1`**。真实云端题库由 **118 → 122 题**。

## 第 8 路专项深查：Git `core.fsmonitor`/外部 diff 免审批 RCE、审批 Fail-Open 与子代理权限规则继承（122 → 126 题真 API）

**背景**　针对前几轮尚未系统深挖的子代理/并行编排权限继承、内置 Git 与 Shell 只读工具边界、HITL 审批持久化一致性、`@` 提及上下文展开与存储层 SQL/FTS5 注入面进行专项深查，同时独立核实并收编 Antigravity 复审报告中的 3 处残余缺口。经源码核查与最小 PoC 实证，存储层动态 SQL 列名白名单、FTS5 token 引号转义与 `create_worktree` 分支 slug 校验均已安全，未做破坏性改动。全程仅用真实云端 API（阿里云 `deepseek-v4.1-flash-1214`）验收，零离线 pytest、零离线 Mock 文件。

**确认的缺陷与修复**
1. **P0 只读 `git_inspect(action="status")` 执行仓库 `core.fsmonitor` 外部脚本（零审批 RCE，PoC 实证）**：`git_inspect` 虽在 Track 6 加了 `--no-ext-diff --no-textconv --no-optional-locks`，但实测 `core.fsmonitor` 配置的钩子脚本在 `--no-optional-locks` 下照样被 `git status` 执行——只读工具返回 `is_error=False` 的同时在宿主机写出了攻击标记文件。现修复：`git_inspect` 全局追加 `-c core.fsmonitor=false`，并在 `LocalSandbox`/`BackgroundProcessManager`/MCP stdio 共用的 `build_scrubbed_env` 中通过 `GIT_CONFIG_COUNT` 追加 `core.fsmonitor=false`、`core.pager=cat` 及 `GIT_PAGER=cat`（保留已有索引不覆盖）。
2. **P0 `run_bash` 将 `git diff` 列入 `SAFE_BASH_PREFIXES` 免审批放行，触发隐式 `diff.external`/`textconv`（PoC 实证）**：实测 default/auto 模式下 `SecurityPolicyHook.evaluate("run_bash", {"command": "git diff"})` 返回 `ALLOW`，而 `git diff` 默认就会执行 `.git/config` 的 `diff.external` 与 `.gitattributes` 配置的 `textconv` 脚本。现修复：patch 类 `git diff`/`git show`（及带 `-p`/`--patch` 的 `git log`）在 Hook 安全免审批与 Auto-Dev 免审批分支中一律要求显式携带 `--no-ext-diff --no-textconv`，否则按权限模式进入人工审批（default/auto）或拒绝（Plan），引导使用已加固的 `git_inspect` 或安全 flag 命令。
3. **P1 多处内部裸跑 `git diff`/`git status` 与 `@diff`/`@file` 未脱敏密钥**：`reviewer.py:collect_workspace_git_diff` 与 `mentions.py` 的 `@diff`/`@git` 未带 `--no-ext-diff --no-textconv`/`core.fsmonitor=false`，且 `mentions.py` 所有 provider 输出与文件提及内容均未调用 `redact_text`（仓库暂存密钥会原样拼入提示词尾部）。现统一补齐安全 Git 参数（含 `server.py:_run_git_cmd`、`worktree.py:_run_git`、`worker_handoff.py` git 读取、`cli.py /diff`），`@diff`/`@git` 与 `@file` 内容全部先 `redact_text` 脱敏再按预算截断，文件路径敏感检查统一走 `matches_denied_secret_path`。
4. **P1 HITL 审批 `resolve` 数据库更新异常时 Fail-Open 放行（独立核实 Antigravity 复审项）**：`approval.py` 在 `update_approval_status` 抛出 `sqlite3.OperationalError`（锁库等）时捕获后 `pass`，继续向下执行 `fut.set_result(ApprovalResult(approved=True))`，导致数据库仍是 `pending` 却已放行工具执行。现修复为 Fail-Closed：DB 持久化失败时从内存 pending 移除、以 `approved=False` 唤醒等待者并返回 `False`。
5. **P1 WorkerSubagent 忽略用户 `permission_store` DENY 规则且 `store=None` 丢失 `deny_data_dirs`；ReviewerSubagent 漏传保护参数**：`WorkerSubagent` 内部 Hook 未传 `permission_store`，用户在 `permissions.json` 中配置的显式拒绝规则（如禁止写特定目录、`git push`）在 Worker 内完全失效；`factory.py` 在 `include_todo_tool=False` 时给 Worker 传 `store=None` 导致 `deny_data_dirs` 为空；`ReviewerSubagent` 同样缺 `permission_store`/`deny_data_dirs`/`is_windows`。现修复：两者构造函数与工具工厂新增可选 `permission_store`、`deny_data_dirs`、`allow_container_secrets` 参数（并自动合并 `store.db_path.parent` 兜底），`factory.py`（不受 `include_todo_tool` 影响显式传 `(data_dir,)`）、`orchestrator.py` 并行 Worker/Reviewer 编排与 `delivery_pipeline.py` 全部透传。正常 auto 委派写文件流程不变（v59 实测验证）。

**验收结果**（仅云端 API 证据）　新增 `tests/test_live_api_v61_git_subagent_approval_mentions.py`（4 道 `@pytest.mark.live`，`pytest --collect-only -q -m live` 实测收集 **126 题**，122 → 126）。本地阿里云 `deepseek-v4.1-flash-1214` 干净单批次实测 **4 passed in 17.31s**（覆盖 `core.fsmonitor`/`diff.external` 恶意仓库配置下 Plan 模式真实 LLM 只读检查且标记文件零生成、`@app.py`/`@diff` 密钥脱敏与真实 LLM 提及问答不泄露明文、DB 锁库异常下 Fail-Closed 拒绝及 default 模式真实 HITL 拒绝写入后模型恢复读取、Worker 真实 LLM 执行中被 `permission_store` DENY 规则拦截 `forbidden/*` 写入同时完成 `allowed_report.txt` 允许写入的正反双向验证）；既有第 6 路本地真 API 回归 **4 passed in 24.85s**、v59 审查自愈/并行 Worker/批量合并本地真 API 回归 **4 passed in 104.32s**。腾讯云 `tx4c4g` Linux 以 `suite="live"`、`target="tests/test_live_api_v61_git_subagent_approval_mentions.py"` 复验，commit `4cbab775`，结果 **`4 passed in 9.11s`**（`exit_code=0`），运行 ID **`tr_20261229_113406_fdc5ed`**。真实云端题库由 **122 → 126 题**。

## v0.62 · 无头 CI / GitHub PR 自动化机器人与 MCP 熔断治理（126 → 130 题真 API）

- [x] **C1　无头 CI 门禁引擎与 CLI 子命令（`forge ci review` / `forge ci autofix`）。** 新增 [ci_gate.py](../forge_agent/core/ci_gate.py) 并扩展 [cli.py](../forge_agent/cli.py) 与 [delivery_pipeline.py](../forge_agent/core/delivery_pipeline.py)：支持 `--base` 分支合并基线安全 Diff 采集（`SAFE_GIT_GLOBAL_FLAGS` + `SAFE_GIT_DIFF_FLAGS` + ref 防参数注入先行校验）、`--fail-on critical|high|medium|low|none` 严重度门禁（通过退出 `0`、阻断退出 `2`、错误退出 `1`）、GitHub PR Comment 友好 Markdown 与纯 JSON 输出（全链路 `redact_text` 脱敏）；`forge ci autofix` 驱动 `ReviewSelfHealPipeline` 自动修复并在首轮未报阻塞时强制校验 `verify_cmd`，同时修复 Worker 干净回滚至 `HEAD` 空 diff 时的收敛判定；新增 [.github/workflows/forge-pr-review.yml.example](../.github/workflows/forge-pr-review.yml.example) 无硬编码密钥 PR 审查模板。
- [x] **C2　MCP 熔断器、工具延迟/失败率遥测与分服务权限策略。** 扩展 [client.py](../forge_agent/mcp/client.py)、[manager.py](../forge_agent/mcp/manager.py)、[hooks.py](../forge_agent/core/hooks.py) 与 [factory.py](../forge_agent/core/factory.py)：为每个 MCP Server 增加 `MCPCircuitBreaker`（`closed → open → half_open`，连续超时/崩溃达阈值自动隔离并在冷却期内毫秒级快速失败，同时给 `initialize` 握手设置冷启动超时下限）与 `MCPToolMetrics`（逐工具统计调用次数、超时/熔断数、失败率与平均延迟）；按 Server 粒度支持 `default` / `read_only` / `require_approval` / `deny` 策略（持久化至 `mcp_servers.json` 并同时覆盖工具调用与 `mcp_read_resource`），且全部 MCP 工具/资源/Prompt 输出在边界强制 `redact_text` 脱敏。
- [x] **C3　FastAPI 与 Web 工作台 MCP 治理接入。** 在 [schemas.py](../forge_agent/api/schemas.py) 与 [server.py](../forge_agent/api/server.py) 扩展 `POST /api/mcp/servers` 支持 `policy` 与熔断阈值参数，新增 `PATCH /api/mcp/servers/{name}/policy` 与 `POST /api/mcp/servers/{name}/reset-circuit`；在 [index.html](../forge_agent/web/index.html) MCP 插件卡片与详情页展示熔断状态、逐工具平均延迟/失败率、在线策略切换与一键重置熔断（零内联 `onclick`、全 `esc` 转义、零外部 CDN）。
- [x] **C4　阿里云真 API 端到端验收（总题库 126 → 130 题）。** 新增 [test_live_api_v62_headless_ci_and_mcp.py](../tests/test_live_api_v62_headless_ci_and_mcp.py) 4 道阿里云 `deepseek-v4.1-flash-1214` 真 API 端到端用例（`forge ci review` 阻断含 SQL/命令注入与硬编码秘钥的 PR 分支返回 `exit 2` 且零明文泄露、`forge ci autofix --verify-cmd` 自愈回归并 `pytest` 全绿退出 `0`、故障本地 stdio MCP 3 连超时触发熔断后主 Agent 不卡死自动降级完成任务、四档 MCP 策略矩阵 + HITL 审批 + 凭据脱敏 + REST/UI 校验）；同步将 Python 与桌面端各清单版本统一升至 `0.62.0`。

**验收结果**（仅云端 API 证据）　本地阿里云 `deepseek-v4.1-flash-1214` 单批次实测 **4/4 PASSED（178.62s）**，`pytest --collect-only -q -m live` 实测收集 **130 题**（126 → 130）。腾讯云 `tx4c4g` 以 `suite="live"`、`target="tests/test_live_api_v62_headless_ci_and_mcp.py"` 在 commit `815d50a1` 实测 **`4 passed in 59.75s`**（`exit_code=0`），运行 ID **`tr_20261229_134716_e792d0`**。

## v0.62 后加固 · 35+ 隐性缺陷专项审计与跨模块修复波次（130 题真 API 题库全链路加固）

**背景**　对 v0.62.0 及此前加固代码开展三路对抗性隐性缺陷审计（CI/CLI/自愈流水线、MCP/权限钩子/沙箱、API/主循环/存储/Web UI），经汇总核实修复 35+ 处隐性缺陷；其中 CI/MCP 熔断/权限钩子部分在本地与腾讯云经真实云端 API 回归收敛。

**主要修复范围**（全部保持既有函数签名向后兼容、新参数均带默认值，不动 `messages[0]`/`messages[1]` 静态前缀与工具 Schema 冻结约束）
- **CI 门禁与自愈流水线（`ci_gate.py`/`reviewer.py`/`delivery_pipeline.py`/`orchestrator.py`）**：修复 `forge ci autofix` 默认 Markdown 模式读取不存在的 `estimated_cost_usd` 崩溃（改为 `total_cost_usd` 并保留只读兼容属性）；评审输出未解析/截断（`structured_valid=False`/`incomplete_reason`）与 `verdict="request_changes"` 空 findings 时门禁与流水线改 Fail-Closed（`exit 1` 或阻断），杜绝 Fail-Open；流水线和自愈采集基于启动时不可变 `baseline_sha` 的 diff（即使 Worker 自行 `git commit` 也不会把第 2 轮误判为干净工作区假收敛）；Worker 执行异常记录 `worker_error`/`fatal_error` 并跳过 `verify_cmd`，`ci autofix` 以 `CI_EXIT_ERROR` 退出；审查输入剥离已跟踪 `.env`/`.key` 等敏感文件 diff，`handoff_id` 空补丁不再回退误审主工作区无关 diff；并行 Worker 的重叠文件检测合并交接清单中的真实变更路径并归一化 worktree 前缀，分支 slug 长度收敛且唯一。
- **MCP 熔断/连接治理与配置持久化（`mcp/manager.py`/`mcp/client.py`）**：修复半开状态并发探测穿透、断线/崩溃子进程重置熔断后不重连、服务端 JSON-RPC 请求 `id` 与客户端请求混淆等并发与生命周期缺陷；`save_configs_to_file` 改为原子写入并保留磁盘上 `enabled: false` 禁用项与临时失败服务配置，不再静默丢配置。
- **权限钩子与内置工具（`hooks.py`/`permissions.py`/`tools/builtin.py`/`sandbox/local.py`）**：修复带引号参数与参数消费型 flag 绕过（如 `git diff -G`、带引号 `--output`/`--ext-diff`）的只读 git 判定；补齐 Codex 格式 `*** Update File:` 用户 DENY 规则匹配；`deny_data_dirs` 相对路径按 `workspace_root` 而非进程 `cwd` 解析；`mcp_read_resource` 省略 `server` 参数时仍按服务器策略与 Plan 规则拦截；`apply_patch` 路径与秘钥边界二次校验。
- **主循环、存储与测试服/前端（`loop.py`/`storage/store.py`/`scripts/test_runner_server.py`/`web/index.html`）**：非法 JSON 工具参数也纳入 `StuckDetector` 与 `Failure Reflexion` 失败统计；`ToolContext` 透传 `deny_data_dirs`/`allow_container_secrets`；`archived_requests` 过滤 `failure_reflexion`、`step_budget_guard`、`stuck_guard` 等合成提示，保证任务快照只反映真实用户诉求；测试服正确解析带原因说明的 `SKIPPED (...)` 行并修复日志 `/stream` 跨块 UTF-8 截断乱码；Web UI 422 校验错误数组友好渲染（不再显示 `[object Object]`），MCP 权限徽章与策略展示一致。
- **非交互式自愈默认权限回归收口（`delivery_pipeline.py`）**：针对透传 `permission_mode` 后在会话默认 `default` 模式下导致 `/review-and-fix` 的 Worker 写操作与 `verify_cmd` 被无交互审批卡死的问题，明确 `strict` 模式严格拦截所有未预授权项，`default`/`auto` 下自愈 Worker 以有界 `auto` 规则执行（仍受用户 `permission_store` DENY、`deny_data_dirs` 与秘钥/高危命令规则约束），`verify_cmd` 在 `default` 下仅拦截含重定向/命令替换或高危命令模式的请求，放行常规测试命令。

**验收结果**（仅云端 API 证据，模型 `deepseek-v4.1-flash-1214`）　`pytest --collect-only -q -m live` 收集 **130 题**（题数不变，加固回归断言并入 `test_live_api_v62_headless_ci_and_mcp.py`）。本地干净批次实测：`v62` 全 4 题 + `v59` 自愈与批量合并全 4 题 **8 passed in 187.76s**（`exit_code=0`）；第 6 路（Git/HITL/流式路由/限流）+ 第 7 路（云凭据钩子/记忆/Post-Hook/加密导出）共 8 题 **8 passed in 39.90s**（`exit_code=0`）。腾讯云 `tx4c4g` Linux 同步 commit `a1722351` 后以 `suite="live"` 同时运行 `v62`（4 题）+ `v59`（4 题）+ `Track 5` 沙箱与 `web_fetch`（4 题，含真实 Docker 守护进程隔离用例 0 跳过），结果 **`12 passed in 181.05s`**（`passed=12, failed=0, skipped=0, exit_code=0`），运行 ID **`tr_20261229_150551_de9fd9`**。

## v0.63.0 · 真 LSP 协议客户端与多语言语义引擎（130 → 134 题真 API）

**交付内容**　新增零重型依赖的纯 Python 异步 LSP 引擎 `forge_agent/lsp/`（`client.py` / `manager.py` / `__init__.py`），并把真语义能力接入符号工具、诊断、REST 与 Web 工作台：

- **`StdioLSPClient`（`forge_agent/lsp/client.py`）**：严格按 `Content-Length` 帧协议解析（单帧上限 16 MiB，超限帧安全丢弃并断开连接），只把真正的 Response（含 `id`、`result`/`error` 且不含 `method`）解析到 `_pending[id]`；对服务端主动请求（`workspace/configuration`、`window/workDoneProgress/create` 等）返回合规结果防止死等；`textDocument/publishDiagnostics` 按 URI 缓存并唤醒等待器；`didOpen`/`didChange`/`didSave` 单调版本同步；`hover`/`definition`/`references`/`prepareRename`+`rename` 只读预览（外部 1-based 行列在边界转换为 LSP 0-based）；`build_scrubbed_env()` + POSIX 进程组 / Windows Job Object + `kill_process_tree()` 全链路清理。
- **`LSPManager`（`forge_agent/lsp/manager.py`）**：按 `(workspace, language)` 懒启动复用，复用 `MCPCircuitBreaker(threshold=3, cooldown_s=60)` 熔断并毫秒级降级回 AST；`max_active_servers=3` LRU 驱逐、`idle_ttl_s=600` 空闲自动回收；`definition`/`references` 过滤工作区外与秘钥路径，`rename_preview` 拒绝任何工作区外或秘钥目标的修改，hover/诊断输出统一 `redact_secrets()` 脱敏并记录 `secrets_redacted`。
- **工具与诊断接入**：`code_symbols` 向后兼容扩展 `mode="hover" | "definition" | "references" | "rename_preview"` 与可选 `line`/`column`/`new_name` 参数，`metadata["backend"] = "lsp" | "ast_fallback"`；`run_diagnostics` / `run_fast_file_diagnostics` 优先合并 LSP `publishDiagnostics` 缓存并回退原有 AST/CLI；`write_file` / `edit_file` / `multi_edit` / `apply_patch` 写盘成功后经 `notify_file_changed` 同步新版本。
- **REST 与 Web UI**：新增只读 `GET /api/lsp/servers`、`GET /api/workspace/lsp/hover`（越界/秘钥路径 403、缺失文件 404、非法行列 400）与 `POST /api/lsp/restart`；`/api/doctor` 与 Web UI「环境与安全」面板展示已探活 LSP 语言、运行/熔断/空闲状态（零内联 `onclick`、`textContent` 安全渲染）；应用 `lifespan` 启动/关闭统一管理 LSP 进程。
- **版本一致性**：`pyproject.toml`、`forge_agent/__init__.py`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`uv.lock` 同步为 `0.63.0`。

**验收结果**（仅本地真阿里云 API 证据，模型 `deepseek-v4.1-flash-1214`）　新增 `tests/test_live_api_v63_real_lsp_engine.py` 全 4 题 **4 passed in 26.18s**（本地整文件连续实测：真实 `Content-Length` 子进程 LSP + 真实云端 LLM 完成 hover/rename_preview、3 次超时熔断与 AST 降级、写盘后诊断同步与秘钥 403、REST 契约与真实审查问答）；相关既有 live 回归 `tests/test_live_api_v58_diagnostics_and_impact.py` **4 passed in 76.56s**。`pytest --collect-only -q -m live` 题库由 **130 → 134 题**。本次按要求仅完成分支开发与本地真 API 验收，腾讯云 `tx4c4g` 复验、推送与 `run_id` 留待后续发布步骤执行。

## v0.64.0 · 混合代码库索引与 PageRank 符号图谱（134 → 138 题真 API）

**交付内容**　新增 `forge_agent/core/code_index.py`（`WorkspaceCodeIndex`、`IndexSyncStats`、`CodeSearchHit`），并接入 `codebase_search` 只读工具、`repo_map`、Explorer 子代理、权限钩子与 REST：

- **独立索引库与增量同步**：索引落盘 `<data_dir>/indexes/<sha1(workspace)[:16]>.db`（WAL、`busy_timeout=5000`、外键级联、FTS5 外部内容触发器），绝不污染 `forge.db`；复用 `iter_workspace_files` 并二次过滤秘钥路径、数据目录控制文件、软链接逃逸、二进制 NUL 与超大文件；按 `mtime_ns`/`size_bytes`/`sha256` 增量重解析并清理已删除文件；单事务提交/回滚。
- **多语言分块与 PageRank**：Python AST 抽取顶层函数/类/方法精确起止行；JS/TS/Go/Rust/Java/Markdown 正则边界 + 80 行滑窗（步长 60）；文件 `import`/符号引用构图后运行 20 轮阻尼 0.85 的 PageRank；`build_repo_map` 在索引存在时按 PageRank 文件中心度排序（无索引 100% 保持原逻辑）。
- **双语 RRF 检索**：FTS5 BM25（trigram 分词，失败回退 unicode61）+ 中文 2/3-gram 与 LIKE 加权回退；混合检索融合采用词法 RRF 基础分 `1/(60+r_lex)` 乘精确匹配/短语/覆盖率加权与 `(1 + 0.15·pr_norm)` 有界 PageRank 增益，向量通道按 RRF 叠加；`update_embeddings` 写入归一化向量、`search(query_embedding=...)` 启用余弦通道；snippet ≤ 600 字符并强制 `redact_secrets()`。
- **工具/权限/接口**：新增只读 `codebase_search`（`query`/`path`/`top_k` 1..20，输出 ≤ 8000 字符），加入 `SecurityPolicyHook` 只读集合、用户 DENY 规则与 `ExplorerSubagent` 只读工具集；新增 `POST /api/workspace/index/rebuild`、`GET /api/workspace/index/status`、`GET /api/workspace/search/semantic`（越界/秘钥 403、缺失 404、空查询 400）。
- **v0.63.0 审查修复**：提交 `4173c7a` 修复半开熔断探测收到合法 JSON-RPC 错误后永久锁死、hover 未捕获 `LSPError`/超时返回 500、LRU 驱逐与空闲回收异步竞态、诊断等待器关闭不唤醒、`_code_symbols` 按进程 CWD 判目录与漏传 `deny_data_dirs`、factory 覆写全局 LSP 单例、`clientInfo.version` 动态读取、`prepareRename` 不支持时回退 `rename` 并保留服务端 `newText`。

**验收结果**（仅本地真阿里云 API 证据，模型 `deepseek-v4.1-flash-1214`）　新增 `tests/test_live_api_v64_hybrid_code_index.py` 全 4 题整文件 **4 passed in 44.17s**（增量索引/PageRank/秘钥零入库 + 真 LLM 工具调用；中英文 RRF/向量通道 + 真 Explorer 子代理；repo_map PageRank 排序 + 真 LLM 跨文件修复并通过 pytest；REST 契约/403 守卫/权限规则 + 真 LLM 问答）；既有 `v63` + `v58` live 回归 **8 passed in 158.83s**。`pytest --collect-only -q -m live` 题库由 **134 → 138 题**（总收集 506）。本次仍仅在分支开发与本地真 API 验收，未推送、未合并、未做腾讯云 `tx4c4g` 复验。

## v0.65.0 · 交互式前端浏览器自查与多模态调试工具（138 → 142 题真 API）

**交付内容**　新增 `forge_agent/core/browser_session.py` 受限异步交互式浏览器会话管理器与统一工具 `browser_inspect`，并接入权限钩子、会话生命周期与真实云端验收：

- **本地同源浏览器会话**：基于可选 `playwright.async_api` 按会话懒启动复用，缺依赖时优雅降级并返回安装指引；URL 硬白名单仅允许 `http(s)://localhost`、`127.0.0.1`、`[::1]`，拒绝内嵌 `user:pass@` 与反斜杠，`page.route("**/*", ...)` 拒绝所有非同源导航与子资源请求（阻断公网、内网与云元数据 SSRF），不携带宿主 Cookie；强制 headless 与 `--disable-dev-shm-usage`，使用脱敏子进程环境及进程组/Job Object 清理，全局最多 2 个上下文，空闲 180 秒自动回收。
- **8 动作 `browser_inspect`**：统一以 `action` 路由 `open | click | fill | snapshot | console | network | screenshot | close`；`open` 自动采集 Console（error/warn/log 环形缓冲上限 200 条）与 Network（仅 status ≥ 400 或失败请求，上限 100 条）；`click`/`fill` 返回动作后新增错误与失败请求摘要；`snapshot` 输出 ≤ 8,000 字符可见交互摘要；`console`/`network` 剥离 `Authorization`/`Cookie` 请求头；所有外部输出经 `redact_secrets()` 脱敏并记录 `secrets_redacted`。
- **截图、权限与 KV-Cache**：`screenshot` 仅保存至 `<workspace>/.forge/browser_shots/<run_id>_<ts>.png`，单会话最多 10 张，返回相对路径、宽高与 SHA-256；非本地 URL 在 Hook 与执行层均硬拒绝，`click`/`fill` 在 Plan 模式 `DENY`、Default 模式 `REQUIRE_APPROVAL`，其余动作遵循只读/审批策略并支持用户 `permission_store`；`browser_inspect` 纳入会话级工具注册表冻结，会话结束或取消时 `finally` 关闭浏览器上下文，API `lifespan` 关闭时 `await browser_manager.close_all()`，KV-Cache 静态前缀 0 击穿。
- **版本一致性**：`pyproject.toml`、`forge_agent/__init__.py`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`uv.lock` 同步为 `0.65.0`。

**验收结果**（仅本地真阿里云 API 证据，模型 `deepseek-v4.1-flash-1214`）　新增 `tests/test_live_api_v65_interactive_browser_debug.py` 4 题（138 → 142 题真 API），覆盖 SSRF/权限矩阵、真实前端 Console/Network 排错修复、输出脱敏与请求头剥离、生命周期清理与 KV-Cache 冻结：整文件 **4 passed in 86.92s**；最终合并 live 回归（v65/v64/v63）**12 passed in 132.85s**，v58 **4 passed in 47.37s**（1 条测试线程 GBK 解码 warning，不影响通过），v62 **4 passed in 64.35s**，累计 **20 passed / 244.57s**；`pytest --collect-only -q -m live` 题库由 **138 → 142 题**（收集 **142/510**）。本次仅本地真阿里云 API 验收，未推送、未合并、未做腾讯云 `tx4c4g` 复验。

## v0.66.0 · 统一插件包体系与安全审计门禁（142 → 146 题真 API）

**交付内容**　新增 `forge_agent/core/plugins.py`（`PluginManifest`、`PluginSecurityAudit`、`PluginManager`、`verify_plugin_directory`）与 `forge-plugin.json` 声明式插件包体系，并接入各组件加载器、CLI、REST 与 Web UI：

- **清单规范与安全审计**：`PluginManifest` 校验 `schema_version`/`id`/`name`/`version`/`description`/`author`/`components`；`id` 严格匹配 `^[a-z0-9][a-z0-9_-]{0,48}$`；`verify_plugin_directory` 拦截路径穿越、符号链接、`.env`/`.pem`/`.key`/私钥等敏感文件与 zip-slip 解压逃逸；插件 `post_hooks` 命中 `SecurityPolicyHook.DENY_COMMAND_PATTERNS` 或含秘钥引用/硬编码密钥直接拒装；插件 `mcp_servers` 默认强制 `policy="require_approval"`（除非管理员显式覆盖）。
- **生命周期与自动挂载**：`PluginManager` 负责发现/安装/校验/启停/卸载，启用状态以同目录临时文件 + `0o600` + `os.replace()` 原子写入 `<data_dir>/plugins.json`；Skills/Modes/Commands/Recipes/Post-Hooks 加载器通过 `extra_plugin_dirs` 自动挂载已启用插件，保持「工作区 > 已启用插件 > 全局内置」优先级，禁用后立即摘除。
- **CLI/REST/Web UI**：新增 `forge plugin list | install | verify | enable | disable | remove`；新增 `GET /api/plugins`、`POST /api/plugins/install`、`POST /api/plugins/{id}/toggle`、`DELETE /api/plugins/{id}`、`POST /api/plugins/verify`；Web UI 扩展中心新增插件包面板展示版本、组件数、安全审计徽章与启停/卸载按钮（零内联 `onclick`、全 `esc` 转义）。
- **版本一致性**：`pyproject.toml`、`forge_agent/__init__.py`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`uv.lock` 同步为 `0.66.0`。

**验收结果**（仅本地真阿里云 API 证据，模型 `deepseek-v4.1-flash-1214`）　新增 `tests/test_live_api_v66_plugin_bundles.py` 4 题（142 → 146 题真 API），覆盖插件安装/校验与真 LLM 使用 Skill/Command、恶意插件安全拦截与 MCP 策略收紧、插件 Recipe 端到端执行、REST 全生命周期与 Web UI XSS 检查：整文件 **4 passed in 80.39s**；回归 v65+v64+v63 **12 passed in 130.20s**，v62 **4 passed in 72.78s**，v58 **4 passed in 61.32s**（1 条测试线程 GBK 解码 warning，不影响通过），累计 **24 passed / 344.69s**；`pytest --collect-only -q -m live` 收集 **146/514（368 deselected）**，题库由 **142 → 146 题**。本次仅本地真阿里云 API 验收，未推送、未合并、未做腾讯云 `tx4c4g` 复验。

## v0.67.0 · 持久化定时自治调度器与后台作业引擎（146 → 150 题真 API）

**交付内容**　新增 `forge_agent/core/scheduler.py`（`CronSchedule`、`JobScheduler`、`JobRunOutcome`、`SchedulerError`、`ScheduleValidationError`、`JobNotFoundError`），以 SQLite 持久化定时任务与运行历史，并接入 `SessionStore`、CLI、REST、Web UI 与真实云端验收：

- **Cron 与后台作业引擎**：`CronSchedule` 支持标准 5 字段 Cron 解析与下次触发计算（跨天/跨月/步长/周几边界）；`JobScheduler` 以后台协程驱动 `recipe` / `ci_review` / `prompt` 作业并支持单次立即执行，输出结构化 `JobRunOutcome`，统一抛出 `SchedulerError` / `ScheduleValidationError` / `JobNotFoundError`。
- **SQLite 持久化与安全红线**：`SessionStore` 扩展 `scheduled_jobs` / `job_runs` 表及完整 CRUD（外键级联删除）；`summary` / `error` 落库前强制 `redact_text()` 脱敏；`permission_mode` 仅允许 `strict` / `default` / `auto`（拒绝 `turbo`），`ci_review` 作业强制纯只读。
- **预算熔断、并发互斥与重启回收**：触发前汇总当日 `job_runs` 已花费用，达到 `daily_budget_usd` 直接记录 `budget_blocked` 且不发起 LLM 调用（0 次 LLM 调用）；同一 `job_id` 已有 `running` 记录时记录 `skipped_overlap`；调度器启动时把遗留 `running` 记录标记为 `failed`（`interrupted_on_restart`），避免重启后永久锁死。
- **CLI/REST/Web UI**：新增 `forge schedule add | list | run-now | pause | resume | history | delete`；新增 `/api/schedules` CRUD、`POST /api/schedules/{id}/run-now`、`GET /api/schedules/{id}/runs`；`FORGE_ENABLE_SCHEDULER=true` 时应用 `lifespan` 可选启动调度协程；Web UI 新增「定时自动化」面板展示下次触发时间、最近状态、单次费用与立即触发/暂停操作。
- **版本一致性**：`pyproject.toml`、`forge_agent/__init__.py`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`uv.lock` 同步为 `0.67.0`。

**验收结果**（仅本地真阿里云 API 证据，模型 `deepseek-v4.1-flash-1214`）　新增 `tests/test_live_api_v67_autonomous_scheduler.py` 4 题（146 → 150 题真 API），覆盖 Cron 与 `run_now` 只读 `ci_review`、预算熔断/并发互斥/重启回收/拒绝 `turbo`、只读 `prompt` 作业与脱敏、CLI/REST 全生命周期与越界 403：整文件实现阶段 **4 passed in 49.11s**、最终独立复验 **4 passed in 43.13s**；回归 v66 **4 passed in 72.48s**，v65+v64+v63 **12 passed in 133.70s**，v62 **4 passed in 64.83s**，v58 **4 passed in 52.21s**（1 条测试线程 GBK 解码 warning，不影响通过），回归累计 **28 passed / 366.35s**；`pytest --collect-only -q -m live` 收集 **150/518（368 deselected）**，题库由 **146 → 150 题**。本次仅本地真阿里云 API 验收，未推送、未合并、未做腾讯云 `tx4c4g` 复验。

## v0.68.0 · 企业级哈希链审计日志、Bearer 鉴权与远程守护模式（150 → 154 题真 API）

**交付内容**　新增 `forge_agent/core/audit.py`、`forge_agent/core/remote_client.py`，并扩展 SQLite 审计账本、配置、REST、CLI 与审计埋点：

- **防篡改哈希链审计**：`record_audit_event` 以 `SHA-256(prev_hash + canonical_json)` 链接写入审计事件，`verify_audit_chain` 重算全链并将事后篡改精准定位到 `seq`；支持 JSONL / CSV 导出，CSV 对以 `=`、`+`、`-`、`@`、制表符或回车开头的单元格前置单引号，防 Excel/Sheets 公式注入；导出与落库前统一脱敏。
- **SQLite 审计账本**：`SessionStore` 新增 `audit_log` 表，提供低层单事务原子追加（`BEGIN IMMEDIATE` 防并发分叉）、按时间/事件类型/会话分页查询与当日费用汇总；`detail_json` 入库前强制 `redact_value()`。
- **Bearer 鉴权与日费用配额**：`forge_agent/config.py` 新增 `forge_api_token` 与 `forge_tenant_daily_cost_usd`；设置 `FORGE_API_TOKEN` 后除 `/api/health` 最小存活外的全部 `/api/*` 强制 `hmac.compare_digest` Bearer 校验，未设置时保持本机零配置兼容；超出租户日费用配额的新请求返回 HTTP 429，不产生新的 LLM 费用。
- **REST/审计埋点/远程 CLI**：新增 `GET /api/audit`、`GET /api/audit/verify`、`GET /api/audit/export?format=jsonl|csv`；对 `approval_decided`、`policy_denied`、`file_mutated`、`mcp_policy_changed`、`handoff_adopted`、`ci_gate_result`、`run_completed`、`quota_exceeded` 关键事件写入审计链；`RemoteForgeClient` 提供 SSE 流式客户端、SSRF/TLS 校验、Bearer 鉴权与断线清晰报错，CLI 支持 `forge run --remote`（`FORGE_REMOTE_URL` + `FORGE_API_TOKEN`）及 `forge audit verify | export`。
- **版本一致性**：`pyproject.toml`、`forge_agent/__init__.py`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`uv.lock` 同步为 `0.68.0`。

**验收结果**（仅本地真阿里云 API 证据，模型 `deepseek-v4.1-flash-1214`）　新增 `tests/test_live_api_v68_audit_auth_and_remote.py` 4 题（150 → 154 题真 API），覆盖真实会话审计链与篡改 `seq` 定位、Bearer 401/放行与日配额 429、带 Token 的远程 SSE 流式真实 LLM 任务、CSV 公式注入转义与 JSONL/脱敏导出：整文件实现阶段两轮 **4 passed in 14.28s** / **4 passed in 21.24s**、最终独立复验 **4 passed in 16.99s**（实现阶段首跑逐题：01=4.45s、02=1.32s、03=2.25s、04=10.50s）；回归 v67 **4 passed in 53.50s**，v66 **4 passed in 86.61s**，v65+v64+v63 **12 passed in 136.83s**，v62 **4 passed in 69.14s**，v58 **4 passed in 58.11s**（1 条测试线程 GBK 解码 warning，不影响通过），回归累计 **32 passed / 421.18s**；`pytest --collect-only -q -m live` 收集 **154/522（368 deselected）**，题库由 **150 → 154 题**。本次仅本地真阿里云 API 验收，未推送、未合并、未做腾讯云 `tx4c4g` 复验。

## v0.69.0 · 同题 Harness 成对消融实证、定向定位对比与白皮书预汇编

- **Harbor 成对消融（`tx4c4g`，零宿主挂载隔离 Docker，冻结模型 `deepseek-v4.1-flash-1214`）**：15 题分层抽样（security 4 / software-engineering 4 / system-administration 2 / file-operations 2 / data-processing 2 / debugging 1），同预算 `max_steps=80`、`max_token_budget=0`、`tool_output_max_chars=16000`，`-n 3 --n-concurrent-agents 2`；两档仅 `--ak harness_profile` 不同。
  - `baseline_react`（job `forge_v69_ablation_base`，03:21:03 → 03:33:20，rc=0）：13/15（86.7%），KV-Cache 94.70%，有效 Token 335,076，估算费用 $0.1276，单成功成本 $0.009815，平均步数 15.47，平均耗时 85.08s。
  - `full_harness`（job `forge_v69_ablation_full`，03:33:20 → 03:46:41，rc=0）：13/15（86.7%），KV-Cache 95.56%（+0.86pp），有效 Token 331,021（-1.2%），估算费用 $0.1250（-2.0%），单成功成本 $0.009615（-2.0%），平均步数 15.73（+0.26），平均耗时 93.61s（+8.53s）。
  - 翻转：**FIXED** `db-wal-recovery`（基线 FAIL → Harness PASS）；**REGRESSED** `nginx-request-logging`（基线 PASS → Harness FAIL，失败项 `test_outputs.py::test_index_page_content` 等 2 项）；BOTH_PASS 12 题；BOTH_FAIL `extract-elf`（`test_outputs.py::test_output_matches_reference`）。两档 0 异常终止 / 0 Agent 超时 / 0 预算触顶 / 0 缺失 trial。零凭据泄露扫描 0 命中。原始脱敏 summary 与对比 JSON 留档于 `docs/eval_v69/`。
- **本地定位定向对比（真实阿里云 API，`temperature=0.0`，`max_steps=6`，6 题 × 2 臂）**：在索引重构与口径收紧后重跑，`grep_only`（`grep_search` + `read_file`）与 `code_intel`（`codebase_search` + `repo_map` + `code_symbols` + `read_file`）双臂均达 **6/6**（`q5_codebase_search_handler` 恢复为 3 步命中），平均步数均 **3.17**、首轮工具输出命中率均 **100%**（新口径），平均 Prompt Token 20,070 vs 21,438（+6.8%）、平均工具调用 3.50 vs 3.33（-4.8%）、估算费用 +1.25% 基本持平。如实记录：正确率追平但未在整体 Token 与耗时上占优。
- **全量 154 题单次连续大通关**：live 收集 154/522（368 deselected）不变；单次连续全量实测未完成，原因与已完成证据见 [EVAL_V69_FULL_LIVE.md](EVAL_V69_FULL_LIVE.md)，保留为 v1.0.0 门禁，不计入 v0.69.0 已完成指标。
- **文档与版本**：`docs/ARCHITECTURE.md` 更新至 v0.69.0 并增补 v0.63 → v0.69 架构与实证数字；`README.md`、`docs/ROADMAP.md` 同步；6 处版本号 `0.69.0`。

**验收结果**（仅真实运行证据）　Harbor 15 题 × 2 档：`baseline_react` **13/15（86.7%）**、`full_harness` **13/15（86.7%）**，FIXED 1 / REGRESSED 1，KV-Cache **94.70% → 95.56%**，有效 Token **335,076 → 331,021（-1.2%）**，估算总费用 **$0.1276 → $0.1250（-2.0%）**，单成功成本 **$0.009815 → $0.009615（-2.0%）**，两档 0 超时/0 异常/0 预算触顶/0 缺失，零凭据泄露扫描 0 命中。本地定位对比（索引重构后重跑）：`grep_only` **6/6** vs `code_intel` **6/6**，平均步数 3.17 vs 3.17，平均 Prompt Token 20,070 vs 21,438，首轮命中率（新口径）100% vs 100%。在 v0.69.0 树上复验 v0.68 真 API 回归 **4 passed in 16.46s**（无 429 无重试）；`pytest --collect-only -q -m live` 收集 **154/522（368 deselected）**。本次仅本地与 `tx4c4g` 真实运行证据，未推送、未合并。

## v0.70.0 · 发布前收口与 v1.0.0 就绪门禁

- **版本一致性**：`pyproject.toml`、`forge_agent/__init__.py`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`uv.lock`（仅 `forge-agent` 包）全部同步为 `0.70.0`；README 徽章与架构文档当前版本同步更新。
- **发布就绪门禁**：新增 `scripts/verify_v70_release.py`（零 LLM、零外呼、纯标准库），主干合并后实跑 `--expected-version 0.70.0 --check-collect --since origin/main` 得 **`SUMMARY: 108 passed / 0 failed`**，退出码 0；覆盖版本一致性、关键交付文件、文档卫生、改动/新增文件凭据扫描（`.env` 真实值、`sk-`、`ghp_`、`AKIA`、私钥块、双大括号、个人本机路径均 0 命中）与 live 收集 `154/522（368 deselected）`。
- **双端全量真 API 验收（`v0.63–v0.68` 共 24 题，合并提交 `b81e94a`）**：
  - 本地 Windows 阿里云 `deepseek-v4.1-flash-1214` 整批连续实跑 **`24 passed in 572.75s`**（0 失败 / 0 跳过 / 0 重试）；
  - 腾讯云 `tx4c4g` Linux（已补装 `aiohttp==3.14.5`、`playwright==1.66.1` 与 Chromium Headless Shell 1260）以 `suite="live"` 整批连续实跑 **`24 passed in 253.09s`**（`exit_code=0`，0 失败 / 0 跳过，含 `v65` 真无头浏览器调试与 `v66_04` Chromium XSS 渲染验证），运行 ID **`tr_20261230_050155_3b1e76`**。
- **发布就绪报告**：新增 [V70_RELEASE_READINESS.md](V70_RELEASE_READINESS.md)，汇总 v0.69 两项真实实验（Harbor 15 题 × 2 档、本地 6 题 × 2 臂定位）、主干合并双端 24/24 真云端复验与遗留限制（R1 154 题单次连续大通关留待 v1.0.0 正式发布前执行，远端环境已就绪；R2–R5/R7 如实登记）与复现命令。
- **边界**：本版已合入 `main` 并推送 `origin/main` 与同步 `tx4c4g`（题库保持 154/522）；正式 `v1.0.0` Release Tag、双端安装包终验与 154 题单次连续大通关保留为 `v1.0.0` 门禁。

## 下一阶段规划（v1.0.0）

已整理为跨模型可直接执行的详细工程规格书：[docs/PLAN_V63_TO_V69.md](PLAN_V63_TO_V69.md)（精确到文件改动白名单、SQLite DDL、函数/类签名、安全与 KV-Cache 约束、防踩坑清单、每版 4 题阿里云真 API 验收用例与复制即用的单版本启动提示词）；`v1.0.0` 正式发布准出规格见 [docs/PLAN_V60_TO_V100.md](PLAN_V60_TO_V100.md#4-v100--正式版发布双端打包终验与公开基准白皮书)。

- [x] **v0.57.0　跨会话情景记忆与 FTS5 经验自学习（Episodic Memory）**（82 → 86 题真 API）
- [x] **v0.58.0　编辑后毫秒级增量诊断闭环与跨文件影响面分析**（86 → 90 题真 API）
- [x] **v0.59.0　审查-修复全自动自愈闭环与多 Worker 批量无冲突合并**（94 → 98 题真 API）
- [x] **v0.60.0　全局观测台与云端回归对比**（98 → 102 题真 API）
- [x] **v0.61.0　Harness 消融实证、结构化失败反思与按角色多模型路由**（102 → 106 题，加 8 路深查加固扩至 126 题真 API）
- [x] **v0.62.0　无头 CI / GitHub PR 自动化机器人与 MCP 熔断治理**（126 → 130 题，加 35+ 隐性缺陷加固 `c4311d3`）
- [x] **v0.63.0　真 LSP 协议客户端与多语言语义引擎**（130 → 134 题真 API）
- [x] **v0.64.0　混合代码库索引与 PageRank 符号图谱**（134 → 138 题真 API）
- [x] **v0.65.0　交互式前端浏览器自查与多模态调试工具**（138 → 142 题真 API）
- [x] **v0.66.0　统一插件包体系与安全审计门禁（Plugin Bundles）**（142 → 146 题真 API）
- [x] **v0.67.0　持久化定时自治调度器与后台作业引擎（Scheduler）**（146 → 150 题真 API）
- [x] **v0.68.0　企业级哈希链审计日志、Bearer 鉴权与远程守护模式**（150 → 154 题真 API）
- [x] **v0.69.0　同题 Harness 消融实证与全量 154+ 题压测收口**（Harbor 15 题 × 2 档 + 本地 6 题 × 2 臂已完成；154 题单次连续大通关登记为 v1.0.0 门禁）
- [x] **v0.70.0　发布前收口与 v1.0.0 就绪门禁**（版本 0.70.0、发布门禁 103 passed / 0 failed、V70_RELEASE_READINESS.md）
- [ ] **v1.0.0　1.0 正式版发布、双端打包终验与公开基准白皮书**

## 进度维护

每个版本独立提交。完成任务后，在对应条目补上提交链接与验收证据，再勾选。若某项受阻，记录阻塞原因和仍缺少的证据。完成 v0.53 的对照评测后，再决定是否投入更多自动审查和多代理功能。
