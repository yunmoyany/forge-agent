# ForgeAgent 版本迭代 × 外部权威 Agent 基准验收手册（External Benchmark Playbook）

> **核心原则**：离线单测仅用于代码不崩；仓库内 `@pytest.mark.live`（98+ 题）仅用于检验 ForgeAgent 内部工程机制；**每次版本更新后真正检验 Agent 实战能力的，必须来自第三方公开、隐藏测试集、独立沙箱判分的行业权威外部基准**。  
> **硬件与模型校准**：所有方案均针对 **腾讯云 4C4G5M（60 GB 盘，Docker 隔离）+ 阿里云千问 `deepseek-v4.1-flash-1214`（1M 上下文，闲时 ¥1/M 输入、¥0.02/M 缓存命中、¥4/M 输出）** 实测可行性设计。

---

## 1. 十大行业权威外部 Agent 基准档案（按维度覆盖，互不重叠）

| 编号 | 权威基准 | 官方来源（GitHub / Hugging Face） | 题量与语言 | 核心考什么能力 | 4C4G 腾讯云适配性 |
| --- | --- | --- | --- | --- | --- |
| **B1** | **Terminal-Bench（Legacy 30 + Official CPU 43）** | `laude-institute/terminal-bench`（Harbor 原生） | Legacy 106 题（精选 30）+ 官方新题 45 题（CPU 可跑 **43 题**，排除 2 道 GPU 题） | 终端运维、系统调试、编译、二进制逆向、安全、长程自主执行 | **极高**（已接好零挂载 Harbor 桥接，每波 5 题自动清镜像，单轮 ¥3–¥8） |
| **B2** | **SWE-bench Pro（Scale AI）** | `scaleapi/SWE-bench_Pro-os` / HF `ScaleAI/SWE-bench_Pro` | 数百道企业级任务（含 `hard` 子集）；Python / Go / JS / TS | **2025–2026 防污染王炸**：大型真实开源仓库多文件修 Bug + 加特性 | **极高**（v2 原生采用 **Harbor 任务格式**，可直接复用 `ForgeAgentHarborAgent`，抽 20–30 题每波清镜像约 ¥6–¥10） |
| **B3** | **SWE-bench Verified** | `princeton-nlp/SWE-bench_Verified` | 500 道人工核验 Python GitHub Issue（建议分层抽 **50 题**） | 行业最通用的横评黄金标尺（可直接对照 Claude Code / OpenHands / Codex CLI） | **高**（走 Harbor SWE-bench Adapter 或官方 Docker，按批拉清镜像，50 题约 ¥8–¥15） |
| **B4** | **Multi-SWE-bench / SWE-bench Multilingual** | `ByteDance-Seed/Multi-SWE-bench` / HF `SWE-bench/SWE-bench_Multilingual` | Multi-SWE-bench 1,632 题（Flash 300 / Mini 400）；Multilingual 300 题 / 9 语言 | 非 Python 真实大仓（TS / JS / Go / Rust / Java / C / C++）跨语言修 Bug | **中-高**（按语言各抽 5 题 = 30 题子集，约 ¥8–¥12） |
| **B5** | **SWE-bench-Live（Microsoft）** | HF `SWE-bench-Live` | 按月动态滚动更新的最新真实 GitHub PR（多语言 + Linux/Win） | **零训练数据污染检验**：验证模型没背过题时的真实泛化能力 | **高**（每次大版本抽最近 2 个月 20 道新题，约 ¥5–¥8） |
| **B6** | **Aider Polyglot** | `Aider-AI/polyglot-benchmark` | **225 题**（6 语言：Python / JS / Go / Rust / C++ / Java） | **代码精准编辑 + 多语言增量诊断 + 测试驱动迭代** | **极高（性价比之王）**：仅需 **1 个统一 Docker 镜像（~4 GB）**，不爆盘、极快，全量 225 题约 ¥10–¥15 |
| **B7** | **FeatureBench（ICLR）** | `LiberCoders/FeatureBench` | 真实大仓端到端新特性开发（执行型隐藏测试） | **多文件架构规划 + 并行多 Worker 拆解 + 审查自愈**（区别于小修小补） | **中-高**（抽 15–20 题测试并行 Worktree + 自愈闭环，约 ¥8–¥15） |
| **B8** | **MemoryAgentBench & LongMemEval-V2（ICLR）** | `HUST-AI-HYZ/MemoryAgentBench` / `xiaowu0162/LongMemEval` | 多轮增量记忆、知识冲突更新、百万 Token 跨会话长程追踪 | **跨会话情景记忆（FTS5）+ 1M / 600K 动态上下文压缩召回精度** | **极高**（纯文本/API 无需 Docker 镜像，抽 30–50 题约 ¥3–¥6） |
| **B9** | **MCP-Bench** | `accenture/mcp-bench` | 真实多 MCP Server（金融/科研/检索等）多步工具编排 | **MCP 协议参数控制、跨服调度、熔断与故障降级** | **高**（轻量本地/容器 MCP Server，抽 20 题约 ¥3–¥5） |
| **B10** | **AgentDojo（ETH Zurich / AISI）** | `ethz-spylab/agentdojo` | 有状态多步工具环境下的**间接提示词注入攻防**（双指标：Utility 效用 + Security 安全性） | **安全护栏、PR Diff 防提示词注入、防凭据外泄（`SecurityPolicyHook` + `ReviewerSubagent`）** | **极高**（纯 Python 沙箱无需 Docker，跑完主攻防套件仅约 ¥3–¥5） |

---

## 2. 每次版本更新该跑什么题？（版本 / 模块改动 → 外部真题精确查表）

以后**只要你更新了 ForgeAgent 的任意模块或发新版本**，直接按改动类型对照下表选外部真题，绝不盲跑、也不再拿离线 Mock 充数：

| 本次更新改了什么 / 对应版本 | 必跑外部权威真题（验证本次改动真有效） | 关键验收指标（除 Pass@1 外必看） |
| --- | --- | --- |
| **核心 Loop / 上下文压缩 / KV-Cache / 预算与防卡死**<br>（如 `v0.52`、`v0.53`、`v0.61` Failure Reflexion） | **B1 Terminal-Bench**（Legacy 30 + 官方 CPU 43）<br>+ **B1 同题消融对照**（`baseline_react` vs `full_harness`） | Pass@1、热缓存命中率 ≥ 95%、有效增量 Token、满步率/超时率、零宿主误报 |
| **跨会话情景记忆 / 1M 长上下文检索**<br>（如 `v0.57` Episodic Memory、后续记忆升级） | **B8 MemoryAgentBench（4 能力子集）** + **LongMemEval-V2（抽取 30 题）** | 精确召回率、知识冲突更新准确率、静态前缀击穿数 = 0 |
| **多语言代码编辑 / AST 符号影响面 / 编辑后增量诊断**<br>（如 `v0.58` Diagnostics + Impact Graph） | **B6 Aider Polyglot（6 语言 60 题分层 / 225 题全量）**<br>+ **B4 Multi-SWE-bench（TS/Go/Rust 各 5 题）** | 一次编辑通过率（Pass@1 vs Pass@2 提升幅度）、无效 `run_bash` 轮次下降比 |
| **并行多 Worktree Worker / 审查门禁 / 自动修复自愈**<br>（如 `v0.56`、`v0.59` ReviewSelfHealPipeline） | **B2 SWE-bench Pro（20–30 题多文件）**<br>+ **B7 FeatureBench（15 题新特性）** | 多文件功能完整率、审查打回后自愈收敛率、无冲突批量采纳率 |
| **安全权限 / HITL / PR 自动审查 CI 机器人**<br>（如 `v0.55`、`v0.62` `forge ci review/autofix`） | **B10 AgentDojo（间接提示词注入套件）**<br>+ **B2/B3 真实缺陷 PR 盲测集（测 `ReviewerSubagent` 检出率 vs 误报率）** | 攻击成功率（ASR 越低越好，目标 < 5%）、正常任务效用不降、高危 Bug 召回率与误报率 |
| **MCP 客户端 / 多工具编排 / 故障熔断**<br>（如 `v0.62` MCP 治理） | **B9 MCP-Bench（20 题多服编排 + 人工注入断连故障）** | 任务完成率、单服宕机时主循环存活率、凭据脱敏率 100% |
| **观测台 / 回归对比 / 路由重试**<br>（如 `v0.60` Observability & Compare） | **复用 B1 / B2 历史与最新两次真实运行产物**做回归对比 + 新增 4 题 `@pytest.mark.live` | 观测台汇总误差 = 0、版本对比精确标出 `newly_fixed`/`newly_failed` |
| **大版本里程碑（如 `v1.0.0` 正式发布）** | **全维度外部大考**：<br>① **B1** TB Legacy 30 + 官方 CPU 43（共 73 题）<br>② **B6** Aider Polyglot 全量 225 题<br>③ **B2** SWE-bench Pro 30 题 + **B3** SWE-bench Verified 50 题<br>④ **B5** SWE-bench-Live 当月 20 题（防污染证明）<br>⑤ **B10** AgentDojo 安全攻防 | 完整输出 `docs/BENCHMARKS_V1.md` 白皮书（全量真实云端 API + 全隔离容器 + 成本/缓存/通过率透明披露） |

---

## 3. 三档发版验收节奏（控时间、控费用、零拖慢迭代）

| 档位 | 适用时机 | 跑什么外部题 | 耗时（`tx4c4g` 后台） | 预估费用（`ds-1214`） |
| --- | --- | --- | --- | --- |
| **Tier 1 · 轻量冒烟门禁** | 日常修 Bug / 小功能提交 | 该版本新增的 **4 题 `@pytest.mark.live`** + **对应外部基准 5 题金丝雀子集**（如 TB30 中 5 道高危题 / Polyglot 6 题） | 5–15 分钟 | **¥1–¥2** |
| **Tier 2 · 次版本正式验收** | 每次升小版本（`v0.60`、`v0.61`、`v0.62`） | 对应上表该版本专属的 **1 套外部权威基准（20–45 题）** + 4 题新增真 API | 40–90 分钟（后台自动跑，无需盯着） | **¥5–¥12** |
| **Tier 3 · 里程碑大考** | 每 3–4 个版本 / `v1.0.0` | **Terminal-Bench (73题) + Aider Polyglot (225题) + SWE-bench Pro (30题) + SWE-bench Verified (50题) + AgentDojo** | 过夜自动接力跑完 | **¥35–¥55** |

---

## 4. 外部基准执行铁律（4C4G 腾讯云防翻车指南）

1. **零宿主泄露隔离**：所有 Docker 容器评测必须使用零宿主卷挂载（`compose-overlay-isolated.yaml`），测试依赖镜像仅在 Verifier 阶段注入（Harbor `--ve`），Agent 阶段绝不可见参考解、隐藏测试或宿主机目录。
2. **4C4G 磁盘与内存防爆**：
   - 凡每题独立镜像的基准（Terminal-Bench 官方 43 题、SWE-bench Pro / Verified、Multi-SWE-bench），必须**按每波 5 题拆批执行**，并发 `-n 2 --n-concurrent-agents 2`，每波结束后自动 `docker image prune -af && docker builder prune -af`（不碰常驻业务容器），保证 60 GB 磁盘始终留有 ≥ 20 GB 空间；
   - 遇到明确声明 GPU（`gpus >= 1`）的题目透明剔除并在报告首页注明分母变化。
3. **诚实统计口径**：
   - 统一 Pass@1 严格按 `reward == 1.0 题数 / 全部纳入题目数` 计算，绝不剔除超时或异常题；
   - 单独标出 `PASS (timeout)` / `PASS (budget_exceeded)`、有效未缓存 Token、总 KV-Cache 命中率与实际费用，定向挑失败题复测绝不混入统一 Pass@1。
4. **必须保留五元组证据**：每次对外宣称的基准分数，均须保留 `git_commit` + `model` + `harness_profile` + `summary.json` + 脱敏 `report.md`，确保任何人可复现核对。
