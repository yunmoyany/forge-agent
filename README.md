# ForgeAgent

[![CI](https://github.com/yunmoyany/forge-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/yunmoyany/forge-agent/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/downloads/)
[![Version](https://img.shields.io/badge/version-v0.9.0-18181b.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-059669.svg)](LICENSE)

> **Observable, Sandboxed, HITL-Safe Coding & Debug AI Agent Harness**  
> 不依赖重型黑盒框架，从零手写的生产级 Python AI Agent 运行底座 + 可观测 Web 工作台。

完整系统设计与分层架构请参阅：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · 实测评测报告请参阅：[docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)。

---

## 架构总览

```mermaid
flowchart TB
    subgraph UI["交互层 (Interfaces)"]
        Web["Observable Web Workbench<br/>(SSE 流式 / HITL 审批 / Trace 瀑布图 / Diff & 回滚 / 评测面板)"]
        CLI["Terminal CLI<br/>(forge run / serve / eval / skills / sessions)"]
    end

    subgraph API["服务与治理层 (FastAPI + SSE)"]
        Rest["REST API & Replay-Buffered SSE"]
        Gov["Tenant RPM/TPM Rate Limiter (429) + Model Router & Circuit Breaker"]
    end

    subgraph Harness["核心代理底座 (Agent Harness)"]
        Loop["White-Box Async Loop<br/>(波次并发 / 预算与 Doom-Loop 熔断 / 优雅取消)"]
        Context["Context Engineering<br/>(冻结 KV-Cache 前缀 / FORGE.md / Spill-to-Disk / 两级压缩)"]
        Hooks["PreToolUse / PostToolUse Hooks<br/>(DENY > REQUIRE_APPROVAL > ALLOW / Plan-Only 物理只读)"]
        Approval["HITL ApprovalManager (asyncio.Future) & File Checkpoints (LIFO Rollback)"]
    end

    subgraph Ext["工具、扩展与隔离执行层"]
        Tools["Built-in Tools (read/write/edit/multi_edit/grep/bash) + AST 语法守卫"]
        MCP["Native MCP Client (Stdio & Streamable HTTP) + SKILL.md + Explorer Subagent"]
        Sandbox["LocalSandbox (路径防逃逸) / DockerSandbox (--network=none, cap-drop)"]
    end

    subgraph Data["持久化、可观测与评测"]
        SQLite["SQLite SessionStore (树状会话 Fork / File Checkpoints / Traces)"]
        OTel["OpenTelemetry GenAI Span Exporter (JSONL / OTLP HTTP)"]
        Eval["12-Task Concurrent Mini-SWE-Bench Runner (A/B 策略对比)"]
    end

    UI <--> API
    API <--> Harness
    Harness <--> Ext
    Harness --> Data
```

---

## 核心特性（v0.9.0）

- **白盒异步 Agent Loop（波次并发 + 优雅中断 + 全链路 OTel）**
  - 手写事件驱动主循环，支持**混合轮次段级波次并发调度**（同一轮连续只读工具自动 `asyncio.gather` 并发，变更/审批工具严格保序）；
  - 支持运行中途 `POST /api/runs/{run_id}/cancel` 优雅终止并无悬挂关闭 SSE（`run_cancelled`）；
  - 内置 `max_steps`、Token 预算与滑动窗口 **Doom-Loop 死循环自愈**，全类型 Span 100% 导出 OpenTelemetry GenAI 语义规范。
- **上下文工程 & 真实 KV-Cache 观测**
  - 会话级**冻结 `[Workspace Context]` 文件树与 `FORGE.md` / `AGENTS.md` 项目记忆前缀**，避免中途创建/编辑文件击穿 Prompt Cache；
  - 直接解析 DeepSeek `prompt_cache_hit_tokens` 与 OpenAI `cached_tokens`，在会话统计、Trace 瀑布图与评测面板实时展示 **KV-Cache 命中率（实测 84.6%–90.8%）** 与 **预估美元成本**；
  - 支持超大工具输出自动落盘（Spill-to-Disk）、**60% 压力门控两级自动压缩**，以及工作台手动 `/compact` 压缩。
- **安全护栏、Plan-Only 模式与事务级回滚**
  - `PreToolUse` 安全策略自动分类 `ALLOW / DENY / REQUIRE_APPROVAL`，高危写/执行操作通过 `asyncio.Future` 挂起协程并推送至 Web / CLI 人工审批（HITL）后无损恢复；
  - **Plan-Only 物理只读规划模式**：在 Hook 层强制拦截所有写文件与变更型 Shell 命令，仅允许只读排查与方案输出；
  - **事务级文件快照（File Checkpoints & LIFO Rollback）**：每次 `write_file` / `edit_file` / `multi_edit` 执行前在 SQLite 持久化变更前快照，支持单文件回滚或整轮 Run 逆序原子撤销；
  - **智能补丁与原子多处编辑**：`edit_file`（多级容错匹配）与 `multi_edit`（全成功或全回滚的原子多块编辑），修改 `.py` 后零成本执行 `ast.parse` 实时语法守卫。
- **双模式沙箱与自适应复杂度门控**
  - `LocalSandbox` 强制 `resolve_safe_path()` 防目录穿越与软链接逃逸；`DockerSandbox` 启用 `--network=none --cap-drop=ALL --security-opt=no-new-privileges` 及 CPU/内存/PID 限额；
  - 内置 **Adaptive Complexity Gating**：小仓库轻装省 Token，大仓库自动挂载 Skills 与物理只读 **Explorer Subagent**。
- **标准化扩展与一体化 Web 工作台**
  - 原生实现 JSON-RPC 2.0 **MCP Client（Stdio & Streamable HTTP）** 与 **`SKILL.md` 渐进式按需加载**；
  - Web 工作台集成对话流、树状会话 **Fork 分叉**、工作区文件浏览/代码搜索、Git & Checkpoint **Workspace Diff 视图**、Markdown 导出、Skills/MCP 管理与评测看板，采用无构建单页部署。
- **并发 Mini-SWE-Bench 评测与企业级治理**
  - 内置 **12 道**隔离沙箱 BugFix 评测题，支持 `--concurrency` 并发 A/B 对比评测与 Markdown 报告自动导出；
  - 多模型路由内置指数退避重试、主备 Fallback 与**熔断器（Circuit Breaker）**；内置租户级 RPM/TPM 令牌桶限流（HTTP `429`）与多阶段 `Dockerfile`。

---

## 快速开始

### 1. 安装依赖（推荐 `uv`）

```bash
git clone https://github.com/yunmoyany/forge-agent.git
cd forge-agent
uv venv
uv pip install -e ".[dev]"
```

### 2. 配置环境变量

```bash
cp .env.example .env
# 编辑 .env 填入 OPENAI_API_KEY / OPENAI_BASE_URL / FORGE_MODEL（兼容 DeepSeek / OpenAI / DashScope / Ollama 等）
# 如需离线零成本体验完整工作流，可设 FORGE_PROVIDER=mock
```

### 3. 启动可观测 Web 工作台

```bash
uv run forge serve --port 8000
# 浏览器打开 http://127.0.0.1:8000
```

### 4. 通过 CLI 修复内置示例仓库

```bash
# 使用真实模型（需配置 .env）
uv run forge run "运行 pytest 找出计算器里的所有 bug 并修复，确保测试全部通过" --workspace examples/buggy_calculator

# 离线零成本体验完整流程（含 HITL 审批演示）
uv run forge run "修复 bug" --workspace examples/buggy_calculator --provider mock
```

### 5. 运行自动化测试与并发 Mini-SWE-Bench 评测

```bash
# 运行全部 39 项单元测试与端到端集成测试
uv run pytest -v

# 查看 12 道内置 BugFix 评测题与 4 种策略
uv run forge eval list

# 3 路并发运行多策略 A/B 对比并导出 Markdown 报告
uv run forge eval run \
  --strategies baseline_react,full_harness,adaptive_harness \
  --concurrency 3 \
  --provider mock \
  --output docs/BENCHMARK_REPORT.md
```

### 6. Docker 容器化部署

```bash
docker build -t forge-agent:0.9.0 .
docker run -p 8000:8000 --env-file .env -v forge_data:/data forge-agent:0.9.0
```

---

## 真实大模型（`deepseek-chat`）评测结果

通过 Trace 诊断、**冻结 `[Workspace Context]` KV-Cache 前缀**、**60% 压力门控两级压缩**、**混合轮次波次并发**与**自适应复杂度门控（Adaptive Gating）**，在真实 `deepseek-chat` 上跑通 6 道代表性 Hard / 多文件 / 18 文件微服务 / 大日志落盘题 × 3 策略 = **18 轮 100% Pass@1**（完整报告见 [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)）：

| 策略（真实 `deepseek-chat` · 6 题 3 路并发） | Pass@1 | 平均步数 | 平均 Token | 真实 KV-Cache 命中率 | 总预估成本 | 平均耗时 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline ReAct** (`baseline_react`) | **100.0%** (6/6) | 5.17 | 12,789 | **84.6%** | `$0.0125` | 14.18 s |
| **Full ForgeAgent Harness** (`full_harness`) | **100.0%** (6/6) | 6.33 | 19,142 | **89.3%** | `$0.0168` | 16.72 s |
| **Adaptive Complexity Harness** (`adaptive_harness`) | **100.0%** (6/6) | **5.33** | **13,680 (-28.5% vs Full)** | **86.6%**（大仓 90.0%） | **`$0.0130` (-22.6% vs Full)** | **14.74 s** |

> 相比早期基线（平均 9.33 步 / 22,967 Token / 16.74 s），经过多轮观测驱动优化，单题真实成本压低至约 **\$0.002**；同时通过 `adaptive_harness` 避免了小仓库盲目挂载 Subagent/Skills 带来的冷启动负优化，在大仓库与复杂场景下保持完整扩展能力与 90% KV-Cache 命中率。

---

## 项目结构

```text
forge-agent/
├── forge_agent/
│   ├── core/          # Agent Loop、Context、Hooks、HITL Approval、Checkpoints、Router、RateLimit、OTel、Subagent
│   ├── tools/         # ToolRegistry 与内置工具（read/write/edit/multi_edit/grep/bash + AST 守卫）
│   ├── sandbox/       # LocalSandbox（路径防逃逸）与 DockerSandbox（最小权限隔离）
│   ├── mcp/           # 原生 JSON-RPC 2.0 MCP Client（Stdio & Streamable HTTP）与生命周期管理
│   ├── skills/        # SKILL.md 渐进式按需加载引擎
│   ├── eval/          # 12 题 Mini-SWE-Bench 隔离沙箱并发评测与报告生成
│   ├── storage/       # SQLite 树状会话、Fork、File Checkpoints 与 Trace 持久化
│   ├── api/           # FastAPI REST API + Replay-Buffered SSE 服务
│   ├── web/           # 零构建单页可观测 Web 工作台
│   └── cli.py         # Typer + Rich 命令行工具
├── skills/            # 内置 SKILL.md 技能库
├── examples/          # 示例 Buggy 仓库与零依赖参考 stdio MCP Server
├── tests/             # 39 项单元测试与端到端集成测试
└── docs/              # 架构文档与评测报告
```

## License

本项目采用 [MIT License](LICENSE) 开源。
