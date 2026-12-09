# ForgeAgent

[![CI](https://github.com/yunmoyany/forge-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/yunmoyany/forge-agent/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/downloads/)
[![Version](https://img.shields.io/badge/version-v0.19.0-18181b.svg)](pyproject.toml)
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
        Loop["White-Box Async Loop<br/>(波次并发 / 多模式 Stuck Detector / 优雅取消)"]
        Context["Context Engineering<br/>(AST Repo Map / 冻结 KV-Cache 前缀 / FORGE.md / 两级压缩)"]
        Hooks["PreToolUse & PostToolUse Hooks<br/>(通配符权限规则 / Plan-Only / 自动语法与自定义校验钩子)"]
        Approval["HITL Approval (Always Allow) · TodoWrite · File Checkpoints"]
    end

    subgraph Ext["工具、扩展与隔离执行层"]
        Tools["Built-in Tools (read/write/edit/multi_edit/grep/glob_files/repo_map/todo_write/web_fetch/bash)"]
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

## 核心特性（v0.19.0）

- **白盒异步 Agent Loop（波次并发 + 多模式 Stuck Detector + 优雅中断 + 全链路 OTel）**
  - 手写事件驱动主循环，支持**混合轮次段级波次并发调度**（同一轮连续只读工具自动 `asyncio.gather` 并发，变更/审批工具严格保序）、**原生 `reasoning_content` 深度思考链实时流式透传与折叠展示**（兼容 DeepSeek-R1 / QwQ / o3 / OpenRouter）以及 **`run_bash` 实时逐行流式终端输出**（`tool_output_delta`）；
  - 支持运行中途 `POST /api/runs/{run_id}/cancel` 优雅终止并无悬挂关闭 SSE（`run_cancelled`），并支持运行中**后续消息自动排队发送**；
  - 吸收 OpenHands 范式实现多模式 **Stuck Detector**（`repeat_action` / `repeat_error` / `ping_pong`），采用两阶段恢复（自愈纠偏提示 → `status="stuck"` 优雅熔断），全类型 Span 100% 导出 OpenTelemetry GenAI 语义规范。
- **上下文工程、AST Repo Map & 真实 KV-Cache 观测**
  - 吸收 Aider 范式内置零原生依赖 **AST Repo Map（`repomap.py`）** 与 **`.gitignore` / `.forgeignore` 统一过滤引擎（`ignore.py`）**：Python `ast` + JS/TS/Go/Rust/Java 结构提取 + `mtime` 缓存 + 跨文件引用排序，并贯穿 Repo Map、`glob_files`、`grep_search` 与工作区文件浏览自动跳过构建产物与噪声目录；
  - 会话级**冻结 `[Workspace Context]` 文件树、AST Repo Map 与 `FORGE.md` / `AGENTS.md` 项目记忆前缀**，避免中途编辑击穿 Prompt Cache；
  - 直接解析 DeepSeek `prompt_cache_hit_tokens` 与 OpenAI `cached_tokens`，在顶栏**上下文占用仪表盘 + `/context` 分项 Token 透视浮层**（系统/工作区/对话/工具/摘要五色堆叠条）、Trace 瀑布图与独立 `/eval` 评测工作台实时展示 **KV-Cache 命中率（实测 84.6%–90.8%）** 与 **预估美元成本**；
  - 支持超大工具输出自动落盘（Spill-to-Disk）、**60% 压力门控两级自动压缩（LLM 结构化语义摘要 + 规则容灾回退）**、手动 `/compact [focus]` 与跨压缩持久化的 **`todo_write` 结构化任务清单**。
- **PreToolUse / PostToolUse / Stop 全链路确定性钩子、细粒度权限与双重回滚**
  - `PreToolUse` 安全策略支持**四档本地权限模式（`请求审查 strict` / `默认 default` / `自动 auto` / `Turbo`）**与**引号感知 Shell 命令子句拆分校验（`parse_shell_command`）**，对 `&&` / `||` / `;` / `|` 逐条独立校验，严防 `pytest && rm` / `$(...)` / `cat .env` / `curl|bash` 绕过；支持 `.forge/permissions.json` 通配符细粒度规则与审批卡一键「始终允许此类」；
  - `PostToolUse` & **`Stop` 完成门禁钩子**（`post_hooks.py`）：每次文件变更后自动校验 Python AST / JSON / TOML 语法并运行自定义检查；配置 **`Stop` 门禁钩子**后，Agent 准备结束前自动执行验收命令（如 `pytest -q`），不通过则阻断结束并要求当轮自愈；
  - **后台终端进程管理**：支持 `run_bash(background=True)` 启动常驻服务/构建，搭配 `process_output` / `process_kill` 工具，并在任务结束或取消时自动清理孤儿进程；
  - **双重事务级回滚**：文件级快照（`File Checkpoints` + LIFO Rollback）+ 独立 **Shadow Git 影子仓库整库快照（`shadow_git.py`）**，不污染真实 `.git` 历史即可一键恢复包括 `run_bash` 脚本副作用在内的全部工作区变更；
  - **智能补丁与原子多处编辑**：`edit_file`（多级容错匹配）与 `multi_edit`（全成功或全回滚的原子多块编辑）。
- **双模式沙箱与自适应复杂度门控**
  - `LocalSandbox` 强制 `resolve_safe_path()` 防目录穿越与软链接逃逸；`DockerSandbox` 启用 `--network=none --cap-drop=ALL --security-opt=no-new-privileges` 及 CPU/内存/PID 限额；
  - 内置 **Adaptive Complexity Gating**：小仓库轻装省 Token，大仓库自动挂载 Skills 与并行化物理只读 **Explorer Subagent**（`read_file` / `grep_search` / `glob_files` / `repo_map` 同轮并发执行）。
- **标准化扩展与解耦式 Web 工作台（`/` 与 `/eval`）**
  - 原生实现 JSON-RPC 2.0 **MCP Client（Stdio & Streamable HTTP）** 与 **`SKILL.md` 渐进式按需加载**；
  - 面向日常研发的 `/` 主工作台集成统一单轮对话流、零弹窗新建对话、**多模态截图粘贴/上传（Vision 协议）**、**`.forge/commands/*.md` 自定义斜杠指令模板（含 `$ARGUMENTS` 展开）**、**SQLite 标题+正文全文会话搜索（带命中摘要）**、侧栏置顶/归档/分叉菜单、工作区文件/全文代码搜索/AST 符号地图/Git Worktree 切换/变更审阅、Skills 与 MCP 双列画廊以及全局设置中心（含**全局用量成本汇总**与**单次美元预算熔断**）；独立评测工作台解耦部署在 `/eval`，CLI 完整支持 **`--headless` / `--output-format json|stream-json` / `--bare` / `stdin` 管道**接入 CI/CD。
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

# 离线零成本体验完整流程（含 HITL 审批演示；支持 --plan 只读规划与 --resume 续聊）
uv run forge run "修复 bug" --workspace examples/buggy_calculator --provider mock

# 一键环境体检 & 终端查看 AST 符号地图
uv run forge doctor
uv run forge map examples/buggy_calculator
```

### 5. 运行自动化测试与并发 Mini-SWE-Bench 评测

```bash
# 运行全部 71 项离线单元测试与端到端集成测试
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
docker build -t forge-agent:0.15.0 .
docker run -p 8000:8000 --env-file .env -v forge_data:/data forge-agent:0.15.0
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
│   ├── core/          # Agent Loop、Context、AST RepoMap、StuckDetector、Pre/Post Hooks、Permissions、HITL、Checkpoints、Router、OTel
│   ├── tools/         # ToolRegistry 与内置工具（read/write/edit/multi_edit/grep/repo_map/todo_write/bash）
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
├── tests/             # 56 项单元测试与端到端集成测试
└── docs/              # 架构文档与评测报告
```

## License

本项目采用 [MIT License](LICENSE) 开源。
