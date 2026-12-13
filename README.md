# ForgeAgent

[![CI](https://github.com/yunmoyany/forge-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/yunmoyany/forge-agent/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/downloads/)
[![Version](https://img.shields.io/badge/version-v0.33.0-18181b.svg)](pyproject.toml)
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
        Eval["16-Task Concurrent Mini-SWE-Bench Runner (A/B 策略对比)"]
    end

    UI <--> API
    API <--> Harness
    Harness <--> Ext
    Harness --> Data
```

---

## 核心特性（v0.33.0）

- **白盒异步 Agent Loop（波次并发 + 多模式 Stuck Detector + 优雅中断 + 全链路 OTel）**
  - 手写事件驱动主循环，支持**混合轮次段级波次并发调度**（同一轮连续只读工具自动 `asyncio.gather` 并发，变更/审批工具严格保序）、**原生 `reasoning_content` 深度思考链实时流式透传与折叠展示**（兼容 DeepSeek-R1 / QwQ / o3 / OpenRouter）以及 **`run_bash` 实时逐行流式终端输出**（`tool_output_delta`）；
  - 支持运行中途 `POST /api/runs/{run_id}/cancel` 优雅终止并无悬挂关闭 SSE（`run_cancelled`），并支持运行中**后续消息自动排队发送**；
  - 吸收 OpenHands 范式实现多模式 **Stuck Detector**（`repeat_action` / `repeat_error` / `ping_pong`），采用两阶段恢复（自愈纠偏提示 → `status="stuck"` 优雅熔断），全类型 Span 100% 导出 OpenTelemetry GenAI 语义规范。
- **上下文工程、AST Repo Map & 真实 KV-Cache 观测**
  - 吸收 Aider 范式内置零原生依赖 **AST Repo Map（`repomap.py`）** 与 **`.gitignore` / `.forgeignore` 统一过滤引擎（`ignore.py`）**：Python `ast` + JS/TS/Go/Rust/Java 结构提取 + `mtime` 缓存 + 跨文件引用排序，并贯穿 Repo Map、`glob_files`、`grep_search` 与工作区文件浏览自动跳过构建产物与噪声目录；
  - 会话级**冻结 `[Workspace Context]` 文件树、AST Repo Map 与两级跨会话记忆（全局 `~/.forge/FORGE.md` + 项目 `FORGE.md` / `AGENTS.md`，搭配自主沉淀工具 `memory_write`）**，避免中途编辑击穿 Prompt Cache；对接 Anthropic Claude / OpenRouter 时自动注入显式 **`cache_control: {"type": "ephemeral"}`** 缓存断点并解析 `cache_read_input_tokens`；
  - 支持统一 **`@` 上下文引用提供器**：`@file`、`@file:start-end`、**`@git`（分支/状态/近期提交）、`@diff`（当前未提交 Diff）、`@problems`（静态诊断报错）、`@map`（AST 符号地图）**，统一在尾部按需注入不破坏前缀缓存；
  - 直接解析 DeepSeek `prompt_cache_hit_tokens` 与 OpenAI `cached_tokens`，在顶栏**上下文占用仪表盘 + `/context` 分项 Token 透视浮层**（系统/工作区/对话/工具/摘要五色堆叠条）、Trace 瀑布图与独立 `/eval` 评测工作台实时展示 **KV-Cache 命中率（实测 84.6%–90.8%）** 与 **预估美元成本**；
  - 支持超大工具输出自动落盘（Spill-to-Disk）、**60% 压力门控两级自动压缩（LLM 结构化语义摘要 + 规则容灾回退）**、**上下文超限自动应急压缩与无缝重试自愈（`context_length_exceeded` Recovery）**、**工具调用畸形 JSON 容错修复与结构化自纠偏反馈**、手动 `/compact [focus]` 与跨压缩持久化的 **`todo_write` 结构化任务清单**。
- **PreToolUse / PostToolUse / Stop 全链路确定性钩子、细粒度权限与双重回滚**
  - `PreToolUse` 安全策略支持**四档本地权限模式（`请求审查 strict` / `默认 default` / `自动 auto` / `Turbo`）**、**全链路敏感凭证自动脱敏引擎（`redaction.py`：在工具输出进入 LLM 上下文、SQLite、OTel Span 与导出 HTML 回放前自动脱敏 API Key / GitHub / AWS / 私钥 / Bearer / URL 密码）**、**无 Shell 注入只读 `git_inspect` 工具**（支持 `status`/`diff`/`log`/`show`/`branch`，Plan/Ask/Debug 模式直通）与**引号感知 Shell 命令子句拆分校验（`parse_shell_command`）**，对 `&&` / `||` / `;` / `|` 逐条独立校验，严防 `pytest && rm` / `$(...)` / `cat .env` / `curl|bash` 绕过；支持 `.forge/permissions.json` 通配符细粒度规则与审批卡一键「始终允许此类」；
  - `PostToolUse` & **`Stop` 完成门禁钩子**（`post_hooks.py`）+ **LSP / 静态诊断与符号导航（`diagnostics.py`、`symbols.py`）**：内置零依赖 Python AST 未定义符号/语法诊断并自动发现本机 `ruff` / `pyright` / `tsc`，提供按需 **`lsp_diagnostics`** 与 **`code_symbols`（定义跳转 / 全库引用查找）**只读工具，并在每次文件变更后自动把精准行列号报错反馈给模型；配置 **`Stop` 门禁钩子**后，Agent 准备结束前自动执行验收命令（如 `pytest -q`），不通过则阻断结束并要求当轮自愈；
  - **后台终端进程管理**：支持 `run_bash(background=True)` 启动常驻服务/构建，搭配 `process_output` / `process_kill` 工具，并在任务结束或取消时自动清理孤儿进程；
  - **双重事务级回滚**：文件级快照（`File Checkpoints` + LIFO Rollback）+ 独立 **Shadow Git 影子仓库整库快照（`shadow_git.py`）**，不污染真实 `.git` 历史即可一键恢复包括 `run_bash` 脚本副作用在内的全部工作区变更；
  - **智能补丁、原子多文件 Patch 与 Stale Read 冲突保护**：`edit_file`（多级容错匹配）、`multi_edit`（单文件原子多块编辑）、**`apply_patch`（多文件 Unified Diff 全校验原子补丁 + 全文件事务级 Checkpoint 快照与一键 LIFO 回滚）**，并内置 **Stale Read Guard**（基于 `mtime + sha256` 阻止覆盖外部并发修改）；`grep_search` 优先调用原生 **`ripgrep (rg)`** 多线程搜索并自动无缝降级纯 Python。
- **双模式沙箱、多工作模式、条件规则与自适应门控**
  - `LocalSandbox` 强制 `resolve_safe_path()` 防目录穿越与软链接逃逸；`DockerSandbox` 启用 `--network=none --cap-drop=ALL --security-opt=no-new-privileges` 及 CPU/内存/PID 限额，并支持**会话级常驻复用容器池（`DockerSandboxPool` + `docker exec` + 空闲超时自动回收）**；
  - 内置 **多专业工作模式（`Code` / `Plan` / `Debug` / `Ask` + `.forge/modes.json` 自定义模式）** 与 **条件触发规则（`.forge/rules/*.md`）**：支持按 `globs` 路径通配符与 `keywords` 关键词动态在尾部按需注入规范（`alwaysApply` 冻结入前缀，零击穿 KV-Cache）；
  - 内置 **Adaptive Complexity Gating**：小仓库轻装省 Token，大仓库自动挂载 Skills、物理只读 **Explorer Subagent（`delegate_explore`）**与**通用编码子代理 `WorkerSubagent`（`delegate_task`，支持 `use_worktree=True` 绑定独立 Git Worktree 隔离开发）**；所有子代理的 Prompt/Completion/Cached Token 与美元成本实时汇总进主循环与预算熔断护栏。
- **标准化扩展与解耦式 Web 工作台（`/` 与 `/eval`）**
  - 原生实现 JSON-RPC 2.0 **MCP Client（Stdio & Streamable HTTP）**，完整支持 **Tools + Resources（自动挂载只读 `mcp_read_resource` 工具）+ Prompts（自动映射 `/mcp__<server>__<prompt>` 斜杠命令）**，搭配 **`SKILL.md` 渐进式按需加载（支持 L3 `references/`/`scripts/`/`templates/` 目录包资源读取与一键目录安装）**及 **Goose 风格参数化多阶段 YAML Recipes 工作流（`forge recipe run`，支持阶段间确定性 `verify_cmd` 门禁与失败自动 `max_retries` 回传自愈）**；
  - 面向日常研发的 `/` 主工作台集成统一单轮对话流、零弹窗新建对话、**多模态截图粘贴/上传（Vision 协议）**、**`.forge/commands/*.md` 自定义斜杠指令模板（含 `$ARGUMENTS` 展开）**、**SQLite 标题+正文全文会话搜索（带命中摘要）**、**单文件自包含 HTML 交互式轨迹回放导出（`?format=html`）**、侧栏置顶/归档/分叉菜单、工作区文件/全文代码搜索/AST 符号地图/Git Worktree 切换/**Hunk 级局部 Diff 审阅（单块撤销 + 选中改动块评论发回 Agent）**、Skills 与 MCP 双列画廊以及全局设置中心（含**全局用量成本汇总**、**单次美元预算熔断**与**后台标签页审批/完成提醒**）；独立评测工作台解耦部署在 `/eval`，CLI 完整支持 **交互式多轮 REPL（`forge chat`）**、**YAML Recipes（`forge recipe run`）** 与 **`--headless` / `--output-format json|stream-json` / `--bare` / `stdin` 管道**接入 CI/CD。
- **跨语言并发 Mini-SWE-Bench 评测与企业级治理**
  - 内置 **16 道**隔离沙箱跨语言 BugFix 评测题（13 Python + 3 JavaScript/Node.js，含异步单飞并发缓存与多文件状态机 Hard 题，**100% 题目配备独立隐藏边界测试 `hidden_tests`**，`clean-workspace-v1` 独立判分 + 自动失败根因归因 `stuck_loop` / `patch_error` / `location_error` / `syntax_error` / `tests_failed`），支持 `--concurrency` 并发 A/B 对比评测、`forge eval rotate` 全池不重复轮换评测与 Markdown 报告自动导出；CI 接入 Node 22 Actions + `ruff` 静态检查与双版本 Python 零警告回归门禁；
  - 多模型路由内置**智能错误分级路由（`401/402/403/404` 零等待秒切备用并即时熔断、上下文超限直通压缩自愈、`429` 自动遵循 `Retry-After`）**、指数退避重试、主备 Fallback 与**熔断器（Circuit Breaker）**；SSE 流式通道支持 **`id:` 序号 + `Last-Event-ID` 断线续传、15s `: keepalive` 保活心跳与有界内存通道清理**；FastAPI `lifespan` 停机自动取消在途任务并清理全部后台子进程/Docker 容器/MCP 连接；`web_fetch` 内置**跳转前逐跳 SSRF 拦截（`follow_redirects=False`）+ 2 MB 流式字节上限**；SQLite 开启一次性 WAL + `busy_timeout=10s` + 全链路复合索引；`ContextManager` 内置**工具调用配对净化器**，`read_file`/`edit_file` 内置二进制与超大文件安全护栏；内置租户级 RPM/TPM 令牌桶限流（HTTP `429`）与多阶段 `Dockerfile`。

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
# 编辑 .env 填入云端 API Key（DeepSeek / OpenAI / Anthropic / OpenRouter / DashScope 等）
# 或配置本地 OpenAI 兼容端点（Ollama: http://localhost:11434/v1 · vLLM · LM Studio）
# 注：ForgeAgent 坚持全真 API 驱动，不包含离线模拟（mock）模型
```

### 3. 启动可观测 Web 工作台

```bash
uv run forge serve --port 8000
# 浏览器打开 http://127.0.0.1:8000
```

### 4. 通过 CLI 修复内置示例仓库

```bash
# 使用已配置的云端 API Key 或本地 OpenAI 兼容模型（支持 --plan 只读规划与 --resume 续聊）
uv run forge run "运行 pytest 找出计算器里的所有 bug 并修复，确保测试全部通过" --workspace examples/buggy_calculator

# 一键环境体检 & 终端查看 AST 符号地图
uv run forge doctor
uv run forge map examples/buggy_calculator
```

### 5. 运行自动化测试与并发 Mini-SWE-Bench 评测

判分协议 `clean-workspace-v1`：Agent 在工作目录里用可见测试调试。最终评分在另一个临时目录进行：只带入题目声明的业务模块，其余文件从题库原样恢复，并同时执行全部 14 道题的独立隐藏边界测试（`hidden_tests`）；新增测试、配置和缓存不进入判分目录。这是**测试来源隔离**，不是对不受信任代码的进程隔离。

```bash
# 1. 运行确定性组件与独立判题器测试（不消耗 Token）
uv run pytest -v -m "not live"

# 2. 运行真实 LLM 端到端测试（自动读取 .env / OPENAI_API_KEY / 本地 Ollama / .forge/llm_config.json；内置 Python + JS 轮换抽题）
uv run pytest -v -m live

# 3. 持续不重复轮换评测（每轮自动从未测题池抽取新题，跑完 14 题自动开启下一轮）
uv run forge eval rotate --count 4 --strategies adaptive_harness --concurrency 4

# 4. 查看 16 道内置跨语言 BugFix 评测题（13 Python + 3 JS）与 4 种策略
uv run forge eval list

# 5. 使用真实云端或本地 API 3 路并发运行多策略 A/B 对比并导出 Markdown 报告
uv run forge eval run \
  --strategies baseline_react,full_harness,adaptive_harness \
  --concurrency 3 \
  --model deepseek-chat \
  --output benchmark-report.md
```

### 6. Docker 容器化部署

```bash
docker build -t forge-agent:0.15.0 .
docker run -p 8000:8000 --env-file .env -v forge_data:/data forge-agent:0.15.0
```

---

## 真实大模型（`deepseek-chat`）14 题跨语言评测结果（`clean-workspace-v1`）

在最新统一装配底座与 **`clean-workspace-v1` 独立判分 + 100% 隐藏边界测试（`hidden_tests`）** 协议下，使用真实 `deepseek-chat` 4 路并发跑通全部 **14 道跨语言 BugFix 题（12 Python + 2 JavaScript/Node.js）** × 2 策略 = **28 轮 100% Pass@1**（完整逐题矩阵见 [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)）：

| 策略（真实 `deepseek-chat` · 全 14 题跨语言 4 路并发） | Pass@1 | 平均步数 | 平均 Token | 真实 KV-Cache 命中率 | 总预估成本 | 平均耗时 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline ReAct** (`baseline_react`) | **100.0%** (14/14) | 5.79 | 22,161 | **90.5%** | `$0.0392` | 9.36 s |
| **Adaptive Complexity Harness** (`adaptive_harness`) | **100.0%** (14/14) | **4.50 (-22.3%)** | **18,030 (-18.6%)** | **91.3%** | **`$0.0320` (-18.4%)** | **8.05 s (-14.0%)** |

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
