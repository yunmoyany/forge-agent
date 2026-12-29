# ForgeAgent 架构设计文档

> **项目定位**：面向工程实践的 **可观测、带安全沙箱、事务回滚与人工审批（HITL）的自研 AI Agent Harness**（当前版本：`v0.70.0`）。
> **设计哲学**：拒绝重型黑盒框架，显式掌控每一层——**Loop、Context、Tools、Hooks、Sandbox、Storage、Governance 与 Evaluation**。

---

## 1. 整体分层架构

```mermaid
flowchart TB
    subgraph UI["交互层 (Interfaces)"]
        Web["Observable Web Workbench (/) & Decoupled Eval Studio (/eval)<br/>(深浅色主题 / 动态工作模式 / Ctrl+K 命令面板 / Skills & MCP 双列画廊 / Hunk Diff)"]
        Desktop["Tauri 2 Desktop App (Windows & Linux)<br/>(原生窗口 + PyInstaller 后端 Sidecar + 进程树清理)"]
        CLI["Terminal CLI<br/>(forge run / run --remote / chat / serve / doctor / map / recipe / eval / skills / sessions / plugin / schedule / audit / ci)"]
    end

    subgraph API["服务与治理层 (FastAPI + SSE)"]
        Rest["REST API & Security Guard<br/>(Host DNS-Rebinding 防护 / CSRF Origin 拦截 / Bearer FORGE_API_TOKEN / 租户日费用配额 429 / Recipes / Schedules / Plugins / Audit API)"]
        SSE["Replay-Buffered SSE Event Stream<br/>(Last-Event-ID 续传 + 15s Keepalive + Typed AgentEvent)"]
        Gov["Governance & Providers<br/>(AES-256-GCM 多供应商密钥库 + Tenant RPM/TPM 限流 + 日费用配额 + 哈希链审计账本 + ModelRouter 熔断与 Fallback)"]
    end

    subgraph Harness["核心代理底座 (Agent Harness)"]
        Loop["AgentHarness Loop<br/>(波次并发 / 多模式 Stuck Detector / 失败反思 / 步数护栏 / 优雅取消)"]
        Context["Context Engineering<br/>(AST Repo Map / @file 展开 / 冻结 KV-Cache 前缀 / FORGE.md / 两级压缩 / 情景记忆召回)"]
        Hooks["PreToolUse & PostToolUse Hooks<br/>(通配符权限规则 / Plan-Only / 自动语法与自定义校验钩子 / 编辑后增量诊断)"]
        Approval["HITL Approval (Always Allow) · TodoWrite · File Checkpoints (LIFO Rollback) · Shadow Git"]
        LLM["LLM Adapter<br/>(OpenAI-Compatible Cloud & Local Async Streaming / 按角色多模型路由 / Cache Usage 解析)"]
    end

    subgraph Execution["工具、扩展与隔离执行层"]
        Registry["Tool Registry & Dispatch Map<br/>(read/write/edit/multi_edit/apply_patch/grep/glob/repo_map/codebase_search/code_symbols/lsp_diagnostics/browser_inspect/git_inspect/web_fetch/bash/process_*/MCP/Skills/Explorer/Worker)"]
        Intel["Semantic Code Intelligence<br/>(真 LSP JSON-RPC 2.0 Client / 混合 FTS5+PageRank 持久代码索引 / AST 调用图与影响面)"]
        Browser["Local Interactive Browser Self-Check<br/>(browser_session.py: loopback 同源策略 / Console+Network 抓取 / 截图自查 / 生命周期回收)"]
        Plugins["Unified Plugin Bundles<br/>(forge-plugin.json / 安全审计门禁 / CLI·REST·Web 与运行时挂载)"]
        Scheduler["Persistent Cron Scheduler<br/>(SQLite 作业与运行历史 / 预算硬熔断 / 防重叠 / 重启恢复)"]
        Local["LocalSandbox<br/>(路径逃逸防护 + 进程树强杀 + 敏感环境变量擦除 + 流式分块读取)"]
        Docker["DockerSandboxPool<br/>(--network=none / cap-drop=ALL / 常驻复用池 / 超时容器强杀)"]
    end

    subgraph Persist["持久化、可观测与评测"]
        SQLite["SQLite SessionStore<br/>(WAL · Sessions/Fork · Encrypted Providers · Messages+Reasoning · Traces · Checkpoints · audit_log 哈希链 · scheduler · episodic_memories FTS5 · usage_ledger)"]
        OTel["OTelSpanExporter<br/>(OpenTelemetry GenAI JSONL / OTLP HTTP)"]
        Eval["Evaluation & Ablation<br/>(Mini-SWE-Bench EvalRunner · 154 题 @pytest.mark.live 真 API 套件 · Harbor 成对消融 summarize_harbor_run.py --compare-json · 本地定位对比 eval_localization_v69.py)"]
    end

    Web <--> Rest
    Desktop <--> Rest
    Web <-- SSE --> SSE
    CLI <--> Loop
    Rest <--> Gov
    Gov <--> Loop
    Loop --> SSE
    Loop <--> LLM
    Loop <--> Context
    Loop <--> Hooks
    Hooks <--> Approval
    Loop <--> Registry
    Registry --> Local
    Registry --> Docker
    Registry --> Intel
    Registry --> Browser
    Registry --> Plugins
    Plugins --> Scheduler
    Scheduler --> Loop
    Scheduler --> SQLite
    Loop <--> SQLite
    Loop --> Gov
    Loop --> OTel
    Eval --> Loop
```

---

## 2. 核心工程设计

### 2.1 透明可控的异步 Agent Loop（波次并发与可靠性兜底）
- **核心循环**：`组装上下文 → 流式调用 LLM → 无 tool_calls 则完成 → 段级波次调度（连续只读工具 asyncio.gather 并发，变更/审批工具保序）→ PreToolUse Hook →（高危操作挂起等待 HITL 审批）→ 编辑前快照 → 执行 Tool → PostToolUse + 输出截断 → 写 Trace/OTel & 持久化 → 下一轮`。
- **可靠性兜底**：
  1. `max_steps` 步数上限与 `max_total_tokens` 预算熔断；
  2. **Doom-Loop 检测**：对 `(tool_name, normalized_args)` 做滑动窗口签名统计，连续重复调用时自动注入反思提示（Reflection Nudge）迫使模型切换路径；
  3. **优雅取消**：支持 `POST /api/runs/{run_id}/cancel` 随时中断运行，安全释放协程并发送 `run_cancelled` 结束 SSE 流。

### 2.2 上下文工程与真实 KV-Cache 优化
1. **会话级冻结静态前缀**：`SYSTEM_PROMPT`、工具 Schema、按字母排序的 `SKILL.md` L1 目录、`[Workspace Context]` 首次文件树快照以及自动发现的 `FORGE.md` / `AGENTS.md` 项目记忆固定在静态前缀，运行中途写文件不会改动前缀字节，避免 Prompt Cache 击穿。
2. **真实缓存命中与成本观测**：直接解析 DeepSeek `prompt_cache_hit_tokens` 与 OpenAI `prompt_tokens_details.cached_tokens`，贯穿 Trace Span、会话统计与评测报告。
3. **工具大输出截断落盘（Spill-to-Disk）**：当 `run_bash` 或 `grep_search` 输出超过阈值（默认 4,000 字符），完整原文自动写入 `.forge/tool_outputs/<call_id>.txt`，上下文仅保留首尾预览与路径，引导模型通过 `read_file(start_line, end_line)` 按需精读。
4. **压力门控两级压缩（Two-Tier Compaction）与手动 `/compact`**：仅在估算上下文达到预算阈值 60% 时启动 Tier-1 过期工具输出裁剪（避免短任务提前破坏前缀缓存）；达到 100% 阈值或用户手动触发 `/compact` 时，在安全消息边界执行 Tier-2 结构化工程状态摘要。

### 2.3 安全策略、HITL、Plan-Only 与事务回滚
- **双层隔离**：
  - `LocalSandbox`：强制 `resolve_safe_path()` 校验，禁止路径穿越（`..`、软链接或同前缀兄弟目录逃逸），子进程自动继承虚拟环境 `PATH` 并设 `PYTHONUTF8=1`、`PYTHONDONTWRITEBYTECODE=1`。
  - `DockerSandbox`：基于容器隔离执行命令，启用 `--network=none --cap-drop=ALL --security-opt=no-new-privileges --memory=512m --cpus=1 --pids-limit=128`。
- **PreToolUse 安全分类器（`DENY > REQUIRE_APPROVAL > ALLOW`）**：
  - `DENY`：直接拦截毁灭性命令（如 `rm -rf /`）及敏感凭证文件（`.env`、私钥）；开启 **Plan-Only 模式**后物理拦截所有写文件与变更型 Shell 命令。
  - `REQUIRE_APPROVAL`：存在副作用的操作挂起当前协程（`asyncio.Future`），通过 SSE 推送审批卡片至 Web/CLI，用户 Approve/Reject 后原状态无损恢复。
  - `ALLOW`：只读工具（`read_file`、`grep_search`、MCP `readOnlyHint` 工具）及白名单安全命令自动放行。
- **事务级文件快照（File Checkpoints & LIFO Rollback）**：每次写/编辑前在 SQLite 保存文件变更前快照（含新建文件标记），支持单文件回滚或整轮 Run 逆序（LIFO）原子撤销。

### 2.4 智能补丁与标准化扩展（MCP / Skills / Explorer Subagent）
- **高杠杆内置工具**：`read_file`、`write_file`、`edit_file`（精确 → CRLF/LF 归一化 → 去尾空白块三级容错匹配）、`multi_edit`（多块原子编辑，任一不匹配全量中止）、`grep_search`、`run_bash`；所有 `.py` 编辑后自动执行 `ast.parse` 零成本语法校验。
- **原生 MCP Client**：完整实现 JSON-RPC 2.0 握手协议，支持 `Stdio` 与 `Streamable HTTP`（含 `Mcp-Session-Id` 与 SSE 响应解析），远程工具动态挂载到 `ToolRegistry`，主循环零改动。
- **`SKILL.md` 渐进式按需加载**：L1 仅注入极简目录，L2 由 `load_skill` 按需加载正文，降低常驻上下文开销。
- **物理只读 Explorer Subagent & 自适应门控**：子代理在物理上仅注册只读工具且运行在隔离上下文中；`Adaptive Complexity Gating` 按仓库文件规模决定是否挂载扩展，避免小仓库冷启动开销。

### 2.5 可观测性、树状会话与企业级治理
- **Replay-Buffered SSE & Trace 瀑布图**：`POST /runs` 产生的事件写入带重放缓冲的 Fan-Out 通道，消除前端建连竞态丢消息问题；每个 Span 落盘 SQLite 并同步导出 OpenTelemetry GenAI 规范（JSONL / OTLP HTTP）。
- **树状会话与工作区工作台**：支持任意历史消息节点一键 **Fork 分叉**、工作区文件树与全文搜索、Git & Checkpoint 双源 Diff 对比、Markdown 会话导出。
- **高可用与限流治理**：`ModelRouterClient` 内置指数退避重试、主备 Fallback 与**熔断器（Circuit Breaker）**；`TenantRateLimiter` 基于单调时钟双令牌桶实现租户级 RPM/TPM 限流（HTTP `429` + `Retry-After`）。

### 2.6 语义代码智能：真 LSP JSON-RPC 2.0 与混合持久代码索引（v0.63 / v0.64）
- **真 LSP 引擎（`forge_agent/lsp/client.py`、`manager.py`）**：异步 JSON-RPC 2.0 客户端，支持 `Content-Length` 分帧、`initialize`/`initialized` 握手、`didOpen`/`didChange` 增量同步、`textDocument/definition`、`references`、`hover`、`rename` 预览与 `publishDiagnostics` 收集；`code_symbols` 向后兼容扩展 `mode="hover" | "definition" | "references" | "rename_preview"`，并回退到 AST 引擎。
- **混合代码索引（`forge_agent/core/code_index.py`）**：SQLite 持久索引（`<data_dir>/indexes/<sha1(workspace)[:16]>.db`）保存 AST/正则分块、FTS5 BM25 全文检索、符号引用图与 PageRank 核心度分数；`codebase_search` 在查询前自动增量同步并输出 `file:start-end`、符号、分数、PageRank 与脱敏片段；索引文件仅存放在数据目录，用户仓库保持干净。
- **`repo_map` 与调用影响面**：`repo_map` 保留查询优先排序并接入 PageRank 权重；`code_symbols` 的 `definitions`/`callers`/`impact` 模式在单次内存索引上完成 2 跳调用图与测试文件关联。

### 2.7 交互式浏览器自查与多模态调试（v0.65）
- `forge_agent/core/browser_session.py` 提供本地同源受限的 Playwright 会话管理（`BrowserSession` / `BrowserSessionManager`）：仅允许访问 loopback 目标、抓取 Console 与 Network 错误、按需截图并把图像块回传给多模态模型；会话空闲回收、进程树清理、敏感信息脱敏与策略拦截路径均写入审计/追踪。未安装 Playwright 时以明确的降级错误返回，不影响其他工具。

### 2.8 统一插件包体系与安全审计门禁（v0.66）
- `forge_agent/core/plugins.py` 定义 `forge-plugin.json` 清单规范，可打包 Skills、Modes、Commands、Recipes、MCP 配置与 Hooks；安装前执行静态安全审计门禁（路径穿越、可执行 Hook、敏感文件、远程来源等风险项），支持签名/哈希校验、启停持久化与 CLI `forge plugin`、REST `/api/plugins*` 与 Web 插件中心。

### 2.9 持久化定时自治调度器（v0.67）
- `forge_agent/core/scheduler.py` 以 SQLite 表持久化 cron 作业、运行历史与预算状态：支持 5 字段 cron 解析、`recipe` / `ci_review` / `prompt` 三类作业、单作业 `max_cost_usd` 硬熔断、重叠运行防护、失败退避与重启恢复；接入 `forge schedule` CLI、REST `/api/schedules*`、Web 面板与 `ci_gate_result` 审计埋点。

### 2.10 企业级审计、Bearer 鉴权、租户日配额与远程 SSE 客户端（v0.68）
- **哈希链审计账本（`forge_agent/core/audit.py`）**：`record_audit_event` 先按模式与敏感字典键脱敏，再以 `SHA-256(prev_hash + canonical_json)` 逐条链接；`verify_audit_chain` 重算全链并返回 `tampered_seq`/`first_bad_seq`/`reason`；支持 JSONL 与 CSV 导出（CSV 对 `= + - @ \t \r` 公式前缀加单引号）。
- **存储与 API**：`audit_log` 表由 `append_audit_entry` 在 `BEGIN IMMEDIATE` 单事务中原子追加，防并发分叉；`GET /api/audit`、`/api/audit/verify`、`/api/audit/export?format=jsonl|csv` 提供过滤、分页、校验与导出。
- **鉴权与配额**：`FORGE_API_TOKEN` 启用后除 `/api/health` 外全部 `/api/*` 走常量时间 Bearer 校验，失败返回 401 并落 `auth_failed` 审计；`FORGE_TENANT_DAILY_COST_USD` 在四个计费入口（会话 run、recipe run、eval run、schedule run-now）按当日 `usage_ledger` 汇总拦截并返回 429 + `Retry-After` + `quota_exceeded` 审计。
- **远程客户端与 CLI**：`RemoteForgeClient`（`forge_agent/core/remote_client.py`）实现 URL 白名单与 SSRF 防护、Bearer 头、SSE 分帧与终端事件、401/连接错误分级；`forge run --remote` 与 `forge audit verify | export` 接入 CLI。

### 2.11 评测、消融与真 API 验收体系（v0.61 → v0.69）
- **Harbor 成对消融**：`integrations/harbor_bridge/forge_harbor_agent.py` 支持 `--ak harness_profile=baseline_react | minimal | full_harness`；`scripts/summarize_harbor_run.py --compare-json BASE HARNESS` 输出严格同分母 Pass@1、FIXED/REGRESSED 翻转明细、KV-Cache 命中率差、有效未命中 Token、费用与步数对比。
- **本地定向对比**：`scripts/eval_localization_v69.py` 在同一原生 `AgentHarness`、同一冻结模型、同一只读工作区快照上对比 `grep_only` 与 `code_intel`（`codebase_search` + `repo_map` + `code_symbols`）的定位正确率、首轮命中率、步数与 Prompt Token 消耗。
- **真 API 题库**：`tests/test_live_api_*.py` 共 154 道 `@pytest.mark.live` 真云端 API 验收题（全仓收集 154/522）；离线/桩测试不计入真 API 通过率。v0.69 的 15 题 × 2 档 Harbor 消融与 6 题 × 2 臂本地对比为真实实证交付；154 题单次连续大通关登记为 v1.0.0 发布门禁（见 [EVAL_V69_FULL_LIVE.md](EVAL_V69_FULL_LIVE.md)）。

---

## 3. 版本演进路线

| 版本 / 阶段 | 状态 | 核心交付 |
| :--- | :---: | :--- |
| **v0.1–v0.2 (Phase 1)** | ✅ 已完成 | 自研异步 Agent Loop、基础内置工具、Local/Docker 双沙箱、Hooks + `asyncio.Future` HITL 审批、Spill-to-Disk + Compaction、SQLite 树状会话与 Fork、FastAPI SSE + Web 控制台 + CLI |
| **v0.3 (Phase 2)** | ✅ 已完成 | 原生 JSON-RPC 2.0 **MCP Client**（Stdio & Streamable HTTP）、**`SKILL.md` 渐进式按需技能**、物理只读 **Explorer Subagent** |
| **v0.4 (Phase 3)** | ✅ 已完成 | **12 题 Mini-SWE-Bench 自动化评测框架**、多策略同台 A/B 对比（`baseline_react` / `compact_guided` / `full_harness` / `adaptive_harness`）、客观 `pytest` 判题与 Markdown 报告生成 |
| **v0.5 (Phase 4)** | ✅ 已完成 | 多模型路由与自动 Fallback、租户级 RPM/TPM 令牌桶限流（HTTP `429`）、OpenTelemetry GenAI Span 导出、只读工具并发与 OS/文件树上下文注入 |
| **v0.6** | ✅ 已完成 | 会话级冻结 `[Workspace Context]` KV-Cache 前缀、真实缓存命中与美元成本观测、60% 压力门控两级压缩、段级波次并发、智能 `edit_file` + AST 语法守卫、生产级自适应复杂度门控、多阶段 `Dockerfile` |
| **v0.7** | ✅ 已完成 | SQLite 事务级文件快照（File Checkpoints）与 LIFO 一键回滚、运行中途优雅取消（`run_cancelled`）、ModelRouter 熔断器（Circuit Breaker）、Docker 最小权限加固 |
| **v0.8** | ✅ 已完成 | `FORGE.md` / `AGENTS.md` 项目记忆自动发现与前缀冻结、原子多块编辑 `multi_edit`、工作区文件浏览与会话 Markdown 导出 API |
| **v0.9** | ✅ 已完成 | **Plan-Only 物理只读规划模式**、手动 `/compact` 压缩、Git & Checkpoint 双源 **Workspace Diff** 视图与工作区代码搜索、解耦 `/` 与 `/eval` |
| **v0.10** | ✅ 已完成 | 吸收 GitHub 标杆范式：Aider **AST Repo Map**、OpenHands 多模式 **Stuck Detector**（两阶段纠偏/熔断）、Claude Code/Cline **通配符细粒度权限规则（Always Allow）**、Goose 跨压缩 **`todo_write` 任务清单** 与顶栏上下文占用仪表盘 |
| **v0.11** | ✅ 已完成 | **PostToolUse 自动校验钩子引擎**（Python AST / JSON / TOML + 自定义 `.forge/hooks.json`）、变更面板 `+N/-M` 统计与一键 Git Commit/撤销、运行中后续消息自动排队发送 |
| **v0.12** | ✅ 已完成 | **`@file` / `@file:行号` 真实上下文自动展开**、跨平台只读 **`glob_files`**、会话时光回溯（`POST /rewind` / 编辑重发 / 整轮回滚）、全局 **`Ctrl+K` 命令面板** |
| **v0.13** | ✅ 已完成 | **Codex 风格双列 Skills & MCP 卡片画廊 + 滑出详情抽屉**（含技能真实启停持久化与推荐模板）、CLI 全面对齐（`--plan` / `--resume` / Always-Allow / `forge doctor` / `forge map`）、统一 `/eval` 评测台暖色调视觉语言 |
| **v0.14** | ✅ 已完成 | 修复 Linux `uv venv` 软链导致 `LocalSandbox` PATH 偏移的跨平台 Bug、新增 `GET /api/doctor` 与 Web `/doctor` 体检指令、`requestAnimationFrame` 流式 Markdown 合并渲染优化 |
| **v0.15** | ✅ 已完成 | **Git Worktree 隔离分支引擎**（`worktree.py` + 工作区弹窗一键创建/切换/清理 + CLI `--worktree`）、**SSRF 防护 `web_fetch` 工具**（拦截内网/回环/元数据 IP + 域名级白名单规则）、全局 `Ctrl+/` 与 `Ctrl+Shift+N` 快捷键 |
| **v0.16** | ✅ 已完成 | **Explorer Subagent 并行升级**（`read_file` / `grep_search` / `glob_files` / `repo_map` 全套只读工具 + `asyncio.gather` 同轮并发）、**白盒 `/context` Token 窗口构成透视**（`GET /api/sessions/{id}/context-breakdown` + 顶栏五色堆叠条浮层 + `multi_edit` 压缩追踪修复）、**SQLite 标题+正文全文会话搜索**（`GET /api/sessions/search` + 侧栏命中摘要预览） |
| **v0.17** | ✅ 已完成 | **`.gitignore` / `.forgeignore` 统一过滤引擎**（`ignore.py` 原地剪枝遍历，全链路接入 RepoMap / `glob_files` / `grep_search` / 工作区浏览）、**自定义斜杠指令模板引擎**（`.forge/commands/*.md` + `$ARGUMENTS` 展开 + Composer `/` 自动补全融合）、**单次美元预算熔断（`max_cost_usd`）与全局用量成本汇总看板**（`GET /api/usage/summary` + 设置中心实时汇总） |
| **v0.18** | ✅ 已完成 | **安全与实时内核强化**：引号感知 **Bash 命令子句安全拆分**（防 `&&`/`|`/`$()`/`.env` 权限绕过与 `curl\|bash` 拦截）、**`reasoning_content` 思考链实时流式透传与折叠卡片**、**`run_bash` 逐行流式终端输出（`tool_output_delta`）**、独立 **Shadow Git 影子快照引擎**（一键恢复含 Bash 副作用在内的整库变更） |
| **v0.19** | ✅ 已完成 | **长任务智能与无头自动化**：**LLM 驱动结构化语义压缩**（`maybe_compact_async` + `/compact <focus>` + 规则容灾回退）、**`Stop` 完成门禁钩子**（结束前强制验收失败则打回自愈）、**后台终端进程管理**（`run_bash(background=True)` / `process_output` / `process_kill` + 自动清理）、**CLI Headless JSON/NDJSON 与 `stdin` 管道模式**、**Web 多模态图片粘贴与 Vision 协议支持** |
| **v0.20** | ✅ 已完成 | **IDE 级工程深度**：**LSP/静态诊断集成**（`diagnostics.py` 零依赖 Python AST + 自动发现 `ruff`/`pyright`/`tsc` + `lsp_diagnostics`）、**会话级常驻复用 `DockerSandboxPool`**（`docker exec` + 空闲回收）、**多专业工作模式**（`Code`/`Plan`/`Debug`/`Ask` + `.forge/modes.json`）、**条件触发规则**（`.forge/rules/*.md` 按 `globs`/`keywords` 尾部注入）、**MCP Resources & Prompts 全协议补齐** |
| **v0.21** | ✅ 已完成 | **安全补丁与多代理深水区**：`grep_search` 原生 **`ripgrep (rg)` 加速 + 无缝纯 Python 降级**、**Stale Read Guard**（`mtime + sha256` 冲突保护）、原子多文件 Unified Diff **`apply_patch`**、通用可写 **`WorkerSubagent`（`delegate_task`，支持 `use_worktree=True` 独立 Git Worktree 隔离编码）**、**Anthropic / OpenRouter 显式 `cache_control` 断点注入**与后台标签页审批/完成桌面提醒 |
| **v0.22** | ✅ 已完成 | **记忆、上下文与交互生态**：**两级跨会话记忆**（全局 `~/.forge/FORGE.md` + 项目 `FORGE.md` + `memory_write` 自主沉淀）、统一 **`@git`/`@diff`/`@problems`/`@map`** 上下文提供器、**单文件自包含 HTML 交互式轨迹回放导出**（`?format=html`）、**终端交互式多轮 REPL（`forge chat`）** |
| **v0.23** | ✅ 已完成 | **工作流、多语言评测与 CI 现代化**：Goose 风格 **YAML Recipes 多阶段工作流**（`forge recipe run` + `verify_cmd` 门禁）、Skill 目录包 **L3 捆绑资源读取与一键安装**、**Hunk 级局部 Diff 审阅与单块撤销/评论发回**、**14 题跨语言评测（12 Python + 2 JS）与失败根因自动归因**、Node 24 Actions + `ruff` CI 门禁 |
| **v0.24** | ✅ 已完成 | **内核精修与零警告收官**：**子代理 Token/美元成本实时汇总进主循环与预算熔断护栏**、AST 级 **`code_symbols`（定义跳转 / 全库引用查找）**、**14/14 评测题 100% 隐藏边界测试（`hidden_tests`）覆盖**、彻底消除 Windows `ProactorEventLoop` 子进程清理警告 |
| **v0.25** | ✅ 已完成 | **单一真相源与工作台打磨**：统一 **`EvalRunner` 与生产 `assemble_harness` 装配工厂**（消除评测与生产行为分叉）、Web 工作台补齐 **`/problems` 静态诊断、`/recipes` 列表、`/replay` 与会话菜单一键导出单文件 HTML 轨迹回放** + 真实浏览器验收 |
| **v0.26** | ✅ 已完成 | **全真 API 驱动与彻底清除离线 Mock**：从产品内核、CLI、Web UI 与评测引擎彻底移除离线 `MockLLMClient` / `BenchmarkMockLLMClient`，所有运行与评测均走真实云端或本地 OpenAI 兼容 API Key；新增 `@pytest.mark.live` 真实 API 端到端测试套件（覆盖连接流式、HITL 修复、只读子代理、FastAPI SSE、Clean-Workspace 评测与 Headless CLI）与双轨 GitHub Actions CI |
| **v0.27** | ✅ 已完成 | **长会话韧性与 14 题跨语言真机基准刷新**：新增 **上下文超限自动应急压缩自愈（`context_length_exceeded` Recovery）**、**工具调用畸形 JSON 确定性修复与结构化自纠偏反馈**、**`apply_patch` 多文件事务级 Checkpoint 快照与一键 LIFO 回滚**、异常/取消步数精准记账、`examples/buggy_calculator` 示例复原，并实跑 **真实 `deepseek-chat` 14 题跨语言（12 Py + 2 JS）`clean-workspace-v1` + 100% 隐藏测试 28/28 100% Pass@1** 刷新评测报告（Adaptive 较 Baseline 节省 **18.6% Token / 18.4% 成本 / 22.3% 步数**，KV-Cache 命中率 **91.3%**） |
| **v0.28** | ✅ 已完成 | **生产级通信、路由与历史完整性加固**：`ModelRouterClient` 智能错误分级（`401/402/403/404` 零等待秒切备用并即时熔断、`overflow` 透传压缩自愈不污染熔断器、`429` 遵循 `Retry-After`）、`ContextManager` 新增 **`sanitize_tool_call_history` 工具调用配对净化器**（消除分叉/取消/崩溃后的孤儿 `tool` 消息与 API 400）、SSE 通道升级 **`id:` + `Last-Event-ID` 断线续传、15s `: keepalive` 保活心跳与有界通道清理**、`read_file`/`edit_file` 二进制与超大文件安全拦截 |
| **v0.29** | ✅ 已完成 | **纵深安全、存储并发与停机资源治理**：修复 `web_fetch` 的 **HTTP 302 跳转 SSRF 隐患**（改为 `follow_redirects=False` 逐跳发包前校验目标 IP/Host）并引入 **2 MB 流式下载内存封顶**；SQLite 持久化层升级一次性 WAL + `synchronous=NORMAL` + `busy_timeout=10s` + `traces`/`checkpoints`/`sessions` 复合索引；FastAPI `lifespan` 补齐停机取消在途任务与后台进程 `kill_all()` 零残留清理；`ExplorerSubagent` / `WorkerSubagent` 补齐畸形工具参数自纠偏护栏 |
| **v0.30** | ✅ 已完成 | **凭证防泄露脱敏与无 Shell 只读 Git 探测**：新增零依赖 **全链路敏感凭证脱敏引擎（`redaction.py`）**，在工具输出进入 LLM 上下文、SQLite、OTel Span 与导出 HTML 轨迹回放前自动脱敏 API Key / GitHub / AWS / Slack / 私钥 / Bearer / URL 密码；`SecurityPolicyHook` 敏感路径拦截扩展至 `grep_search`/`lsp_diagnostics`/`code_symbols`/`git_inspect`；新增零 Shell 注入只读 **`git_inspect`** 工具（`status`/`diff`/`log`/`show`/`branch`，含选项与路径穿越防护，Plan/Ask/Debug 模式直通）；`DockerSandbox` 补齐 Windows 子进程句柄零警告清理 |
| **v0.31** | ✅ 已完成 | **不重复轮换真机测试引擎与子进程句柄全栈收口**：新增持久化全池轮换抽题器 **`select_rotating_tasks()`** 与 **`forge eval rotate`** CLI 命令，连续运行自动轮换 14 题（Python + JS）不重复；`@pytest.mark.live` 扩展至 **9 项真实 API 端到端测试**（含轮换 Python / JS 评测与 `git_inspect` + 凭证脱敏实测）；`Shadow Git` 补齐十六进制 SHA 选项注入校验、构建产物排除与 Windows 管道清理，`StdioMCPClient` 补齐 Windows 管道句柄零警告关闭 |
| **v0.32** | ✅ 已完成 | **Recipe 自愈重试、16 题 Hard 跨语言题库扩容与全子系统真机验收**：YAML Recipes 引擎新增阶段级 **`max_retries` 验证失败自动回传自愈循环**；`worktree.py` 补齐超时强杀与 Windows 句柄零警告清理；评测题库扩至 **16 题（13 Python + 3 JS，100% `hidden_tests`）**，新增 Hard 并发题 `bug-15-async-race-cache` 与多文件 JS 状态机题 `bug-16-js-workflow-state`；`@pytest.mark.live` 扩展至 **12 项真实云端 API 端到端测试**（新增 YAML Recipe 门禁、Stdio MCP Server 工具调用、隔离 Git Worktree `WorkerSubagent` 真机实测） |
| **v0.33** | ✅ 已完成 | **真实 92 文件 Java+Vue 全栈项目实战反哺**：在实战自主审计并优化 `yunmo-edu-platform`（15 个 Java 文件改造 + 62 项 JUnit 5 测试 100% `mvn test` 通过）过程中捕获并修复 2 项真实大仓痛点——修复 `cli.py` 非 TTY 环境下传入位置 `prompt` 时阻塞读 `sys.stdin.read()` 的死锁 Bug；将默认上下文与预算阈值面向现代 128k+ 模型与真实多文件仓库调优为 `tool_output_max_chars=12000` / `compact_threshold_tokens=64000` / `max_token_budget=400000` / `max_steps=25` |
| **v0.34** | ✅ 已完成 | **AES-256-GCM 多模型供应商管理 & Tauri 2 桌面客户端**：移除硬编码默认模型，内置 15 家主流/聚合/本地预置供应商、AES-256-GCM 加密密钥落库、`/models` 自动探测、真实最小 Token 探活、纯内联矢量品牌图标、以及 Windows/Linux **Tauri 2 + PyInstaller Sidecar** 跨平台桌面端 |
| **v0.35** | ✅ 已完成 | **全栈安全、推理模型与可靠性深度加固**：修复 Stale Read Guard 跨工具指纹接线；完善 `reasoning_content` 持久化与 DeepSeek/OpenAI 线缆协议隔离（`o1`/`o3`/`o4` 自动省略 `temperature`）；`web_fetch` & `providers` 纵深 SSRF 防护（拦截 CGNAT/云元数据 IPv4/IPv6-mapped/十六进制及跨源跳转泄漏）；`LocalSandbox`/后台进程跨平台进程树强杀与 8 KiB 分块流式读取；SQLite 历史库平滑迁移与原子 `fork_session`；CLI `chat`/`recipe`/`/compact` 全链路修复；Web/Eval/Tauri 健壮性加固 |
| **v0.36** | ✅ 已完成 | **Agentic 工具人体工学、后端安全中间件、深色主题与生态打磨**：`edit_file` 支持 `replace_all` + 多命中行号 + `difflib` 近似行提示；`grep_search` 支持 `glob`/`case_insensitive`/`fixed_strings`/`context_lines`/`files_only`（`rg` 与 Python 双引擎对齐）；新增 `process_list` 与 `process_output(since_line)` 增量游标、`git_inspect(blame / show --patch)`、`read_file` 超长压缩行截断；MCP 64 字符工具名确定性截断 + 图像块摘要 + 流式有界 SSE 与 `DELETE` 会话释放；`DockerSandbox` 超时孤儿容器强杀；`RepoMap` 查询优先排序与 Java/Rust 符号增强；FastAPI DNS-Rebinding `Host` / Cross-Origin CSRF / 可选 `FORGE_API_TOKEN` 安全中间件 + `POST /api/recipes/run`；Web & Eval Studio 同步深浅色主题与动态 `/api/modes` 选择器；Tauri Windows 进程树清理与非 root 生产 `Dockerfile` |
| **v0.37** | ✅ 已完成 | **纵深安全封口、零内联 DOM XSS 与高并发可靠性加固**：彻底移除 Web 前端 50+ 处内联事件字符串拼接改用统一 `data-*` 安全事件委托并补齐 `FORGE_API_TOKEN` 鉴权透传（含 `EventSource` 与导出链接）；FastAPI 升级端口感知 Localhost CSRF 守卫、有界 SSE 队列/历史缓冲与停机广播、`_worker`/`compact` 连接清理及 `?light=1` 非阻塞异步化；封堵 `POST /api/recipes/run` 任意路径探测与 `verify_cmd` 审批绕过；阻止恶意仓库 `.forge/modes.json` 覆盖内置只读模式或提权 `turbo`；`rules`/`commands`/`skills` 全面切换 `yaml.safe_dump`、软链隔离与 Skill L3 子目录越权/禁用拦截；`OTelSpanExporter` 10 MB 轮转 + 尾部倒读 + 标准 OTLP 属性格式，`TenantRateLimiter` 原子双检不误扣 RPM + 租户上限淘汰；前端补齐会话切换竞态守卫、智能滚底与 SSE 重连去重 |
| **v0.52–v0.56** | ✅ 已完成 | **缓存工程、工单评测、Worker 交接保护与多代理并行**：热缓存静态前缀冻结与 Cache Diagnostics 治理、真实历史工单三轮回放评测与动态压缩阈值、Worker 隔离 Worktree 成果预览/按 Hunk 采纳/撤销与 Stale 验收失效、五层规则来源溯源与硬杀恢复；只读 `ReviewerSubagent` 与 DAG 并行 `ParallelWorkerOrchestrator` |
| **v0.57** | ✅ 已完成 | **跨会话情景记忆与 FTS5 经验自学习**：`episodic_memories` + FTS5 BM25（中文二元分词与负值单调排序、秘钥守卫）、Turn 附件锚定零前缀击穿召回、`memory_recall` 只读工具、`EpisodicMemoryExtractor` 提炼器及 REST/CLI/Web 经验面板 |
| **v0.58** | ✅ 已完成 | **写盘后增量诊断与调用影响面分析**：`run_fast_file_diagnostics` 接入四个写入工具的零噪声紧凑诊断反馈；`find_callers` / `trace_symbol_impact` 单次内存索引 2 跳调用图与全跳测试文件关联，`code_symbols` 新增 `callers`/`impact` 模式及 REST 影响面端点 |
| **v0.59** | ✅ 已完成 | **审查自愈闭环与批量无冲突合并**：`ReviewSelfHealPipeline` 审查打回→Worker 定点修复→复审收敛 `approve` 有界闭环；`batch_adopt_worker_handoffs` 跨交接路径重叠预检（冲突零写入）+ 单次原子快照与统一 Stop 复验，并接入 FastAPI 与 Web UI |
| **v0.60** | ✅ 已完成 | **全局工程观测台与云端回归对比**：`get_observability_overview` 聚合缓存/击穿/压缩/审查自愈/交接/记忆/费用日序列并暴露 `GET /api/observability/overview`；工作台 `#observabilityModal` 原生离线 SVG 观测弹窗；测试服 `runs_dir` 隔离、`compare_run_records` 逐题对比、`GET /api/test-runs/compare`（先于 `/{run_id}` 注册）与暗色「版本对比」面板；真实云端题库扩至 **102 题** |
| **v0.61** | ✅ 已完成 | **Harness 消融实证、结构化失败反思与按角色多模型路由**：Harbor 桥接器支持 `baseline_react` / `minimal` / `full_harness` 档位；失败反思与步骤预算护栏；按角色（explorer / reviewer / worker / compactor）路由模型；真 API 题库 102 → 106 题，叠加 8 路深查加固扩至 126 题 |
| **v0.62** | ✅ 已完成 | **无头 CI / GitHub PR 自动化机器人与 MCP 熔断治理**：`ci_gate.py` 提供 `forge ci review/autofix` 只读审查门禁与退出码；MCP 分服务策略、熔断与审计；35+ 隐性缺陷加固波次；真 API 题库 126 → 130 题 |
| **v0.63** | ✅ 已完成 | **真 LSP 协议客户端与多语言语义引擎**：异步 JSON-RPC 2.0 LSP 客户端/管理器、`code_symbols` 语义模式与 `lsp_diagnostics`；真 API 题库 130 → 134 题 |
| **v0.64** | ✅ 已完成 | **混合代码库索引与 PageRank 符号图谱**：SQLite 持久 AST 分块索引 + FTS5 BM25 + PageRank + `codebase_search`；真 API 题库 134 → 138 题 |
| **v0.65** | ✅ 已完成 | **交互式前端浏览器自查与多模态调试工具**：`browser_session.py` 本地同源 Playwright 会话、Console/Network 抓取与截图回传；真 API 题库 138 → 142 题 |
| **v0.66** | ✅ 已完成 | **统一插件包体系与安全审计门禁**：`forge-plugin.json` 规范、`forge_agent/core/plugins.py`、CLI/REST/Web 插件中心与运行时挂载；真 API 题库 142 → 146 题 |
| **v0.67** | ✅ 已完成 | **持久化定时自治调度器与后台作业引擎**：`scheduler.py` 持久化 cron 作业、预算硬熔断、重叠防护、重启恢复与 CLI/REST/Web 接入；真 API 题库 146 → 150 题 |
| **v0.68** | ✅ 已完成 | **企业级哈希链审计日志、Bearer 鉴权与远程守护模式**：`audit.py` 哈希链与 JSONL/CSV 导出、`FORGE_API_TOKEN`、租户日费用配额 429、`remote_client.py` SSE 客户端与 `forge run --remote`；真 API 题库 150 → 154 题 |
| **v0.69** | ✅ 已完成 | **同题 Harness 消融实证、新能力定向对比与白皮书预汇编**：tx4c4g 零宿主挂载隔离 Docker 上 15 题 × 2 档（`baseline_react` vs `full_harness`）成对消融（见 [EVAL_HARNESS_ABLATION_V69.md](EVAL_HARNESS_ABLATION_V69.md)）；本地 6 题 × 2 臂（`grep_only` vs `code_intel`）真实 API 定位对比（见 [EVAL_V69_LOCALIZATION.md](EVAL_V69_LOCALIZATION.md)）；`ARCHITECTURE.md`/`README.md`/`ROADMAP.md` 更新；154 题单次连续大通关登记为 v1.0.0 门禁（见 [EVAL_V69_FULL_LIVE.md](EVAL_V69_FULL_LIVE.md)） |
| **v0.70（当前）** | ✅ 已完成 | **发布前收口与 v1.0.0 就绪门禁**：版本 `0.70.0` 六处一致；`scripts/verify_v70_release.py --expected-version 0.70.0 --check-collect` 实跑 49 passed / 0 failed；[V70_RELEASE_READINESS.md](V70_RELEASE_READINESS.md) 汇总真实实验、安全审查、遗留限制与复现命令；未 push、未合并 main、未打 tag |

---

## 4. 目录结构说明

```text
forge-agent/
├── docs/
│   ├── ARCHITECTURE.md           # 系统架构设计文档
│   ├── BENCHMARK_REPORT.md       # 真实大模型 Mini-SWE-Bench 评测报告
│   ├── EVAL_HARNESS_ABLATION_V69.md  # Harbor 15 题 × 2 档成对消融报告
│   ├── EVAL_V69_LOCALIZATION.md  # 本地 6 题 × 2 臂定位对比报告
│   ├── EVAL_V69_FULL_LIVE.md     # 154 题单次连续大通关状态与 v1.0.0 门禁
│   ├── V70_RELEASE_READINESS.md  # v0.70.0 发布就绪报告与遗留门禁清单
│   ├── V68_SECURITY_REVIEW.md    # v0.68 安全红队验证报告
│   ├── V68_WIRING_REVIEW.md      # v0.68 独立运行时接线审查报告
│   ├── EVAL_TERMINAL_BENCH_30.md # Terminal-Bench 30 题干净隔离实测报告
│   └── INTERVIEW_GUIDE.md        # 简历 STAR + 白板讲解 + 高频技术追问指南
├── desktop/                      # Tauri 2 跨平台桌面端壳 (Rust + PyInstaller Sidecar)
├── scripts/
│   ├── build_sidecar.py          # PyInstaller Sidecar 打包脚本 (含 cryptography / MCP demo)
│   ├── summarize_harbor_run.py   # Harbor 严格分母汇总与 --compare-json 成对消融报告
│   ├── eval_localization_v69.py  # 本地 grep_only vs code_intel 真实 API 定位对比
│   ├── verify_v68_security.py    # v0.68 安全红队验证脚本
│   └── verify_v70_release.py     # v0.70.0 发布就绪门禁（版本/交付/卫生/凭据/live 收集）
├── skills/                       # 内置 SKILL.md 渐进式技能库 (python-debugging / code-review / test-writing)
├── mcp_servers.example.json      # 标准 MCP Server 配置示例
├── forge_agent/
│   ├── config.py                 # 环境变量与运行配置 (Pydantic Settings, 含 FORGE_API_TOKEN / ALLOWED_HOSTS)
│   ├── paths.py                  # 开发/冻结打包/桌面数据目录统一路径适配
│   ├── desktop_entry.py          # 桌面端 Sidecar 启动入口
│   ├── core/
│   │   ├── events.py             # 类型化 AgentEvent 定义
│   │   ├── crypto.py             # AES-256-GCM 密钥管理与加解密 (.forge/.secret.key)
│   │   ├── providers.py          # 15 家预置厂商、SQLite 加密供应商库、/models 探测与探活
│   │   ├── redaction.py          # 全链路零依赖敏感凭证脱敏引擎
│   │   ├── llm.py                # OpenAI 兼容异步流式客户端 (云端/本地 API) + KV-Cache/reasoning/成本统计
│   │   ├── router.py             # 多模型路由、错误分级、重试、Fallback 与熔断器 (Circuit Breaker)
│   │   ├── ratelimit.py          # 租户级单调时钟 RPM/TPM 双令牌桶限流器
│   │   ├── runtime_config.py     # 运行时 LLM 配置加密持久化与热重载
│   │   ├── context.py            # 冻结前缀 / FORGE.md / Spill-to-Disk / 两级压缩 / 工具配对净化
│   │   ├── repomap.py            # 零原生依赖 AST Repo Map (Py/JS/TS/Go/Rust/Java) 与查询优先排序
│   │   ├── ignore.py             # .gitignore / .forgeignore 统一遍历剪枝与软链防逃逸
│   │   ├── modes.py              # 多工作模式 (Code/Plan/Debug/Ask + .forge/modes.json)
│   │   ├── rules.py              # 条件触发规则 (.forge/rules/*.md)
│   │   ├── recipes.py            # 多阶段 YAML Recipes 工作流与自愈重试引擎
│   │   ├── diagnostics.py        # AST + ruff/pyright/tsc 静态诊断引擎
│   │   ├── hooks.py              # PreToolUse 安全策略引擎 (引号感知 Shell 拆分 / 敏感路径 / Plan-Only)
│   │   ├── post_hooks.py         # PostToolUse 与 Stop 完成门禁钩子引擎
│   │   ├── permissions.py        # 细粒度通配符权限持久化 (.forge/permissions.json)
│   │   ├── approval.py           # 异步 HITL 审批挂起与恢复管理器
│   │   ├── checkpoints.py        # 文件变更前快照采集与 LIFO 事务回滚
│   │   ├── shadow_git.py         # 独立 Shadow Git 整库影子快照引擎
│   │   ├── diff_hunks.py         # Unified Diff Hunk 解析与局部撤销
│   │   ├── telemetry.py          # OpenTelemetry GenAI Span 导出器 (JSONL / OTLP HTTP)
│   │   ├── subagent.py           # 物理只读 Explorer & 隔离 Worktree Worker 子代理
│   │   ├── factory.py            # 生产与评测统一装配工厂与自适应复杂度门控
│   │   ├── loop.py               # 核心 AgentHarness 主循环 (波次并发 / Stale Read Guard / 熔断 / 优雅取消)
│   │   ├── audit.py              # 哈希链审计账本、脱敏落库、链校验与 JSONL/CSV 导出
│   │   ├── remote_client.py      # 远程 Forge REST/SSE 客户端 (SSRF/TLS/Bearer/终端事件)
│   │   ├── scheduler.py          # 持久化定时调度器 (cron/预算熔断/重叠防护/重启恢复)
│   │   ├── browser_session.py    # 本地同源受限 Playwright 会话、Console/Network/截图
│   │   ├── code_index.py         # SQLite 持久代码索引 (FTS5 BM25 + PageRank)
│   │   ├── plugins.py            # 统一插件包规范、安全审计门禁与运行时挂载
│   │   └── ci_gate.py            # 无头 CI 代码审查/自愈门禁与退出码
│   ├── lsp/
│   │   ├── client.py             # 真 LSP JSON-RPC 2.0 异步客户端
│   │   └── manager.py            # 多语言 LSP 服务器生命周期与请求路由
│   ├── skills/
│   │   └── loader.py             # SKILL.md L1-L3 渐进式发现、加载与安装
│   ├── mcp/
│   │   ├── client.py             # 标准 JSON-RPC 2.0 MCP Client (Stdio & Streamable HTTP)
│   │   └── manager.py            # 多 MCP Server 生命周期管理与 ToolRegistry 动态挂载
│   ├── eval/
│   │   ├── tasks.py              # 18 道内置跨语言 Mini-SWE-Bench 评测题库 (15 Py + 3 JS, 100% hidden_tests)
│   │   ├── grader.py             # clean-workspace-v1 独立隔离判题器
│   │   ├── runner.py             # 并发多策略隔离沙箱评测引擎 (统一生产 assemble_harness 装配)
│   │   └── report.py             # Markdown 策略对比报告生成器
│   ├── tools/
│   │   ├── registry.py           # Tool 协议与 Dispatch Map
│   │   ├── builtin.py            # read/write/edit/multi_edit/apply_patch/grep/glob/git_inspect/code_symbols/lsp/bash/process_*
│   │   ├── process_manager.py    # 后台终端进程生命周期、增量输出游标与进程树强杀
│   │   └── web_fetch.py          # 纵深 SSRF 防护只读网页抓取工具
│   ├── sandbox/
│   │   ├── base.py               # SandboxBackend 抽象与路径穿越防护
│   │   ├── local.py              # 本地受限工作区沙箱 (进程树清理 + 环境变量脱敏)
│   │   └── docker_sandbox.py     # 最小权限加固 Docker 沙箱与会话常驻复用池
│   ├── storage/
│   │   └── store.py              # SQLite WAL 存储 (Sessions/Fork/Providers/Traces/Approvals/Checkpoints)
│   ├── api/
│   │   └── server.py             # FastAPI REST + 安全中间件 + Replay-Buffered SSE + Recipes/Worktree/Eval 接口
│   ├── web/
│   │   ├── index.html            # 零构建单页可观测 Web 工作台 (深浅色主题 / 动态 Modes / HTML 轨迹回放)
│   │   └── eval.html             # 独立评测看板视图 (深浅色主题)
│   └── cli.py                    # 命令行入口 (forge run / chat / serve / recipe / eval / doctor / map / skills)
├── examples/
│   ├── buggy_calculator/         # 内置带 Bug 的演示仓库
│   └── mcp_demo_server.py        # 零依赖参考 stdio MCP Server
├── tests/                        # 522 项自动化测试收集，其中 154 项 @pytest.mark.live 真云端 API 验收题
├── Dockerfile                    # 多阶段非 root 生产容器镜像定义
└── .github/workflows/ci.yml      # GitHub Actions 持续集成测试流水线
```
