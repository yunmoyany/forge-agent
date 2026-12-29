# ForgeAgent 后续详细开发计划（v0.57.0 → v0.60.0 · 跨模型可执行工程规格书）

> **当前基线**：`v0.57.0` 已完成（跨会话 FTS5 情景记忆已交付，真实云端题库 **86 题**；下一项执行 `v0.58.0`）。原历史基线 `v0.56.0`（Commit `8b43314`，v0.52～v0.56 主线共 82 题）。
> **编写目标**：本文档精确到**模块路径、SQLite DDL、数据结构、函数签名、REST API 契约、权限登记点、KV-Cache 不变量与阿里云真实 API 验收标准**，任何 AI 编程模型（Claude / Gemini / GPT / DeepSeek / Qwen）或开发者拿到即可直接按步骤开发、验证并上线，无需反复追问上下文。

---

## 0. 全局工程铁律（任何模型动手前必须先读并严格遵守）

### 0.1 测试与模型调用红线
1. **禁止使用 DeepSeek 官方 API（`api.deepseek.com` / `DEEPSEEK_API_KEY`）**，禁止调用本地 `ollama` CLI。
2. **验收只走真实云端 API，禁止离线检验（用户强制要求）**：后续里程碑一律**不运行 `pytest -m "not live"` 离线回归，也不得把离线测试通过数作为验收依据**；所有新功能必须编写并实跑 `@pytest.mark.live` 真实云端 API 端到端测试，统一使用 `.env` 中配置的**阿里云千问 OpenAI 兼容网关**（`maas.qianwenaiapi.com/compatible-mode/v1`，模型 `deepseek-v4.1-flash-1214`）。
3. **禁止人为压低压缩阈值做假测试**：`deepseek-v4.1-flash-1214` 真实窗口为 1M（`1,048,576` 输入 / `384K` 输出），生产自动压缩阈值由 `ensure_model_limits()` + `resolve_session_compact_threshold()` 动态解析（`< 512K` 走高水位 85%，`≥ 512K` 走 60% 即 `600,000`）。严禁把 `extra_info.default_envs` 等推理采样预设当硬件上限。
4. **模型难度校准**：测试题默认由 `deepseek-v4.1-flash-1214` 求解——设计**清晰规格、模块化多文件真实工程场景**，避免依赖冷门算法竞赛偏题。
5. **严禁泄露凭据**：绝不打印、记录或 `git add` `.env`、API Key 或服务器 `/root/forge-agent/.forge/runner_token`；所有工具/日志输出走 `forge_agent.core.redaction.redact_text()`。

### 0.2 架构不变量（改任何代码都不可破坏）
1. **KV-Cache 静态前缀 0 击穿**：
   - `messages[0]`（系统提示 + 常驻记忆/规则）、`messages[1]`（冻结工作区索引 + AST RepoMap）及 `tools` JSON Schema 列表在会话期内必须**逐字节冻结**。
   - 任何跨轮次变化的信息（条件规则、跨会话检索到的记忆、恢复摘要、增量提醒）只能通过 `ContextManager.anchor_turn_attachment(seq, block)` 锚定到用户轮次，或放进消息尾部，**严禁改写 `messages[0]` / `messages[1]`**！
2. **新增工具双处强制登记**：
   - 在 `forge_agent/core/hooks.py` 的 `SecurityPolicyHook.evaluate()` 中必须明确分类：
     - 只读工具 → 加入第 2 节只读集合（Plan 模式自动放行）；
     - 写/变更/副作用工具 → 加入第 3 节变更集合（Plan 模式拒绝，Strict/Default 需审批，Auto/Turbo 自动放行）。
   - 在 `forge_agent/core/factory.py` 中接入自适应工具集门控时，若会话锁定了工具集，须同步写入 `effective_denied_tools` 列表，避免中途增删工具 Schema 击穿缓存。
3. **异步客户端资源释放**：
   - 每个 REST API 临时创建的 `llm` 客户端必须在 `finally:` 中调用 `await llm.aclose()`（兼容 `ModelRouterClient.aclose()`）。
4. **Web UI 安全**：
   - `forge_agent/web/index.html` 所有动态文本必须经 `esc(...)` 转义，严禁拼装未转义 HTML 或内联 `onclick="..."`，统一走 `data-action` / `data-arg` 事件委托。
5. **跨平台兼容**：
   - 本地开发机为 Windows（PowerShell 5.1，路径注意正斜杠/CRLF 规范化），腾讯云测试机 `tx4c4g` 为 Linux（OpenCloudOS 9，Python 3.11.6，Node 20.20.2，仓库路径 `/root/forge-agent`）。

### 0.3 腾讯云远程测试同步标准流程
每次完成一个版本里程碑，在本地用真实阿里云 API 跑通新增 `test_live_api_*.py` 后：
1. 显式 `git add` 改动文件 → `git commit` → `git push origin main`。
2. 通过 `git bundle` + `scp` 同步至 `tx4c4g:/root/forge-agent` 并 `systemctl restart forge-test-runner.service`。
3. 调用 `POST http://127.0.0.1:8765/api/test-runs`（带 `/root/forge-agent/.forge/runner_token` Bearer 头）在后台异步拉起新测试或全量 `{"suite":"live","timeout_s":7200}`，通过 `GET /api/test-runs/latest?tail=30` 确认进入 `running` 状态即可，无需阻塞死等。

---

## 1. v0.57.0 · 跨会话情景记忆与 FTS5 经验自学习（Episodic Memory）

### 1.1 业务目标与痛点
当前 `FORGE.md` 仅保存静态人工规则，压缩摘要仅存活于单会话。新开会话后，Agent 仍会重复踩同一个坑（例如本仓特定的测试命令、数据库迁移陷阱、环境依赖怪癖、曾修过的同类 Bug 根因）。  
**v0.57.0 目标**：建立按工作区隔离的 **SQLite FTS5 跨会话情景记忆库**，支持自动/手动从已解决会话沉淀结构化经验（`problem_pattern` → `root_cause` → `solution` → `verify_cmd`），在新会话 Turn 1 按需检索 Top-K 条高相关记忆并**以 `anchor_turn_attachment` 注入（保证静态前缀 0 击穿）**。

### 1.2 数据层改造（`forge_agent/storage/store.py`）
在 `SessionStore._init_db()` 新增表与 FTS5 索引（注意检测 SQLite FTS5 可用性，不可用时自动退化为 `LIKE` 检索，绝不崩溃）：

```sql
CREATE TABLE IF NOT EXISTS episodic_memories (
    id TEXT PRIMARY KEY,
    workspace_key TEXT NOT NULL,         -- Path(workspace).resolve().as_posix().lower()
    source_session_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,                 -- <= 120 chars
    category TEXT NOT NULL DEFAULT 'bugfix', -- bugfix | build_cmd | architecture | pitfall | convention
    problem_pattern TEXT NOT NULL,       -- 报错特征/症状关键词
    root_cause TEXT NOT NULL DEFAULT '',
    solution TEXT NOT NULL,              -- 具体做法或命令
    related_paths_json TEXT NOT NULL DEFAULT '[]',
    tags_json TEXT NOT NULL DEFAULT '[]',
    confidence REAL NOT NULL DEFAULT 0.8,
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_used_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_episodic_workspace
    ON episodic_memories(workspace_key, updated_at DESC);
```

若 `fts5` 可用，再创建虚拟表 `episodic_memories_fts(memory_id UNINDEXED, workspace_key UNINDEXED, title, problem_pattern, root_cause, solution, tags)` 并在增/删/改时同步维护。

`SessionStore` 新增方法：
- `upsert_episodic_memory(...) -> dict[str, Any]`（同 `workspace_key` + 相同规范化 `title` 执行合并更新，防止重复堆积；写入前强制经 `redact_text` 和秘钥正则拦截）。
- `search_episodic_memories(workspace: str | Path, query: str, *, limit: int = 5, category: str = "") -> list[dict[str, Any]]`（先跑 FTS5 BM25 排序，无结果时回退分词 `LIKE` 匹配；结合 `confidence` 与 `hit_count` 加权）。
- `touch_episodic_memories(memory_ids: list[str]) -> None`（命中注入后原子累加 `hit_count` 与 `last_used_at`）。
- `list_episodic_memories(workspace: str | Path, *, limit: int = 50) -> list[dict[str, Any]]`
- `delete_episodic_memory(memory_id: str) -> bool`

### 1.3 核心模块设计（新建 `forge_agent/core/episodic_memory.py`）
1. **秘钥与污染守卫**：复用 `forge_agent/core/memory.py` 的 `_SECRET_LIKE_RE` + `redact_text()`，拒绝写入任何含 API Key、Token、私钥或过长无意义日志的条目；单条 `solution` 限制 `<= 800` 字符。
2. **检索格式化函数 `recall_relevant_memories(store, workspace_root, query, *, limit=3, max_chars=2400) -> tuple[str, list[str]]`**：
   - 返回 `(formatted_block, matched_ids)`；
   - `formatted_block` 以 `[Recalled Workspace Experience (Cross-Session Memory)]` 开头，逐条列出 `[id] title (category) | symptom -> solution`，总字符严格 `<= max_chars`。
3. **经验提炼器 `EpisodicMemoryExtractor`**：
   - `async def extract_from_session(self, store: SessionStore, session_id: str, workspace_root: Path) -> list[dict[str, Any]]`
   - 读取该会话的压缩摘要 + 最近 20 条关键消息/错误 Trace，单次低 Token 调用 LLM（`tools=[]`，输入截断至 `12,000` 字符），要求输出严格 JSON 数组（0～3 条可复用项目经验，严禁输出一次性临时任务细节）。
   - 解析失败时静默返回 `[]`，绝不影响主任务状态。
4. **内置只读工具 `build_memory_recall_tool(store: SessionStore) -> Tool`（工具名：`memory_recall`）**：
   - 参数：`query: str`（必填）、`category: str`（可选）、`limit: int`（默认 5，最大 10）。
   - 标记 `read_only=True`。

### 1.4 运行时集成点
1. **`forge_agent/core/loop.py`（Turn 1 零击穿自动注入）**：
   - 在 `AgentHarness.run()` 首次用户轮次（或仅当当前会话尚未注入过同类记忆 ID 时），若 `len(user_input.strip()) >= 8`，调用 `recall_relevant_memories(...)`；
   - **关键约束**：必须通过 `self.context.anchor_turn_attachment(user_msg_seq, recall_block)` 注入到**当前用户轮次**，**绝不能写入 `messages[0]` / `messages[1]`**，并在 Trace 中记录 `kind="memory", name="episodic_recall", metadata={"matched_ids": ids, "chars": len(recall_block)}`！
2. **`forge_agent/core/hooks.py`**：
   - 将 `"memory_recall"` 加入第 2 节只读白名单（Plan 模式自动放行）。
3. **`forge_agent/core/factory.py`**：
   - 当 `store is not None` 时注册 `build_memory_recall_tool(store)`（注意：若要保持小仓库 20 工具基线不变，可在 `use_explorer` 条件下挂载，或新增开关 `enable_episodic_memory: bool = True` 并更新对应自适应策略）。
4. **`forge_agent/api/schemas.py` & `forge_agent/api/server.py`**：
   - `GET /api/workspace/memories?workspace=...&q=...&limit=30`
   - `POST /api/workspace/memories`（手动新增/编辑一条项目经验）
   - `DELETE /api/workspace/memories/{memory_id}`
   - `POST /api/sessions/{session_id}/extract-memories`（调用 `EpisodicMemoryExtractor` 从指定会话提炼并落库）
5. **`forge_agent/cli.py`**：
   - 新增 REPL 命令 `/memories [关键词]`（列出或检索当前仓库经验）与 `/learn`（触发从当前会话提炼经验并入库）。
6. **`forge_agent/web/index.html`**：
   - 在规则/记忆侧边抽屉新增「跨会话项目经验」列表 + 「从本会话提炼经验」按钮 + 删除按钮（全 `esc(...)` 转义）。

### 1.5 v0.57.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v57_episodic_memory.py`，4 题）
1. `test_live_v57_01_extract_memory_from_solved_session_and_fts_recall`：Session A 用真实 `ds-1214` 解决一个含特殊构建命令/陷阱的小仓库 Bug → 调用 `EpisodicMemoryExtractor` 自动提炼经验落库 → FTS5 精准搜出该经验且零秘钥泄露。
2. `test_live_v57_02_cross_session_recall_guides_session_b_with_zero_prefix_bust`：预置一条含关键约束/秘诀的跨会话记忆 → 开启全新 Session B 执行 2 轮真实任务 → 验证 Turn 1 注入了该记忆、模型采纳了该经验、且 **Turn 2 静态前缀 `system/workspace/tools` 0 次击穿（`cache_reason == "stable"`）**！
3. `test_live_v57_03_memory_recall_tool_in_plan_mode_and_secret_rejection`：Plan 只读模式下 LLM 调用 `memory_recall` 成功检索；同时验证含 `sk-...` 的恶意经验被写入守卫拒绝。
4. `test_live_v57_04_fastapi_memories_crud_and_cli_memories_command`：覆盖 `/api/workspace/memories` CRUD + `/api/sessions/{sid}/extract-memories` + CLI `/memories` 端到端链路。

### 1.6 v0.57.0 完成标准（DoD）
- `pyproject.toml` & `forge_agent/__init__.py` 升至 `0.57.0`；
- 4 道 `test_live_api_v57_episodic_memory.py` 在阿里云 `ds-1214` 上 **4/4 PASSED**；
- 总真实云端题库 **82 → 86 题**；推送 GitHub 并同步至 `tx4c4g` 跑通。

---

## 2. v0.58.0 · 编辑后毫秒级增量诊断闭环与跨文件影响面分析

### 2.1 业务目标与痛点
当前 Agent 编辑完代码后，只有 Python 做了最基础的 `ast.parse` 语法检查，JS/TS/JSON/YAML 以及 Python 的未定义变量、参数名写错、类型不匹配都要等到下一轮手动跑 `run_bash("pytest")` 才能暴露，白白多耗 1～3 轮 LLM 调用。此外，修改公共函数签名时，模型常漏改跨文件调用方。  
**v0.58.0 目标**：打造**编辑后自动增量静态诊断闭环** + **跨文件调用影响面图谱（`code_symbols` `impact` 模式）**，让 `ds-1214` 在大型多文件项目中的一次修对率大幅提升。

### 2.2 核心模块改造
1. **快速单文件增量诊断（扩展 `forge_agent/core/diagnostics.py`）**：
   - 新增 `async def run_fast_file_diagnostics(workspace_root: Path, rel_path: str, *, timeout: float = 1.5) -> DiagnosticReport`：
     - `.py`：必跑内置零依赖 AST 语义分析（语法错、未定义变量、重复定义、坏缩进）+ 若宿主机装有 `ruff` 则并行跑 `ruff check --output-format=json <file>`（1.5s 超时保护，超时即放弃外部 CLI 仅返回 AST 结果）。
     - `.js` / `.mjs` / `.cjs`：若存在 `node`，跑 `node --check <file>` 捕获精确语法错与行号。
     - `.ts` / `.tsx`：若项目根存在 `tsconfig.json` 且存在 `tsc`，走轻量单文件/增量检查（严格受 `timeout` 限制）。
     - `.json` / `.yaml` / `.yml`：内置 `json.loads` / `yaml.safe_load` 精确报行/列错误。
   - 新增 `DiagnosticReport.format_compact_feedback(max_items: int = 8) -> str`：仅输出 `error` 和高信号 `warning`，总长 `<= 1200` 字符。
2. **编辑工具自动附加增量诊断（扩展 `forge_agent/tools/builtin.py`）**：
   - 在 `_write_file`、`_edit_file`、`_multi_edit`、`_apply_patch` 写盘成功后，调用 `await run_fast_file_diagnostics(...)`（支持通过 `ToolContext` 开关控制，默认开启）：
     - 若 `error_count == 0`：保持原简洁输出（不增加多余噪声 Token！）；
     - 若 `error_count > 0`：在工具输出末尾追加 `[Post-Edit Diagnostics: N error(s) detected in '<path>']\n...` 并在 `metadata["diagnostics"]` 记录结构化列表，让模型在**同一轮下一思考步**立即自愈，不用浪费 `run_bash`！
3. **跨文件调用影响面分析（扩展 `forge_agent/core/symbols.py` & `forge_agent/tools/builtin.py`）**：
   - 在 `forge_agent/core/symbols.py` 新增：
     - `find_callers(workspace_root: Path, symbol: str, *, max_results: int = 60) -> list[SymbolHit]`：基于 Python AST 解析 `ast.Call` 节点（精确识别函数调用与方法调用 `obj.method(...)`，附带所在外层函数/类 `scope`！）+ 多语言正则回退（JS/TS/Go/Rust/Java）。
     - `trace_symbol_impact(workspace_root: Path, symbol: str, *, depth: int = 2, max_nodes: int = 40) -> dict[str, Any]`：2 跳 BFS 追踪「定义位置 → 直接调用方（Hop 1）→ 间接调用方（Hop 2）→ 关联测试文件（`test_*.py` / `*.test.*`）」，返回结构化 JSON 与紧凑树形文本。
   - 扩展 `code_symbols` 工具（`forge_agent/tools/builtin.py`）：
     - `mode` 枚举由 `["definitions", "references", "all"]` 扩展为 `["definitions", "references", "callers", "impact", "all"]`（向后 100% 兼容，仍为只读工具！）。
4. **REST API（`forge_agent/api/server.py`）**：
   - `GET /api/workspace/symbols/impact?workspace=...&symbol=...&depth=2`（供 Web UI / 外部脚本直接查询某函数改动的影响面与推荐回归测试列表）。

### 2.3 v0.58.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v58_diagnostics_and_impact.py`，4 题）
1. `test_live_v58_01_post_edit_diagnostics_catches_undefined_name_and_self_heals`：构造含多处坑的 Python 模块，验证 `edit_file` 触发真实 `run_fast_file_diagnostics`（含未定义变量/语法即时反馈），LLM 看到诊断后立刻修通并通过 `pytest`。
2. `test_live_v58_02_nodejs_esm_and_json_post_edit_syntax_feedback`：验证 `.mjs`（`node --check`）与 `.json` 编辑错误均在写盘当下即返回精确行号诊断并由真实 LLM 自愈通过 `node --test`。
3. `test_live_v58_03_cross_file_symbol_impact_refactor_chain`：构造 4 层调用链（`core.py → service.py → handler.py → test_handler.py`），要求修改底层函数签名（新增必填参数），LLM 调用 `code_symbols(mode="impact")` 找出全部受影响调用方与测试文件并一次性同步改绿。
4. `test_live_v58_04_fastapi_symbol_impact_endpoint_live_workspace`：验证 `GET /api/workspace/symbols/impact` 精确返回 2 跳调用图与关联测试文件列表，并用真实 LLM 基于该结果完成定点回归。

### 2.4 v0.58.0 完成标准（DoD）
- 版本升至 `0.58.0`；
- 编辑正常文件时零多余输出、编辑出错文件时 `< 1.5s` 返回精确行号诊断；
- 4 道 `test_live_api_v58_diagnostics_and_impact.py` 在阿里云 `ds-1214` 上 **4/4 PASSED**；总真实云端题库 **86 → 90 题**。

---

## 3. v0.59.0 · 审查-修复全自动自愈闭环与多 Worker 批量无冲突合并

### 3.1 业务目标与痛点
v0.56.0 已经具备 `ReviewerSubagent`（单次审查）和 `ParallelWorkerOrchestrator`（并行跑多 Worker + 冲突检测），但还差最后“临门一脚”：
1. 审查打回（`request_changes`）后，目前需要人工或主模型手动再发一轮修复指令；
2. 多个无重叠文件的平行 Worker 交接，目前需要逐个点「预览 → 采纳 → 复验」，缺乏一键原子批量采纳与整批回滚能力。

**v0.59.0 目标**：打通 **Review → Auto-Fix → Re-Review 自愈闭环** 与 **多 Worker 原子批量采纳（Batch Adopt + 整批撤销）**，把多代理协作从“半自动”升级为“生产级流水线”。

### 3.2 核心模块设计
1. **新建 `forge_agent/core/delivery_pipeline.py`**：
   - 数据类 `ReviewFixRound(round_num, review_id, verdict, blocking_count, fix_status, files_modified, tokens)` 与 `ReviewFixPipelineReport(initial_verdict, final_verdict, rounds, converged, total_tokens, total_cost_usd)`。
   - 类 `ReviewSelfHealPipeline`：
     - `async def run(self, *, workspace_root: Path, instructions: str = "", max_fix_rounds: int = 2, verify_cmd: str = "", session_id: str = "", run_id: str = "") -> ReviewFixPipelineReport`
     - 执行闭环：
       1. 调用 `ReviewerSubagent.review(...)` 审查当前 diff；
       2. 若 `verdict == "approve"` 或 `blocking_count == 0` → 直接收敛成功返回；
       3. 否则将结构化 `blocking` findings（文件、行号、原因、修复建议）组装成精准修复任务，启动受控 `WorkerSubagent`（在当前工作区或隔离 Worktree，遵循 `max_steps=10`）执行定点修复，若配置了 `verify_cmd` 则同步跑验收命令；
       4. 重新运行 `ReviewerSubagent.review(...)` 验证 `diff_hash` 已变更且阻塞项清零；最多循环 `max_fix_rounds`（默认 2，上限 3），严防无限刷 Token 死循环！
2. **多 Worker 原子批量采纳（扩展 `forge_agent/core/worker_handoff.py` & `forge_agent/core/orchestrator.py`）**：
   - 新增 `async def batch_adopt_worker_handoffs(*, store: SessionStore, main_workspace: Path, handoff_ids: list[str], sandbox: SandboxBackend | None = None, verifier: PostToolHookRunner | None = None, run_verification: bool = True) -> dict[str, Any]`：
     1. 校验全部 `handoff_ids` 均属于同一 `session_id` 且处于 `pending` / `undone` 状态；
     2. 跑跨 Handoff 路径重叠检查：**若任意两份 Handoff 修改了同一文件，立即返回 `409 Conflict` 并列出重叠路径矩阵，绝不静默互相覆盖**；
     3. 对每份 Handoff 跑 `preview_worker_handoff`，校验全部选中文件均为 `clean`（无主工作区冲突）；
     4. 创建**整批前置 Shadow Git 快照**（`batch_snapshot_id`），按序原子写回所有文件（不碰 `.git/index` 与未选文件；若中途任意写入抛错，立即依据 `batch_snapshot_id` 整批回滚保持主工作区原貌！）；
     5. 全部落盘后**仅统一执行一次** Stop 复验并将最终 `acceptance_status` 与 `workspace_revision` 写入所有参与的 `worker_handoffs` 记录！
3. **REST API（`forge_agent/api/schemas.py` & `forge_agent/api/server.py`）**：
   - `POST /api/sessions/{session_id}/review-and-fix`（触发 `ReviewSelfHealPipeline`，受 `_session_exclusive` 互斥锁保护）
   - `POST /api/sessions/{session_id}/handoffs/batch-adopt`（传入 `handoff_ids: list[str]`，触发原子批量采纳 + 单次统一复验）
4. **Web UI（`forge_agent/web/index.html`）**：
   - 在 AI 审查报告弹窗中，当 `rev.blocking_count > 0` 时展示「按审查意见自动修复」按钮（调用 `/review-and-fix`）；
   - 在 Worker 交接列表存在 `>= 2` 个 `pending` 交接时，展示「批量无冲突采纳」按钮。

### 3.3 v0.59.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v59_review_self_heal_and_batch_merge.py`，4 题）
1. `test_live_v59_01_review_self_heal_fixes_security_bug_to_approve`：构造含真实越权/除零 Bug 的未提交 Diff → 启动 `ReviewSelfHealPipeline(max_fix_rounds=2)` → 第 1 轮审查打出 `request_changes` → 自动触发 Worker 修复 + `pytest` 绿 → 第 2 轮复审收敛为 `approve`（`blocking_count == 0`）！
2. `test_live_v59_02_parallel_workers_batch_adopt_atomic_single_verify`：2 个并行 Worktree Worker 分别修 2 个无重叠模块 → 调用 `batch_adopt_worker_handoffs(..., run_verification=True)` → 验证主树一次落盘、未跟踪用户草稿零触碰、统一 Stop 复验 `verified`、整批 `pytest` 全绿！
3. `test_live_v59_03_batch_adopt_blocks_overlapping_handoffs_409`：2 个并行 Worker 同改 `shared.py` → 调用 `batch_adopt_worker_handoffs` 确定性拦截（抛 `ValueError` / API 返回 `409`）且主工作区一字节未动！
4. `test_live_v59_04_fastapi_review_and_fix_and_batch_adopt_endpoints`：端到端验证 FastAPI `POST /api/sessions/{sid}/review-and-fix` 与 `POST /api/sessions/{sid}/handoffs/batch-adopt`。

### 3.4 v0.59.0 完成标准（DoD）
- 版本升至 `0.59.0`；
- 4 道 `test_live_api_v59_review_self_heal_and_batch_merge.py` 在阿里云 `ds-1214` 上 **4/4 PASSED**；总真实云端题库 **90 → 94 题**。

---

## 4. v0.60.0 · 观测与评测控制台、云端回归对比与 1.0 准正式收口

### 4.1 业务目标与痛点
截至 v0.59.0，ForgeAgent 已拥有极强的 Agent Harness 内核（1M 动态探测 + 600K 真实压缩 + 96%～99.8% KV-Cache + 跨会话 FTS5 记忆 + 毫秒级增量诊断 + 并行多 Worktree + 自动审查自愈 + 94 题真实云端实测），但这些硬核指标分散在 SQLite 与命令行里，缺乏**开箱即用的全局观测面板**和**跨版本云端回归对比工具**。

### 4.2 核心交付清单
1. **全局工程观测聚合 API（`forge_agent/api/server.py` + `forge_agent/storage/store.py`）**：
   - 新增 `store.get_observability_overview(days: int = 30) -> dict[str, Any]`，基于 `traces`、`usage_ledger`、`code_reviews`、`worker_handoffs`、`episodic_memories` 一次性聚合：
     - 全局与按模型分组的 **KV-Cache 热命中率**、前缀击穿次数（`system`/`workspace`/`tools`）、总节省估算费用；
     - 压缩事件统计（平均压缩前后 Token 比、语义压缩 vs 规则回退占比）；
     - 自动代码审查统计（总审查次数、拦截率、`request_changes → approve` 自愈收敛率）；
     - Worker 交接统计（采纳率、撤销率、冲突拦截数）；
     - 跨会话记忆库条目数与命中 Top-10。
   - 新增 `GET /api/observability/overview?days=30`。
2. **远程云端测试服务回归对比接口（扩展 `scripts/test_runner_server.py`）**：
   - 新增 `GET /api/test-runs/compare?base=<run_id>&head=<run_id>`：解析两次运行的逐题 `PASSED`/`FAILED` 列表，输出 `newly_failed`、`newly_fixed`、`still_failed`、`duration_delta_s`、`pass_rate_delta`；
   - 在 `scripts/test_runner_server.py` 内置的 Dark Dashboard 首页增加「版本对比」下拉框，一键对比任意两次云端大通关。
3. **Web UI 全局观测台（`forge_agent/web/index.html`）**：
   - 新增「观测与性能」视图（纯原生 Canvas/SVG 轻图表，零外部 CDN 依赖，离线桌面端 100% 可渲染），展示 KV-Cache 命中率卡片、费用与 Token 柱状图、模型探测上限/600K 水位条、AI 审查拦截统计与记忆命中排行。
4. **文档与全量 94+ 题阿里云真 API 终极验收**：
   - 全面更新 `README.md`、`docs/ARCHITECTURE.md`、`docs/ROADMAP.md`（写入 v0.56～v0.60 架构图、真实 94+ 题阿里云 API 实测总战报、600K 真实压缩实测数据、千问 1M/384K 动态探测与 96%～99.8% KV-Cache 实测曲线）；
   - 在腾讯云 `tx4c4g` 跑一次完整 `suite="live"` 全量 **94+ 题单次连续大通关**，留存可公开复现的脱敏评测报告 `docs/EVAL_V60.md`；
   - 升版至 **`v0.60.0`**，按需补跑 `scripts/verify_desktop_v55.py` 双端桌面打包验收。

---

## 5. 交给其他 AI 模型直接执行的标准启动提示词（复制即用）

如果你把后续某个版本交给其他模型（Claude / Gemini / GPT / DeepSeek 等）来做，直接把下面这段发给它即可：

```text
请先阅读仓库里的 docs/PLAN_V57_TO_V60.md（特别是第 0 节全局工程铁律）和 docs/ROADMAP.md，
然后严格按照文档中 v0.57.0（可替换为 v0.58.0 / v0.59.0 / v0.60.0）的规格书逐项实现：

必须遵守的硬性约束：
1. 严禁修改或破坏 KV-Cache 静态前缀冻结机制（动态上下文只能走 anchor_turn_attachment 或消息尾部）；
2. 所有新工具必须在 forge_agent/core/hooks.py 明确分类权限，并在 factory.py 遵守自适应工具集锁定；
3. 严禁使用官方 DeepSeek API (api.deepseek.com / DEEPSEEK_API_KEY) 或 ollama；验收只走真实云端 API，严禁运行离线回归或离线 mock 检验；
4. 所有新增验收测试必须使用 .env 中配置的阿里云千问网关 (deepseek-v4.1-flash-1214) 跑真实 @pytest.mark.live 测试并全部通过；
5. 严禁打印或提交 .env、API Key、runner_token；
6. 完成后更新 pyproject.toml、forge_agent/__init__.py 与 docs/ROADMAP.md，推送 GitHub main，
   同步到腾讯云 tx4c4g (/root/forge-agent)，重启 forge-test-runner.service 并在云端后台拉起对应 live 测试。
```
