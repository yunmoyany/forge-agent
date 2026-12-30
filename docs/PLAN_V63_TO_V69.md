# ForgeAgent 深度演进详细开发规格书（v0.63.0 → v0.69.0 · 跨模型可直接执行版）

> **当前代码基线**：`v0.62.0` + 35+ 隐性缺陷加固波次（commit `c4311d3`，本地 / GitHub `origin/main` / 腾讯云 `tx4c4g` 三端对齐，全仓 `@pytest.mark.live` 真实阿里云 API 题库已达 **130 题**）。  
> **前序规格文档**：[PLAN_V57_TO_V60.md](PLAN_V57_TO_V60.md)、[PLAN_V60_TO_V100.md](PLAN_V60_TO_V100.md)（v0.60–v0.62 已全部完成；本文在 `v0.62.0` 与 `v1.0.0` 之间插入 **7 个高含金量工程里程碑 `v0.63.0 → v0.69.0`**，全部落地并完成消融实证后再进入 `v1.0.0` 正式版）。  
> **编写原则**：每个版本均精确到 **文件改动白名单、SQLite DDL、精确类/函数签名、安全与 KV-Cache 约束、防踩坑清单、REST/CLI/Web UI 契约、4 道阿里云真 API 验收题与复制即用的跨模型启动提示词**，任何 AI 编程模型拿到均可独立端到端交付，无需反问上下文。

---

## 0. 全局不可突破的工程铁律（所有版本强制遵守）

1. **只用真实云端 API 验收，严禁离线 Mock 回归**：
   - 严禁运行 `pytest -m "not live"` 或把离线通过率写入任何文档/报告；严禁新增离线 mock 测试文件。
   - 严禁调用 DeepSeek 官方端点（`api.deepseek.com` / `DEEPSEEK_API_KEY`）或本地 `ollama`。
   - 所有新增端到端验收测试必须打 `pytestmark = pytest.mark.live`，走 `.env` 配置的**阿里云千问 OpenAI 兼容网关**（`maas.qianwenaiapi.com/compatible-mode/v1`，模型 `deepseek-v4.1-flash-1214`），强制带 `_guard_target(live_llm_config)`、`inline_approval_resolver`、`asyncio.wait_for(..., timeout=180.0)` 与 `finally: await llm.aclose()`。
2. **KV-Cache 静态前缀 0 击穿**：
   - `messages[0]`、`messages[1]` 与会话内 `tools` JSON Schema 必须保持**会话期逐字节冻结**。
   - 新增工具必须支持在 `forge_agent/core/factory.py` 按会话锁定注册表，开关切换一律通过 `SecurityPolicyHook`（`denied_tools`）门控，严禁会话中途增删 `tools` 数组。
   - 动态注入内容（索引摘要、LSP 提示、插件提示、定时上下文等）只允许经 `ContextManager.anchor_turn_attachment(seq, block)` 挂在当前用户轮次或消息尾部，且新合成 `user` 消息的 `name` 必须同时登记进 `context.py` 的 `_SYNTHETIC_USER_NAMES` 与 `store.py` 的 `archived_requests()` 排除清单。
3. **安全、权限与资源清理铁律（源自 v0.61–v0.62 8 路深查与 35+ 隐性 Bug 教训）**：
   - **子进程环境脱敏与进程树清理**：任何新建外部子进程（LSP Server、浏览器、插件脚本、定时任务）必须使用 `build_scrubbed_env()`（严禁继承宿主 `OPENAI_API_KEY`/`FORGE_ENCRYPTION_KEY`/`*_TOKEN`），POSIX 设 `start_new_session=True`、Windows 接 `attach_windows_process_job()`，关闭用 `kill_process_tree()`，生命周期异常用 `except BaseException:` 防 `CancelledError` 泄漏孤儿进程。
   - **路径与秘钥守卫**：所有用户/工具路径必须经 `resolve_safe_path(workspace_root, rel)` 校验并配合 `matches_denied_secret_path(..., extra_deny_dirs=..., workspace_root=workspace_root)`；REST 接口捕获 `PermissionError` 必须返回 **HTTP 403**（在宽泛 `OSError`/`Exception` 之前）；所有外部返回内容（LSP/索引/浏览器/插件/日志）必须走 `redact_secrets` / `redact_text` 脱敏并将脱敏计数计入 `metadata["secrets_redacted"]`。
   - **Git 命令防 RCE**：所有 Git 子进程必须带 `SAFE_GIT_GLOBAL_FLAGS`（含 `-c core.fsmonitor=false -c core.quotepath=false`）及 `SAFE_GIT_DIFF_FLAGS`（`--no-ext-diff --no-textconv`）。
   - **原子落盘**：所有 JSON/配置文件写入必须同目录临时文件 + `0o600` + `os.replace()` 原子替换，绝不 `Path.write_text` 原地截断。
   - **Web UI 安全**：`forge_agent/web/index.html` 严禁未转义 HTML 拼装（统一 `esc(...)` 或 `textContent`）、严禁内联 `onclick`/`onchange`（统一 `data-action` / `data-change-action` 事件委托）、严禁引入外部 CDN 脚本/样式；前端错误展示沿用已修复的 `api()` 422 数组格式化。
   - **零凭据提交**：严禁打印、记录或提交 `.env`、API Key、`/root/forge-agent/.forge/runner_token`、`.workbuddy/`。
4. **版本发布一致性与双端验证**：
   - 每个版本完成并**本地真 API 全绿**后，再统一同步 6 处版本号（`pyproject.toml`、`forge_agent/__init__.py`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`uv.lock`）+ 更新 `docs/ROADMAP.md` 与 `README.md` → `git push origin main` → 同步腾讯云 `tx4c4g:/root/forge-agent` → 通过 `forge-test-runner.service` 以 `suite="live"` 跑通云端复验并记录 `run_id`。

---

## 1. v0.63.0 · 真 LSP 协议客户端与多语言语义引擎（130 → 134 题真 API）

### 1.1 业务目标与现状短板
- **当前现状**：[diagnostics.py](../forge_agent/core/diagnostics.py)（AST + `ruff`/`node --check`/`tsc` 一次性命令）与 [symbols.py](../forge_agent/core/symbols.py)（Python AST + 正则扫描）并非持久 Language Server Protocol（LSP）连接。在大仓库或 TypeScript / Go / Rust / 复杂 Python 继承体系下，无法获取跨文件真实类型推导、`hover` 签名、跨模块精确 `definition` / `references`、安全符号重命名预览（`rename_preview`）与常驻进程毫秒级诊断。
- **本版目标**：零第三方重型框架，纯 Python 异步手写标准 **LSP JSON-RPC 2.0（`Content-Length` 帧协议）客户端与多语言服务器管理器**，优先接入本机已安装的 `basedpyright-langserver` / `pyright-langserver` / `pylsp` / `typescript-language-server` / `gopls` / `rust-analyzer`，**无对应 LSP 二进制或服务故障熔断时 100% 无缝降级回现有 AST/CLI 引擎**（永不破坏既有功能）。

### 1.2 文件改动白名单
- **新增**：
  - `forge_agent/lsp/__init__.py`
  - `forge_agent/lsp/client.py`（标准 `Content-Length` LSP JSON-RPC 2.0 stdio 客户端）
  - `forge_agent/lsp/manager.py`（多语言探活、按 `(workspace, language)` 懒启动复用、文档 `didOpen`/`didChange`/`didSave` 版本同步、复用 `MCPCircuitBreaker` 熔断隔离、空闲超时自动回收）
  - `tests/test_live_api_v63_real_lsp_engine.py`（4 道阿里云真 API 验收用例）
- **修改**：
  - `forge_agent/core/symbols.py`（接入可选 `LSPManager` 实现真 `definition` / `references` / `hover` / `rename_preview`，失败回退 AST）
  - `forge_agent/core/diagnostics.py`（`run_fast_file_diagnostics` 与 `run_diagnostics` 优先合并 LSP `publishDiagnostics` 缓存，不可用回退原逻辑）
  - `forge_agent/tools/builtin.py`（扩展 `code_symbols` 支持 `mode="hover" | "definition" | "references" | "rename_preview"` + 可选 `line`/`column`/`new_name` 参数；保持所有原有 `action`/`mode` 参数 100% 兼容）
  - `forge_agent/core/factory.py` & `forge_agent/api/server.py`（应用生命周期创建/关闭 `LSPManager`，新增只读状态与语义查询接口；Web UI「环境诊断 / 工具」展示已探活 LSP 语言状态）

### 1.3 核心数据结构与精确签名
1. **`forge_agent/lsp/client.py`**：
   - `LSPServerSpec(language: str, command: str, args: list[str], extensions: tuple[str, ...], root_markers: tuple[str, ...], timeout: float = 15.0)`
   - 内置 `BUILTIN_LSP_SPECS`（按优先级探活 `shutil.which`）：
     - Python: `basedpyright-langserver --stdio` > `pyright-langserver --stdio` > `pylsp`
     - TypeScript/JS: `typescript-language-server --stdio`
     - Go: `gopls serve`
     - Rust: `rust-analyzer`
   - `class StdioLSPClient`：
     - **帧协议（严禁按行解析！）**：严格按 LSP 规范解析 HTTP 风格头部 `Content-Length: <N>\r\n\r\n` + 精确读取 `N` 字节 UTF-8 JSON（单帧上限 `_MAX_LSP_FRAME_BYTES = 16 * 1024 * 1024`；收到超限帧安全丢弃并重启连接，防 OOM）。
     - **只匹配真正的 Response**：仅当 `"id" in msg and "method" not in msg and ("result" in msg or "error" in msg)` 时解析对应 `_pending[id]`；对服务端主动发来的通知 `textDocument/publishDiagnostics` 写入 `self._diagnostics_by_uri[uri]` 缓存并触发事件；对服务端主动请求（如 `workspace/configuration`、`window/workDoneProgress/create`）返回合规 JSON-RPC `result: null / []` 防止服务端死等！
     - 公开方法：
       - `async def start(workspace_root: Path) -> dict[str, Any]`（执行 `initialize` + `initialized`，握手超时下限 `max(timeout, 8.0)`）
       - `async def sync_document(file_path: Path, text: str) -> None`（按 URI 维护单调递增 `version`，首次发 `textDocument/didOpen`，后续发 `textDocument/didChange` 全量文本，再发 `textDocument/didSave`）
       - `async def hover(file_path: Path, line: int, character: int) -> dict[str, Any] | None`（注意：外部工具传 **1-based 行列**，LSP 协议为 **0-based**，必须在边界明确转换！）
       - `async def definition(file_path: Path, line: int, character: int) -> list[dict[str, Any]]`
       - `async def references(file_path: Path, line: int, character: int, *, include_declaration: bool = True) -> list[dict[str, Any]]`
       - `async def prepare_and_preview_rename(file_path: Path, line: int, character: int, new_name: str) -> dict[str, Any]`（仅调用 `textDocument/prepareRename` + `textDocument/rename` 返回**只读预览变更集**，绝不直接改盘！）
       - `def cached_diagnostics(file_path: Path) -> list[dict[str, Any]]`
       - `def is_alive() -> bool` & `async def close() -> None`（`build_scrubbed_env()` + 进程组/Job Object + `kill_process_tree()`）
2. **`forge_agent/lsp/manager.py`**：
   - `class LSPManager`：
     - 每个 `(workspace_key, language)` 持有独立的 `asyncio.Lock`、`StdioLSPClient`、`MCPCircuitBreaker(threshold=3, cooldown_s=60.0)`（直接复用 `forge_agent.mcp.client.MCPCircuitBreaker`！）与最后活跃时间戳 `last_used_at`（默认空闲 `idle_ttl_s=600` 自动关闭释放内存，特别保护 4C4G 服务器！）。
     - 公开方法：
       - `detect_servers() -> list[dict[str, Any]]`（列出支持的语言、本机是否检测到二进制、当前运行/熔断状态）
       - `async def get_hover(ws: Path, rel_path: str, line: int, column: int) -> dict[str, Any] | None`
       - `async def get_definition(ws: Path, rel_path: str, line: int, column: int) -> list[dict[str, Any]]`
       - `async def get_references(ws: Path, rel_path: str, line: int, column: int) -> list[dict[str, Any]]`
       - `async def preview_rename(ws: Path, rel_path: str, line: int, column: int, new_name: str) -> dict[str, Any]`
       - `async def get_file_diagnostics(ws: Path, rel_path: str, *, wait_ms: int = 800) -> list[dict[str, Any]]`
       - `async def notify_file_changed(ws: Path, rel_path: str) -> None`（在 `write_file`/`edit_file`/`multi_edit`/`apply_patch` 写盘后通知 LSP 同步新内容）
       - `async def close_all() -> None`

### 1.4 REST API & 工具契约
- `code_symbols`（保持 `read_only=True`，已有 `SecurityPolicyHook` 分类不变）：
  - 新增可选参数：`line: int`（1-based）、`column: int`（1-based，默认 1）、`new_name: str`（用于 `mode="rename_preview"`）；
  - `mode` 扩展为：`definitions | references | all | callers | impact | hover | definition | rename_preview`；
  - 返回 `metadata["backend"] = "lsp" | "ast_fallback"` 方便审计是否命中真 LSP；所有文本经 `redact_secrets()` 脱敏。
- FastAPI 新增只读端点：
  - `GET /api/lsp/servers` -> 返回 `detect_servers()` 状态（含已启动语言、熔断态、活跃工作区数）
  - `GET /api/workspace/lsp/hover?workspace=...&path=...&line=10&column=5`（`resolve_safe_path` + `matches_denied_secret_path` -> 越界/敏感文件返回 `403`）
  - `POST /api/lsp/restart` -> 重启并重置指定 `(workspace, language)` LSP 熔断器。

### 1.5 防踩坑清单（必读）
- **路径 URI 转换（Windows vs Linux）**：必须用 `Path.resolve().as_uri()` 和 `urllib.parse.url2pathname` / `urllib.request.url2pathname` 正确处理 `file:///D:/...` 与 `file:///root/...`，禁止手拼 `"file://" + str(path)`！
- **禁止泄漏工作区外文件**：LSP 返回的 `definition`/`references`/`rename` Location URI 如果指向 `workspace_root` 外部（例如 stdlib/site-packages 只读标注，或指向 `.env`/秘钥路径），`rename_preview` 必须严格拒绝工作区外修改，`definition`/`references` 过滤秘钥路径。
- **4C4G 内存护栏**：`LSPManager` 限制同时活跃 LSP 进程数上限 `max_active_servers=3`（LRU 驱逐最久未用进程），防止同时开多语言把 4G 内存撑爆。
- **KV-Cache 零击穿**：不新增顶层工具名，只向后兼容扩展已有 `code_symbols` 参数描述（会话内保持冻结）。

### 1.6 v0.63.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v63_real_lsp_engine.py`，4 题 → 130 → **134 题**）
1. `test_live_v63_01_stdio_lsp_protocol_hover_definition_rename_preview_live`：在 `tmp_path` 启动一个最小标准 `Content-Length` 本地 Python LSP 测试服务端（实现 `initialize` / `didOpen` / `hover` / `definition` / `references` / `rename` / `publishDiagnostics`，并刻意发一个服务端 `workspace/configuration` 请求验证不劫持 client `id`）接入 `LSPManager`，让真实 `deepseek-v4.1-flash-1214` 调用 `code_symbols(mode="hover")` 与 `code_symbols(mode="rename_preview")` 回答精确类型签名并产出跨文件只读重命名预览（验证原文件未改动且输出无秘钥泄露）。
2. `test_live_v63_02_lsp_circuit_breaker_and_ast_fallback_live`：挂载一个持续超时的故障 LSP 进程触发 3 次超时熔断为 `open`，验证第 4 次请求毫秒级快速降级回 AST 引擎且主 Agent 经真实云端 LLM 顺利完成 `code_symbols` + `lsp_diagnostics` 分析任务，进程关闭零残留。
3. `test_live_v63_03_lsp_post_edit_diagnostics_sync_and_secret_guard`：验证写盘后 `notify_file_changed` 同步新版本号触发 `publishDiagnostics` 即时纠错，真实 LLM 自动修通语法/类型错；同时验证请求 `.env` 或工作区外路径的 LSP hover/definition 被拒绝（REST 返回 `403`）。
4. `test_live_v63_04_lsp_rest_endpoints_and_real_installed_server_probe`：调用 `GET /api/lsp/servers`、`GET /api/workspace/lsp/hover`、`POST /api/lsp/restart` 验证完整 REST 契约与 403/404 语义，并由真实 LLM 结合 `/api/lsp/servers` 探测结果完成一次真实代码审查问答。

---

## 2. v0.64.0 · 混合代码库索引与 PageRank 符号图谱（134 → 138 题真 API）

### 2.1 业务目标与现状短板
- **当前现状**：[repomap.py](../forge_agent/core/repomap.py) 每次调用实时遍历磁盘文件，没有持久化增量索引、没有跨文件引用图 PageRank 排序，也没有针对自然语言概念查询（如“审批状态机在哪里处理超时过期？”）的语义/混合代码块检索工具。
- **本版目标**：构建零外部向量库依赖、纯 SQLite 落盘的 **增量代码库混合索引引擎（AST 函数/类级分块 + FTS5 BM25 + 符号调用图 PageRank + 可选 OpenAI 兼容 `/embeddings` 余弦 RRF 融合）**，新增只读工具 `codebase_search`，并用 PageRank 中心度升级 `repo_map` 选文件精度。

### 2.2 文件改动白名单
- **新增**：
  - `forge_agent/core/code_index.py`（增量索引构建器、AST/多语言分块器、符号引用图 PageRank、FTS5 BM25 + 可选 Embedding RRF 融合检索器）
  - `tests/test_live_api_v64_hybrid_code_index.py`（4 道阿里云真 API 验收用例）
- **修改**：
  - `forge_agent/core/repomap.py`（当索引存在时用 PageRank 文件中心度排序替代纯符号数排序，无索引时 100% 保留原逻辑）
  - `forge_agent/tools/builtin.py`（新增只读工具 `codebase_search`）
  - `forge_agent/core/hooks.py`（将 `codebase_search` 显式加入只读工具分类集合并支持 `permission_store` DENY 规则）
  - `forge_agent/core/factory.py` & `forge_agent/core/subagent.py`（将 `codebase_search` 纳入 `ExplorerSubagent` 只读工具集并在会话期内冻结 Schema）
  - `forge_agent/api/server.py`（新增 `POST /api/workspace/index/rebuild`、`GET /api/workspace/index/status`、`GET /api/workspace/search/semantic`）

### 2.3 SQLite 独立索引库 DDL（存放于 `<data_dir>/indexes/<sha1(workspace)[:16]>.db`，严禁污染主会话库 `forge.db`！）
```sql
CREATE TABLE IF NOT EXISTS indexed_files (
    rel_path TEXT PRIMARY KEY,
    mtime_ns INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    language TEXT NOT NULL,
    pagerank REAL NOT NULL DEFAULT 0.0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS code_chunks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rel_path TEXT NOT NULL,
    symbol_name TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'block',      -- function | class | method | module | block
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    signature TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    embedding_json TEXT NOT NULL DEFAULT '',  -- 可选：归一化 float 数组 JSON，空字符串表示纯 lexical+graph
    FOREIGN KEY(rel_path) REFERENCES indexed_files(rel_path) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_chunks_path ON code_chunks(rel_path);

CREATE VIRTUAL TABLE IF NOT EXISTS code_chunks_fts USING fts5(
    rel_path, symbol_name, signature, content,
    content='code_chunks', content_rowid='id',
    tokenize='unicode61 tokenchars _'
);

CREATE TABLE IF NOT EXISTS symbol_edges (
    src_path TEXT NOT NULL,
    dst_path TEXT NOT NULL,
    weight REAL NOT NULL DEFAULT 1.0,
    PRIMARY KEY (src_path, dst_path)
);
```

### 2.4 核心类与算法契约（`forge_agent/core/code_index.py`）
- `class WorkspaceCodeIndex`:
  - `def __init__(self, workspace_root: Path, *, index_dir: Path | None = None)`
  - `def sync_incremental(self, *, max_files: int = 2000, max_file_bytes: int = 256_000) -> IndexSyncStats`:
    - 复用 `iter_workspace_files(ws)`（自动跳过 `.git`/`.forge`/`node_modules`/`.venv`），**二次过滤 `matches_denied_secret_path(rel, resolved_path=fp, workspace_root=ws)` 与软链接逃逸及二进制 NUL 字节文件**（秘钥文件绝不进入索引！）。
    - 仅重新解析新增或 `mtime_ns`/`size_bytes`/`sha256` 变化的文件；删除磁盘上已移除的文件并同步清理 `code_chunks_fts` 与 `symbol_edges`。
    - Python 文件按 AST 抽取顶层函数、类与方法精确起止行；JS/TS/Go/Rust/Markdown 按正则定义边界 + 滑窗（80 行/步长 60 行）分块。
    - 基于文件间 `import` + 符号引用构造 `symbol_edges` 有向图，运行 **20 轮阻尼系数 0.85 的迭代 PageRank** 写入 `indexed_files.pagerank`。
  - `def search(self, query: str, *, top_k: int = 8, path_prefix: str = "", query_embedding: list[float] | None = None) -> list[CodeSearchHit]`:
    - **中文 + 英文双语检索友好**：FTS5 查询做安全转义（剥除 `"` 与操作符），对中文短语补充 2-gram 切分回退，FTS5 不可用时自动降级 `LIKE` 加权检索。
    - **RRF（Reciprocal Rank Fusion）融合打分**：
$$\text{score}(c) = \frac{1}{\left(60 + r_\mathrm{bm25}\right)} + 0.35 \cdot \text{PageRank}_\mathrm{norm}(\text{file}) + \mathbb{I}[\text{vec}] \cdot \frac{1}{\left(60 + r_\mathrm{cos}\right)}$$
    - 返回结果强制 `redact_secrets()` 脱敏，单条 snippet 截断 ≤ 600 字符，总输出 ≤ 8,000 字符。
- 内置工具 `codebase_search`：
  - 参数：`query: str`（必填）、`path: str = ""`（可选目录前缀过滤）、`top_k: int = 8`（钳制 `1..20`）。
  - 执行前自动触发快速增量同步（`mtime_ns` 未变的文件 0ms 跳过），输出带 `file:start-end`、`symbol`、`score`、`pagerank` 与精简代码片段。

### 2.5 防踩坑清单
- **绝不索引秘钥文件**：`.env*`、`.pem`、`.key`、`id_rsa*`、`.aws/credentials`、`.docker/config.json`、`deny_data_dirs` 必须在入库前硬拦截，哪怕它们被 Git 跟踪。
- **FTS5 同步一致性**：用 SQLite 触发器或显式事务同步维护 `code_chunks` 与 `code_chunks_fts`，事务失败回滚绝不留脏索引；单库开启 WAL + `busy_timeout=5000`。
- **大仓库增量性能**：超过 `max_files` 时按目录广度截断并在 `IndexSyncStats.truncated=True` 明确提示，绝不卡死请求线程（FastAPI 端点一律 `asyncio.to_thread`）。

### 2.6 v0.64.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v64_hybrid_code_index.py`，4 题 → 134 → **138 题**）
1. `test_live_v64_01_incremental_index_pagerank_and_secret_exclusion_live`：构造 15+ 文件的多模块仓库（含核心被多处调用的 `core_ledger.py`、外围孤立文件与 `.env` 秘钥文件），验证增量构建仅重扫变更文件、`core_ledger.py` 的 PageRank 显著高于孤立文件、`.env` 明文零入库，且真实 LLM 通过 `codebase_search` 一次定位跨模块核心逻辑。
2. `test_live_v64_02_bilingual_rrf_search_and_explorer_integration_live`：验证中文概念问句与英文符号查询双召回，且 `ExplorerSubagent` 在真实阿里云 LLM 驱动下通过 `codebase_search` + `read_file` 高效定位并回答跨文件架构问题（KV-Cache 零击穿）。
3. `test_live_v64_03_repomap_pagerank_ranking_and_live_refactor`：验证 `build_repo_map` 接入索引后优先排布高 PageRank 核心模块，真实 LLM 借助 `repo_map` + `codebase_search` 完成一次跨文件 bug 修复并通过 `pytest`。
4. `test_live_v64_04_index_rest_endpoints_and_permission_guards`：通过 FastAPI 测试 `POST /api/workspace/index/rebuild`、`GET /api/workspace/index/status`、`GET /api/workspace/search/semantic` 及非法越界路径 `403` 防护，并验证 `SecurityPolicyHook` 对 `codebase_search` 的只读放行与用户 `deny` 规则拦截。

---

## 3. v0.65.0 · 交互式前端浏览器自查与多模态调试工具（138 → 142 题真 API）

### 3.1 业务目标与现状短板
- **当前现状**：[web_check.py](../forge_agent/core/web_check.py) 只能离线执行预先写死的 `WebCheck` JSON 断言（`forge verify web`）。当 Agent 正在开发前端或调试 Web 工作台时，**无法交互式打开本地页面、点击元素、填写表单、实时读取浏览器 Console Error / 4xx/5xx Network 失败、截取 DOM 快照或截图自查视觉问题**。
- **本版目标**：在严格安全边界（**仅允许 `http(s)://localhost` / `127.0.0.1` / `[::1]`，零外网 SSRF、零重定向跳出同源、零携带宿主 Cookie**）下，封装按会话懒启动复用的异步交互式浏览器引擎 `forge_agent/core/browser_session.py` 及统一工具 `browser_inspect`，支持多模态模型直接基于控制台报错、失败网络请求与页面截图完成前端自主排错！

### 3.2 文件改动白名单
- **新增**：
  - `forge_agent/core/browser_session.py`（基于可选 `playwright.async_api` 的同源受限交互式浏览器会话管理器；无 Playwright 时优雅降级返回清晰安装指引而非崩溃）
  - `tests/test_live_api_v65_interactive_browser_debug.py`（4 道阿里云真 API 验收用例）
- **修改**：
  - `forge_agent/tools/builtin.py`（新增统一工具 `browser_inspect`，通过 `action` 路由：`open | click | fill | snapshot | console | network | screenshot | close`）
  - `forge_agent/core/hooks.py`（为 `browser_inspect` 显式分类：仅 `localhost/127.0.0.1/::1` 放行前置 URL 校验，非本地 URL 一律 **DENY** 防 SSRF；`click`/`fill` 在 Plan 模式 **DENY**、Default 模式 **REQUIRE_APPROVAL**；`open`/`snapshot`/`console`/`network`/`screenshot` 遵循只读或审批策略，且支持用户 `permission_store` 规则）
  - `forge_agent/core/factory.py` & `forge_agent/core/loop.py`（会话结束 `finally:` 自动关闭关联浏览器会话防孤儿 Chromium 进程；将 `browser_inspect` 纳入会话工具集冻结）
  - `forge_agent/api/server.py`（`lifespan` 关闭时 `await browser_manager.close_all()`）

### 3.3 核心契约与安全边界（`forge_agent/core/browser_session.py`）
- **URL 硬白名单**：复用 `web_check._origin()` 严格校验 `scheme in {"http", "https"}` 且 `hostname in {"localhost", "127.0.0.1", "::1"}`、无内嵌 `user:pass@`、无反斜杠；拦截所有非同源/跨站导航与子资源请求（`page.route("**/*", ...)` 拒绝一切非目标本地 origin 请求，防止本地页面嵌入的 `<img src="http://169.254.169.254/...">` 造成 SSRF！）。
- **单工具 8 动作契约（保持工具数组精简，保护 KV-Cache）**：
  - `browser_inspect(action, url="", selector="", text="", timeout_ms=5000, full_page=False)`:
    - `open`: 导航至本地 URL，自动开始采集 `console`（error/warn/log，环形缓冲上限 200 条）与 `network`（仅记录 status ≥ 400 或请求失败，上限 100 条），返回页面标题、URL、控制台错误数与失败请求数。
    - `snapshot`: 返回精简可访问性/交互元素摘要（带可见文本、tag、id、name、`data-action`、role，≤ 8,000 字符，全部经 `redact_secrets()` 脱敏）。
    - `click` / `fill`: 在当前页面执行交互，返回动作后新增的 console error 与失败请求摘要。
    - `console` / `network`: 导出脱敏后的控制台日志与失败 HTTP 请求列表（自动剥离 `Authorization`/`Cookie` 请求头！）。
    - `screenshot`: 仅保存到 `<workspace>/.forge/browser_shots/<run_id>_<ts>.png`（限制单会话最多 10 张防磁盘撑爆），返回相对路径、宽高与 SHA-256。
    - `close`: 显式关闭当前会话浏览器上下文。
- **4C4G 内存与清理护栏**：全局同时只允许 `max_browser_contexts=2`，单会话空闲 180 秒自动回收；强制 headless + `--disable-dev-shm-usage`（Linux 容器/4C4G 防 `/dev/shm` 崩溃）。

### 3.4 v0.65.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v65_interactive_browser_debug.py`，4 题 → 138 → **142 题**）
1. `test_live_v65_01_ssrf_and_policy_matrix_blocks_non_localhost`：验证 `browser_inspect` 尝试访问公网 IP、云元数据 `169.254.169.254`、内网 `192.168.1.1`、`file:///etc/passwd` 在 Hook 与执行层均硬拒绝（`DENY`）；验证 `click`/`fill` 在 Plan 模式拒绝、Default 模式触发审批，且真实 LLM 遵守拒绝边界。
2. `test_live_v65_02_live_frontend_console_and_network_debug_fix`：在本地临时端口启一个带故意前端 Bug（点击按钮调用拼错的 `/api/itemz` 报 404 且抛出 `TypeError`）的轻量 HTTP 测试页，真实 `deepseek-v4.1-flash-1214` 使用 `browser_inspect` 打开页面、点击按钮、读取 `console`/`network` 报错、定位并修复 `app.js`、重新验证 0 报错通过（若环境未装 Playwright 浏览器二进制，使用内建受控本地 DOM/Playwright 探活条件严格注明，但在 `tx4c4g` 必须确认真实执行）。
3. `test_live_v65_03_browser_redaction_and_header_scrubbing`：本地页面在控制台与响应中输出模拟 `sk-ant-api03-...` 密钥，验证 `browser_inspect` 输出、消息记录、Trace 全部脱敏且 `secrets_redacted >= 1`。
4. `test_live_v65_04_browser_lifecycle_cleanup_zero_orphan_processes`：验证异常中止/超时取消时浏览器上下文与子进程在 `finally` 中彻底回收，并验证同一会话多轮调用 KV-Cache 静态前缀 0 击穿。

---

## 4. v0.66.0 · 统一插件包体系与安全审计门禁（Plugin Bundles，142 → 146 题真 API）

### 4.1 业务目标与现状短板
- **当前现状**：Skills（`skills/`）、Modes（`.forge/modes.json`）、Slash Commands（`.forge/commands/`）、Recipes（`.forge/recipes/`）、MCP Servers（`mcp_servers.json`）、Post-Hooks（`hooks.json`）各自为政，团队无法把一套领域能力打包分发、一键启用/禁用、做版本升级或统一权限审计。
- **本版目标**：建立声明式 **Forge Plugin Bundle 规范（`forge-plugin.json`）**，一个插件目录/压缩包可按需声明 `skills`、`modes`、`commands`、`recipes`、`mcp_servers`、`post_hooks`，提供统一安装/校验/启停/卸载引擎，并强制**安装前安全审计（路径穿越拦截、软链接逃逸拒绝、高危 Hook/MCP 策略默认收紧为 `require_approval`）**。

### 4.2 文件改动白名单
- **新增**：
  - `forge_agent/core/plugins.py`（`PluginManifest` Pydantic 校验、`PluginSecurityAudit`、`PluginManager`：发现/安装/校验/启停/卸载/原子持久化 `plugins.json`）
  - `tests/test_live_api_v66_plugin_bundles.py`（4 道阿里云真 API 验收用例）
- **修改**：
  - `forge_agent/skills/loader.py`、`forge_agent/core/modes.py`、`forge_agent/core/commands.py`、`forge_agent/core/recipes.py`、`forge_agent/core/post_hooks.py`（增加可选 `extra_plugin_dirs` 挂载来源，按已启用插件合并，禁用插件立刻摘除，零破坏原有发现优先级：工作区 > 已启用插件 > 全局内置）
  - `forge_agent/cli.py`（新增 `plugin_app`：`forge plugin list | install | verify | enable | disable | remove`）
  - `forge_agent/api/schemas.py` & `forge_agent/api/server.py`（新增 `GET /api/plugins`、`POST /api/plugins/install`、`POST /api/plugins/{id}/toggle`、`DELETE /api/plugins/{id}`、`POST /api/plugins/verify`）
  - `forge_agent/web/index.html`（在扩展中心新增「插件包」分区，展示插件版本、包含组件数、安全审计徽章与启停/卸载按钮，零内联 `onclick`、全 `esc` 转义）

### 4.3 `forge-plugin.json` 清单规范与安全门禁
```json
{
  "schema_version": 1,
  "id": "backend-security-kit",
  "name": "Backend Security Audit Kit",
  "version": "1.0.0",
  "description": "Bundled security skills, audit mode, and CI review recipe.",
  "author": "team-sec",
  "components": {
    "skills": ["skills/sql-audit"],
    "modes": "modes.json",
    "commands": ["commands/sec-check.md"],
    "recipes": ["recipes/sec-gate.yaml"],
    "post_hooks": "hooks.json",
    "mcp_servers": "mcp_servers.json"
  }
}
```
- **强制安全审计（`verify_plugin_directory(plugin_dir)`）**：
  1. `id` 严格匹配 `^[a-z0-9][a-z0-9_-]{0,48}$`，防路径穿越；
  2. 所有清单引用的相对路径必须解析留在 `plugin_dir` 内部，拒绝一切符号链接、拒绝包含 `.env`/`.pem`/`.key`/私钥文件；
  3. 插件附带的 `post_hooks` 必须过 `SecurityPolicyHook.DENY_COMMAND_PATTERNS` + 秘钥引用扫描，命中高危直接拒装；
  4. 插件附带的 `mcp_servers` 默认强制覆写为 `policy="require_approval"`（除非管理员显式覆盖），绝不允许第三方插件静默自带 `default`/`auto` 免审批外部执行；
  5. 安装状态持久化到 `<data_dir>/plugins.json`（临时文件 + `0o600` + `os.replace()` 原子写）。

### 4.4 v0.66.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v66_plugin_bundles.py`，4 题 → 142 → **146 题**）
1. `test_live_v66_01_plugin_install_verify_and_live_skill_command_use`：构建含 Skill + Slash Command + Recipe 的本地插件包，经 `forge plugin verify` & `install` 安装后，真实 `deepseek-v4.1-flash-1214` 触发插件内 Skill 与 Command 完成代码任务，禁用后立即不可见。
2. `test_live_v66_02_plugin_security_audit_blocks_traversal_and_malicious_hooks`：验证包含 `../` 越界组件、软链接指向外部、恶意 `rm -rf /` Post-Hook 或硬编码 `.env` 的恶意插件在 `verify`/`install` 被拦截拒绝（REST 返回 `400`/`403`），且合法插件内的 MCP 配置默认被强制降级为 `require_approval`。
3. `test_live_v66_03_plugin_recipe_execution_end_to_end_live`：通过插件暴露的 YAML Recipe 运行真实云端 `run_recipe`，验证步骤执行、验证命令通过且结果准确。
4. `test_live_v66_04_plugin_rest_lifecycle_and_web_ui_xss_check`：验证 `/api/plugins` 完整 CRUD/启停接口、恶意 `<script>` 插件描述在 Web UI 零 XSS 转义与零内联 `onclick`。

---

## 5. v0.67.0 · 持久化定时自治调度器与后台作业引擎（Scheduler，146 → 150 题真 API）

### 5.1 业务目标与现状短板
- **当前现状**：所有任务都需要人工实时发起，缺少内置的持久化 Cron 定时巡检、后台作业历史记录、并发防重入与无人值守预算硬上限。
- **本版目标**：零外部 Redis/Celery 依赖，基于 SQLite + 标准 5 字段 Cron 解析器手写轻量级持久化调度引擎 `forge_agent/core/scheduler.py`，支持定时运行 `recipe` / `ci_review` / `prompt` 作业，具备单次与日度费用熔断、并发互斥、失联恢复与完整脱敏运行历史。

### 5.2 文件改动白名单
- **新增**：
  - `forge_agent/core/scheduler.py`（5 字段 Cron 解析器 `CronSchedule`、`JobScheduler` 后台协程、预算熔断、互斥锁与执行器）
  - `tests/test_live_api_v67_autonomous_scheduler.py`（4 道阿里云真 API 验收用例）
- **修改**：
  - `forge_agent/storage/store.py`（新增 `scheduled_jobs` 与 `job_runs` 表及 CRUD 方法）
  - `forge_agent/cli.py`（新增 `schedule_app`：`forge schedule add | list | run-now | pause | resume | history | delete`）
  - `forge_agent/api/schemas.py` & `forge_agent/api/server.py`（`lifespan` 可选启动调度协程 `FORGE_ENABLE_SCHEDULER=true`；新增 `/api/schedules` CRUD、`POST /api/schedules/{id}/run-now`、`GET /api/schedules/{id}/runs`）
  - `forge_agent/web/index.html`（新增「定时自动化」面板展示下次触发时间、最近状态、单次费用与一键立即触发/暂停）

### 5.3 SQLite DDL（扩展 `forge_agent/storage/store.py`）
```sql
CREATE TABLE IF NOT EXISTS scheduled_jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    workspace TEXT NOT NULL,
    cron_expr TEXT NOT NULL,
    job_type TEXT NOT NULL,                 -- recipe | ci_review | prompt
    payload_json TEXT NOT NULL,             -- {"recipe": ..., "params": ...} 或 {"prompt": ..., "mode": ...}
    enabled INTEGER NOT NULL DEFAULT 1,
    max_cost_usd REAL NOT NULL DEFAULT 0.25,
    daily_budget_usd REAL NOT NULL DEFAULT 1.00,
    permission_mode TEXT NOT NULL DEFAULT 'auto', -- strict | default | auto (严禁定时任务默认 turbo!)
    next_run_at TEXT NOT NULL,
    last_run_at TEXT DEFAULT NULL,
    last_status TEXT DEFAULT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_runs (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    status TEXT NOT NULL,                   -- running | completed | failed | budget_blocked | skipped_overlap
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT NULL,
    session_id TEXT DEFAULT NULL,
    exit_code INTEGER DEFAULT NULL,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    summary TEXT NOT NULL DEFAULT '',       -- 落库前强制 redact_text()
    error TEXT NOT NULL DEFAULT '',         -- 落库前强制 redact_text()
    FOREIGN KEY(job_id) REFERENCES scheduled_jobs(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_job_runs_job ON job_runs(job_id, started_at DESC);
```

### 5.4 安全与可靠性红线
- **禁止静默 `turbo`**：定时作业属于无人值守执行，`permission_mode` 校验仅允许 `strict | default | auto`（拒绝 `turbo`），`ci_review` 作业强制纯只读。
- **防并发重入与防费用爆炸**：同一 `job_id` 已有 `running` 记录时跳过本次触发并记录 `skipped_overlap`；触发前汇总当日 `job_runs` 已花 `cost_usd`，达到 `daily_budget_usd` 直接熔断记录 `budget_blocked` 且不发起 LLM 调用！
- **重启失联回收**：调度器启动时将上次进程异常退出遗留的 `status='running'` 作业标记为 `failed`（`interrupted_on_restart`），绝不永久锁死作业。

### 5.5 v0.67.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v67_autonomous_scheduler.py`，4 题 → 146 → **150 题**）
1. `test_live_v67_01_cron_parser_and_run_now_ci_review_job_live`：验证标准 5 字段 Cron 下次触发计算边界（跨天/跨月/步长/周几）并通过 `run_now` 真实驱动阿里云 `deepseek-v4.1-flash-1214` 完成一个 `ci_review` 定时作业，落库 `job_runs`（含准确 Token/费用与脱敏摘要）。
2. `test_live_v67_02_daily_budget_circuit_breaker_and_overlap_guard`：验证当日已消耗费用超过 `daily_budget_usd` 时精准返回 `budget_blocked`（0 LLM 调用）；验证并发双触发记录 `skipped_overlap` 且重启后孤立 `running` 记录被正确回收；同时验证定时作业拒绝 `permission_mode="turbo"`。
3. `test_live_v67_03_scheduled_prompt_job_runs_real_llm_and_redacts`：创建并立即执行一个只读巡检 `prompt` 作业，真实 LLM 检查仓库并落盘脱敏汇总，验证工作区内秘钥明文零泄露进 `job_runs`。
4. `test_live_v67_04_schedule_cli_and_rest_api_end_to_end`：验证 `/api/schedules` 完整 CRUD + `run-now` + `runs` 历史查询 + 越界工作区 403 与 CLI `forge schedule list/add/pause/delete`。

---

## 6. v0.68.0 · 企业级哈希链审计日志、Bearer 鉴权与远程守护模式（150 → 154 题真 API）

### 6.1 业务目标与现状短板
- **当前现状**：FastAPI 服务默认面向本机免鉴权使用，没有防篡改的合规审计账本（谁在何时批准/拒绝了什么、改了哪些文件、触发了哪些安全拦截、消耗了多少费用），也不支持 CLI 远程连接云端部署的 ForgeAgent 守护进程。
- **本版目标**：补齐团队与云端部署所需的**三件套**：
  1. **防篡改哈希链式审计日志（`forge_agent/core/audit.py` + `audit_log` 表）**；
  2. **可选 API Bearer Token 鉴权中间件 + 租户/项目级每日美元费用硬配额**；
  3. **远程 CLI 客户端模式（`forge --remote http(s)://... --token ...`）**，支持在本地终端连接腾讯云或内网 ForgeAgent 服务发起任务与流式查看输出。

### 6.2 文件改动白名单
- **新增**：
  - `forge_agent/core/audit.py`（哈希链写入 `SHA-256(prev_hash + canonical_json)`、`verify_audit_chain()` 完整性校验、JSONL/CSV 脱敏导出）
  - `forge_agent/core/remote_client.py`（基于 `httpx.AsyncClient` 的远程 ForgeAgent SSE 客户端，支持 SSRF/TLS 校验、Bearer 鉴权与断线清晰报错）
  - `tests/test_live_api_v68_audit_auth_and_remote.py`（4 道阿里云真 API 验收用例）
- **修改**：
  - `forge_agent/config.py`（新增 `forge_api_token: str = ""`、`forge_tenant_daily_cost_usd: float = 0.0`）
  - `forge_agent/storage/store.py`（新增 `audit_log` 表及按时间/事件类型/会话分页查询）
  - `forge_agent/core/approval.py`、`forge_agent/core/loop.py`、`forge_agent/api/server.py`（在关键安全事件写入审计链：`approval_decided`、`policy_denied`、`file_mutated`、`mcp_policy_changed`、`handoff_adopted`、`ci_gate_result`、`run_completed`；新增可选 Bearer 鉴权中间件——未设 `FORGE_API_TOKEN` 保持本机零配置兼容，设值后除 `/api/health` 最小存活外全部 `/api/*` 强制 `hmac.compare_digest` 校验；新增 `GET /api/audit`、`GET /api/audit/verify`、`GET /api/audit/export?format=jsonl|csv`）
  - `forge_agent/cli.py`（新增 `forge run --remote URL` / `FORGE_REMOTE_URL` + `FORGE_API_TOKEN` 与 `forge audit verify` / `forge audit export`）

### 6.3 哈希链审计表 DDL 与防篡改规范
```sql
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT UNIQUE NOT NULL,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'local',    -- tenant_id / user / cli / scheduler
    session_id TEXT DEFAULT '',
    event_type TEXT NOT NULL,
    resource TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT 'ok',     -- ok | denied | rejected | error
    detail_json TEXT NOT NULL DEFAULT '{}', -- 写入前强制 redact_value()
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_log(event_type, ts DESC);
```
- **完整性校验**：写入使用单事务 `BEGIN IMMEDIATE` 锁读取最新 `entry_hash` 作为 `prev_hash`（防并发分叉！）；`verify_audit_chain()` 逐条重算哈希，任何事后 `UPDATE`/`DELETE` 篡改都会立即定位到被篡改的 `seq`！
- **CSV 导出防公式注入**：CSV 单元格若以 `=`, `+`, `-`, `@`, `\t`, `\r` 开头，前置单引号 `'` 转义防 Excel/Sheets 公式注入。

### 6.4 v0.68.0 阿里云真 API 验收用例（新建 `tests/test_live_api_v68_audit_auth_and_remote.py`，4 题 → 150 → **154 题**）
1. `test_live_v68_01_audit_hash_chain_records_live_run_and_detects_tamper`：跑一次含 HITL 审批 + 写盘 + 秘钥拒绝的真实云端会话，验证 `audit_log` 完整落账且 `verify_audit_chain()` 返回 `valid=True`、明文秘钥零入库；人为修改 SQLite 一行 `detail_json` 后验证 `verify_audit_chain()` 精准检出篡改 `seq`。
2. `test_live_v68_02_bearer_auth_and_daily_cost_quota_enforcement`：开启 `FORGE_API_TOKEN` 后验证无 Token/错 Token 返回 `401`、正确 Token 放行（`hmac.compare_digest`）；配置低 `forge_tenant_daily_cost_usd` 验证超配额后新请求返回 `429` 且不产生新 LLM 费用。
3. `test_live_v68_03_remote_client_sse_streaming_real_llm_run`：用 ASGI/本地端口启动带 Token 鉴权的真实 ForgeAgent 服务，经 `RemoteForgeClient` 发起真实阿里云 LLM 任务并流式接收全部 SSE 事件直至 `completed`。
4. `test_live_v68_04_audit_export_csv_formula_escape_and_redaction`：验证 `/api/audit/export?format=csv` 对 `=CMD|...` 公式注入安全转义、`format=jsonl` 合法解析且敏感凭据完全脱敏。

---

## 7. v0.69.0 · 同题 Harness 消融实证与全量 154+ 题压测收口（迈向 v1.0.0 前置准出）

### 7.1 业务目标
在 `v0.63–v0.68` 全部新底座（真 LSP、混合代码索引、交互浏览器自查、插件包、定时调度、企业审计与远程模式）全部落地后，用**可复现、零注水、第三方可核验的量化数据**证明完整 ForgeAgent Harness 相对裸 ReAct 基线的真实增益，并完成全量云端 154+ 题大通关，彻底具备发布 `v1.0.0` 的底气。

### 7.2 核心交付
1. **Harbor / Terminal-Bench 成对消融实验（`baseline_react` vs `full_harness`）**：
   - 在腾讯云 `tx4c4g` 零宿主挂载隔离 Docker 环境下，基于同一冻结模型 `deepseek-v4.1-flash-1214` 与同一预算，对 Terminal-Bench 30 题精选集（或其中分层抽样 15～30 题）成对执行 `--ak harness_profile=baseline_react` 与 `--ak harness_profile=full_harness`；
   - 通过 `scripts/summarize_harbor_run.py --compare-json` 生成 `docs/EVAL_HARNESS_ABLATION_V69.md`（严格同分母 Pass@1 对比、`FIXED / REGRESSED` 翻转明细、热 KV-Cache 命中率差、有效未命中 Token 降幅、单成功成本对比、零凭据泄露校验）。
2. **新能力定向对比实验**：
   - 大仓库定位对比：`grep`-only vs `codebase_search` + PageRank `repo_map` + 真 LSP（对比平均步数、首轮定位命中率、Prompt Token 消耗）。
3. **154+ 题全量真云端 API 单次连续大通关**：
   - 在腾讯云 `tx4c4g` 上执行 `suite="live"` 全量 **154 题连续实测**，留存脱敏战报 `docs/EVAL_V69_FULL_LIVE.md`（记录准确 `run_id`、总通过率、总耗时、任何偶发波动与修复记录）。
4. **文档与白皮书预汇编**：
   - 更新 [ARCHITECTURE.md](ARCHITECTURE.md)、[README.md](../README.md) 与 [ROADMAP.md](ROADMAP.md)，把 `v0.63 → v0.69` 完整架构图与实证数字沉淀到位，为 `v1.0.0` 正式打包发布做好 100% 准备。

---

## 8. 交给其他 AI 模型直接执行的标准启动提示词（复制即用）

> **用法**：每次只交给其他模型**一个版本号**（如先给 `v0.63.0`，验收复查通过后再给 `v0.64.0`），避免单次改动面过大失控。将下方提示词中的 **`v0.63.0`** 替换为目标版本号即可直接发送：

```text
请严格按以下步骤独立完成 ForgeAgent 的 **v0.63.0** 开发与真实云端验收：

第一步（必读上下文）：
1. 阅读 `docs/PLAN_V63_TO_V69.md` 的第 0 节（全局工程铁律）以及 **v0.63.0** 完整规格章节；
2. 阅读 `docs/ROADMAP.md` 末尾最新进展，确认当前 Git HEAD 与文件结构，切勿猜测未读过的函数签名。

第二步（实现与强约束）：
1. 严格遵循该版本的文件改动白名单、数据结构/DDL、函数签名与防踩坑清单；保持所有既有签名向后兼容（新参数一律给默认值）；
2. 严禁破坏 KV-Cache 静态前缀冻结（messages[0]/messages[1]/tools），动态上下文只走 anchor_turn_attachment 或消息尾部；新增合成 user 消息必须同步加入 context.py 的 _SYNTHETIC_USER_NAMES 与 store.py 的 archived_requests 排除集；
3. 所有外部子进程必须用 build_scrubbed_env() + 进程组/Job Object + kill_process_tree() + except BaseException 清理；所有路径经 resolve_safe_path + matches_denied_secret_path(..., workspace_root=...) 校验；REST 遇到 PermissionError 必须返回 403；所有外部文本经 redact_secrets()/redact_text() 脱敏；配置文件必须临时文件 + 0o600 + os.replace() 原子落盘；
4. Web UI（forge_agent/web/index.html）严禁未转义 HTML 拼装、严禁内联 onclick/onchange、严禁外部 CDN；
5. 严禁打印、记录或提交 .env、API Key、runner_token、.workbuddy/。

第三步（仅真实云端 API 验收 — 严禁离线 Mock）：
1. 编写该版本规格书指定的 4 道 `@pytest.mark.live` 端到端用例（必须走 .env 中的阿里云千问网关 `maas.qianwenaiapi.com/compatible-mode/v1` 模型 `deepseek-v4.1-flash-1214`，严禁调用 api.deepseek.com 或 ollama，严禁运行 `pytest -m "not live"`）；
2. 所有 `harness.run` 必须带 `inline_approval_resolver` 与 `asyncio.wait_for` 超时护栏，临时 LLM 客户端/子进程必须在 `finally:` 中关闭；
3. 先在本地运行新测试 + 相关既有 live 回归，确认 100% 全部 PASS 且无任何隐性 Bug 后，统一同步 6 处版本号（pyproject.toml、forge_agent/__init__.py、desktop/package.json、desktop/src-tauri/Cargo.toml、desktop/src-tauri/tauri.conf.json、uv.lock）并更新 docs/ROADMAP.md 与 README.md；
4. 提交并推送到 GitHub `origin/main`，同步到腾讯云 `tx4c4g:/root/forge-agent`，通过 `forge-test-runner.service` 以 `suite="live"` 跑通云端 Linux 复验，并回报 commit hash、改动清单与云端 `run_id` 及实测结果。
```
