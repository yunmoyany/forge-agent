# ForgeAgent

[![CI](https://github.com/yunmoyany/forge-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/yunmoyany/forge-agent/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/downloads/)
[![Version](https://img.shields.io/badge/version-v0.70.0-18181b.svg)](https://github.com/yunmoyany/forge-agent/releases)
[![Tests](https://img.shields.io/badge/tests-pytest-059669.svg)](tests/)
[![Desktop](https://img.shields.io/badge/desktop-Tauri%202%20(Win%20%2F%20Linux)-c96442.svg)](https://github.com/yunmoyany/forge-agent/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-059669.svg)](LICENSE)

> **Observable, Sandboxed, HITL-Safe Coding & Debug AI Agent Harness**  
> 不依赖重型黑盒框架，从零手写的生产级 Python AI Agent 运行底座、多模型供应商管理、深浅色可观测 Web 工作台与跨平台桌面客户端（Tauri 2）。

[开发路线与任务清单](docs/ROADMAP.md) · [系统架构文档](docs/ARCHITECTURE.md) · [v0.70 发布就绪报告](docs/V70_RELEASE_READINESS.md) · [v0.69 Harbor 成对消融报告](docs/EVAL_HARNESS_ABLATION_V69.md) · [v0.69 本地定位对比](docs/EVAL_V69_LOCALIZATION.md) · [Terminal-Bench 30 题实测 (28/30 = 93.3%)](docs/EVAL_TERMINAL_BENCH_30.md) · [v0.55 桌面端验收记录](docs/DESKTOP_ACCEPTANCE_V55.md) · [v0.53 真实工单评测](docs/EVAL_V53.md) · [v0.52 缓存报告](docs/CACHE_V52.md) · [下载桌面端安装包 (Releases)](https://github.com/yunmoyany/forge-agent/releases) · [桌面端构建说明](desktop/README.md)

---

## v0.70.0 发布前收口与 v1.0.0 就绪门禁

对 v0.63 → v0.69 全部交付做发布前收口：新增零 LLM、零外呼的发布就绪门禁脚本 `scripts/verify_v70_release.py` 与 [V70_RELEASE_READINESS.md](docs/V70_RELEASE_READINESS.md)，6 处版本清单同步为 `0.70.0`。

- **发布就绪门禁**：`python scripts/verify_v70_release.py --expected-version 0.70.0 --check-collect` 实跑 **103 passed / 0 failed**（退出码 0），覆盖版本一致性、关键交付文件、文档卫生、分支与未提交文件并集秘密扫描（`.env` 真实值、`sk-`、`ghp_`、`AKIA`、私钥块、发布文档双大括号）与本机个人 `Users` 目录路径扫描（全部 0 命中，且 `scanned > 0`）与 live 收集数 `154/522（368 deselected）`。
- **真 API 回归**：在 v0.69.0 树上复验 v0.68 真 API 套件 **4 passed in 16.46s**（无 429 无重试）；v0.70.0 未新增 pytest 题目，真 API 题库保持 154 题。
- **v1.0.0 遗留门禁**：154 题 `suite="live"` 单次连续大通关未完成（`tx4c4g` 缺少 `playwright`/`aiohttp` 且与 Harbor 消融资源冲突，见 [EVAL_V69_FULL_LIVE.md](docs/EVAL_V69_FULL_LIVE.md)）；哈希链尾部截断/尾部重算固有观察项、`redaction.py` 自由文本通用 `token=`/`secret=` 观察项、Harbor 样本 `nginx-request-logging` 回归待定位、定位对比样本较小等均已登记于发布就绪报告第 4 节。
- **分支状态**：未 push、未合并到 `main`、未打 tag、未提交 `.env`。

## v0.69.0 Harness 成对消融实证、定向定位对比与白皮书预汇编

在腾讯云 `tx4c4g` 零宿主挂载隔离 Docker 环境完成 15 题 × 2 档（`baseline_react` vs `full_harness`）Harbor 成对消融，并在本地以真实阿里云 API 完成 6 题 × 2 臂定位对比；同步更新系统架构与路线文档，为 v1.0.0 发布做准备。

- **Harbor 成对消融**（15 题分层抽样，冻结模型 `deepseek-v4.1-flash-1214`，同预算 `max_steps=80`、`max_token_budget=0`、`tool_output_max_chars=16000`，`-n 3 --n-concurrent-agents 2`，零宿主挂载隔离）：`baseline_react` 与 `full_harness` 均为 **13/15（86.7%）**，净增益 0 题；**FIXED 1 题**（`db-wal-recovery`），**REGRESSED 1 题**（`nginx-request-logging`），BOTH_PASS 12 题，BOTH_FAIL 1 题（`extract-elf`）。`full_harness` KV-Cache 命中率 **95.56% vs 94.70%**（+0.86pp），有效 Token **331,021 vs 335,076**（-1.2%），估算总费用 **$0.1250 vs $0.1276**（-2.0%），单成功成本 **$0.009615 vs $0.009815**（-2.0%），平均步数 15.73 vs 15.47，平均耗时 93.61s vs 85.08s；两档 0 异常终止 / 0 Agent 超时 / 0 预算触顶 / 0 缺失 trial。留档汇总与报告零凭据泄露扫描 0 命中。详见 [EVAL_HARNESS_ABLATION_V69.md](docs/EVAL_HARNESS_ABLATION_V69.md) 与 [docs/eval_v69/](docs/eval_v69/) 原始脱敏汇总。
- **本地定位对比**（6 题 × 2 臂，真实阿里云 API，`temperature=0.0`，`max_steps=6`，同一只读工作区快照）：`grep_only`（`grep_search` + `read_file`）**6/6**；`code_intel`（`codebase_search` + `repo_map` + `code_symbols` + `read_file`）**6/6**（`code_index` 重构与口径收紧后重跑结果，`q5_codebase_search_handler` 已恢复为 3 步正确命中）。新口径下两臂首轮工具输出命中率均 100%（仅检查第 1 步成功工具输出、路径须为规范相对路径）；`grep_only` 平均 3.17 步 / 20,070 Prompt Tokens，`code_intel` 平均 3.17 步 / 21,438 Prompt Tokens（+6.8%，平均工具调用 3.33 vs 3.50 少 4.8%，估算费用 +1.25% 基本持平）。如实披露：`code_intel` 正确率追平并在 `q3`/`q4`/`q5` 更省，但整体 Token 与耗时未占优。详见 [EVAL_V69_LOCALIZATION.md](docs/EVAL_V69_LOCALIZATION.md)。
- **全量 154 题单次连续大通关**：live 题库收集 **154/522（368 deselected）** 不变；单次连续全量实测**未完成**，具体原因（`tx4c4g` venv 缺少 `playwright`/`aiohttp`、与 Harbor 消融资源冲突、时长与配额风险）与已完成真实证据登记于 [EVAL_V69_FULL_LIVE.md](docs/EVAL_V69_FULL_LIVE.md)，列为 v1.0.0 发布门禁，不计入 v0.69.0 已完成指标。
- **回归与文档**：v0.68 真 API 回归在 v0.69.0 树上复验 **4 passed in 16.46s**（无 429 无重试）；6 处版本号同步为 `0.69.0`；[ARCHITECTURE.md](docs/ARCHITECTURE.md) 增补 v0.63 → v0.69 架构与实证数字；README 与 ROADMAP 同步。

## v0.68.0 企业级哈希链审计日志、Bearer 鉴权与远程守护模式

新增防篡改哈希链审计账本（`forge_agent/core/audit.py`）、可选 Bearer 鉴权与租户日费用配额、远程 SSE CLI 客户端（`forge_agent/core/remote_client.py`），并接入 SQLite、REST、CLI 与真实云端 `@pytest.mark.live` 题库（**150 → 154 题**）：

- **防篡改审计链**：`record_audit_event` 以 `SHA-256(prev_hash + canonical_json)` 逐条链接写入，`verify_audit_chain` 重算全链并把任何事后篡改精准定位到 `seq`；支持 JSONL / CSV 导出，CSV 对以 `=`、`+`、`-`、`@`、制表符或回车开头的单元格前置单引号，防 Excel/Sheets 公式注入；导出与落库前统一脱敏。
- **SQLite 审计账本**：`SessionStore` 新增 `audit_log` 表，提供低层单事务原子追加（防并发分叉）、按时间/事件类型/会话分页查询与当日费用汇总；`detail_json` 入库前强制 `redact_value()`。
- **Bearer 鉴权与日费用配额**：`forge_agent/config.py` 新增 `forge_api_token` 与 `forge_tenant_daily_cost_usd`；启用 `FORGE_API_TOKEN` 后除 `/api/health` 最小存活外的全部 `/api/*` 强制 `hmac.compare_digest` Bearer 校验，未配置时保持本机零配置兼容；超出租户日费用配额的新请求返回 HTTP 429，不产生新的 LLM 费用。
- **REST、审计埋点与 CLI 远程模式**：新增 `GET /api/audit`、`GET /api/audit/verify`、`GET /api/audit/export?format=jsonl|csv`；在 `approval_decided`、`policy_denied`、`file_mutated`、`mcp_policy_changed`、`handoff_adopted`、`ci_gate_result`、`run_completed`、`quota_exceeded` 关键事件写入审计链；新增 `RemoteForgeClient`（SSE 流式事件、SSRF/TLS 校验、Bearer 鉴权、断线清晰报错），CLI 支持 `forge run --remote`（`FORGE_REMOTE_URL` + `FORGE_API_TOKEN`）及 `forge audit verify | export`。
- **真 API 验收**：新增 `tests/test_live_api_v68_audit_auth_and_remote.py` 4 道真实阿里云 API 验收题（真实会话审计链与篡改 `seq` 定位、Bearer 401/放行与日配额 429、带 Token 的远程 SSE 流式真实 LLM 任务、CSV 公式注入转义与 JSONL/脱敏导出），题库 **150 → 154 题**；本地真阿里云 API 验收结果：v68 整文件实现阶段两轮 **4 passed in 14.28s** / **4 passed in 21.24s**、最终独立复验 **4 passed in 16.99s**（实现阶段首跑逐题：01=4.45s、02=1.32s、03=2.25s、04=10.50s）；回归 v67 **4 passed in 53.50s**、v66 **4 passed in 86.61s**、v65+v64+v63 **12 passed in 136.83s**、v62 **4 passed in 69.14s**、v58 **4 passed in 58.11s**（1 条测试线程 GBK 解码 warning，不影响通过）；回归累计 **32 passed / 421.18s**；live 收集 **154/522（368 deselected）**（仅本地真阿里云 API 验收，未推送、未合并、未做腾讯云 `tx4c4g` 复验）。

## v0.67.0 持久化定时自治调度器与后台作业引擎（Scheduler）

新增零外部 Redis/Celery 依赖的 SQLite 持久化定时调度引擎（`forge_agent/core/scheduler.py`），支持无人值守运行 `recipe` / `ci_review` / `prompt` 作业，并接入持久化历史、CLI、REST、Web UI 与真实云端 `@pytest.mark.live` 题库（**146 → 150 题**）：

- **Cron 与调度引擎**：`CronSchedule` 实现标准 5 字段 Cron 解析与下次触发计算（跨天/跨月/步长/周几边界）；`JobScheduler` 提供后台协程调度、单次立即执行与 `JobRunOutcome` 结果模型，并导出 `SchedulerError`、`ScheduleValidationError`、`JobNotFoundError` 异常体系。
- **SQLite 持久化与安全红线**：`SessionStore` 扩展 `scheduled_jobs` / `job_runs` 表及完整 CRUD（外键级联）；`summary`/`error` 落库前强制 `redact_text()` 脱敏；定时作业 `permission_mode` 仅允许 `strict` / `default` / `auto`（拒绝 `turbo`），`ci_review` 作业强制纯只读。
- **预算熔断、互斥与恢复**：触发前汇总当日 `job_runs` 费用，达到 `daily_budget_usd` 直接记录 `budget_blocked` 且 **0 次 LLM 调用**；同一 `job_id` 已有 `running` 时记录 `skipped_overlap` 防重入；调度器启动时将遗留 `running` 作业标记为 `failed`（`interrupted_on_restart`），避免重启后永久锁死。
- **CLI、REST 与定时自动化面板**：新增 `forge schedule add | list | run-now | pause | resume | history | delete`；新增 `/api/schedules` CRUD、`POST /api/schedules/{id}/run-now`、`GET /api/schedules/{id}/runs`；`FORGE_ENABLE_SCHEDULER=true` 时应用 `lifespan` 可选启动调度协程；Web UI 新增「定时自动化」面板展示下次触发时间、最近状态、单次费用与立即触发/暂停操作。
- **真 API 验收**：新增 `tests/test_live_api_v67_autonomous_scheduler.py` 4 道真实阿里云 API 验收题（Cron 与 `run_now` 只读 `ci_review`、预算熔断/并发互斥/重启回收/拒绝 `turbo`、只读 `prompt` 作业与脱敏、CLI/REST 全生命周期与越界 403），题库 **146 → 150 题**；本地真阿里云 API 验收结果：v67 整文件实现阶段 **4 passed in 49.11s**、最终独立复验 **4 passed in 43.13s**；回归 v66 **4 passed in 72.48s**、v65+v64+v63 **12 passed in 133.70s**、v62 **4 passed in 64.83s**、v58 **4 passed in 52.21s**（1 条测试线程 GBK 解码 warning，不影响通过）；回归累计 **28 passed / 366.35s**；live 收集 **150/518（368 deselected）**（仅本地真阿里云 API 验收，未推送、未合并、未做腾讯云 `tx4c4g` 复验）。

## v0.66.0 统一插件包体系与安全审计门禁（Plugin Bundles）

新增声明式插件包引擎（`forge_agent/core/plugins.py`：`PluginManifest`、`PluginSecurityAudit`、`PluginManager`、`verify_plugin_directory`），以 `forge-plugin.json` 将 Skills/Modes/Commands/Recipes/Post-Hooks/MCP Servers 打包分发，并接入 CLI、REST、Web UI 与真实云端 `@pytest.mark.live` 题库（**142 → 146 题**）：

- **清单与安全审计门禁**：`PluginManifest` 校验 `schema_version`/`id`/`name`/`version`/`description`/`author` 与 `components`；强制 `id` 匹配 `^[a-z0-9][a-z0-9_-]{0,48}$`；`verify_plugin_directory` 拒绝路径穿越、符号链接、`.env`/`.pem`/`.key`/私钥等敏感文件与 zip-slip 解压逃逸；插件 `post_hooks` 过 `SecurityPolicyHook.DENY_COMMAND_PATTERNS` 与秘钥引用/硬编码密钥扫描，命中高危直接拒装；插件 `mcp_servers` 默认强制覆写 `policy="require_approval"`（除非管理员显式覆盖），杜绝第三方插件静默免审批外部执行。
- **启停挂载与优先级**：`PluginManager` 支持发现/安装/校验/启停/卸载，启用状态原子落盘 `<data_dir>/plugins.json`（同目录临时文件 + `0o600` + `os.replace()`）；Skills、Modes、Commands、Recipes、Post-Hooks 通过 `extra_plugin_dirs` 自动挂载，严格保持「工作区 > 已启用插件 > 全局内置」优先级，禁用插件后其组件立即摘除。
- **CLI、REST 与插件中心**：新增 `forge plugin list | install | verify | enable | disable | remove`；新增 `GET /api/plugins`、`POST /api/plugins/install`、`POST /api/plugins/{id}/toggle`、`DELETE /api/plugins/{id}`、`POST /api/plugins/verify`；Web UI 扩展中心新增插件包面板，展示插件版本、组件数、安全审计徽章及启停/卸载操作，零内联 `onclick`、全 `esc` 转义、零外部 CDN。
- **真 API 验收**：新增 `tests/test_live_api_v66_plugin_bundles.py` 4 道真实阿里云 API 验收题（插件安装/校验与真 LLM 使用 Skill/Command、恶意插件安全拦截与 MCP 策略收紧、插件 Recipe 端到端执行、REST 全生命周期与 Web UI XSS 检查），题库 **142 → 146 题**；本地真阿里云 API 验收结果：v66 整文件 **4 passed in 80.39s**；回归 v65+v64+v63 **12 passed in 130.20s**、v62 **4 passed in 72.78s**、v58 **4 passed in 61.32s**（1 条测试线程 GBK 解码 warning，不影响通过）；累计 **24 passed / 344.69s**；live 收集 **146/514（368 deselected）**（仅本地真阿里云 API 验收，未推送、未合并、未做腾讯云 `tx4c4g` 复验）。

## v0.65.0 交互式前端浏览器自查与多模态调试工具

新增按会话懒启动复用的受限异步浏览器引擎（`forge_agent/core/browser_session.py`）与统一工具 `browser_inspect`，让 Agent 在调试本地前端时能够交互操作页面、读取 Console/Network 报错并结合截图完成多模态自查，真实云端 `@pytest.mark.live` 题库由 **138 → 142 题**：

- **localhost-only 浏览器会话**：基于可选依赖 `playwright.async_api`，缺少 Playwright 时优雅降级并返回清晰安装指引；URL 硬白名单仅允许 `http(s)://localhost`、`127.0.0.1`、`[::1]`，拒绝内嵌 `user:pass@` 与反斜杠，且通过 `page.route("**/*", ...)` 拦截所有非同源导航与子资源请求，阻止公网/内网/云元数据 SSRF 与重定向跳出同源，不携带宿主 Cookie。强制 headless 与 `--disable-dev-shm-usage`，使用脱敏子进程环境及进程树/Job Object 清理，全局最多 2 个上下文、单会话空闲 180 秒自动回收。
- **单工具 8 动作 `browser_inspect`**：统一以 `action` 路由 `open | click | fill | snapshot | console | network | screenshot | close`；`open` 自动采集 Console（error/warn/log，环形缓冲上限 200 条）与 Network（仅 status ≥ 400 或请求失败，上限 100 条）；`click`/`fill` 返回动作后新增错误与失败请求摘要；`snapshot` 输出 ≤ 8,000 字符的可见交互元素摘要；`console`/`network` 自动剥离 `Authorization`/`Cookie` 请求头；所有外部内容统一经 `redact_secrets()` 脱敏并记录 `secrets_redacted`。
- **截图自查与安全门控**：`screenshot` 仅写入 `<workspace>/.forge/browser_shots/<session_key>_<ts>.png`（计数按 `session_id:run_id` 持久保存于 `.forge/browser_shots/.counts.json`），单会话最多 10 张，返回相对路径、宽高与 SHA-256；`SecurityPolicyHook` 对非本地 URL 一律 `DENY`，`click`/`fill` 在 Plan 模式 `DENY`、Default 模式 `REQUIRE_APPROVAL`，其余动作遵循只读/审批策略并支持用户 `permission_store` 规则；`browser_inspect` 纳入会话级工具注册表冻结，KV-Cache 静态前缀 0 击穿。
- **生命周期清理与验收**：会话结束或取消时在 `finally` 中关闭关联浏览器上下文与子进程，应用 `lifespan` 关闭时执行 `await browser_manager.close_all()`；新增 `tests/test_live_api_v65_interactive_browser_debug.py` 4 道真实阿里云 API 验收题（SSRF/权限矩阵、前端 Console/Network 排错修复、输出脱敏与请求头剥离、生命周期清理与 KV-Cache 冻结）。本地真阿里云 API 验收结果：新增用例整文件 **4 passed in 86.92s**；最终回归（v65/v64/v63）**12 passed in 132.85s**、v58 **4 passed in 47.37s**、v62 **4 passed in 64.35s**（累计 **20 passed / 244.57s**）；`pytest --collect-only -q -m live` 题库 **138 → 142 题（收集 142/510）**（仅本地真阿里云 API 验收，未推送、未合并、未做腾讯云 `tx4c4g` 复验）。

## v0.64.0 混合代码库索引与 PageRank 符号图谱

新增零外部向量库依赖的增量代码库混合索引引擎（`forge_agent/core/code_index.py`），把 AST/多语言分块、SQLite FTS5 BM25、符号引用图 PageRank 与可选 Embedding RRF 融合接入只读工具 `codebase_search`、`repo_map`、Explorer 子代理与 REST，真实云端 `@pytest.mark.live` 题库由 **134 → 138 题**：

- **独立 SQLite 索引库**：落盘于 `<data_dir>/indexes/<sha1(workspace)[:16]>.db`（WAL + `busy_timeout=5000`），绝不污染主会话库 `forge.db`；入库前硬拦截 `.env*`/`.pem`/`.key`/`id_rsa*`/`.aws/credentials`/`.docker/config.json`、数据目录控制文件、软链接逃逸与二进制文件；`indexed_files` / `code_chunks` / `symbol_edges` 与外部内容 FTS5 触发器事务同步，单文件变更增量重解析并清理已删除文件。
- **多语言分块与图谱排序**：Python 用 AST 抽取顶层函数、类与方法精确起止行；JS/TS/Go/Rust/Java/Markdown 按正则定义边界 + 80 行滑窗（步长 60）分块；基于文件 `import` 与符号引用构造有向图，运行 20 轮阻尼系数 0.85 的 PageRank 写入 `indexed_files.pagerank`，`build_repo_map` 在索引存在时按 PageRank 文件中心度排序。
- **双语 RRF 混合检索**：FTS5 BM25 安全转义查询 + 中文 2/3-gram 切分与 LIKE 加权回退；词法 RRF 基础分 `1/(60+r_lex)` 经精确符号/短语/多词覆盖率加权后乘 `(1 + 0.15·pr_norm)` 有界 PageRank 增益（替代早期线性叠加的 PageRank 加项）并与向量 RRF 通道融合，支持 `update_embeddings` 写入归一化向量与 `query_embedding` 余弦通道；所有 snippet ≤ 600 字符并强制 `redact_secrets()` 脱敏。
- **工具、权限与接口**：新增只读工具 `codebase_search`（`query`/`path`/`top_k`），自动快速增量同步并输出 `file:start-end`、符号、分数、PageRank 与脱敏片段；加入 `SecurityPolicyHook` 只读集合、用户 DENY 规则与 Explorer 只读工具集；新增 `POST /api/workspace/index/rebuild`、`GET /api/workspace/index/status`、`GET /api/workspace/search/semantic`（越界/秘钥路径 403、缺失 404、空查询 400）。同时修复 v0.63.0 审查发现的 5 处 P1 与 2 处 P2 隐患（半开熔断探测释放、hover 超时降级、驱逐/回收竞态与诊断等待器唤醒、工作区根路径与 `deny_data_dirs` 透传、会话级 LSPManager 注入、`clientInfo.version` 动态版本、`prepareRename` 缺失回退与保留服务端 `newText`）。阿里云 `deepseek-v4.1-flash-1214` 本地真 API 实测 **4/4 PASSED**，v63/v58 既有 live 回归 **8/8 PASSED**。

## v0.63.0 真 LSP 协议客户端与多语言语义引擎

新增零重型依赖的纯 Python 异步 LSP JSON-RPC 2.0 引擎（`forge_agent/lsp/client.py`、`forge_agent/lsp/manager.py`），把真实多语言语义能力接入符号工具、诊断、REST 与 Web 工作台，真实云端 `@pytest.mark.live` 题库由 **130 → 134 题**：

- **标准 `Content-Length` 帧客户端（`StdioLSPClient`）**：严格按 LSP 规范解析头部与 UTF-8 JSON 帧（单帧上限 16 MiB，超限安全丢弃并重启连接）；仅真正 Response 解析 `_pending[id]`，对服务端主动请求（`workspace/configuration` 等）返回合规结果且不劫持客户端请求 id；`publishDiagnostics` 按 URI 缓存并唤醒等待器；`didOpen`/`didChange`/`didSave` 版本同步；`hover` / `definition` / `references` / `prepareRename`+`rename` 只读预览（外部 1-based 行列在边界转 LSP 0-based）；`build_scrubbed_env()` + 进程组/Job Object + `kill_process_tree()` 清理。
- **多语言管理器（`LSPManager`）**：按 `(workspace, language)` 懒启动复用，复用 `MCPCircuitBreaker`（连续 3 次失败/超时熔断 60s，后续毫秒级降级回 AST）；`max_active_servers=3` LRU 驱逐与 `idle_ttl_s=600` 空闲回收；`definition`/`references` 过滤工作区外与秘钥路径，`rename_preview` 严格拒绝工作区外/秘钥目标；hover 与诊断输出统一 `redact_secrets()` 脱敏并记录 `secrets_redacted`。
- **工具、诊断与工作台**：`code_symbols` 向后兼容扩展 `mode="hover" | "definition" | "references" | "rename_preview"` 及 `line`/`column`/`new_name` 参数，`metadata["backend"] = "lsp" | "ast_fallback"`；`run_diagnostics` / `run_fast_file_diagnostics` 优先合并 LSP `publishDiagnostics` 缓存并回退原 AST/CLI；四个写盘工具成功后经 `notify_file_changed` 推送新版本；新增 `GET /api/lsp/servers`、`GET /api/workspace/lsp/hover`（越界/秘钥 403、缺失 404、非法行列 400）、`POST /api/lsp/restart`，`/api/doctor` 与 Web UI「环境与安全」展示已探活 LSP 语言状态（零内联 `onclick`、`textContent` 安全渲染）。阿里云 `deepseek-v4.1-flash-1214` 本地真 API 端到端实测 **4/4 PASSED**，既有 v58 诊断/影响面 live 回归 **4/4 PASSED**。

## v0.62.0 无头 CI / GitHub PR 自动化门禁与 MCP 熔断治理

把 ForgeAgent 扩展为可直接嵌入 GitHub Actions / CI 流水线的无头代码审查与自动修复门禁，并补强 MCP 外部工具的超时熔断、调用延迟/失败率遥测与分服务权限治理（`forge_agent/core/ci_gate.py`、`forge_agent/cli.py`、`.github/workflows/forge-pr-review.yml.example`、`forge_agent/mcp/client.py`、`forge_agent/mcp/manager.py`、`forge_agent/core/hooks.py`、`forge_agent/api/server.py`、`forge_agent/web/index.html`），真实云端 `@pytest.mark.live` 题库由 **126 → 130 题**：

- **无头 CI 门禁子命令（`forge ci review` / `forge ci autofix`）**：零交互运行 `ReviewerSubagent` 审查指定分支基线（`--base origin/main`）或未提交 Diff，全程启用 `SAFE_GIT_GLOBAL_FLAGS` + `SAFE_GIT_DIFF_FLAGS` 与 `--base` 参数防注入校验，支持 `--format markdown|json`、`--output` 落盘与 `--fail-on critical|high|medium|low|none` 门禁阻断（通过退出 `0`、命中阻塞项退出 `2`、运行错误退出 `1`）；`forge ci autofix` 驱动 `ReviewSelfHealPipeline` 自动修复阻塞缺陷并在 `--verify-cmd` 复验通过后收敛退出 `0`（同时补强首轮 `verify_cmd` 校验与干净回滚收敛判断）；附开箱即用 GitHub Actions PR 审查模板 [forge-pr-review.yml.example](.github/workflows/forge-pr-review.yml.example)。
- **MCP 熔断器与调用遥测**：新增 `MCPCircuitBreaker`（`closed → open → half_open`，默认连续失败/超时 3 次自动熔断隔离，后续调用毫秒级快速失败不拖死主循环，冷却期后自动半开探测并支持手动重置）与 `MCPToolMetrics`（逐工具统计调用次数、失败率、超时数、熔断拦截数与平均耗时），同时所有 MCP 工具返回、资源与 Prompt 均在边界强制 `redact_text` 脱敏。
- **分服务 MCP 权限策略与全端接入**：支持按 MCP Server 粒度配置 `default` / `read_only` / `require_approval` / `deny` 策略（落盘持久化至 `mcp_servers.json` 并透传至 `SecurityPolicyHook` 与 `read_resource` 防线）；新增 `PATCH /api/mcp/servers/{name}/policy` 与 `POST /api/mcp/servers/{name}/reset-circuit` 接口；Web 工作台 MCP 插件面板实时展示熔断状态、工具平均延迟/失败率、在线策略切换与一键重置熔断（零内联 `onclick`、全 `esc` 转义、零外部 CDN）。阿里云 `deepseek-v4.1-flash-1214` 端到端实测 **4/4 PASSED**。

## v0.61.0 结构化失败反思、按角色多模型路由与 Harbor 消融评测引擎

针对 Terminal-Bench 实战中暴露的反复试错与缺少同题消融对照两大瓶颈，补齐结构化失败反思、角色分级路由与 Harbor 消融评测脚手架（`forge_agent/core/recovery.py`、`forge_agent/core/loop.py`、`forge_agent/core/runtime_config.py`、`forge_agent/core/factory.py`、`integrations/harbor_bridge/forge_harbor_agent.py`、`scripts/summarize_harbor_run.py`），真实云端 `@pytest.mark.live` 题库由 **102 → 106 题**：

- **结构化失败反思护栏（`Failure Reflexion Guard`）**：提取 `extract_failure_signature`（去噪规范化命令/退出码/高信号报错行）与 `extract_requested_deliverable_paths`；同一失败签名或连续工具失败达阈值（默认 3 次）或 `StuckDetector` 触发 Nudge 时，在消息尾部 append-only 注入结构化 `[Failure Reflexion Guard]`（零 KV-Cache 静态前缀击穿、零连续 `[user, user]`、同步登记进 `_SYNTHETIC_USER_NAMES`），强制模型先写清已证伪假设再切换全新路线；`[Step Budget Guard]` 临近步数上限时自动列出目标交付文件路径提醒保底落盘。
- **按角色多模型分级路由**：新增 `forge_explorer_model` / `forge_reviewer_model` / `forge_worker_model` / `forge_compactor_model` 配置与持久化（接入 `GET/POST /api/config/settings`）；`RuntimeLLMConfig.build_role_client` / `build_role_clients` 按 `(base_url, model)` 自动去重共享连接池并独立探测 `ensure_model_limits()`，经 `assemble_harness` 透传至 `ExplorerSubagent`、`ReviewerSubagent`、`WorkerSubagent`、`ParallelWorkerOrchestrator` 与语义压缩调用；`ReviewerSubagent` 同步将 LLM 消耗写入 `traces` 与 `usage_ledger`，配合 `close_llm_clients` 确保零连接池泄漏。
- **Harbor 消融档位切换与成对对比引擎**：`ForgeAgentHarborAgent` 支持 `--ak harness_profile=baseline_react | minimal | full_harness` 与 Harbor 0.32 `capabilities.skills = True` 声明（默认 `minimal` 100% 兼容在跑基准，`baseline_react` 精简至基础 4 工具并关闭动态压缩/反思/步数护栏/写盘诊断，`full_harness` 启用全部护栏与容器内 Python/JSON 写盘即时诊断，同时修复 `_py_command` 复用探活 `caps.python_bin` 与 heredoc 换行）；`scripts/summarize_harbor_run.py` 新增 `--compare-json <baseline.json> <harness.json>` 模式，强制分母一致性校验、输出 `FIXED / REGRESSED / BOTH_PASS / BOTH_FAIL` 翻转矩阵与缓存/费用/有效 Token 差值表并脱敏凭据。在零宿主挂载隔离的 Terminal-Bench 30 题精选集（`forge_tb30_clean_v2`，`deepseek-v4.1-flash-1214`）取得 **Pass@1 = 28/30（93.3%）**、整体 KV-Cache **98.32%**（0 次热请求前缀击穿，总费用 `$0.7006`，详见 [EVAL_TERMINAL_BENCH_30.md](docs/EVAL_TERMINAL_BENCH_30.md)）；阿里云本地 + 腾讯云双端真 API 验收 **4/4 PASSED**。

## v0.61 深度审计与全栈可靠性加固

在 v0.61.0 失败反思与角色多模型路由之上，结合 Terminal-Bench 30 干净隔离复跑（30/30 完赛，`28/30 = 93.3%`）与全仓多路安全/并发/缓存审计，完成一轮跨模块深度加固（详见 [ROADMAP v0.61 审计加固记录](docs/ROADMAP.md)）：

- **凭证与执行安全**：消除模型路由切换后跨供应商 API Key 探活泄露；审查代理工具执行接入安全策略与输出脱敏、拦截跨会话 Handoff 读取；Worker 交接秘钥路径匹配覆盖 NTFS ADS 与尾点变体；自愈 `verify_cmd` 接入 `SecurityPolicyHook` 且验证未通过不判收敛；测试服拦截 `tests/../../` 目标路径穿越、防 4096 字节分块边界秘钥漏脱敏并移除 URL 中的 Token 透传。
- **KV-Cache 与上下文韧性**：消除压缩后连续 `[user, user]` 400 错误与任务清单跨轮临时注入导致的 Turn 2 缓存击穿；溢出恢复降低的工具裁剪阈值 `pruned_tool_min_chars` 持久化跨压缩/跨模式继承；预算/步数耗尽前不再残留孤立 `user` 守卫消息。
- **并发、计费与回滚边界**：`ensure_model_limits` 并发探测 `asyncio.shield` 防超时级联取消；自愈与并行 Worker 的 LLM 调用补全 `record_usage` 入账；`shadow_git` 新建文件回滚删除、`checkpoints` 缺失备份防误删、`recovery` 检查点不误配已消费快照、链式调用影响面与 `TryStar`/多文档 YAML/动态路由 glob 兼容修复。新增 4 道阿里云 `deepseek-v4.1-flash-1214` 真 API 加固验收用例（本地 4/4 PASSED，既有 v57/v58/v59 12 题真 API 回归 12/12 PASSED），真实云端题库扩至 **110 题**。

## v0.60.0 全局工程观测台与云端测试服回归对比

补齐工程级观测聚合与多版本回归对比能力（`forge_agent/storage/store.py`、`forge_agent/api/server.py`、`scripts/test_runner_server.py`、`forge_agent/web/index.html`），真实云端 `@pytest.mark.live` 题库由 **98 → 102 题**：

- **全局观测聚合与接口**：`SessionStore.get_observability_overview(days=30, workspace=...)` 汇总时间窗口内 KV-Cache 命中率（总体 / 热缓存口径）、`system`/`workspace`/`tools`/`route`/`history` 静态前缀击穿次数、语义压缩 vs 规则回退占比与平均压缩降幅、AI 审查结论与自愈收敛率、Worker 交接状态与验收数、情景记忆复用 Top 10，以及按日 Token/费用序列；提供非阻塞只读接口 `GET /api/observability/overview`，支持全库与按工作区过滤、空库零除零安全。
- **工作台全局观测台弹窗**：顶栏新增「全局工程观测台」入口（`#openObservabilityBtn`）与快捷命令 `/observability`、命令面板入口；`#observabilityModal` 支持 7/30/90 天时间窗口与当前/全部工作区切换，含 4 张 KPI 卡片、前缀击穿监控与压缩统计、纯原生离线 SVG 每日 Prompt/Cached Token 对比柱状图、按模型聚合表与 Top 10 记忆复用榜——零外部 CDN、零内联 `onclick`、全部 `textContent` 安全渲染。
- **测试服版本回归对比**：`scripts/test_runner_server.py` 支持 `create_runner_app(..., runs_dir=...)` 完全隔离运行目录；新增逐题日志解析 `_parse_pytest_case_outcomes`（参数化用例、Windows/POSIX 路径归一、末次状态优先）、`compare_run_records`（`newly_failed` / `newly_fixed` / `still_failed` / `added_cases` / `removed_cases` 与通过率、耗时差）及 `GET /api/test-runs/compare`（注册于 `/{run_id}` 之前，继承 Token 鉴权并映射 401/400/404）；暗色 Dashboard 新增「版本对比」条（全 `addEventListener` + `textContent` 渲染）。
- **v0.56–v0.60 能力总览**：v0.56 交付只读 Reviewer 与 DAG 并行 Worker；v0.57 交付 FTS5 跨会话情景记忆与零击穿召回；v0.58 交付写盘后增量诊断与调用影响面图谱；v0.59 交付审查-修复自愈闭环与多 Worker 原子批量合并；v0.60 收口全局观测台与测试服回归对比。阿里云 `deepseek-v4.1-flash-1214` 本地真 API 验收 **4/4 PASSED（60.34s）**。

## v0.58.0 编辑后毫秒级增量诊断闭环与跨文件影响面分析

补齐写盘当下即时纠错反馈与跨文件调用影响面图谱（`forge_agent/core/diagnostics.py`、`forge_agent/core/symbols.py`、`tests/test_live_api_v58_diagnostics_and_impact.py`）：

- **Post-Edit 增量诊断**：新增 `run_fast_file_diagnostics`（1.5s 外部超时保护）——Python 内置 AST 语法/未定义变量/重复定义分析 + 可选 `ruff`；`.js/.mjs/.cjs` 走 `node --check` 精确行号；`.ts/.tsx`（存在 `tsconfig.json` 与 `tsc` 时）轻量单文件检查；`.json` / `.yaml` 精确行列解析错误。`DiagnosticReport.format_compact_feedback` 仅输出 `error` 与高信号 `warning` 且严格 `<= 1,200` 字符。
- **写入工具即时反馈与零噪声**：`write_file` / `edit_file` / `multi_edit` / `apply_patch` 写盘成功后仅在 `error_count > 0` 时追加 `[Post-Edit Diagnostics: N error(s) detected in '<path>']` 并写入 `metadata["diagnostics"]`；正常写入保持原简洁输出与 metadata 零变化，支持 `ToolContext.post_edit_diagnostics=False` 关闭。
- **调用影响面图谱**：新增 `find_callers`（Python AST `Call` 精确识别函数/方法调用及外层 `scope`，多语言正则回退）与 `trace_symbol_impact`（定义 → Hop 1 → Hop 2 BFS + 关联 `test_*`/`*.test.*` 测试文件与紧凑树文本）；`code_symbols` 新增 `mode`（`definitions/references/all/callers/impact`），100% 保留原 `action` 参数兼容；提供只读 `GET /api/workspace/symbols/impact`。阿里云 `deepseek-v4.1-flash-1214` 真机实测 **4/4 PASSED（51.50s）**，真实云端题库扩至 **90 题**。

## v0.57.0 跨会话情景记忆与 FTS5 经验自学习

补齐跨会话经验沉淀与零缓存击穿自动复用闭环（`forge_agent/core/episodic_memory.py`、`forge_agent/storage/store.py`、`tests/test_live_api_v57_episodic_memory.py`）：

- **FTS5 经验库与秘钥守卫**：新增 `episodic_memories` 表与 SQLite FTS5 BM25 索引（不可用时自动降级 `LIKE` 检索），按工作区隔离存储 `problem_pattern → root_cause → solution`、置信度与命中次数；同名经验合并去重，写入前强制秘钥正则拒绝与 `redact_text` 脱敏，限制标题 120 / 方案 800 字符。
- **Turn 锚定自动召回与只读工具**：用户输入长度 ≥ 8 时自动检索未注入过的相关经验，仅通过 `anchor_turn_attachment` 挂到当前用户消息尾部（`messages[0]`、`messages[1]` 与工具 Schema 保持逐字节不变，后续 LLM Step 实测 `cache_reason="stable"`）；内置只读工具 `memory_recall`（Plan 模式放行），并按会话保留工具 Schema 锁定；`use_personal_context=False` 评测隔离模式自动关闭。
- **LLM 经验提炼与全端接入**：`EpisodicMemoryExtractor` 单次无工具 LLM 调用从压缩摘要、最近消息与验证 Trace 提炼 0～3 条可复用项目经验；提供 `/api/workspace/memories` CRUD、`POST /api/sessions/{id}/extract-memories`、CLI `/memories` `/learn` 与工作台「跨会话项目经验」面板。阿里云 `deepseek-v4.1-flash-1214` 真机实测 **4/4 PASSED**（含 Session B 两次 `harness.run` 真两轮跨轮零击穿、BM25 负值方向与中文二元检索实测），真实云端题库扩至 **86 题**。

## v0.55.0 规则透明、故障恢复与桌面端验收

补齐最后一层工程透明度与异常自愈闭环（[rule_provenance.py](forge_agent/core/rule_provenance.py)、[recovery.py](forge_agent/core/recovery.py)、[test_v55_rules_and_recovery.py](tests/test_v55_rules_and_recovery.py)、[DESKTOP_ACCEPTANCE_V55.md](docs/DESKTOP_ACCEPTANCE_V55.md)）：

- **R1 规则来源透明**：统一解析 5 层规则（`~/.forge/FORGE.md`、项目根 `FORGE.md > AGENTS.md`、`.forge/rules/*.md` 常驻/条件规则、以及嵌套子目录 `<dir>/FORGE.md > AGENTS.md`），按精确加载顺序（`#1..#N`）展示作用域、注入位置（静态前缀 vs 动态尾部）、状态（`loaded`/`truncated`/`skipped`）、字符预算及跳过/截断原因；在工作台提供「规则来源与生效解释」视图与 `GET /api/workspace/rules/provenance` 接口。
- **R2 规则变更核对与缓存解释**：修改、删除或切换规则（如 `AGENTS.md ↔ FORGE.md` 覆盖切换或尾部目录规则生效）后，下一轮自动核对实际发送给 LLM 的消息上下文（`rules_context_verified`），并在缓存诊断与 Trace 瀑布图中解释变化原因（`workspace_rules` 静态前缀更新 vs `tail_rules_updated` 静态前缀保持稳定仅更新尾部）。
- **R3 三种异常中断恢复**：持久化审批请求（`approval_requests` 表）与草稿接口（`/api/sessions/{id}/drafts`）；在**等待审批、写入文件后、测试返回后**（含真实子进程硬杀 `kill`）中断重启后，自动列出已完成动作（附检查点磁盘核对）与不确定项，旧审批永久失效（重放返回 `409`），草稿与排队消息原样保留且不自动续跑，恢复运行时注入事实占位符与重复写入守卫，确保**零重复写入**。
- **R4 桌面端实际验收**：在 Windows 11 与 Linux（Ubuntu）上记录安装包、全新安装/首次启动、选择工作区、旧库升级、退出重启、卸载与回退演练结果，并按实测明确支持范围（详见 [v0.55 桌面端验收记录](docs/DESKTOP_ACCEPTANCE_V55.md)）。

## v0.54.0 Worker 交接与改动保护

为独立 Git Worktree Worker 子代理建立完整的**交接基线 → 冲突预览 → 按文件/修改块选择采纳 → 采纳前快照撤销 → 最终主工作区强制复验**闭环（`forge_agent/core/worker_handoff.py` + `worker_handoffs` SQLite 表 + 6 项 REST 接口 + Web 工作台预览对话框）：

- **W1 交接基线**：Worker 启动时记录 40 位 `base_commit`，结束后自动对比工作树与基线，落库改动路径、规范化 SHA-256、补丁文本及 Worktree 验证记录；返回主工作区时按当前文件与版本状态实时重检。
- **W2 冲突预览与粒度选择**：内容绑定 `preview_id` 防止预览后漂移（工作区任意变动即返回 `409`），精确区分 `clean`（可直接接收）、`conflict`（与用户改动重叠）、`deleted`（主工作区已删除）、`renamed`（同时识别 `git mv` 与文件系统重命名）、`already_applied` 与 `blocked`，并支持按文件或按修改块（Hunk）选择性采纳。
- **W3 快照撤销与强制复验**：采纳前自动保存 Shadow Git 快照与逐文件哈希，原子写回且**永不触碰未选文件与 Git 暂存区（`.git/index`）**；采纳立即使旧 Worktree 验收过期，并在最终主工作区重新执行约定 Stop 检查且绑定当前 `workspace_revision`；撤销前校验采纳后是否发生用户二次编辑，拒绝静默覆盖。
- **W4 混合工作区回归**：在同时存在**暂存改动 + 未暂存改动 + 未跟踪草稿**的 Git 仓库中全链路验证采纳、拒绝、冲突拦截、过期预览、撤销、重试（`retry_of`）与复验——**静默覆盖 = 0、误提交 = 0、重复计费 = 0**，未选文件及 Git 暂存状态零破坏（见 [test_v54_worker_handoff.py](tests/test_v54_worker_handoff.py)）。

## v0.53.0 真实工单评测、独立判分与动态上下文压缩

从 `yunmoyany/forge-agent` 公开历史提交抽取 **12 道独立真实工单**（覆盖单文件缺陷、多文件联动、工具调用、中断恢复 4 类各 3 题），建立 `clean-patch-v2` 独立判分（干净工作区 12/12 基线复现与参考修复通过，仅应用允许范围候选补丁并单独检查范围外改动与测试篡改），在阿里云 `deepseek-v4.1-flash-1214` 同预算下完成 **72 条真实工单 + 12 条 8/9 文件发票阈值对照 = 84 条可追溯实测**。首轮评测暴露 `adaptive_harness` 遗留静态 `16k` 压缩阈值拖垮真实大仓（仅 14/36=38.9%、缓存 77.92%、未命中 155 万）；将其修复为按模型上下文窗口动态缩放（默认 **60%、上限 512k**，`deepseek-v4.1-flash-1214` 生效为 `512,000`）并全量复测后：`adaptive_harness` 严格通过率跃升至 **23/36 (63.9%)**、未命中 Token 砍半至 **775,194（-50.1%）**、热缓存升至 **92.77%**、超时归零，其中**首轮通过率 66.7%（8/12）与三轮均通过率 58.3%（7/12）均反超 `baseline_react`（50.0% / 33.3%，总通过 24/36=66.7%）**；独立判分拦截 3 次范围外残留与 2 次超时（测试篡改 0 次）。

[v0.53 真实工单评测报告](docs/EVAL_V53.md) · [84 条脱敏明细 CSV](docs/eval-v53.csv) · [复现评测脚本](scripts/eval_tickets_v53.py)

## v0.52.0 真实开发提示缓存

在冻结提交 `a4754cb` 的 130 文件真实代码仓上完成 4 类场景 × 3 轮的 `v0.51.0` vs `v0.52.0` 云端实测：消除 `todo_write` 重复尾部/用户注入、Tier-1 滑动裁剪破缓存、连续压缩风暴及非推理模型 `reasoning_content` 冗余回传后，全部 48 组试验未命中 Token 下降 **38.6%**（`774,613 → 475,411`），非压缩热请求实现 **471/471 零客户端前缀失效**。其中 `deepseek-v4.1-flash-1214` 连续开发后续主请求命中率由 **94.378%** 提升至 **96.409%**（100% 覆盖率，达标 ≥95%），压缩场景未命中下降 **54.8%**、成本下降 **33.9%**；`qwen4-35b-a3b` 连续开发费用下降 **20.3%**、压缩未命中下降 **43.5%**。

[v0.52 真实开发缓存报告](docs/CACHE_V52.md) · [逐轮脱敏数据](docs/cache-v52.csv) · [v0.51 本地固定回放](docs/CACHE.md) · [真实场景评测脚本](scripts/benchmark_cache_real.py)

## 安装与试用

[安装、升级与回退指南](docs/BETA.md) · [开发分支 CI](https://github.com/yunmoyany/forge-agent/actions/workflows/ci.yml?query=branch%3Afeat%2Fforge-reliability)

当前版本在开发分支试用。wheel 包含 3 项内置技能和计算器示例。首次从空目录运行时会创建示例的可写副本。

## 交付验收与会话恢复

- 本轮新增或修改的待办仍未完成时，运行返回 `incomplete`，不会自动执行下一条消息或下一步 Recipe。旧待办不影响无关问答。Web 中可勾选「必做」，命令行可重复传入 `--require-task ID`。
- 勾选「必须验收」或执行 `forge run "修复并验证" --require-verification` 可要求 Stop 命令通过，未配置或执行失败时退出码非零。Recipe 步骤可指定 `required_task_ids` 和 `require_verification: true`，也可用 `verify_cmd` 作为独立验证。
- 验收前后核对工作区文件路径和内容。会话详情保留历史 `acceptance`，用 `current_acceptance` 标明当前结果。外部编辑后重新打开会话即可核对，点击「重新验收」只执行配置的 Stop 命令。请仅在可信项目启用命令。
- 核对遵循 Forge 忽略规则，跳过 .db 及其日志。遇到链接、读取失败、超过 2 万个条目或 128 MiB 将无法确认版本。请把生成物放入忽略目录，避免测试写文件使验收失效。
- 回退时排队消息转为草稿，可填入输入框或删除。全局累计用量独立保留，回退或删除会话不会扣减。旧库首次启动按尚存的轨迹回填。设置中的「清空累计用量」只清除全局记录，保留会话明细。

## 界面预览

> **白盒可观测 Web 工作台（深色模式）**：实时流式思维链与 Unified Diff 补丁视图、AST 语法守卫、右侧 Trace 瀑布图（KV-Cache 命中率 / 美元成本 / 延迟）与 File Checkpoints 一键回滚。

![ForgeAgent Dark Mode Workbench — Unified Diff, KV-Cache & Trace Waterfall](docs/screenshots/workbench-dark.png)

> **独立 Mini-SWE-Bench 自动化评测台（`/eval`）**：18 题跨语言（Python + JS）隔离沙箱 + 100% 隐藏测试客观判题、多策略 A/B 对比与真实 Token / KV-Cache / 成本量化矩阵。

![ForgeAgent Eval Studio — Cross-Language Mini-SWE-Bench A/B Benchmark](docs/screenshots/eval-studio-dark.png)

> **多模型供应商管理中心（浅色模式）**：15 家主流/聚合/本地预置 + 任意自定义 OpenAI 兼容网关，API Key 经 AES-256-GCM 加密落库、自动拉取 `/models` 与真实探活。

![ForgeAgent Multi-Provider Management — AES-256-GCM Encrypted Keys & Inline Brand Icons](docs/screenshots/providers-light.png)

---

## 核心亮点

| 能力域 | 核心实现 |
| :--- | :--- |
| **多模型供应商管理** | 彻底去除固定模型硬编码；内置 15 家主流云端/聚合/本地预置（含 OneAPI / NewAPI / Ollama 免密），**AES-256-GCM 加密落库**、脱敏展示、自动探测 `/models`、最小 Token 真实探活与纯内联官方矢量品牌图标 |
| **白盒异步 Harness** | 手写事件驱动 Agent Loop：只读波次并发（`asyncio.gather`）、原生 `reasoning_content` 思维链流式折叠与 `o1/o3/o4` 协议适配、`run_bash` 实时逐行输出、Stuck Detector 两阶段自愈、运行中优雅取消与后续消息排队 |
| **上下文与 KV-Cache** | 零原生依赖 **AST Repo Map**（支持查询优先排序与 Py/JS/TS/Go/Rust/Java）、`.gitignore`/`.forgeignore` 统一过滤、冻结前缀与 Anthropic `cache_control` 断点、实时 KV-Cache 命中率、覆盖率与前缀变化诊断与美元成本监控、60% 压力门控两级压缩与超限自愈 |
| **纵深安全与双重回滚** | 四档本地权限（`strict` / `default` / `auto` / `turbo`）、引号感知 Shell 子句级拦截、全链路敏感凭证脱敏、**端口感知 CSRF / DNS-Rebinding / 可选 `FORGE_API_TOKEN` / SSRF 防护 / 零内联 DOM XSS**、**File Checkpoints + Shadow Git** 双重回滚与 Stale Read Guard |
| **沙箱与多代理** | `LocalSandbox` 路径防逃逸 + 跨平台进程树强杀 + 敏感环境变量擦除；`DockerSandboxPool` 无网常驻复用容器；`Code / Plan / Debug / Ask` 动态工作模式 + 条件规则；只读 **Explorer** 与独立 Git Worktree **Worker** 子代理 |
| **生态扩展与评测** | 原生 JSON-RPC 2.0 **MCP Client**（Tools + Resources + Prompts）、渐进式 `SKILL.md` L1–L3、多阶段 YAML Recipes 工作流（`POST /api/recipes/run` + `verify_cmd` 门禁）、**18 题跨语言 Mini-SWE-Bench** 并发评测（`/eval`）、**自动化测试** 与 **Tauri 2** 桌面端 |

---

## 架构总览

```mermaid
flowchart TB
    subgraph UI["交互层 (Interfaces)"]
        Web["Observable Web Workbench (/ · /eval)<br/>SSE 实时流 / 设置中心多模型管理 / HITL 审批 / Trace 瀑布图 / Hunk Diff"]
        Desktop["Tauri 2 Desktop App (Windows & Linux)<br/>原生窗口 + PyInstaller 后端 Sidecar"]
        CLI["Terminal CLI<br/>forge serve · run · chat · recipe · eval · doctor · map"]
    end

    subgraph API["服务与治理层 (FastAPI + SSE)"]
        Rest["REST API & Replay-Buffered SSE (Last-Event-ID + Keepalive)"]
        Providers["Encrypted Multi-Provider Store (AES-256-GCM)<br/>15 Presets · /models Discovery · Live Probe · Model Router"]
        Gov["Tenant RPM/TPM Rate Limiter (429) & Circuit Breaker"]
    end

    subgraph Harness["核心代理底座 (Agent Harness)"]
        Loop["White-Box Async Loop<br/>波次并发 · 多模式 Stuck Detector · 优雅取消"]
        Context["Context Engineering<br/>AST Repo Map · 冻结 KV-Cache 前缀 · FORGE.md · 两级压缩"]
        Hooks["PreToolUse / PostToolUse / Stop Hooks<br/>四档权限 · Shell 子句解析 · 敏感凭证脱敏 · AST/LSP 诊断"]
        Approval["HITL 审批 (Always Allow) · TodoWrite · File Checkpoints · Shadow Git"]
    end

    subgraph Ext["工具、扩展与隔离执行层"]
        Tools["Built-in Tools (read/write/edit/multi_edit/apply_patch/grep/glob/git_inspect/web_fetch/bash)"]
        MCP["Native MCP Client (Stdio & Streamable HTTP) · SKILL.md · Explorer/Worker Subagents"]
        Sandbox["LocalSandbox (防路径穿越) / DockerSandboxPool (--network=none, cap-drop)"]
    end

    subgraph Data["持久化、可观测与评测"]
        SQLite["SQLite Store (WAL · Sessions Fork · Encrypted Providers · Checkpoints · Traces)"]
        OTel["OpenTelemetry GenAI Span Exporter (JSONL / OTLP HTTP)"]
        Eval["18-Task Cross-Language Mini-SWE-Bench Runner (clean-workspace-v1)"]
    end

    UI <--> API
    API <--> Harness
    Harness <--> Ext
    Harness --> Data
```

---

## 多模型供应商与自定义 OpenAI 兼容 API

进入 Web 工作台左下角 **「设置 → 模型供应商」** 即可零配置管理任意大模型 API，全程无硬编码默认模型：

- **15 家预置厂商 + 任意自定义中转**：
  - **国内厂商（8）**：DeepSeek、通义千问 / 阿里云百炼、Kimi（月之暗面）、火山引擎 / 豆包、智谱 GLM、MiniMax、腾讯混元、百度千帆
  - **国际厂商（3）**：OpenAI、Google Gemini、Anthropic Claude
  - **聚合与本地（3）**：OpenRouter、硅基流动 SiliconFlow、本地 Ollama（API Key 可留空）
  - **自定义（1）**：自定义 OpenAI 兼容（OneAPI / NewAPI / vLLM / LM Studio / 私有网关，支持自定义 `completionsPath`）
- **两步式添加体验与官方内联图标**：
  - 顶部 5 常用厂商快捷入口 + 第一步支持实时搜索与分类计数筛选 + 第二步支持「← 更换厂商」、批量回车/逗号添加模型 ID、**「自动拉取 `/models`」** 一键合并、点击标签设为默认模型（`★`）。
  - 所有品牌图标均为纯内联官方矢量 SVG，零外部 CDN 依赖，内网与离线环境清晰渲染；自定义供应商自动按域名/名称智能匹配品牌图标。
- **密钥安全与全局联动**：
  - API Key 经 **AES-256-GCM**（密钥来自 `FORGE_ENCRYPTION_KEY` 或本地 `.forge/.secret.key`）加密存储于 SQLite `llm_providers` 表，接口仅返回脱敏掩码（如 `sk-a1****c3d4`），编辑留空自动保留原密钥。
  - 聊天顶栏、输入框模型切换器、Agent 默认设置与 `/eval` 评测页实时同步已启用的供应商及全部模型；未配置可用 Key 时展示温和引导并一键直达配置。

| 接口 | 说明 |
| :--- | :--- |
| `GET /api/providers/presets` | 获取 15 家预置厂商元数据、分类与快捷入口列表 |
| `GET / POST /api/providers` | 查询已配置供应商（脱敏掩码） / 新增供应商（AES-256-GCM 加密落库） |
| `PUT / DELETE /api/providers/{id}` | 更新供应商（留空保留原密钥） / 删除供应商并自动切换默认项 |
| `POST /api/providers/fetch-models` | 服务端代理探测 `/v1/models`、`/models`（及 Ollama `/api/tags`）并返回排序模型列表 |
| `POST /api/providers/{id}/test` | 发送最小 `max_tokens` 真实探活请求，返回实际模型名与真实耗时（ms） |

---

## 核心工程能力

### 1. 白盒异步 Agent Loop 与可观测性
- **段级波次并发**：单轮内连续只读工具自动 `asyncio.gather` 并发执行，写操作与审批操作严格保序。
- **实时流式体验**：完整支持深度思考链 `reasoning_content` 实时流式折叠、终端命令逐行输出（`tool_output_delta`）、多模态截图粘贴（Vision）、运行中途优雅取消（`POST /api/runs/{run_id}/cancel`）与后续消息自动排队。
- **Stuck Detector & OpenTelemetry**：检测 `repeat_action` / `repeat_error` / `ping_pong` 循环模式并两阶段纠偏熔断；全链路导出 OpenTelemetry GenAI Span（JSONL / OTLP HTTP）与单文件交互式 HTML 轨迹回放（`?format=html`）。

### 2. 上下文工程与 KV-Cache 优化
- **AST Repo Map & Ignore 引擎**：内置 Python `ast` + JS/TS/Go/Rust/Java 符号提取与跨文件引用排序，全工具链路统一遵循 `.gitignore` / `.forgeignore`。
- **冻结前缀 + 尾部按需注入**：冻结 `[Workspace Context]`、Repo Map 与两级 `FORGE.md` 记忆以最大化 Prompt Cache 命中率；对接 Anthropic / OpenRouter 时自动注入 `cache_control: {"type": "ephemeral"}`；`@file` / `@git` / `@diff` / `@problems` / `@map` 统一按需注入尾部。
- **弹性上下文压缩**：60% 压力阈值自动触发两级压缩，上下文超限（`context_length_exceeded`）自动应急压缩并无缝重试，配合 `todo_write` 跨压缩持久化任务清单。

### 3. 安全护栏、诊断钩子与双重回滚
- **四档权限与细粒度规则**：`strict` / `default` / `auto` / `turbo` + `.forge/permissions.json` 通配符规则；Shell 命令经引号感知拆分器（`parse_shell_command`）逐条校验，严防链式命令与子命令替换绕过；内置只读无 Shell 注入 `git_inspect` 工具与全链路敏感凭证脱敏引擎（`redaction.py`）。
- **静态诊断与 Stop 门禁**：内置零依赖 Python AST 诊断并自动发现本机 `ruff` / `pyright` / `tsc`（`lsp_diagnostics`、`code_symbols`）；支持 `PostToolUse` 自动校验与 `Stop` 验收门禁钩子（测试未通过自动阻断结束并当轮自愈）。
- **双重事务级回滚**：文件级 `File Checkpoints`（支持 `apply_patch` 多文件原子补丁快照与 LIFO 回滚）+ 独立 **Shadow Git 影子仓库**整库快照（不污染项目真实 `.git` 历史）。

### 4. 双模式沙箱、子代理与开放生态
- **隔离沙箱**：`LocalSandbox` 强制防目录穿越与软链接逃逸；`DockerSandboxPool` 启用 `--network=none --cap-drop=ALL --security-opt=no-new-privileges` 并支持会话级常驻容器复用与空闲自动回收。
- **自适应子代理**：小仓库轻装直跑，大仓库自动挂载只读 `Explorer`（`delegate_explore`）与可绑定独立 Git Worktree 的编码 `Worker`（`delegate_task`），Token 与成本统一汇总进预算护栏。
- **Skills / MCP / Recipes**：支持 `SKILL.md` L1–L3 渐进式加载、原生 Stdio & Streamable HTTP MCP Client（Tools + Resources + Prompts）、以及 Goose 风格多阶段参数化 YAML Recipes（`forge recipe run`，支持阶段门禁 `verify_cmd` 与失败自愈重试）。

---

## 任务依赖与 Worker 验收

`todo_write` 支持为任务添加 `depends_on`，值为前置任务 ID 数组。未完成的依赖会阻止任务进入执行中或已完成状态。重复 ID、未知依赖和循环依赖会拒绝整次更新，保留原清单。

`delegate_task` 可传入 `task_id` 关联清单。默认返回 `reported` 表示 Worker 已提交报告，主代理仍需核对变更。启用 `require_verification` 时必须已配置 Stop 检查。检查在 Worker 实际使用的工作区执行，全部通过才返回 `verified`。主代理仍负责最终验收和更新清单。建议将 Stop 检查配置为可重复运行的测试。

## 恢复与工作树

Shell 命令产生的 Shadow Git 快照支持预览和按文件恢复。工作台会对照执行前、执行后及当前的文件版本。后续修改、无关草稿和缺少执行后版本的旧快照默认保留。可从新生成的撤销快照恢复上一次操作。同名工作树清理后再创建时，新分支从当前 HEAD 开始，原分支保留。

API 客户端先请求 `GET /api/sessions/{sid}/snapshots/{id}/preview`，再向同一路径下的 `restore` 提交 `preview_id` 和所选的 `paths`。预览过期或选择了受保护文件会得到 409。

## 本地浏览器验收与失败分诊

新建两个终端，在项目根目录执行。第一个终端启动工作台。

```bash
uv run --extra browser forge serve
```

第二个终端使用已安装的 Chrome 运行[工作台验收场景](examples/verify-workbench.json)。如果没有 Chrome，可以先执行 `uv run --extra browser playwright install chromium`，再省略 `--browser chrome`。

```bash
uv run --extra browser forge verify web examples/verify-workbench.json --browser chrome
```

命令会打开独立的无头浏览器，检查输入框、进入技能库并核对技能启用统计。报告保存在 `.forge/evidence/<运行编号>/index.html`。同一目录包含截图、可复跑的场景和 JSON 结果。每次复跑都创建新目录。使用 `--baseline .forge/evidence/<上次运行编号>` 可对照相同场景的上次截图，是否通过仍由断言决定。

- 场景支持 `visible`、`click` 和 `text`。最后一步必须是断言。页面异常、控制台错误、拦截请求、断言失败或验收期间指定文件发生变化都会使检查失败。
- 请只运行可信的本地测试页面。使用不含凭据、查询参数和片段的本机地址，默认拦截非同源请求、写入请求和 WebSocket。需要写入的业务流程应先接入测试替身。浏览器检查不能替代系统沙箱。
- `files` 只列本次检查涉及的源码。报告记录工作区文件指纹、Git HEAD 和所选路径的差异节选。请确保运行中的服务来自该工作区。截图和差异可能含私人内容，分享前请检查。用 `not_covered` 写明尚未验证的流程。
- `forge verify web` 可作为 Recipe 阶段的 `verify_cmd`，使用本地已安装的 CLI 和正在运行的测试服务。检查本身无需模型。

运行 `uv run forge verify junit .forge/offline.xml` 可读取已有的 JUnit XML，输出失败用例、错误摘要、通过数和跳过数。不会重跑测试。验收命令通过时退出码为 0，检查失败为 1，输入错误为 2。仓库 CI 在离线测试失败时自动输出摘要。

## 快速开始

### 1. 安装依赖（推荐 `uv`）

```bash
git clone https://github.com/yunmoyany/forge-agent.git
cd forge-agent
uv sync --extra dev
```

### 2. 启动可观测 Web 工作台（推荐）

```bash
uv run forge serve --port 8000
# 浏览器打开 http://127.0.0.1:8000
# 点击左下角「设置 → 模型供应商」添加任意云端 API 或本地 Ollama，保存即热生效，无需重启
```

> 也支持通过 `.env` 环境变量（`OPENAI_API_KEY` / `OPENAI_BASE_URL` / `FORGE_MODEL` / `FORGE_ENCRYPTION_KEY`）配置供 CLI 或无头 CI/CD 使用；可参考 `.env.example`。

### 3. CLI 与无头自动化

```bash
# 单次任务执行（自动跟随已配置的默认供应商与模型；支持 --model / --plan / --worktree / --resume）
uv run forge run "运行 pytest 找出计算器里的所有 bug 并修复，确保测试全部通过" --workspace examples/buggy_calculator

# 交互式多轮 REPL
uv run forge chat --workspace examples/buggy_calculator

# 无头 CI/CD 与管道模式（支持 text | json | stream-json）
echo "审查 src/app.py 的边界条件" | uv run forge run --headless --output-format json

# 参数化 YAML Recipe 工作流 / 环境体检 / AST 符号地图
uv run forge recipe run <recipe.yaml>
uv run forge doctor
uv run forge map examples/buggy_calculator
```

### 4. 运行测试与 Mini-SWE-Bench 并发评测

评测采用 `clean-workspace-v1` 独立判分协议：仅提取题目声明的业务文件到全新临时目录，恢复原始文件并执行 **100% 覆盖的隐藏边界测试（`hidden_tests`）**，防止测试作弊与环境污染。

```bash
# 1. 运行全量离线单元测试与 API 集成测试（不调用真实模型）
uv run pytest -v -m "not live"

# 2. 运行真实 LLM 端到端测试（自动读取已配置供应商或环境变量）
uv run pytest -v -m live

# 3. 查看 18 道跨语言 BugFix 题（15 Python + 3 JS/Node.js）与 4 种策略
uv run forge eval list

# 4. 并发 A/B 对比评测并导出 Markdown 报告（也可访问独立页面 http://127.0.0.1:8000/eval）
uv run forge eval run \
  --strategies baseline_react,full_harness,adaptive_harness \
  --concurrency 3 \
  --output benchmark-report.md

# 5. 不重复轮换抽题评测
uv run forge eval rotate --count 4 --strategies adaptive_harness --concurrency 4
```

### 5. Docker 与 Tauri 2 桌面客户端

```bash
# Docker 容器部署
docker build -t forge-agent:v0.70.0 .
docker run -p 8000:8000 --env-file .env -v forge_data:/data forge-agent:v0.70.0
```

桌面客户端（Windows NSIS / MSI 与 Linux AppImage / Deb）打包方式详见 [desktop/README.md](desktop/README.md)。

---

## 用量核算与评测隔离

从 v0.46 起，每次成功收到的模型响应单独记账。Explorer、Worker 的用量按响应中的模型归类，子代理汇总行不重复累加。历史记录缺少模型明细时归入 `legacy-subagent`，调用次数按历史步数估算。费用使用内置参考价，实际金额以供应商账单为准。达到预算后停止发起后续调用，已在途的请求仍可能超出预算。

评测默认跳过个人记忆、个人技能目录和个人技能开关，并移除写入记忆的工具。结果 JSON 中的 `available_tools` 记录每道题实际提供的工具，调用次数另行统计。

## 重复评测与自适应策略对照

两道发票计价题共用业务规则、错误与隐藏测试，其中一题额外提供购物车适配器。可在评测页选择「自适应边界对照」观察 8 与 9 个文件时的工具装配。两题是配对样本，不能当作两个独立业务场景。

从命令行对照 Explorer 的影响时，可固定技能、压缩阈值和步数，仅切换 Explorer。以下命令需要真实模型，共执行 2 个策略 × 2 题 × 3 轮，费用随调用量增加。默认仅运行 1 轮。

```bash
uv run forge eval run --strategies compact_guided,full_harness --tasks bug-17-invoice-core,bug-18-invoice-adapter --trials 3 --output comparison.md
```

各轮轮换策略执行顺序。报告同时记录判题通过次数、每轮均通过的题数和正常结束次数，JSON 另存策略配置、题目内容摘要、版本及并发度。

## 跨语言基准评测结果（`clean-workspace-v1`）

下表来自 [2026 年 12 月 9 日的 14 题评测报告](docs/BENCHMARK_REPORT.md)。两组策略均使用 `deepseek-chat`，以 4 路并发运行，由 `clean-workspace-v1` 在独立工作区执行隐藏测试判分。当前题库共 18 题，下表未覆盖后来新增的 Python 异步缓存并发题、JavaScript 多文件工作流状态机题及两道发票计价对照题。

| 策略（4 路并发 · 全量独立隐藏测试） | Pass@1 | 平均步数 | 平均 Token | 真实 KV-Cache 命中率 | 总预估成本 | 平均耗时 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline ReAct** (`baseline_react`) | **100.0%** (14/14) | 5.79 | 22,161 | **90.5%** | `$0.0392` | 9.36 s |
| **Adaptive Complexity Harness** (`adaptive_harness`) | **100.0%** (14/14) | **4.50 (-22.3%)** | **18,030 (-18.6%)** | **91.3%** | **`$0.0320` (-18.4%)** | **8.05 s (-14.0%)** |

---

## 项目结构

```text
forge-agent/
├── forge_agent/
│   ├── core/          # Agent Loop、Context、AST RepoMap、StuckDetector、Crypto (AES-256-GCM)、
│   │                  # Providers、Router、Hooks、Redaction、ShadowGit、OTel、Episodic Memory、
│   │                  # Diagnostics、CI Gate、Code Index、Browser Session、Plugins、Scheduler、
│   │                  # Audit、Remote Client
│   ├── lsp/           # 真 LSP JSON-RPC 2.0 异步客户端（client.py）与多语言服务器生命周期管理（manager.py）
│   ├── tools/         # ToolRegistry 与内置工具（read/write/edit/multi_edit/apply_patch/grep/glob/repo_map/
│   │                  # codebase_search/code_symbols/lsp_diagnostics/browser_inspect/git_inspect/web_fetch/bash/process_*）
│   ├── sandbox/       # LocalSandbox、DockerSandboxPool 与 Git Worktree 隔离
│   ├── mcp/           # 原生 JSON-RPC 2.0 MCP Client（Stdio & Streamable HTTP）与多服务器治理
│   ├── skills/        # SKILL.md L1–L3 渐进式按需加载引擎
│   ├── eval/          # 跨语言 Mini-SWE-Bench 并发评测与独立判题器
│   ├── storage/       # SQLite WAL 存储（会话分支、Checkpoints、Shadow Snapshots、Traces、audit_log、scheduler、episodic_memories、usage_ledger）
│   ├── api/           # FastAPI REST API + Replay-Buffered SSE 服务 + 审计/配额/调度/插件端点
│   ├── web/           # 零构建深浅色双主题 Web 工作台（index.html）与独立评测台（eval.html）
│   └── cli.py         # Typer + Rich 命令行工具（run/chat/serve/recipe/eval/plugin/schedule/audit/ci/...）
├── desktop/           # Tauri 2 (Rust) + PyInstaller 跨平台桌面客户端
├── skills/            # 内置 SKILL.md 技能库
├── examples/          # 示例 Buggy 仓库与零依赖参考 stdio MCP Server
├── tests/             # 522 项自动化测试收集，其中 154 项 @pytest.mark.live 真云端 API 验收题
└── docs/              # 架构文档、评测报告与发布就绪报告
```

## License

本项目采用 [MIT License](LICENSE) 开源。
