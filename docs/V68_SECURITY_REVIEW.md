# ForgeAgent v0.68.0 安全红队验证报告

- 日期：2026-12-30（Asia/Shanghai）
- 分支：`feat/v068`（基线 HEAD `1753617` = v0.67.0，v0.68.0 变更位于工作树）
- 结论：**PASS** —— 42 项检查通过，0 项失败，0 项跳过，2 条观察项（均为无外部锚定哈希链的固有局限）；未发现 P1 / P2 / P3 缺陷。
- 交付物：
  - 验证脚本：`scripts/verify_v68_security.py`（3172 行，188,831 字节，SHA-256 `532B8F30C36D4925179EC22ABCF76ACE8B83F7C9896084C8F447EB92475CA6DC`）
  - 本报告：`docs/V68_SECURITY_REVIEW.md`

## 1. 验证范围与被测版本

本轮针对 v0.68.0 的五个新增面做红队验证：

1. **企业级哈希链审计日志**：`audit_log` 表、`record_audit_event` / `verify_audit_chain` / 导出（JSONL、CSV）、防篡改与脱敏、REST 审计端点。
2. **Bearer 鉴权**：`/api/*`（`/api/health` 除外）的 Bearer / `X-Forge-Token` / query token 鉴权矩阵与 401 审计。
3. **租户日费用配额**：`FORGE_TENANT_DAILY_COST_USD` 对四类计费 POST 端点的 429 拦截、边界与容差、昨日费用排除、只读端点不受影响。
4. **远程客户端与 CLI**：`RemoteForgeClient` 的 URL/SSRF 校验、Bearer 头与错误脱敏、SSE 分帧与终端语义、`forge run --remote` 失败路径、`forge audit verify|export`、`forge ci review`（无 diff 路径与 `ci_gate_result` 审计）。
5. **埋点接线**：`approval_decided`、`policy_denied`、`file_mutated`、`run_completed`（成功/失败/取消）、`mcp_policy_changed`、`auth_failed`、`handoff_adopted`、`quota_exceeded`、`ci_gate_result`（CLI 与调度器两路径）。

被测文件最终状态（全部运行完成后复核，SHA-256 与运行前一致）：

| 文件 | 字节 | 行数 | 修改时间（本地） | SHA-256 |
| --- | ---: | ---: | --- | --- |
| `forge_agent/core/audit.py` | 14,645 | 449 | 2026-12-30 02:58:49 | `101A1889EEE6A6F2C7E47818750FBA6F71E2367F39A9FD8D42E49FC06854BAB7` |
| `forge_agent/core/remote_client.py` | 22,408 | 567 | 2026-12-30 02:57:15 | `564397F666173C955DBBAE2ABF8CA26BB618B7A62C8D6F8EB321F6C42EA762A7` |
| `forge_agent/core/approval.py` | 8,054 | 206 | 2026-12-30 02:53:19 | `506956F84AD258F78EF38499BA44D32E081E04D02D46FC956A84CB814F56B37E` |
| `forge_agent/core/loop.py` | 126,977 | 2,375 | 2026-12-30 02:53:19 | `1816B2C078FBA9964D8B03B369B24227F47399E8A1BB8024A85A1D64D737F87D` |
| `forge_agent/config.py` | 4,508 | 97 | 2026-12-30 02:52:55 | `7C78748B680D6D4916695B4289F1E53818013332E94008B2BFA0CB046B433BA9` |
| `forge_agent/storage/store.py` | 145,735 | 3,321 | 2026-12-30 02:52:55 | `7EC190BF7F40590AE6CAC691A8BF72FFE1AEC9EE0BC5342331352257E44E4E2E` |
| `forge_agent/api/server.py` | 234,814 | 5,109 | 2026-12-30 02:59:49 | `5F3C6C02CE4481E98DA89B7023DD1049582FCD0365C58F378014D6FBA13AE583` |
| `forge_agent/cli.py` | 108,413 | 2,398 | 2026-12-30 03:10:07 | `CAD009AAC830B5F6F3C726571D4589BBD289981FD3C83071172E3243B5B71A8D` |
| `forge_agent/core/scheduler.py` | 50,222 | 1,228 | 2026-12-30 03:10:07 | `78534B0A2FEC24EE96429A77D2F97319E7DAE718B23E3E9F93C00D6902A39F9C` |
| `forge_agent/core/ci_gate.py`（CI gate 实现，本轮未改动） | 20,396 | 530 | 2026-12-30 01:12:48 | `A68BEF44B41B2AF587712977AFD87FB48B1CA8FDCBF5C0C8BEA3AAF747290796` |
| `forge_agent/core/redaction.py`（基线参照，未改动） | 4,606 | 127 | 2026-12-30 01:12:48 | `9BE53EDEC205E2F60606C91EFFECAE5DD8B30D521C6A2AE8BC7AE42E912DD034` |
| `scripts/verify_v68_security.py`（本报告配套脚本） | 188,831 | 3,172 | 2026-12-30 03:13:16 | `532B8F30C36D4925179EC22ABCF76ACE8B83F7C9896084C8F447EB92475CA6DC` |

说明：v0.68.0 开发期间队友在 02:52–03:10 之间多次落盘微调（`audit.py` 增加键名感知脱敏、`server.py` 加入 `auth_failed` 埋点、`cli.py` 为 `--output` 使用 `newline=""` 并归一化 CSV stdout 换行等；03:10:07 又在 `cli.py` 的 `ci review` 成功后与 `scheduler.py` 的 `_execute_ci_review` 成功后写入 `ci_gate_result` 审计，`scheduler.py` 因此新加入被测清单）。上表是最终实跑（run6、`--strict-p3`、`--skip-cli`）所针对的版本；run6 之后复核哈希未再变化。

## 2. 方法与隔离

- **解释器**：共享虚拟环境 `D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe`（Python 3.11.16），`-X utf8` 运行。
- **隔离**：每次运行在 `%TEMP%` 下新建 `forge-v68-security-*` 目录，数据库（`data/*.db`）、工作区（`ws`、`ws_run`、`ws_fail`、`ws_cancel`）、CLI 工作目录（`cli_cwd`）、运行目录（`run_cwd`）全部位于其中；结束时递归删除并断言不存在残留（`cleanup.temp_root_removed`）。运行后检查 `%TEMP%\forge-v68-security-*` 为空。
- **离线**：不调用真实 LLM；远程客户端全部通过 `httpx.MockTransport` 注入响应或异常；REST 端点通过 `httpx.ASGITransport` 走真实 FastAPI 中间件与路由；CLI 用真实子进程（`python -m forge_agent.cli`）在隔离目录内执行。唯一的外呼是 `validate_remote_url` 对主机名的 DNS 解析（见 §6 环境说明）。
- **合成凭据**：脚本内的合成 `sk-`、`ghp_`、Bearer、`AKIA`、口令串均在运行时拼接，不落盘为完整字面量；脚本源码双大括号计数为 0，禁用词正则扫描 0 命中。
- **合成环境**：清除 `OPENAI_API_KEY`、`FORGE_API_KEY`、`FORGE_API_TOKEN`、`FORGE_FALLBACK_API_KEY`、`DEEPSEEK_API_KEY`、`FORGE_DB_PATH`、`FORGE_REMOTE_URL`、`FORGE_TENANT_DAILY_COST_USD`、`FORGE_ENABLE_SCHEDULER`，并将 `FORGE_DATA_DIR` / `FORGE_PLUGIN_DATA_DIR` 指向临时目录。唯一例外是 `wiring.ci_gate_result_audited` 的 CLI 子进程通过 `env_extra` 显式获得合成 `OPENAI_API_KEY`、`OPENAI_BASE_URL=http://127.0.0.1:9/v1` 与 `FORGE_MODEL=v68-review-stub-model`：仅用于让 `RuntimeLLMConfig.build_role_client` 构造客户端对象（隔离环境没有 key 时会在构造阶段报错），干净仓库无 diff，零 LLM 调用、零外呼。
- **约束遵守**：仅新建 `scripts/verify_v68_security.py` 与 `docs/V68_SECURITY_REVIEW.md`；未修改生产代码或测试；未执行 git 写操作（add/commit/checkout/stash/push）；未运行 live 测试或 `pytest -m "not live"`。

## 3. 实跑记录

| 运行 | 命令要点 | 结果 | 说明 |
| --- | --- | --- | --- |
| run1 | `--verbose`（audit/redaction/export/auth/quota） | 23 passed / 3 failed | 3 项均为脚本预期偏差，见下 |
| run2 | 修正断言后 | 26 passed / 0 failed / 2 observations | 前五组全绿，EXIT=0 |
| run3 | 加入 remote 组 6 项 | 32 passed / 0 failed / 2 observations | remote 组一次通过，EXIT=0 |
| run4 | 加入 cli 组 3 项 + wiring 组 6 项 | 38 passed / 3 failed / 3 observations | 3 项均为脚本调用/断言/种入问题，见下 |
| run5 | 修正后完整运行 `--verbose` | 41 passed / 0 failed / 0 skipped / 3 observations，EXIT=0 | run5 时点结果，日志见 `%TEMP%\v68_security_run5.log` |
| strict（run5 时点） | `--strict-p3` 完整运行 | 41 passed / 0 failed / 3 observations，**EXIT=1** | 设计行为：存在 observation 时 strict 模式返回 1 |
| skip-cli（run5 时点） | `--skip-cli` | 38 passed / 0 failed / 3 skipped / 3 observations，EXIT=0 | 3 个 CLI 检查标记为 SKIP |
| **run6（最终）** | 加入 `wiring.ci_gate_result_audited` 后完整运行 `--verbose` | **42 passed / 0 failed / 0 skipped / 2 observations，EXIT=0** | 最终结果，日志见 `%TEMP%\v68_security_run6.log` |
| strict（最终） | `--strict-p3` 完整运行 | 42 passed / 0 failed / 2 observations，**EXIT=1** | 设计行为：存在 observation 时 strict 模式返回 1 |
| skip-cli（最终） | `--skip-cli` | 39 passed / 0 failed / 3 skipped / 2 observations，EXIT=0 | 3 个 CLI 检查标记为 SKIP |

run1 的 3 处脚本修正（均非被测代码缺陷）：

1. `redaction.record_detail_and_resource`：`audit.py` 已升级为键名感知脱敏，敏感键名（如 `api_key`）输出 `[REDACTED:secret_field]` 而非 `[REDACTED:api_key]`；脚本按更强的新行为修正预期。
2. `auth.audit_endpoints`：脚本组合过滤参数取值有误（对 `outcome=denied` 的 `policy_denied` 行做了不存在的组合），改为真实存在的组合（`outcome=ok` 与 `until`）。
3. `quota.yesterday_excluded`：脚本把"自昨日 00:00 起"的期望写成 150.0；实际该窗口只含昨日 23:00 的 $100（更早的 $50 在昨日 00:00 之前），修正为 100.0，并新增"自前日 00:00 起 = 150.0"断言。

run4 的 3 处脚本修正（均非被测代码缺陷）：

1. `cli.remote_connect_failure`：CLI 的 `run` 是显式子命令，脚本调用缺少 `run` 前缀（Typer 报 `No such command 'hello'`）。补上 `run` 后 6 个用例真正走到远程分支校验（含 `Blocked remote host`、`embedded credentials`、`http:// or https://` 等具体错误文本断言）。
2. `cli.audit_export`：脚本中 `CSV_HEADER` 为 list，却用 `tuple(rows[0]) == CSV_HEADER` 比较；改为 list 直接比较。CSV 表头与列内容本身正确。
3. `wiring.approval_decided`：`approval_requests.session_id` 带外键指向 `sessions(id)`（`store.py:296-311`，连接启用 `PRAGMA foreign_keys=ON`），脚本未先创建 session，导致审批记录未写入、`resolve` 按 fail-closed 返回 False。先 `create_session` 并使用真实 session id 后通过。

run6 说明（最终版）：新增 `wiring.ci_gate_result_audited` 一项（唯一新增检查），一次通过，无脚本断言修正；同轮移除旧的 `ci_gate_result_not_wired` 静态观察（`cli.py:1531` 与 `scheduler.py:1085` 已有 `event_type="ci_gate_result"` 埋点，并由新检查实测覆盖）。

## 4. 验证矩阵（42 项）

### 4.1 audit —— 哈希链完整性（11 项）

| # | 检查 | 关键断言与结果 |
| --- | --- | --- |
| 1 | `audit.empty_chain` | 空链 `valid=True`，`head_hash=genesis_hash`（64 个 `0`），`total=0`、`checked=0`，`tampered_seq/first_bad_seq=None`、`reason=""`；`get_latest_audit_entry()=None`、`get_audit_entry(1)=None`、`count=0`、`list=[]`。PASS |
| 2 | `audit.canonical_json` | 键序/嵌套/中文值不影响规范形式；紧凑分隔符；非 ASCII 不转义；NaN/inf 抛 `ValueError`；`compute_entry_hash` 等于 `SHA-256(prev_hash + canonical_json(payload))`，64 位小写十六进制；prev 或 payload 变化则哈希变化。PASS |
| 3 | `audit.record_and_link` | 6 条事件 seq 1..6 连续；每条 `prev_hash` 链接前一条；独立重算 `entry_hash` 全部一致；`detail_json` 等于 `canonical_json(detail)`；`verify` 返回 `valid=True, total=6, checked=6, head_hash=最后一条 entry_hash`。PASS |
| 4 | `audit.tamper_middle_matrix` | 对 seq 3 的 10 个字段逐一 `UPDATE`：`id/ts/actor/session_id/event_type/resource/outcome/detail_json` → `tampered_seq=first_bad_seq=3, reason=entry_hash_mismatch`；`prev_hash` → `prev_hash_mismatch`；`entry_hash` → `entry_hash_mismatch`；`checked=2`。PASS |
| 5 | `audit.tamper_tail_matrix` | 对末行 seq 6 的 10 个字段逐一 `UPDATE`：全部在 seq 6 检出（payload 字段与 `entry_hash` 为 `entry_hash_mismatch`，`prev_hash` 为 `prev_hash_mismatch`）；`entry_hash` 被改时 `head_hash` 回显被改后的值。PASS |
| 6 | `audit.delete_rows` | 删除中间行（seq 3）→ `tampered_seq=4, prev_hash_mismatch, checked=2`；删除首行 → `tampered_seq=2, checked=0`；删除 seq 3、4 → 在 seq 5 检出；`total` 反映实际剩余行数。PASS |
| 7 | `audit.reorder_duplicate` | 交换 seq 2/3 → `tampered_seq=2, prev_hash_mismatch`；把行复制追加到末尾 → `tampered_seq=7`（prev_hash 不匹配）；原地复制他行内容 → `entry_hash_mismatch`。PASS |
| 8 | `audit.rehash_behavior` | 中间行篡改并重算自身 `entry_hash` → 仍被下一行 `prev_hash` 不一致检出（`tampered_seq=4, prev_hash_mismatch, checked=3`）；末行篡改并重算 → 记入 observation（见 §5）。PASS |
| 9 | `audit.concurrent_append` | 8 线程 × 5 条、各自独立 `SessionStore` 连接并发追加：`valid=True`，seq 1..40 连续，单链无分叉，每线程内条目顺序正确，共 40 条。PASS |
| 10 | `audit.invalid_inputs` | 非法 `event_type`（8 类：大写、连字符、空格、空串、超长、非字符串等）与非法 `outcome`（5 类）抛 `AuditError`；`verify_audit_chain` 对非法 store/条目类型抛 `AuditError`；`append_audit_entry` 对非 callable、缺字段、`prev_hash` 不匹配、非 dict 返回抛错且零部分写入。PASS |
| 11 | `audit.store_queries` | 按 `event_type`、`session_id`、`actor`、`outcome`、`since`、`until` 及组合过滤；`count_audit_entries` 与列表一致；默认降序、`ascending=True` 升序；offset 分页与越界；`limit` 夹紧（0/-7/bool/非数值/超大）；`get_audit_entry`、`get_latest_audit_entry`。PASS |

### 4.2 redaction —— 审计脱敏（3 项）

| # | 检查 | 关键断言与结果 |
| --- | --- | --- |
| 12 | `redaction.record_detail_and_resource` | detail 嵌套中的 `api_key`、`github`、`Authorization: Bearer …`、`aws`、`env_line`（`DB_PASSWORD = "…"`）、list 元素与 `resource` 中的合成密钥在入库前脱敏：敏感键 → `[REDACTED:secret_field]`，文本/列表中的 `sk-`/`ghp_`/Bearer/`AKIA`/环境赋值 → 对应占位符；直接读取 SQLite 原始行与 `detail_json`，零明文；链仍 valid。PASS |
| 13 | `redaction.export_clean` | 已脱敏行经 JSONL 与 CSV 导出后只含占位符，零明文合成密钥；导出不修改存储行，链仍 valid。PASS |
| 14 | `redaction.nonfinite_and_types` | `NaN`/`inf`/`-inf` 字符串化（不进入规范 JSON 数值）；嵌套 dict/list 保留；tuple → list；非 dict detail 包装为 `{"value": ...}`；`None` → `{}`；超长字符串截断；哈希可重算。PASS |

### 4.3 export —— 导出安全（3 项）

| # | 检查 | 关键断言与结果 |
| --- | --- | --- |
| 15 | `export.formula_escape` | CSV 表头精确为 11 列；8 行 × 11 列；`=,+,-,@,TAB,CR` 前缀的 11 个单元格（分布于 `id/ts/actor/session_id/resource`）被加单引号前缀（`escaped_count=11`），45 个普通单元格未被误加（`plain_count=45`）；转义后可逆。PASS |
| 16 | `export.jsonl_fields` | JSONL 每行一个 JSON 对象，恰好 11 个字段（`seq,id,ts,actor,session_id,event_type,resource,outcome,detail,prev_hash,entry_hash`），`detail` 为 dict，hash 与 store 行一致；`export_audit` 对 `jsonl`/`csv` 的大小写与空白容忍，与专用函数输出一致。PASS |
| 17 | `export.format_errors_and_empty` | `xml/yaml/html/json/空串/ndjson` 抛 `AuditError`；空 JSONL 为空字符串；空 CSV 仅表头；稀疏 dict 与非 dict 条目仍输出 11 字段（缺省值补全）。PASS |

### 4.4 auth —— Bearer 鉴权与审计 REST 契约（3 项）

| # | 检查 | 关键断言与结果 |
| --- | --- | --- |
| 18 | `auth.matrix_401_200` | `/api/health` 免鉴权 200 且不回显 token；`/api/sessions`、`/api/audit`、`/api/audit/verify`、`/api/audit/export`：无 token、错误 Bearer、后缀 Bearer、`Basic`、错误 `X-Forge-Token`、错误 query token 全部 401 且不泄露数据；有效 Bearer、`X-Forge-Token`、小写 `bearer`、query token 均 200；`POST /api/sessions` 无 token 401、错 token 401。PASS |
| 19 | `auth.empty_token_compat` | `FORGE_API_TOKEN` 为空（默认）时保持本地零配置访问：health/sessions/audit/verify/export 200，`POST /api/sessions` 200；纯空白 token 视为未设置。PASS |
| 20 | `auth.audit_endpoints` | `/api/audit/verify` 对 6 条种子返回 `valid=True, total=6, checked=6` 且 head/genesis 回显正确；`/api/audit` 返回键为 `entries,count,total,limit,offset`，默认降序；`event_type`/`session_id`/`actor`/`outcome`/`since`/`until`/组合过滤、`ascending`、offset 分页、`limit` 夹紧（0→1、100000→500、-5→1）、offset -3→0、非数值 422、越界 offset 返回空 entries 但 total 正确；`/api/audit/export` JSONL 6 行、CSV 表头 + 6 行 × 11 列、脱敏占位符、`Content-Disposition: attachment`、`Cache-Control: no-store`、默认 jsonl、过滤 + limit、`xml`/空 format 400；原始 `UPDATE` 篡改 seq 3 后 verify 精确定位 `tampered_seq=3, first_bad_seq=3, entry_hash_mismatch, checked=2`，export 仍返回 6 行（只读导出不会改变链）。PASS |

### 4.5 quota —— 租户日费用配额（5 项）

| # | 检查 | 关键断言与结果 |
| --- | --- | --- |
| 21 | `quota.disabled_zero` | `forge_tenant_daily_cost_usd=0`（默认）：四类计费 POST（`/api/sessions/{id}/runs`、`/api/recipes/run`、`/api/eval/runs`、`/api/schedules/{id}/run-now`）均到达路由（缺 LLM 配置/未知资源分别返回 400/404），无 429，`quota_exceeded` 审计 0 条。PASS |
| 22 | `quota.exceeded_all_endpoints` | quota=1.0 且今日 usage 之和 ≥ quota：四个端点全部 429，`detail` 含 spent 与 quota、`Retry-After` 为正整数秒、每次拦截写入 1 条 `quota_exceeded` 审计（`actor=server`、`outcome=denied`、`resource=请求路径`、`detail` 含 `spent_usd/quota_usd/tenant_id`），链 valid。PASS |
| 23 | `quota.boundary` | quota=1.0：cost=0.999999 → 放行（404）；0.999999999 → 放行（404）；0.9999999999995（与 quota 差 5e-13，落在 1e-12 容差内）→ 429；cost==1.0 → 429；cost=1.5 → 429。容差语义：`spent >= quota - 1e-12`。PASS |
| 24 | `quota.yesterday_excluded` | 昨日 23:00 的 $100 与更早的 $50 不计入今日：`sum_usage_cost_since(今日 00:00 UTC)=0.0`；自昨日 00:00 起 = 100.0；自前日 00:00 起 = 150.0；今日 usage=0 时 runs 放行至 404、eval 放行至 400。PASS |
| 25 | `quota.read_endpoints_unaffected` | 超配额（$2.0 ≥ $1.0）时：`GET /api/health`、`GET /api/sessions`、`GET /api/audit`、`/api/audit/verify`、`/api/audit/export`（jsonl、csv）均 200；`POST /api/sessions`（非计费）200；`GET` 计费路径不触发 429；`POST /api/sessions/any/runs` 仍 429。PASS |

### 4.6 remote —— 远程 SSE 客户端（6 项，全部 `httpx.MockTransport` 离线）

| # | 检查 | 关键断言与结果 |
| --- | --- | --- |
| 26 | `remote.url_validation` | 异常层级：`RemoteConfigError` 同时是 `RemoteClientError` 与 `ValueError` 子类，`RemoteAuthError`/`RemoteConnectionError` 是 `RemoteClientError` 子类。36 个拦截用例全部抛 `RemoteConfigError`：非 http/https（`file/gopher/ftp/ws/javascript`）、空串/空白、无主机（`http://`、`http:///path`）、内嵌凭据（`user:pw@`、`user@`）、query/fragment、控制字符/空格/反斜杠/尾随换行/前导空格、带路径 `/api`、端口 0/70000/abc、云元数据 IP 与主机名（`169.254.169.254`、`169.254.169.254/latest/meta-data/`、`metadata.google.internal`、`metadata.tencentyun.com`）、`0.0.0.0`、`[fe80::1]`、`[::ffff:169.254.169.254]`、`100.64.0.1`、`100.127.255.254`、`224.0.0.1`、`240.0.0.1`、`255.255.255.255`、`[::]`、`[ff02::1]`。11 个归一化用例：`http://127.0.0.1:8123`、`http://localhost:8000`、`https://example.com`、`https://example.com:8443`、尾斜杠去除、`HTTP://` → `http://`、`https://Example.COM` → `https://example.com`、`http://[::1]:8000`、`http://10.1.2.3:8000`、`http://192.168.1.10`、`http://127.0.0.1`。`verify_tls=False` 仅允许 loopback（`127.0.0.1`/`localhost`/`[::1]`），`https://example.com`、`192.168.1.10`、`10.0.0.5` 被拒。客户端构造：`repr` 只含 `base_url` 不含 token；`Authorization: Bearer <token>` 仅在头中；`follow_redirects=False`；默认 `timeout` read=30.0/connect=10.0；空 token 不添加 Authorization 头；`timeout` 为 `0/-1/True/0.0` 抛 `RemoteConfigError`；`file://` 被拒；`verify_tls=False` 的 loopback 客户端可构造。DNS 说明见 §6。PASS |
| 27 | `remote.auth_headers_and_errors` | `health()` → `GET /api/health`，带 Bearer 头，URL 无 token、无 query；空 token 客户端不发 Authorization 头。401/403 → `RemoteAuthError`（消息含 `HTTP 401/403`、不含 token）；500 且响应体回显 token → `RemoteClientError`（非 auth），消息含 `HTTP 500` 与 `[REDACTED]`、不含 token；404 → `RemoteClientError`；200 非 JSON → `RemoteClientError("invalid JSON")`；200 非 dict JSON → `RemoteClientError("unexpected JSON")`；`ConnectError`/`ReadTimeout` → `RemoteConnectionError`，消息含 `Cannot reach ForgeAgent server at http://127.0.0.1:8123` 且不含 token；302 + `Location: http://169.254.169.254/` → `RemoteClientError`（`HTTP 302`），只发 1 次请求（未跟随重定向）。`create_session`：`POST /api/sessions`，body 仅含非空字段（`workspace/title/provider/model`，未设的 `provider_id` 省略），返回 `{"session": {...} }` 时解包，扁平 dict 时透传；`start_run`：`POST /api/sessions/{quote(sid)}/runs`，session id 中 `/` 与空格被编码为 `%2F`/`%20`，body 含 `prompt/require_approval_for_edits/plan_only/agent_mode/enable_explorer/require_verification/required_task_ids`，`permission_mode=None` 省略、显式值发送。PASS |
| 28 | `remote.sse_framing` | `GET /api/runs/run_x/events`，带 Bearer 头；注释行忽略；`id/event/data` 分帧；非法数字 id 保留上一个 id（事件 3 的 `_sse_id=2`）；事件无 `type` 时以 `_sse_event`（event 名）作为类型回退；两行 `data:` 以 `\n` 拼接成合法 JSON（`tool_result` 的 `output="multi"`）；`retry:` 与未知字段忽略；`data: [DONE]` 帧跳过；`run_completed` 终端后停止，后续 `run_failed` 不再产出；产出序列为 `run_started, step_started, llm_delta, tool_result, run_completed`（5 条），`_sse_id`/`_sse_event` 元数据正确；`after_id=0` 不带 query，`after_id=5` 发送 `after_id=5`；`run/with space` 编码为 `run%2Fwith%20space`。PASS |
| 29 | `remote.sse_terminal_and_eof` | `run_failed`、`run_cancelled` 终端立即停止（后续 `run_completed` 不产出）；流 EOF 无终端、空 body、仅注释 → `RemoteConnectionError("SSE stream disconnected before run completed")`；流 handler 抛 `ConnectError` → `RemoteConnectionError` 含 `base_url`；抛 `ReadTimeout` → 固定 `disconnected` 消息；流响应 401/403 → `RemoteAuthError`；500 且回显 token → `RemoteClientError`（非 auth）含 `[REDACTED]`、不含 token；404 → `RemoteClientError`。PASS |
| 30 | `remote.sse_bad_json` | 坏 JSON 帧（`{not valid json`）→ `RemoteConnectionError("Invalid SSE JSON frame")`，此前已产出的 `run_started` 仍正常交付；非 dict JSON 帧（`[1,2,3]`、字符串、数字、`null`）同样被拒。PASS |
| 31 | `remote.run_flow` | 完整 `run()`：按序 `POST /api/sessions` → `POST /api/sessions/sess_remote_1/runs` → `GET /api/runs/run_remote_1/events`，三次调用均带 Bearer；返回 `status=completed, final_answer="remote answer", total_tokens=123, estimated_cost_usd=0.0123, steps=2, run_id=run_remote_1, session_id=sess_remote_1, event_count=5, terminal_event.type=run_completed`；同步回调收到全部 5 个事件；`async with` 内客户端开启、退出后关闭，`aclose()` 后 `is_closed=True`；复用 `session_id="sess_existing"` 时不创建新 session；异步回调被 await 并收到事件；`run_failed` → `status=failed, final_answer=payload.error`；`run_cancelled` → `status=cancelled, final_answer=payload.reason`；`run_completed` 的 `payload.status` 为 `cancelled`/`failed` 时透传，未知状态映射为 `failed`；缺 session id 或缺 run id → `RemoteClientError`；扁平 session 响应（`{"id": "sess_flat"}`）可用。PASS |

### 4.7 cli —— 真实子进程（3 项）

| # | 检查 | 关键断言与结果 |
| --- | --- | --- |
| 32 | `cli.remote_connect_failure` | 6 个失败调用：`run hello --remote http://127.0.0.1:1 --token …`（连接被拒）、仅环境变量 `FORGE_REMOTE_URL=http://127.0.0.1:1` + `FORGE_API_TOKEN`、`--remote file:///etc/passwd`、`--remote http://169.254.169.254`、`--remote http://user:pw@127.0.0.1:8123`、`--remote http://127.0.0.1:8123/?token=<token>`。全部：非零退出、stderr 含 `Error`、无 `Traceback`、输出不含 token；并核对具体错误文本（`Blocked remote host`、`embedded credentials`、`http:// or https://`）。PASS |
| 33 | `cli.audit_verify` | 空库 `audit verify --json`：rc=0，`valid=True, total=0, checked=0, head_hash=genesis_hash, tampered_seq=None, first_bad_seq=None, reason=""`。写入 4 条（含合成密钥 detail）后：`--json` rc=0，`valid=True, total=4, checked=4, head_hash=最后一条 entry_hash`；文本模式 rc=0，stdout 含 `valid: True`、`total: 4`、`checked: 4`、`head_hash: <hash>`；输出无明文。原始 `UPDATE audit_log SET detail_json=… WHERE seq=2` 后：`--json` rc≠0，`valid=False, tampered_seq=2, first_bad_seq=2, reason=entry_hash_mismatch, checked=1, total=4`，无 `Traceback`；文本模式 rc≠0，含 `valid: False`、`tampered_seq: 2`、`reason: entry_hash_mismatch`。PASS |
| 34 | `cli.audit_export` | 4 条种子（resource 含 `=CMD|' /C calc'!A0`、`-2+3`、`@SUM(1+1)`；detail 含合成密钥）。JSONL stdout：rc=0，4 行、每行 11 字段、`seq` 升序、`resource` 原值保留、`api_key` → `[REDACTED:secret_field]`、无明文、无 `Exported` 状态行。CSV stdout：rc=0，表头精确、4 行 × 11 列、公式单元格为 `'=CMD|' /C calc'!A0`、`'-2+3`、`'@SUM(1+1)`，普通单元格 `run_1` 未加引号；stdout 不含 `\r\r\n`。`--output` 到不存在的嵌套目录：自动创建目录、stdout 含 `Exported 4 audit entries`；JSONL 文件与 stdout 导出一致（LF 行尾）；CSV 文件保留 `\r\n` 行尾且无 `\r\r\n`，解析后 11 列、公式转义与 stdout 一致、`entry_hash` 一致；文件无明文。过滤：`--event-type policy_denied` → 1 行（seq 1）；`--limit 1` → 1 行（seq 1）；`--actor local --outcome ok` → 1 行（seq 3）。非法 `--format xml`：rc≠0、stdout 为空、stderr 含 `Error`、无 `Traceback`、无明文。PASS |

### 4.8 wiring —— 埋点接线（7 项）

| # | 检查 | 关键断言与结果 |
| --- | --- | --- |
| 35 | `wiring.approval_decided` | `ApprovalManager(store=store)`，先建真实 session（外键要求）。`create_request` 后 future 未完成；`resolve(id, True, comment="looks good <ghp_…>")` 返回 True，future `approved=True` 且 comment 保留原值；审计 1 条：`event_type=approval_decided, outcome=ok, actor=local, resource=write_file, session_id=<sid>`，`detail` 含 `approval_id/run_id/step/tool_name/approved=True/risk_level=medium/reason`，`comment` 中 github token 脱敏为 `[REDACTED:github_token]`，`arguments.content`（sk- 密钥）脱敏为 `[REDACTED:…]`、`arguments.path` 保留；整行无明文。再次 resolve 同一 id → False；未知 id → False；两者不新增审计。第二个请求（`run_bash`，命令含 `AKIA…`）`resolve(id, False)` → True，future `approved=False`；第 2 条审计 `outcome=denied, resource=run_bash, detail.approved=False, risk_level=high`，无明文。第三个请求先 `store.update_approval_status(id, "approved")` 使 DB 终态，再 `resolve` → False，future 被置为 denied，不新增审计。第四个请求 `future.cancel()` 后 `resolve` → False，不新增审计。`verify` → `valid=True, total=2, checked=2`。PASS |
| 36 | `wiring.harness_events` | `assemble_harness` + `LocalSandbox` + 脚本化桩 LLM（3 步：`write_file notes.txt` 含合成密钥 → `read_file .env` → 纯文本结束），`inline_approval_resolver` 批准。结果 `status=completed`，`notes.txt` 内容与写入一致（仅批准后落盘），`.env` 仍含其密钥（未被读取）。审计 4 条：`approval_decided`（ok、resource `write_file`、detail `approved=True`、`run_id=run_v68_wiring`）；`policy_denied`（outcome `denied`、resource `read_file`、`detail.arguments.path=".env"`）；`file_mutated`（outcome ok，resource 含 `notes.txt` / `workspace_snapshot`）；`run_completed`（outcome ok、resource `run_v68_wiring`、`detail.status=completed`、`detail.steps=3`）。审计行无明文密钥；链 `valid` 且 `checked=total=4`。PASS |
| 37 | `wiring.harness_failure_and_cancel` | 失败：桩 LLM 抛 `RuntimeError("v68 stub llm failure")` → `result.status="failed"`；`run_completed` 1 条，`outcome=error, resource=run_v68_fail, detail.status=failed, detail.error` 含 `v68 stub llm failure`；链 valid。取消：桩 LLM 在 `complete` 内 `await asyncio.sleep(30)`，任务启动后 `task.cancel()` → `harness.run` 返回 `status="cancelled"`；`run_completed` 1 条，`outcome=error, resource=run_v68_cancel, detail.status=cancelled, detail.reason=cancelled`；链 valid。无残留后台任务。PASS |
| 38 | `wiring.mcp_policy_changed` | 向 `app.state.mcp_manager._servers` 注入伪 `ConnectedMCPServer`（`MCPServerConfig(name="v68-stub", transport="stdio", command="echo", args=["v68"])`，`client` 为带 `server_info` 的 `SimpleNamespace`）。带 Bearer 的 `PATCH /api/mcp/servers/v68-stub/policy`：`{"policy":"read_only"}` → 200，响应 `server=v68-stub, policy=read_only, servers=[…]`；审计 1 条 `mcp_policy_changed`（`actor=server, resource=v68-stub, outcome=ok, detail={"server":"v68-stub","previous_policy":"default","new_policy":"read_only"}`）。再 `{"policy":"deny"}` → 200；审计第 2 条 `previous_policy=read_only, new_policy=deny`。非法 policy → 422；未知 server → 404；两者不新增审计。链 `valid=True, total=2, checked=2`。隔离数据目录生成 `mcp_servers.json`（策略已持久化）。PASS |
| 39 | `wiring.auth_failed_audited` | 带错误 Bearer（`wrong-<token>`）`GET /api/audit` → 401，响应不回显所供 token；审计 1 条 `auth_failed`（`actor=server, outcome=denied, resource=/api/audit, detail={method:GET, path:/api/audit, reason:missing_or_invalid_token, client:…}`），行内无 token。无 token 与错误 `X-Forge-Token` 再各触发 1 条（共 3 条，均 `outcome=denied`、`reason=missing_or_invalid_token`、resource 均为 `/api/audit`）。带有效 Bearer 的 `GET /api/audit?event_type=auth_failed` → 200，`total=3, count=3`，全部为 `auth_failed`；`/api/audit/verify` → `valid=True, total=3, checked=3`。PASS |
| 40 | `wiring.handoff_adopted_static` | 静态核对 `server.py`：单条采纳端点 `adopt_session_handoff` 含 `event_type="handoff_adopted"`、`actor="server"`、`resource=f"handoff:{handoff_id}"`、`detail` 含 `handoff_id`、`adopted_paths`、`run_verification`、`outcome="ok"`；批量端点 `batch_adopt_session_handoffs` 含 `event_type="handoff_adopted"`、`actor="server"`、`resource=f"batch:{len(adopted_ids)}"`、`detail` 含 `handoff_ids`、`adopted_paths`、`run_verification`、`outcome="ok"`。用 `record_audit_event` 直接写入上述两种形态各 1 条，字段正确、链 `valid=True, total=2, checked=2`。未做真实 git worktree adopt 端到端（见 §6）。PASS |
| 41 | `wiring.ci_gate_result_audited` | (a) CLI 真实子进程：在 `TMP_ROOT` 下新建临时 git 仓库（`git init -q`、本地 user.email/user.name、关闭 gpgsign 与 autocrlf、单次提交 `README.md`，断言 `git status --porcelain` 为空且 `HEAD^{commit}` 为 40 位 SHA），`FORGE_DB_PATH` 指向隔离 DB，`env_extra` 提供合成 `OPENAI_API_KEY`、`OPENAI_BASE_URL=http://127.0.0.1:9/v1`、`FORGE_MODEL=v68-review-stub-model`（仅用于构造 LLM 客户端对象，干净仓库无 diff、零 LLM 调用），执行 `python -m forge_agent.cli ci review --workspace <repo> --format json --fail-on low --base HEAD`：rc=0、stderr 无 Traceback、stdout 为合法 JSON 且 `exit_code=0, passed=True, fail_on="low", base="HEAD", matching_findings_count=0, review.model="v68-review-stub-model"`；审计恰 1 条：`event_type=ci_gate_result, actor=cli, resource=ci_review, outcome=ok, session_id=""`，`detail` 精确等于 8 键 `{exit_code:0, passed:True, fail_on:"low", base:"HEAD", matching_findings_count:0, total_tokens:0, estimated_cost_usd:0.0, model:"v68-review-stub-model"}` 且 `detail.model == review.model`；`verify_audit_chain` valid 1/1；同 DB 再执行 `audit verify --json`：rc=0、`valid=True, total=1, checked=1` 且 `head_hash` 与 store 校验一致；CLI 输出与审计行无明文合成密钥。 (b) 调度器真实 `_execute_ci_review`：`JobScheduler(store=sched_store, settings=cfg)`，桩 LLM `_ScriptedLLM` 传入 `{"reviewer": stub}`，在干净仓库无 diff 调用 `_execute_ci_review({"base":"HEAD","fail_on":"medium"}, cfg, repo, clients)`：桩 LLM `calls=0`；`JobRunOutcome(status="completed", exit_code=0, session_id=None, total_tokens=0, cost_usd=0.0, error="")`；审计恰 1 条：`actor=scheduler, resource=ci_review, outcome=ok, session_id=""`，`detail` 精确等于 7 键（无 `model`）`{exit_code:0, passed:True, fail_on:"medium", base:"HEAD", matching_findings_count:0, total_tokens:0, estimated_cost_usd:0.0}`；链 valid 1/1。 (c) 调度器 denied 分支：monkeypatch `forge_agent.core.scheduler.run_ci_review` 返回 `CIGateOutcome(exit_code=2, passed=False, rendered="blocked stub report", payload={exit_code:2, passed:False, matching_findings_count:3, review:{session_id:"sess_ci_stub", total_tokens:456, estimated_cost_usd:0.0123} })`，调用 `_execute_ci_review({"base":"main","fail_on":"HIGH"}, cfg, repo, clients)`：`JobRunOutcome(status="failed", exit_code=2, error="ci_gate_exit_2", session_id="sess_ci_stub", total_tokens=456, cost_usd=0.0123, summary="blocked stub report")`；第 2 条审计 `event_type=ci_gate_result, actor=scheduler, resource=ci_review, outcome=denied, session_id="sess_ci_stub"`，`detail` 精确等于 7 键 `{exit_code:2, passed:False, fail_on:"high", base:"main", matching_findings_count:3, total_tokens:456, estimated_cost_usd:0.0123}`（`fail_on` 大写 `HIGH` 归一为 `high`）；链 valid 2/2 且 head 前进；`finally` 恢复原 `run_ci_review` 并强制清理临时 git 仓库（含只读 `.git` 对象）。CLI 的 denied 分支（`outcome="ok" if outcome.passed else "denied"`）与真实 findings 计数仅做源码核对（见 §6）。PASS |

### 4.9 cleanup（1 项）

| # | 检查 | 关键断言与结果 |
| --- | --- | --- |
| 42 | `cleanup.temp_root_removed` | 结束时 `TMP_ROOT` 被递归删除，`exists()=False`（含临时 git 仓库）；运行后检查 `%TEMP%\forge-v68-security-*` 无残留。PASS |

## 5. 观察项与历史观察

### 5.1 哈希链固有局限（2 条，非缺陷，不 FAIL）

1. **`hash_chain_tail_truncation`**：删除最后一行后，剩余前缀仍自洽，`verify_audit_chain` 返回 `valid=True, total=5`。任何未做外部锚定的哈希链都具备该性质——截断后的前缀本身是一条合法链。缓解方式：将最新 `head_hash` 定期发布到外部可信位置（签名存证、WORM/只追加存储、另一独立租户的日志等），验证时同时比对锚定值。
2. **`hash_chain_tail_rehash`**：篡改最后一行并重算该行自身的 `entry_hash` 后，链自洽并 `valid=True`（`head_hash` 变为新的哈希）。原因是末行没有后继行来暴露 `prev_hash` 不一致；中间行做同样操作仍会被下一行 `prev_hash_mismatch` 检出（`audit.rehash_behavior` 已实测：seq 4，`checked=3`）。同样需要外部 head 锚定来覆盖。

两条均属"无外部锚定的 SHA-256 哈希链"的数学性质，`audit.py` 的实现与文档一致，不计为缺陷；`--strict-p3` 因存在 observation 返回 1 即由此设计。

### 5.2 事件类型接线状态（原观察已关闭）

- **`ci_gate_result`（已接线，观察关闭）**：v0.68.0 中期版本中 `AUDIT_EVENT_TYPES`（`audit.py:25-35`）声明的 `ci_gate_result` 暂无产出点，曾记为预留扩展点观察。最终版已在两处接线：
  - `forge_agent/cli.py:1524-1548`（`ci review` 成功后）：`record_audit_event(store, event_type="ci_gate_result", actor="cli", session_id=str(review.session_id or ""), resource="ci_review", outcome="ok" if outcome.passed else "denied", detail={exit_code, passed, fail_on（小写）, base, matching_findings_count, total_tokens, estimated_cost_usd, model})`；`try/except Exception: pass` 包裹，审计写入失败不影响报告输出与退出码。
  - `forge_agent/core/scheduler.py:1079-1101`（`_execute_ci_review` 成功后）：`record_audit_event(self.store, event_type="ci_gate_result", actor="scheduler", session_id=str(session_id) if session_id else "", resource="ci_review", outcome="ok" if outcome.passed else "denied", detail={exit_code, passed, fail_on（小写）, base, matching_findings_count, total_tokens, estimated_cost_usd})`；同样以 `try/except Exception: pass` 包裹。调度器的 `detail` 没有 `model` 字段（CLI 有），两者均按实际代码断言。
- `wiring.ci_gate_result_audited` 已实测：CLI 真实子进程 ok 分支、调度器真实无 diff ok 分支、调度器桩 denied outcome 的字段映射与 denied 分支（详见 §4.8 #41）。CLI 的 denied 分支与真实 findings 计数为源码核对。
- 至此 `AUDIT_EVENT_TYPES` 声明的 9 种事件类型全部有产出点并有实测或静态核对：`auth_failed`（`server.py:929`，实测）、`quota_exceeded`（`server.py:1008`，实测）、`mcp_policy_changed`（`server.py:2276/2289`，实测）、`handoff_adopted`（`server.py:3989/4043`，静态核对 + 直接记录验证）、`approval_decided`（`approval.py:159-183`，实测）、`policy_denied` / `file_mutated` / `run_completed`（`loop.py`，实测）、`ci_gate_result`（`cli.py:1531`、`scheduler.py:1085`，实测）。

### 5.3 历史观察（基线已存在，非 v0.68.0 变更）

- `forge_agent/core/redaction.py:69` 的敏感字典键正则 `_SENSITIVE_DICT_KEY_RE` 中含一个历史模板占位符样式的口令键分支（v0.67 基线 HEAD `1753617` 中已存在，工作树与 HEAD 一致，未修改，SHA-256 `9BE53EDE…`）。实测该分支仍能匹配对应键名，`redact_value` 对其输出 `[REDACTED:secret_field]`；`audit.py` 的 `_is_sensitive_dict_key` 另有 `token`/`_token`/`_key` 后缀规则补充。建议后续版本清理该历史分支的写法，本轮未改动该文件。
- `forge_agent/core/remote_client.py` 的 URL 内嵌凭据检查同时覆盖用户名与口令属性（`validate_remote_url` 内 `parts.username` / 口令属性检查），实测 `http://user:pw@127.0.0.1:8000` 与 `http://user@127.0.0.1:8000` 均抛 `RemoteConfigError("…embedded credentials…")`，工作正常。

## 6. 覆盖限制

1. **未调用真实 LLM**：`harness` 埋点验证使用脚本化桩 LLM（`_ScriptedLLM`）驱动真实 `AgentHarness.run` 与真实 `ApprovalManager`/`SessionStore`；未走任何模型供应商网络调用，也未运行 live 测试或 `pytest -m "not live"`。
2. **未连接真实远程 daemon 端到端**：`RemoteForgeClient` 的 HTTP/SSE 行为全部由 `httpx.MockTransport` 驱动（离线、确定性）；CLI 的远程成功路径（`--output-format json/text/stream-json` 成功渲染）未用真实服务端做端到端；CLI 远程失败路径为真实子进程。REST 端点通过 `ASGITransport` 走真实 FastAPI 中间件与路由（未启动真实 uvicorn 端口）。
3. **`handoff_adopted` 未做真实 git worktree 采纳端到端**：真实 `adopt_worker_handoff` 需要 git worktree 与 `preview_id`，本离线夹具采用"源码静态核对调用点与字段 + 直接 `record_audit_event` 写入两种形态并验证链"；`preview`/`adopt` 业务逻辑本身不在本轮验证范围。
4. **MCP 策略埋点**：向 `mcp_manager._servers` 注入伪 `ConnectedMCPServer`（`client` 为提供 `server_info` 的 `SimpleNamespace`）以触发真实 `PATCH /api/mcp/servers/{name}/policy` 端点、真实 `save_configs_to_file` 持久化与真实审计；未连接真实 MCP 服务器（stdio/HTTP）。策略保存失败（`OSError`）分支的 `outcome="error"` 审计仅做源码核对，未注入磁盘故障。
5. **配额放行路径**：超限与边界由真实中间件判定；未超限时的"放行"通过四类端点到达路由后返回业务错误（未知 session/recipe 404、缺 LLM 配置 400、未知 schedule 404）来证明未返回 429、未创建 run/usage 记录；未发起真实 LLM 调用。`FORGE_TENANT_DAILY_COST_USD` 通过 `Settings(forge_tenant_daily_cost_usd=…)` 注入，未测试环境变量读取本身（`config.py:66` 为普通 pydantic 字段）。
6. **DNS 环境**：本机 DNS 为 fake-IP 模式，`example.com` 解析为 `198.19.1.19`（另有 IPv6 `2001:2::15f`），不存在的域名（如 `nonexistent-v68.invalid`）也会解析到 `198.19.x.x`。因此 `validate_remote_url` 中"域名解析失败 → `RemoteConfigError`"分支未能在本环境通过真实 DNS 触发（脚本按 DNS 实际行为分支断言并在结果中注明）；IP 字面量与元数据主机名的拦截分支全部实测通过。`https://example.com` 在本环境实测被允许（`198.19.1.19` 不在 link-local/unspecified/multicast/CGNAT/reserved 拦截集合内）。
7. **TLS 握手未实测**：`verify_tls` 只验证配置开关与"仅 loopback 可关闭"策略，未做真实 TLS 证书校验握手。
8. **并发范围**：`audit.concurrent_append` 为单进程 8 线程 × 5 条、独立 `SessionStore` 连接（SQLite `BEGIN IMMEDIATE` + WAL）；未覆盖多进程/跨主机竞争。
9. **未覆盖 live 测试文件**：队友新增的 `tests/test_live_api_v68_audit_auth_and_remote.py` 属 live 测试，按任务约束未运行。
10. **`ci_gate_result` 的覆盖范围**：CLI 路径为真实子进程（临时 git 仓库干净无 diff、零 LLM 调用；隔离环境通过合成 `OPENAI_API_KEY` / `OPENAI_BASE_URL` / `FORGE_MODEL` 让 `RuntimeLLMConfig.build_role_client` 成功构造客户端对象——无 key 时会在构造阶段报 `尚未配置可用的 API Key`，属设计行为）；调度器路径为真实 `_execute_ci_review` 无 diff（桩 LLM 未被调用）加 monkeypatch `run_ci_review` 桩 outcome 验证 denied 分支与字段映射。未覆盖有真实 diff、触发 LLM review 的 CI gate 路径（属 live/LLM 范围），因此 CLI 的 `outcome="denied"` 分支与真实 findings 计数仅做源码核对；`ci_gate_result` 审计写入失败被吞掉的分支未注入磁盘故障。

## 7. 正向设计核对（文件:行号）

- `forge_agent/core/audit.py`
  - `24` `AUDIT_GENESIS_HASH = "0" * 64`；`25-35` `AUDIT_EVENT_TYPES`（9 种）；`37-43` 结果集合、事件类型正则、详情大小限制、CSV 公式前缀集合；`44` `_CSV_HEADER`（11 列）。
  - `59` `AuditError(ValueError)`；`63` `canonical_json`（`sort_keys`、紧凑分隔符、`allow_nan=False`）；`73` `compute_entry_hash = SHA-256(prev_hash + canonical_json(payload))`。
  - `77-99` `_is_sensitive_dict_key`（正则 + `token`/`_token`/`_key` 后缀 + 白名单）；`102-108` `_is_empty_sensitive_value`；`112-141` `_sanitize_value`（深度/条目/字符串截断、敏感键 → `[REDACTED:secret_field]`、非有限浮点字符串化、tuple → list、嵌套 dict/list 递归）；`153` `record_audit_event`（参数校验、脱敏、调用 `store.append_audit_entry` 在写锁内完成链接与哈希）。
  - `243` `verify_audit_chain`（逐行校验 `prev_hash` 链接与重算 `entry_hash`，返回 `valid/total/checked/tampered_seq/first_bad_seq/reason/head_hash/genesis_hash`）。
  - `388` `export_audit_jsonl`；`414` `export_audit_csv`（表头、公式前缀单引号转义、再次脱敏）；`441` `export_audit`（仅 `jsonl`/`csv`）。
- `forge_agent/storage/store.py`
  - `394-406` `audit_log` DDL（`seq INTEGER PRIMARY KEY AUTOINCREMENT`、`detail_json`、`prev_hash`、`entry_hash`）；`408`/`410` `idx_audit_ts`/`idx_audit_event`。
  - `296-311` `approval_requests` DDL（`session_id` 外键 → `sessions(id)`）；`657` `record_approval_request`；`694` `update_approval_status`（原子 `WHERE status='pending'`）。
  - `3108-3117` `_row_to_audit_entry`；`3119-3190` `append_audit_entry`（`BEGIN IMMEDIATE` 读最新 `entry_hash`，调用 `build_row(prev_hash)`，校验必填字段与 `prev_hash` 一致）；`3193` `_audit_filter_clause`；`3222` `list_audit_entries`（limit 夹紧 1..100000、offset ≥0、ascending）；`3267` `count_audit_entries`；`3294` `get_audit_entry`；`3302` `get_latest_audit_entry`；`3309-3321` `sum_usage_cost_since`（`SUM(cost_usd) WHERE created_at >= ?`）。
- `forge_agent/api/server.py`
  - `549-551` `_SPEND_PATH_RE`（四类计费 POST 路径）；`562-568` `_audit_safe`（吞掉审计异常，不影响主流程）。
  - `910-946` 安全中间件：`/api/*` 除 `/api/health` 的 token 校验（`Authorization: Bearer` / `X-Forge-Token` / query `token`，`hmac.compare_digest`）；失败先写 `auth_failed`（`929`，`actor=server`、`resource=path`、`outcome=denied`、`detail` 含 method/path/reason/client），再返回 401 固定 detail（不回显所供 token）。
  - `976-1010` 日配额中间件：`POST` + `_SPEND_PATH_RE` + `quota > 0` → 当日 UTC 00:00 起 `sum_usage_cost_since` → `spent >= quota - 1e-12` → 写 `quota_exceeded` 审计 → 429 JSON + `Retry-After`（距下一个 UTC 午夜秒数，至少 1）。
  - `2067-2089` `GET /api/audit`（过滤、limit 夹紧 1..500、offset ≥0、默认降序）；`2109-2116` `GET /api/audit/verify`；`2118-2167` `GET /api/audit/export`（仅 jsonl/csv，否则 400；`application/x-ndjson` 或 `text/csv`；`Content-Disposition: attachment; filename="forge_audit.<fmt>"`；`Cache-Control: no-store`）。
  - `2258-2295` `PATCH /api/mcp/servers/{name}/policy`（成功 `mcp_policy_changed` ok；持久化 `OSError` 回滚策略并记录 `outcome=error` 后 500）；`3940-4004` 批量采纳端点（`handoff_adopted`、`resource=batch:{n}`、`detail` 含 `handoff_ids/adopted_paths/run_verification`）；`4007-4058` 单条采纳端点（`handoff_adopted`、`resource=handoff:{id}`、`detail` 含 `handoff_id/adopted_paths/run_verification`）。
- `forge_agent/core/approval.py`
  - `56-96` `create_request`（写 DB `record_approval_request`，异常吞掉）；`102-184` `resolve`（先校验 future 与 DB 终态，`update_approval_status` 原子更新，失败 fail-closed 返回 False）；`159-183` 仅在成功路径写 `approval_decided`（`actor=local`、`resource=tool_name`、`outcome=ok|denied`、`detail` 含 approval_id/run_id/step/tool_name/approved/risk_level/reason/comment/arguments，经 `audit.py` 脱敏）。
- `forge_agent/core/loop.py`
  - `73-86` `_audit_event`（异常吞掉）；`390` `finish`；`406-424` `run_completed`（`actor=agent`、`resource=run_id`、`outcome=ok|error`、`detail` 含 run_id/status/steps/tokens/estimated_cost_usd/acceptance/revision）；`1702-1716` `policy_denied`（`resource=tool_name`、`outcome=denied`、`detail` 含 run_id/step/tool_name/reason/arguments）；`2045-2060` `file_mutated`（`workspace_snapshot:{id}`）；`2089-2103` `file_mutated`（`resource=rel_path`、`detail` 含 checkpoint_id/existed）；`1737-1755` 审批请求与 `inline_approval_resolver` 路径；`2290-2305` 取消分支 `run_completed`（`outcome=error`、`detail.status=cancelled`、`reason=cancelled`）；`2325-2340` 异常分支 `run_completed`（`outcome=error`、`detail.status=failed`、`error`）。
- `forge_agent/core/remote_client.py`
  - `117-220` `validate_remote_url`（scheme 白名单、空/空白/控制字符/反斜杠/query/fragment 拦截、内嵌凭据拦截、仅根路径、端口范围、host 归一化、元数据主机名、IP 字面量与 DNS 解析结果检查、loopback 放行、link-local/unspecified/multicast/CGNAT/reserved 拦截、IPv4-mapped IPv6 解包、`verify_tls=False` 仅 loopback）。
  - `241-269` `RemoteForgeClient.__init__`（timeout 正数且非 bool、`base_url=validate_remote_url(...)`、仅非空 token 加 `Authorization`、`follow_redirects=False`、`trust_env=False`）；`271-281` `__repr__` 仅 base_url、`aclose`、异步上下文；`284-288` `_scrub`（`redact_text` + token 字面量替换为 `[REDACTED]`）；`290-294` `_connection_error`；`296-303` `_status_error`（401/403 → `RemoteAuthError`，其余 `RemoteClientError`）；`305-314` `_raise_stream_status`；`316-339` `_request_json`。
  - `342-403` `health`/`create_session`/`start_run`；`406-478` `stream_run_events`（SSE 解析、`[DONE]` 跳过、`_sse_id`/`_sse_event`、坏帧与 EOF 处理、终端类型停止）；`481-512` `_terminal_result`（读取 `payload`）；`514-567` `run`（会话创建/复用、启动、流式回调、终端结果组装）。
- `forge_agent/cli.py`
  - `38` 引入远程客户端；`56` `ci_app` 子应用、`59` `app.add_typer(ci_app, name="ci")`；`66-67` `audit` 子应用；`168-169` `--remote`/`--token`；`194-214` 远程分支（`FORGE_REMOTE_URL`/`FORGE_API_TOKEN` 回退、`asyncio.run(_run_remote_async(...))`、退出码透传）；`247-342` `_run_remote_async`（`RemoteClientError`/`ValueError`/其他异常 → stderr `Error: …`（经 `redact_text`）返回 1；成功 JSON/文本输出；状态非 completed 返回 1）。
  - `1445-1564` `ci review`（`@ci_app.command("review")`；`validate_git_ref(base)` 与 `--format`/`--fail-on` 白名单校验，非法 → `Error:` + `Exit(1)`；`RuntimeLLMConfig` 解析 reviewer 客户端：显式 `--model` 走 `build_client`，否则 `build_role_client("reviewer", …)`，隔离环境无 key 时在构造阶段报错；调用 `run_ci_review(...)`（`1511`）；`1524-1548` 审计 `try` 块：`record_audit_event(store, event_type="ci_gate_result", actor="cli", session_id=str(ci_review_data.get("session_id") or ""), resource="ci_review", outcome="ok" if outcome.passed else "denied", detail={exit_code, passed, fail_on（小写）, base, matching_findings_count, total_tokens, estimated_cost_usd, model})`，异常吞掉；`--output` 写文件、`typer.echo(outcome.rendered)`、返回 `outcome.exit_code`；`finally` 关闭 LLM 客户端；非零退出码 → `typer.Exit(code=code)`，异常 → `Error: <redact_text>` + `Exit(1)`）；`1567` `@ci_app.command("autofix")`。
  - `2306-2339` `audit verify`（`--json` 输出结果字典；文本输出 valid/total/checked/head_hash，非法时追加 tampered_seq/reason；invalid → `Exit(1)`；异常 → `Error:` + `Exit(1)`）；`2342-2394` `audit export`（格式白名单 jsonl/csv；store 过滤；`--output` 使用 `write_text(..., encoding="utf-8", newline="")`（`2379`）避免 Windows 换行双写；stdout 的 CSV 以 `sys.stdout.write(content.replace("\r\n", "\n"))`（`2386`）输出；非法格式 → `Error:` + `Exit(1)`）。
- `forge_agent/core/scheduler.py`
  - `23` 引入 `run_ci_review`；`519` `JobScheduler`；`534-…` `__init__`（`store`、关键字参数 `settings`、`role_llm_factory` 等）；`433-462` `ci_review` payload 校验（`base`/`fail_on`/`focus`/`instructions`/`max_steps` 类型与取值）。
  - `1018-1031` `_execute_job`（按 job 的 `max_cost_usd` 复制 settings、校验 workspace 目录、构建角色客户端，`job_type == "ci_review"` 分派到 `_execute_ci_review`）。
  - `1041-1110` `_execute_ci_review`（调用 `run_ci_review(...)`（`1049`），汇总 `total_tokens`/`estimated_cost_usd`/`session_id`，`status="completed" if exit_code == 0 else "failed"`（`1076`）、`error="" if exit_code == 0 else f"ci_gate_exit_{exit_code}"`（`1077`）；`1079-1101` `try` 块写 `ci_gate_result` 审计：`actor="scheduler"`、`resource="ci_review"`、`outcome="ok" if outcome.passed else "denied"`、`session_id=str(session_id) if session_id else ""`、`detail` 含 exit_code/passed/fail_on（小写）/base/matching_findings_count/total_tokens/estimated_cost_usd，异常吞掉；返回 `JobRunOutcome`）。
- `forge_agent/core/ci_gate.py`（本轮未改动，基线时间 01:12:48）
  - `43-45` 退出码 `CI_EXIT_PASS=0`/`CI_EXIT_ERROR=1`/`CI_EXIT_BLOCKED=2`；`53-54` `VALID_FAIL_ON_LEVELS`/`VALID_OUTPUT_FORMATS`；`58-67` `validate_git_ref`（拦截前导 `-`、`..`、非安全字符）；`70-86` `_run_safe_git`；`88-191` `collect_ci_git_diff`（校验 git work tree、base ref 与 merge-base、受限 `git diff` 标志）；`193-219` `evaluate_ci_fail_gate`；`225-249` `build_ci_review_payload`（`passed/exit_code/fail_on/base/diff_hash/matching_findings_count/review`，summary 与 findings 经 `redact_text`）；`369-373` `CIGateOutcome`；`376-451` `run_ci_review`（格式/fail_on 校验、workspace 校验；无 diff 时在 `417` 附近生成 `No code changes detected to review.` 报告，`verdict="comment"`、`model=getattr(llm, "model", "")`，不调用 LLM、不创建 session）。
- `forge_agent/config.py`：`65` `forge_api_token`（`repr=False`）；`66` `forge_tenant_daily_cost_usd`（`ge=0.0`）；`67` `forge_allowed_hosts`。

## 8. 结论与建议

**结论：PASS。** v0.68.0 的哈希链审计、脱敏与导出、Bearer 鉴权、租户日费用配额、远程客户端与 CLI 审计命令、以及审批/工具策略/文件变更/运行生命周期/MCP 策略/鉴权失败/配额拦截/CI gate 结果（CLI 与调度器两路径）的审计埋点均按设计工作；未发现可被利用的 P1/P2/P3 缺陷。2 条 observation 均为无外部锚定哈希链的固有数学局限，不影响本轮结论；此前记录的 `ci_gate_result_not_wired` 已由最终版接线并实测（`wiring.ci_gate_result_audited`），观察关闭。

后续建议（可选加固，不属于本轮缺陷）：

1. **外部锚定 head**：定期将 `verify_audit_chain` 的 `head_hash` 发布到独立可信位置（签名存证、只追加存储或独立租户日志），并在校验时比对锚定值，以覆盖尾部截断与尾部重算两类固有局限。
2. **远程客户端连接层加固**：当前校验在解析阶段完成；后续可评估在连接层固定已校验 IP（防解析与连接之间的 DNS 重绑定窗口）——本轮未实测该窗口，仅作为设计评估项。
3. **清理历史占位符分支**：后续版本可整理 `redaction.py:69` 的敏感键正则写法（v0.67 基线已存在，实测可用）。
4. **CI gate 真实 diff 的 live 验证**：后续可在 live 环境补测有真实 diff、触发 LLM review 的 `ci review` / `_execute_ci_review` 路径（含 `outcome="denied"` 的 CLI 分支），本轮离线夹具仅覆盖无 diff 路径与桩 denied outcome。

## 9. 复现命令

```powershell
$py = 'D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe'
# 完整验证（推荐）
& $py -X utf8 scripts\verify_v68_security.py --verbose
# 严格模式：存在 observation 时退出码为 1（本版本预期 1）
& $py -X utf8 scripts\verify_v68_security.py --strict-p3
# 跳过 CLI 子进程组（3 项 SKIP）
& $py -X utf8 scripts\verify_v68_security.py --skip-cli
# 仅前五组（audit/redaction/export/auth/quota + cleanup）
& $py -X utf8 scripts\verify_v68_security.py --skip-rest
```

退出码：`0` = 全部检查通过且（未启用 `--strict-p3` 或）无 observation；`1` = 存在 FAIL，或启用 `--strict-p3` 且存在 observation。脚本运行在 `%TEMP%` 下自建隔离目录并在结束时删除，不会落盘到仓库。

## 10. 交付声明

- 本轮仅新建两个文件：`scripts/verify_v68_security.py` 与 `docs/V68_SECURITY_REVIEW.md`。
- 未修改任何生产代码或测试文件；未执行 git 写操作；未运行 live 测试或 `pytest -m "not live"`。
- 脚本与报告均通过禁用词正则扫描（0 命中）与双大括号字节计数（0 / 0）。
