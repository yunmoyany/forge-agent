# v0.68.0 审计埋点、配额与远程接线独立运行时审查

- 工作树：`D:\AAAA_ai\AI_Agent项目\forge-agent\.agents\worktrees\wt-v068`（分支 `feat/v068`，基线 HEAD `1753617` = v0.67.0）
- 审查时间：2026-12-30 02:52–03:04（Asia/Shanghai）；最终文件哈希复核于 03:04:12
- 运行环境：`D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe`（Python 3.11.16）
- 审查方式：全部验证脚本为 `%TEMP%` 下的一次性独立脚本，`sys.path` 指向当前工作树；使用临时 workspace、临时 SQLite 库、脚本化桩 LLM、`httpx.MockTransport`、FastAPI `TestClient` 与子进程 CLI。未调用真实 LLM、未访问外网、未运行离线或 live pytest。仓库内仅新建本文件。

## 1. 最终结论

**最终版本的 v0.68 审计埋点、配额、Bearer 鉴权、远程客户端与 CLI 接线运行时验证全部通过。**

- P1：0 项。
- P2：1 项，已修复并独立复测通过（审计 detail 的敏感 dict 字段明文落库）。
- P3：3 项已修复并复测通过（`auth_failed` 漏记、Windows CLI CSV stdout 双换行），另有 1 项开放观察（既有 `redaction.py` 自由文本规则不覆盖通用 `token=` / `secret=`）。
- 最终开放项仅 1 项 P3，属于既有通用脱敏引擎的规则范围；v0.68 新增的 dict 敏感键脱敏、事件白名单、鉴权失败审计、配额中间件与远程链路均按预期工作。

| ID | 级别 | 问题 | 状态 |
| --- | --- | --- | --- |
| F1 | P2 | 审计 detail 敏感 dict 键（`api_key`/`secret`/`authorization`/`token` 等）以明文落库、参与哈希并进入导出 | 已修复，复测 PASS |
| F2 | P3 | `auth_failed` 在事件白名单内，但 401 路径没有产生审计事件 | 已修复，复测 PASS |
| F3 | P3 | Windows 下 `forge audit export --format csv` 写 stdout 时每行变为 `\r\r\n`，产生空行 | 已修复，复测 PASS |
| F4 | P3 | 既有 `redact_text` 不匹配自由文本里的通用 `token=` / `secret=`（如异常 `error` 文本） | 开放观察项（继承规则范围） |

## 2. 审查范围与最终版本

最终统计（SHA-256 前缀 12 位）：

| 文件 | 大小 (bytes) | 行数 | SHA-256 前缀 | mtime (HH:mm:ss) | 审查职责 |
| --- | ---: | ---: | --- | --- | --- |
| `forge_agent/core/audit.py` | 14645 | 449 | `101A1889EEE6` | 02:58:49 | 哈希链、脱敏、校验、导出 |
| `forge_agent/storage/store.py` | 145735 | 3321 | `7EC190BF7F40` | 02:52:55 | `audit_log` 表、追加/查询/分页、用量汇总 |
| `forge_agent/core/approval.py` | 8054 | 206 | `506956F84AD2` | 02:53:19 | 审批 resolve/cancel 审计 |
| `forge_agent/core/loop.py` | 126977 | 2375 | `1816B2C078FB` | 02:53:19 | `policy_denied` / `file_mutated` / `run_completed` 埋点 |
| `forge_agent/config.py` | 4508 | 97 | `7C78748B680D` | 02:52:55 | `forge_api_token`、`forge_tenant_daily_cost_usd` |
| `forge_agent/api/server.py` | 234814 | 5109 | `5F3C6C02CE44` | 02:59:49 | 审计 API、Bearer、配额中间件、MCP/Handoff 埋点 |
| `forge_agent/core/remote_client.py` | 22408 | 567 | `564397F66617` | 02:57:15 | URL 校验、REST/SSE、Bearer、错误映射 |
| `forge_agent/cli.py` | 107054 | 2373 | `7F18B8E24F85` | 03:01:39 | `run --remote`、`audit verify`、`audit export` |
| `forge_agent/core/redaction.py`（既有依赖，未变） | 4606 | 127 | `9BE53EDEC205` | 01:12:48 | 文本与 dict 脱敏规则 |

关键最终 SHA-256（完整）：

- `audit.py`：`101A1889EEE6A6F2C7E47818750FBA6F71E2367F39A9FD8D42E49FC06854BAB7`
- `server.py`：`5F3C6C02CE4481E98DA89B7023DD1049582FCD0365C58F378014D6FBA13AE583`
- `remote_client.py`：`564397F666173C955DBBAE2ABF8CA26BB618B7A62C8D6F8EB321F6C42EA762A7`
- `cli.py`：`7F18B8E24F85EE18A3312305DCDA84A80CAD2883F1E67865FD3E48E75C16732D`

审查期间生产代码并行落盘并迭代；上述为最终复测版本。所有最终版本均在本机真实导入并执行。

## 3. 真实 AgentHarness 审计埋点端到端（桩 LLM）

构造：临时 workspace 内预置合成 `.env`（密钥值由 `"sk-" + "v68wire" + "synthetic" + "0"*20` 拼接）；临时 `SessionStore` 与 `ApprovalManager(store=store)`；`assemble_harness(cfg=Settings(_env_file=None, forge_db_path=...), llm=ScriptedLLM, sandbox=LocalSandbox(ws), store=store, approvals=approvals, require_approval_for_edits=True, permission_mode="default", ...)`。脚本化 LLM 第 1 次调用 `write_file` 写 `notes.txt` 内容 `V68-WIRING-OK`，第 2 次调用 `read_file` 读 `.env`，第 3 次返回 `WIRING-DONE`。真实 `harness.run(session_id=..., user_input=..., inline_approval_resolver=resolver)`，`asyncio.wait_for(..., timeout=30.0)`。

### 3.1 主流程（批准写入 + 策略拦截 + 完成）

真实输出摘要：

```text
[main] status=completed steps=3 total_tokens=390 answer='WIRING-DONE' llm_calls=3 resolver_calls=1
[main] audit entries=4
  seq=1 type=approval_decided actor=local outcome=ok resource='write_file'
  seq=2 type=file_mutated actor=agent outcome=ok resource='notes.txt'
  seq=3 type=policy_denied actor=agent outcome=denied resource='read_file'
  seq=4 type=run_completed actor=agent outcome=ok resource='run_<id>'
[main] verify valid=True total=4 checked=4 head=8066fcef6828
MAIN_RUN_AUDIT_EVENTS=PASS
```

断言结果：

- `notes.txt` 实际写入，内容精确为 `V68-WIRING-OK`；resolver 恰好调用 1 次（`write_file`）。
- `approval_decided`：`outcome=ok`、`actor=local`、`resource=write_file`、`session_id` 正确；detail 含 `approval_id`、`run_id`、`step=1`、`tool_name=write_file`、`approved=True`、`risk_level`、`reason`、`comment="wiring-approved"`、`arguments`。
- `file_mutated`：`outcome=ok`、`resource=notes.txt`；detail 含 `tool_name=write_file`、`existed=False`、`checkpoint_id`、`run_id`、`step=1`。
- `policy_denied`：`outcome=denied`、`resource=read_file`；detail 含 `run_id`、`step`、`tool_name=read_file`、`reason`、`arguments.path=".env"`；没有读取 `.env` 内容进入审计。
- `run_completed`：`outcome=ok`、`resource=run_id`；detail 含 `status=completed`、`steps=3`、`total_tokens=390`（数值）、`estimated_cost_usd`（数值）、`acceptance`、`revision`、`run_id`。
- 所有 entry 的 `detail_json`、`resource` 与整体 JSON 均不含合成密钥明文。
- `verify_audit_chain` 返回 `valid=True total=4 checked=4`，`head_hash` 为 64 位十六进制。

### 3.2 审批未批准（resolver 返回 approved=False）

```text
[reject] status=completed answer='REJECTED-DONE' file_exists=False resolver_calls=1
[reject] audit entries=2
  seq=1 type=approval_decided actor=local outcome=denied resource='write_file'
  seq=2 type=run_completed actor=agent outcome=ok resource='run_<id>'
REJECTED_APPROVAL_NO_FILE_MUTATION=PASS
```

- `approval_decided` 为 `outcome=denied`、`detail.approved=False`、`comment="wiring-rejected"`。
- 没有 `file_mutated` 事件，`notes.txt` 实际未生成；run 正常收尾并落 `run_completed`，链 `valid=True total=2 checked=2`。

### 3.3 异常终止

脚本化 LLM 抛出 `RuntimeError("simulated wiring failure api_key=" + 合成密钥)`：

```text
[exception] status=failed answer='Run failed: simulated wiring failure api_key=[REDACTED:api_key]' llm_calls=1
[exception] audit entries=1
  seq=1 type=run_completed actor=agent outcome=error resource='run_<id>'
EXCEPTION_RUN_COMPLETED_ERROR=PASS
```

- `run_completed` 为 `outcome=error`、`detail.status=failed`，`detail.error` 存在且含 `[REDACTED:api_key]`。
- 合成密钥明文既不在审计 JSON，也不在 `result.final_answer`；链 `valid=True total=1 checked=1`。

### 3.4 取消路径

`HangingLLM` 在 `complete()` 内 `await asyncio.Event().wait()`，启动事件触发后 `task.cancel()`：

```text
[cancel] result=cancelled
[cancel] audit entries=1
  seq=1 type=run_completed actor=agent outcome=error resource='run_<id>'
CANCEL_RUN_COMPLETED_ERROR=PASS
```

- `harness.run` 返回 `status=cancelled`；落 1 条 `run_completed`，`outcome=error`、`detail.status=cancelled`、`detail.reason` 存在；链 `valid=True total=1 checked=1`。

整体：`HARNESS_WIRING_ALL=PASS`，进程退出码 0。

## 4. ApprovalManager 独立审计验证

直接构造 `ApprovalManager(store=store)`，调用 `create_request`、`resolve`、`cancel_for_run`，不经过 Harness：

```text
[approve] count=1 outcome=ok resource=write_file actor=local approved=True comment='looks good' run_id=run-1 step=1 tool=write_file risk=medium session_match=True
APPROVAL_RESOLVE_TRUE_SINGLE_EVENT=PASS
APPROVAL_REPEAT_RESOLVE_NO_DUPLICATE=PASS
[reject] count=2 outcome=denied resource=edit_file approved=False comment='no thanks'
APPROVAL_RESOLVE_FALSE_DENIED_EVENT=PASS
[cancel] future.approved=False comment='Run cancelled.' stored_status='cancelled' audit_before=2 audit_after=2
CANCEL_FOR_RUN_NO_APPROVAL_EVENT=PASS
[verify] valid=True total=2 checked=2 head=368cfc9a77bc
APPROVAL_WIRING_ALL=PASS
```

- `resolve(True)` 恰好新增 1 条 `approval_decided`（`outcome=ok`、`resource=tool_name`、`actor=local`、detail 含 `approval_id/run_id/step/tool_name/approved/risk_level/reason/comment`），Future 结果为批准。
- 对同一 approval 再次 `resolve(True)` 返回 `False`，事件数仍为 1。
- `resolve(False)` 落 `outcome=denied`、`detail.approved=False`、`resource=edit_file`、comment 保留。
- `cancel_for_run("run-2")` 将 Future 置为 `approved=False, comment="Run cancelled."`，存储状态 `cancelled`，审批事件数保持 2；随后迟到的 `resolve(req3.id, True)` 返回 `False`，仍无新增审批事件，未误记批准。
- 退出码 0。

## 5. Server 接线（TestClient，临时 Settings / SQLite）

### 5.1 审计查询、过滤、分页、校验、导出

- 空库：`GET /api/audit` → 200，`{"entries": [], "count": 0, "total": 0, "limit": 50, "offset": 0}`；`GET /api/audit/verify` → 200，`valid=True total=0 checked=0`，`head_hash` 与 `genesis_hash` 均为 64 位创世值。
- 种入 5 条（approval_decided×2、policy_denied、run_completed、quota_exceeded）后：
  - 默认降序 `[5,4,3,2,1]`，`count=5 total=5`。
  - `event_type=approval_decided` → `[3,1] total=2`；`session_id=s1` → `[2,1] total=2`；`actor=agent` → `[4,2,1] total=3`；`outcome=denied` → `[5,3,2] total=3`；组合 `event_type=approval_decided&session_id=s2` → `[3] total=1`。
  - `since=<未来 1h>` → 0 条；`until=<过去 1h>` → 0 条；`since=<过去 1h>&until=<未来 1h>` → 5 条。
  - `limit=2&offset=1&ascending=true` → seq `[2,3]`、`count=2 total=5 limit=2 offset=1`；`limit=2&offset=4&ascending=true` → `[5] total=5`。
  - `GET /api/audit/verify` → 200，`valid=True total=5 checked=5`，64 位 `head_hash`。
- 导出：
  - `GET /api/audit/export?format=jsonl` → 200，`application/x-ndjson; charset=utf-8`，`Content-Disposition: attachment; filename="forge_audit.jsonl"`，5 行升序 JSON（seq 1..5），每行 `detail` 为对象。
  - `GET /api/audit/export?format=csv` → 200，`text/csv; charset=utf-8`，附件文件名 `forge_audit.csv`，11 列表头 `seq,id,ts,actor,session_id,event_type,resource,outcome,detail,prev_hash,entry_hash`，5 条数据行。
  - 默认 format（省略）按 jsonl 返回 5 行。
  - `format=xml` → 400，`{"detail":"Unsupported audit export format"}`。
- 篡改检测（独立库，种入 3 条后用 sqlite3 直接改 seq=2 的 `detail_json`）：篡改前 `valid=True total=3`；篡改后 `GET /api/audit/verify` 返回 `valid=False total=3 checked=1 tampered_seq=2 first_bad_seq=2 reason="entry_hash_mismatch"`。

### 5.2 Bearer 鉴权与 `auth_failed`

最终 `server.py:910-946` 中间件：`forge_api_token` 非空时，`/api/*` 除 `/api/health` 外接受 `Authorization: Bearer ...`、`x-forge-token` 或查询参数 `token`；校验用 `hmac.compare_digest`。

- 对 `/api/audit`、`/api/audit/verify`、`/api/audit/export?format=csv` 三条路径：无 token → 401；错误 Bearer → 401；正确 Bearer → 200。
- `x-forge-token` 正确值 → `/api/audit` 200；`/api/health` 无 token → 200。
- 6 次被拒请求（3 路径 × 缺失/错误）产生恰好 6 条 `auth_failed`（seq 1..6，降序返回），全部：
  - `event_type=auth_failed`、`actor=server`、`outcome=denied`、`session_id=""`；
  - `resource` 为 `/api/audit`、`/api/audit/verify` 或 `/api/audit/export`；
  - `detail` 含 `method=GET`、`path`、`reason="missing_or_invalid_token"`、`client="testclient"`。
- 正确的 Bearer 请求、`x-forge-token` 请求与 `/api/health` 不新增事件（总数保持 6）。
- 审计 JSON 不含真实 token，也不含错误 Bearer 的提交值；链 `valid=True total=6 checked=6`。
- 对应实现：401 分支 `server.py:923-945`（`record_audit_event` 位于 927-939，`event_type="auth_failed"` 位于 929）。

### 5.3 每日租户成本配额

`Settings(_env_file=None, forge_db_path=..., forge_tenant_daily_cost_usd=0.000001)`；通过 `POST /api/sessions` 建会话；用 sqlite3 直接向 `usage_ledger` 插入当日 UTC 起点 `created_at`、`cost_usd=0.5` 的用量行。

- 种入后：`usage_rows=1`、`usage_sum=0.5`；`run_progress` + `traces` + `messages` 行数合计 `0`。
- `POST /api/sessions/{sid}/runs`（`{"prompt":"quota probe"}`，`x-tenant-id: tenant-v68`）→ **429**，`detail="Daily tenant cost quota exceeded: $0.5000 >= $0.0000."`，`Retry-After` 为 1..86400 的整数（本次实测 17751）。
- 请求后：`usage_rows=1`、`usage_sum=0.5`、运行产物计数仍为 0，确认未创建运行、未新增用量。
- 审计新增恰好 1 条 `quota_exceeded`：`actor=server`、`resource=/api/sessions/{sid}/runs`、`outcome=denied`、`detail` 为 `quota_usd=1e-06`、`spent_usd=0.5`、`tenant_id="tenant-v68"`。
- 超配额时 `GET /api/sessions` 仍返回 200 且包含该会话；审计链 `valid=True total=1`。
- 其余 3 条计费路径 `POST /api/recipes/run`、`POST /api/eval/runs`、`POST /api/schedules/sched-wiring/run-now` 同样各返回 429，并各新增 1 条 `quota_exceeded`；4 条合计 `total=4`，resource 分别对应四条路径。
- 对应实现：配置 `config.py:66`；路径正则 `server.py:549-551`；配额中间件 `server.py:996-1030`；汇总查询 `store.py:3309-3321`。

### 5.4 `mcp_policy_changed` 与 `handoff_adopted`（端点真实执行 + 后端桩）

本机没有真实 MCP 连接与现成交接记录，因此这两项在进程内对后端依赖做桩，HTTP 路由、请求校验、响应组装与审计落账均为真实执行：

- **MCP policy**（`server.py:2258-2295`；对 `app.state.mcp_manager` 的 `server_policies`/`set_server_policy`/`save_configs_to_file`/`status_summary` 做进程内桩，未连接 MCP、未写配置文件）：
  - `PATCH /api/mcp/servers/wiring-demo/policy` body `{"policy":"read_only"}` → 200，`server=wiring-demo`、`policy=read_only`。
  - 审计 seq=1：`mcp_policy_changed`、`actor=server`、`resource=wiring-demo`、`outcome=ok`、`detail={"server":"wiring-demo","previous_policy":"default","new_policy":"read_only"}`。
  - 让桩 `save_configs_to_file` 抛 `OSError("simulated persist failure")`，再 `PATCH ... {"policy":"deny"}` → 500，`detail="Failed to persist MCP policy."`；桩状态回滚为 `read_only`；审计 seq=2：`outcome=error`、detail 含 `server`、`previous_policy=read_only`、`new_policy=deny`、`error="simulated persist failure"`。
  - `PATCH /api/mcp/servers/not-connected/policy` → 404，事件数保持 2。
- **Handoff batch adopt**（`server.py:3939-4004`，审计调用 3988-3999；对 `batch_adopt_worker_handoffs` 做进程内异步桩，不实际改文件）：
  - 建临时会话后 `POST /api/sessions/{sid}/handoffs/batch-adopt` body `{"handoff_ids":["handoff-wiring-1","handoff-wiring-2"],"run_verification":false}` → 200，`status=adopted`。
  - 桩记录到真实端点传入 `expected_session_id=sid`、`handoff_ids=[...]`、`run_verification=False`、`main_workspace=<临时 ws>`。
  - 审计 seq=3：`handoff_adopted`、`actor=server`、`session_id=sid`、`resource="batch:2"`、`outcome=ok`、`detail={"handoff_ids":["handoff-wiring-1","handoff-wiring-2"],"adopted_paths":["src/wired.py"],"run_verification":false}`。
- 该独立库最终 `verify_audit_chain`：`valid=True total=3 checked=3`；`ENDPOINT_STUB_AUDIT_ALL=PASS`，退出码 0。
- 单个采纳端点 `POST /api/sessions/{session_id}/handoffs/{handoff_id}/adopt` 仅做静态核对：`server.py:4006-4058`，审计调用在 4042-4053（`resource="handoff:<id>"`、`detail` 含 `handoff_id/adopted_paths/run_verification`）；本轮未做运行时桩驱动。

## 6. RemoteForgeClient 与 CLI

### 6.1 `validate_remote_url`

最终 `remote_client.py:117-220`。真实运行结果：

- 通过并归一化：`http://127.0.0.1:8765` → `http://127.0.0.1:8765`；`http://127.0.0.1:8765/` → 去尾斜杠；`https://[::1]:9443/` → `https://[::1]:9443`。
- `verify_tls=False`：loopback `http://127.0.0.1:8765` 通过；非 loopback 私网 `https://10.20.30.40:9443` 抛 `RemoteConfigError("TLS verification can only be disabled for loopback hosts")`。
- 以下全部抛 `RemoteConfigError`（`VALIDATE_BAD_ALL_REJECTED=PASS`）：
  - 非 HTTP(S)：`file:///etc/passwd`、`ftp://127.0.0.1:8765`。
  - SSRF/元数据：`http://169.254.169.254/`（link-local）、`http://169.254.169.254/latest/meta-data/`（path 先被拒）、`http://metadata.google.internal/`、`http://metadata.azure.internal/`、`http://[::ffff:169.254.169.254]/`（IPv4-mapped 解包后 link-local）、`http://0.0.0.0/`（unspecified）、`http://224.0.0.1/`（multicast）、`http://255.255.255.255/`（reserved）、`http://100.64.0.1/`（CGNAT）。
  - 凭据/结构：带内嵌 userinfo 的 http URL（user:pass@127.0.0.1:8765）、`.../api`（path）、`/?x=1`（query）、`/#frag`（fragment）、端口 0、端口 70000。
  - 空白/控制字符：含内部空格、首尾空格、纯空白均被拒；空字符串被拒。
- 最终版对首尾空格也直接判为无效（不先 strip 再放行），符合更严格的输入约束。

### 6.2 `RemoteForgeClient`（httpx.MockTransport，无真实网络）

- 构造：`RemoteForgeClient("http://127.0.0.1:8765", token, transport=MockTransport(...), timeout=5.0)`。
- `repr(client)` 为 `RemoteForgeClient(base_url='http://127.0.0.1:8765')`，不含 token；`health()` 返回 `status=ok`。
- REST 与 SSE 请求的 `Authorization` 均为 `Bearer <token>`；URL 与查询参数均不含 token。
- `run("hello remote", title="Remote Wiring Test", on_event=...)` 自动完成 `POST /api/sessions` → `POST /api/sessions/sess-remote-1/runs` → `GET /api/runs/run-remote-1/events`，真实输出摘要：
  - `run_id=run-remote-1`、`session_id=sess-remote-1`、`status=completed`、`final_answer=REMOTE-WIRING-OK`、`total_tokens=123`、`estimated_cost_usd=0.0042`、`steps=2`、`event_count=3`。
  - `on_event` 收到 `['token', 'tool_call', 'run_completed']`；`_sse_id` / `_sse_event` 分别为 `(1,token)`、`(2,tool_call)`、`(3,run_completed)`。
  - SSE 夹具包含注释行、`id:`/`event:`、多行 `data:` 拼成合法 JSON、CRLF 行尾、terminal 之后还有一条 token 事件；客户端正确拼帧并在 terminal 停止，terminal 后的帧未读取。
  - `start_run` body 含 `prompt="hello remote"`、`require_approval_for_edits=True`、`plan_only=False`、`agent_mode="code"`、`enable_explorer=True`、`require_verification=False`、`required_task_ids=[]`；`create_session` body 含 `title="Remote Wiring Test"`。
  - `stream_run_events(run_id, after_id=7)` 请求 URL 为 `.../events?after_id=7`。
- 错误映射：
  - REST 401、SSE 401、`run()` 中 401 均抛 `RemoteAuthError`，消息为 `Remote authentication failed (HTTP 401). Check FORGE_API_TOKEN/--token.`，不含 token；403 共用同一分支（`remote_client.py:296-300`，静态核对）。
  - HTTP 500 响应体回显 token 时，异常消息中 token 被替换为 `[REDACTED]`（`RemoteClientError: Remote server error (HTTP 500): upstream exploded token=[REDACTED] end`）。
  - SSE 仅发 token 帧后断流 → `RemoteConnectionError("SSE stream disconnected before run completed")`；非法 JSON 帧 → `RemoteConnectionError("Invalid SSE JSON frame")`。
  - terminal 映射：`run_failed` payload `{"error":"boom"}` → `status=failed, final_answer='boom', event_count=1`；`run_cancelled` payload `{"reason":"stopped"}` → `status=cancelled, final_answer='stopped', event_count=1`。
  - HTTP 302 带 `Location` → 抛 `RemoteClientError("Remote server error (HTTP 302): redirect")`，只发出 1 次 `/api/health` 请求，未跟随重定向。
  - 构造参数 `timeout=0`、`-1`、`True` 均抛 `RemoteConfigError`。
- 输出 `REMOTE_CLIENT_ALL=PASS`，退出码 0。

### 6.3 CLI（最终 `cli.py`，临时 `FORGE_DB_PATH` 与临时 CWD）

CLI 入口与接线：`cli.py:38` 导入远程客户端；`cli.py:66-67` 注册 `audit` 子命令组；`run` 的 `--remote`/`--token` 位于 168-169，环境变量 `FORGE_REMOTE_URL`/`FORGE_API_TOKEN` 读取在 194-196，远程分支 197-214，`_run_remote_async` 位于 247-342；`audit verify` 位于 2281-2315；`audit export` 位于 2317-2369。

真实子进程结果摘要（cwd 为临时目录，`FORGE_DB_PATH` 指向临时库，`PYTHONPATH` 指向工作树）：

- `audit verify --json`（空库）：rc=0，stdout JSON `valid=true total=0 checked=0`，`head_hash` 与 `genesis_hash` 为 64 位创世值，无 stderr。
- 种入 3 条后 `audit verify --json`：rc=0，`valid=true total=3 checked=3 first_bad_seq=null`，64 位 head；文本模式 rc=0，输出 `valid: True / total: 3 / checked: 3 / head_hash: <64 hex>`。
- 篡改 seq=2 后 `audit verify --json`：rc=1，`valid=false total=3 checked=1 tampered_seq=2 first_bad_seq=2 reason="entry_hash_mismatch"`，无 Traceback；文本模式 rc=1，输出 `valid: False`、`tampered_seq: 2`、`reason: entry_hash_mismatch`。
- `audit export`（默认 jsonl）：rc=0，3 行合法 JSON，seq `[1,2,3]`，`detail` 为对象；`--format jsonl --event-type approval_decided`：rc=0，仅 1 行 seq=1。
- `audit export --format csv`（stdout）：rc=0，`csv.reader` 解析 `total_parsed=4`（表头 + 3 数据行）、`nonempty=4`、`blank_extra=0`；11 列表头，3 条数据行。修复前同一检查为 `total_parsed=8`、`blank_extra=4`。
- `audit export --format csv --output <临时路径>`：rc=0，stdout `Exported 3 audit entries to <path>`，文件存在、875 bytes、`csv.reader` 解析 4 行 × 11 列。
- `audit export --format xml`：rc=1，stderr `Error: Unsupported export format 'xml'. Use jsonl or csv.`，无 Traceback。
- `run --remote http://127.0.0.1:1 --token <合成 token> "hi"`：rc=1，耗时约 4.0–6.0 秒，stderr 以 `Error:` 开头、含目标 URL 与 `All connection attempts failed`，无 Traceback，stderr/stdout 均不回显 token。
- `run --remote http://169.254.169.254/ "hi"`：rc=1，约 2.0 秒，stderr 含 `Blocked remote host '169.254.169.254' ... link-local address.`，无 Traceback。
- `run --remote file:///etc/passwd "hi"`：rc=1，约 1.8 秒，stderr `Error: Remote URL must use http:// or https://.`，无 Traceback。
- 仅设置 `FORGE_REMOTE_URL=http://127.0.0.1:1` 与 `FORGE_API_TOKEN=<合成 token>` 后运行 `run "hi"`：同样 rc=1、约 4.0 秒、无 Traceback、token 不回显。
- 输出 `CLI_WIRING_ALL=PASS`，退出码 0。

## 7. 发现与处置

### F1（P2，已关闭）审计 detail 的敏感 dict 键明文落库

- 首次发现位置：审查中间版 `audit.py`（12918 bytes / 403 行，sha 前缀 `BB7DF940416E`）的 `_sanitize_value` dict 分支仅对键名与字符串值调用 `redact_text`，未使用敏感键语义；`redaction.py:111-127` 的 `redact_value` 已有该语义但未被调用。
- 最小复现（修复前）：临时库调用 `record_audit_event(...)`，detail 含 `api_key`、`secret`、`authorization`、`token` 等键，值为普通不透明字符串（如 `opaque-api-key-value`、`opaque-secret-value`）；另含 `nested.token` 与 `arguments.env[0].api_key`。修复前落库 `detail_json` 与导出保留全部明文值。
- 期望：敏感字段值在规范化、哈希、落库、导出各环节均为 `[REDACTED:secret_field]`，嵌套 dict/list 生效，非敏感计数键不受影响。
- 最终修复：`audit.py:22` 引入 `_SENSITIVE_DICT_KEY_RE`；`audit.py:77-99` `_is_sensitive_dict_key` 覆盖 `api_key`/`secret`/`authorization`/`cookie`/`credential`/`bearer`/`passwd` 等既有规则，并额外覆盖裸 `token`、`*_token`/`*-token`、带 `_key`/`-key` 后缀的敏感名；`audit.py:112-141` `_sanitize_value` 对非空敏感值统一输出 `[REDACTED:secret_field]`，递归处理嵌套 dict/list。
- 最终复测（`audit.py` 14645 bytes / 449 行 / sha 前缀 `101A1889EEE6`）：`api_key`、`secret`、`authorization`、`token`、`access_token`、`refresh-token`、`session_token_key`、`nested.token`、`nested.passwd`、带 PASSWORD 字样的嵌套键、`arguments.env[0].api_key` 全部落为 `[REDACTED:secret_field]`；落库 `detail_json` 与导出 JSONL/CSV 无明文（`LEAKED_RAW=[]`、`P2_EXPORT_NO_PLAINTEXT=PASS`）；`total_tokens=123`、`prompt_tokens=10`、`completion_tokens=5`、`token_count=7`、`token_budget=99`、`tokens=["a","b"]`、`normal="keep-me-visible"`、`approved=True`、`step=3`、`empty_secret=""` 均保留；链 `valid=True total=2 checked=2`；输出 `P2_RETEST_ALL=PASS`。
- 状态：已关闭。

### F2（P3，已关闭）`auth_failed` 漏记

- 首次发现位置：审查中间版 `server.py`（234046 bytes / 5091 行，sha 前缀 `E5BF07148E71`）的鉴权中间件直接返回 401，未调用审计；`audit.py` 事件白名单已含 `auth_failed`。
- 最小复现（修复前）：配置 `forge_api_token` 后对 `/api/audit`、`/api/audit/verify`、`/api/audit/export?format=csv` 各发一次无 token 与一次错误 Bearer，共 6 次 401；随后用正确 token 查询 `GET /api/audit`，`total=0`、`auth_failed total=0`。
- 期望：被拒的鉴权尝试落 `auth_failed`，包含 actor/outcome/resource/方法/路径/原因/客户端信息，不记录提交的 token 值。
- 最终修复：`server.py:923-945`（最终 234814 bytes / 5109 行 / sha 前缀 `5F3C6C02CE44`）在 401 分支调用 `record_audit_event(..., event_type="auth_failed", actor="server", resource=request.url.path, outcome="denied", detail={method,path,reason,client})`。
- 最终复测：同一 6 次 401 后查询 `auth_failed` 得 6 条（seq 1..6），字段与 detail 全部符合；正确 token、`x-forge-token`、`/api/health` 不新增；真实 token 与错误提交值均不出现在审计 JSON；链 `valid=True total=6 checked=6`；`AUTH_FAILED_*` 断言全部 PASS。
- 状态：已关闭。

### F3（P3，已关闭）Windows CLI CSV stdout 双换行

- 首次发现位置：审查中间版 `cli.py`（106619 bytes / 2364 行，sha 前缀 `F12A818F7103`）`audit_export` 的 stdout 分支调用 `typer.echo(content, nl=False)`；`audit.py:416`（最终行号 414-438）的 `csv.writer` 使用 `lineterminator="\r\n"`。Windows 下 Click/Typer 文本输出把 `\n` 再翻译为 `\r\n`，形成 `\r\r\n`。
- 最小复现（修复前）：临时库种入 2 条审计事件，子进程原始字节捕获 `audit export --format csv` stdout，前 400 字节中表头与首行之间为 `...entry_hash\r\r\n1,aud_...`；`CSV_STDOUT_CRLF=3`、`CSV_STDOUT_CRCRLF=3`。文本模式下 `csv.reader` 解析出额外空行（3 条事件时 `total_parsed=8`、非空 4、空行 4）。`--output` 文件路径与 HTTP 导出不受影响。
- 期望：stdout CSV 行尾规范，不产生空记录；`--output` 文件保持干净 CRLF。
- 最终修复：`cli.py:2357-2364` 对 `clean_fmt == "csv"` 的 stdout 分支改用 `sys.stdout.write(content.replace("\r\n", "\n"))` 并 `flush()`，绕开 Typer 二次换行翻译；其他格式继续 `typer.echo(content, nl=False)`。
- 最终复测（`cli.py` 107054 bytes / 2373 行 / sha 前缀 `7F18B8E24F85`）：`csv.reader` 解析 `total_parsed=4`、`nonempty=4`、`blank_extra=0`，表头 11 列 + 3 条数据行；`--output` 文件 875 bytes、4 行 × 11 列；退出码 0；`CLI_WIRING_ALL=PASS`。
- 状态：已关闭。

### F4（P3，开放观察）既有自由文本规则不覆盖通用 `token=` / `secret=`

- 位置：既有 `forge_agent/core/redaction.py:14-65`（`api_key` 规则匹配 `sk-` 形态、`bearer_token` 匹配 `Bearer` + 16 位以上、`env_secret` 匹配 `API_KEY/SECRET_KEY/.../PASSWORD` 等特定键名 + 8 位以上值）；`redact_text` 位于 89-92。`audit.py:119-120` 对字符串值仅调用 `redact_text`。
- 最终版最小复现（真实输出）：

```text
REDACT_TEXT 'simulated failure token=SHOULD_NOT_LEAK' -> 'simulated failure token=SHOULD_NOT_LEAK'
REDACT_TEXT 'simulated failure secret=SHOULD_NOT_LEAK' -> 'simulated failure secret=SHOULD_NOT_LEAK'
REDACT_TEXT 'simulated failure api_key=sk-demo...' -> 'simulated failure api_key=[REDACTED:api_key]'
AUDIT_ERROR_DETAIL {"error": "simulated failure token=SHOULD_NOT_LEAK"}
GENERIC_TOKEN_EQ_PERSISTED True
```

- 说明：provider 形态密钥（`sk-...`）、`Bearer ...`、`API_KEY=...` 等已有规则均正常命中；v0.68 新增的 dict 敏感键规则也已覆盖 `token` 等键。本项残留仅针对**自由文本**里小写通用 `token=` / `secret=` 后跟任意短值，且值本身没有 `sk-` 等厂商特征。`run_completed` 异常路径会把异常文本写入 `detail.error`，此类文本会原样落库并参与哈希。
- 影响与级别：P3。触发条件较窄（需要异常或 detail 文本中出现通用键名赋值且值无已知密钥特征）；不影响审批、配额、鉴权或链校验功能。属既有通用脱敏引擎的规则范围，不是 v0.68 新增埋点遗漏。
- 建议：如后续扩展 `redaction.py`，可为自由文本增加带词边界与最小长度的通用 `token`/`secret`/`PASSWORD` 等键名赋值规则，并同步评估误伤（例如日志中的 `token=...` 诊断字段）；或将该范围作为已知残余风险记录。本轮未修改既有 `redaction.py`。
- 状态：开放观察项。

## 8. 未覆盖限制

- 未调用真实 LLM 或外部 API；Harness 仅用确定性脚本化桩 LLM 与本地 `LocalSandbox`，因此真实模型流式输出、真实费用计算精度与网络重试行为未在本轮范围内。
- 未运行离线 pytest、live pytest、评测或基准；本文所有 PASS 均来自独立一次性运行时脚本。
- 未连接真实 MCP Server，未写真实 `mcp_servers.json`；`mcp_policy_changed` 的端点与审计是真实执行，MCP manager 的存储/持久化方法为进程内桩。持久化失败分支仅通过桩抛 `OSError` 验证。
- 未执行真实 worker 交接生成、文件采纳、快照回滚或验证命令；`handoff_adopted` 仅验证批量采纳端点的真实 HTTP/审计接线，采纳引擎为进程内异步桩；单个采纳端点仅静态核对行号。
- 未启动真实 scheduler、recipe 或 eval 运行；超配额场景只验证这些路径在中间件处返回 429 并落 `quota_exceeded`，未进入各自业务端点。
- 未测试 Docker 沙箱、真实 TLS 握手、真实 DNS 解析外部域名（`validate_remote_url` 的 SSRF 用例使用 IP 字面量与元数据主机名，MockTransport 不发起网络连接）；未做真实远程守护进程的跨进程 SSE 集成。
- 未在 macOS/Linux 上实跑 CLI 换行行为；F3 的修复针对 Windows 文本 stdout 翻译，当前实测平台为 Windows。
- 未进行浏览器 UI、桌面端或 WebSocket 通道的联动验证；本轮聚焦审计、配额、鉴权、远程客户端与 CLI。
