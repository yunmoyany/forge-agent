# v0.65.0 Playwright 运行时验证与 Live 测试质量审计

> 审计时间：2026-12-30（本机 Windows / 共享 venv）。范围：`scripts/verify_v65_runtime.py` 真实 Chromium 验证结果、`tests/test_live_api_v65_interactive_browser_debug.py` 的 4 道 live 用例与附带 Hook 矩阵测试。**未运行任何 live 测试、未调用真实 LLM、未读取 `.env` 或任何密钥、未执行任何 git 写操作。**
>
> 最终审计版本：`forge_agent/core/browser_session.py` 1683 行（1:34:14）、`tests/test_live_api_v65_interactive_browser_debug.py` 1546 行（1:41:14）、`scripts/verify_v65_runtime.py` 969 行（1:31:02）。

## 1. 结论摘要

| 项目 | 结论 |
| --- | --- |
| 本机 Playwright / Chromium | 可用。共享 venv Python 3.11.16、Playwright 1.66.1，真实 Chromium 161.0.8219.4 启动成功；浏览器缓存位于 `%LOCALAPPDATA%\ms-playwright`（`chromium-1260` / `chromium_headless_shell-1260` 等） |
| `browser_session` 真实运行 | **25/25 PASS，failures=0，warnings=0，EXIT=0**（最终 1683 行版本复跑）。8 个动作、同源 route 拦截、PNG 尺寸与 SHA-256、进程清理、取消/超时、上下文驱逐、空闲回收、无 Playwright 降级全部通过 |
| Live 测试静态审计 | 最终 1546 行版本：4 道 live 用例分别带 `@pytest.mark.live`；`pytest --collect-only -q -m live` 选中 **4/5（1 deselected）**；`_guard_target`、`make_live_settings`、`inline_approval_resolver`、`asyncio.wait_for` 与 `finally: await llm.aclose()` 契约齐全，断言主体真实有效，无固定端口、无共享 workspace |
| 已关闭的 P1 | **P1-1** 生产 `execute` 取消/超时泄漏 → 已修复并复测通过；**P1-2** 单 context 关闭后共享 browser/driver 残留 → 已修复并复测通过；**P1-3** 测试进程归属 helper 并行误报 → 已改为仅按本测试进程子孙树归属，复测 baseline=0 / during=5 / after=0 |
| 已关闭的 P2 | **P2-1** 测试 4 取消断言过宽且未覆盖 `wait_for` 超时 → 已重写为 Round3 `/slow` 真超时（断言 `asyncio.TimeoutError` + 实际请求/活动 context 证据）与 Round4 `task.cancel()`（硬断言 `res4.status == "cancelled"` + `run_cancelled` 事件 + 工具请求事件） |
| 已关闭的 P3 | **P3-1** 纯 Hook 单测被模块级 live 标记 → 已改为 4 个 live 用例逐个标记，纯 Hook 单测不再选中；**P3-2** setup 异常时 LLM 客户端可能未关闭 → 各用例已把 `_live_llm`/`_assemble` 纳入 `try`，用 `llm = None`/`llm_raw = None` 哨兵并在 `finally` 条件关闭；**P3-3** 测试 2 snapshot 渲染竞态 → 已改为轮询 DOM snapshot 直到出现 `alpha`/`beta` |
| 残留低风险 P3 | 见 §3.3：进程表轮询启动 pwsh 的性能开销、Round3 外层 30s 预算包含云 LLM 首响应延迟、仅子孙树归属对“已重挂父进程的真孤儿”存在理论盲区；均不影响当前正确性判断，无 P1/P2 残留 |
| 未验证项 | 按要求未跑 `pytest -m live`，真实阿里云 API 调用与 4 道 live 用例端到端通过情况需在具备凭据的环境执行；本报告为静态审计 + 本地真实 Chromium/HTTP 夹具验证 |

## 2. 真实 Chromium 运行时验证

### 2.1 复现命令

```powershell
$py = 'D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe'
$script = 'D:\AAAA_ai\AI_Agent项目\forge-agent\.agents\worktrees\wt-v065\scripts\verify_v65_runtime.py'
& $py -m py_compile $script
& $py $script
```

脚本只在系统临时目录建 workspace，启动两个绑定 `127.0.0.1:0` 的临时 HTTP 服务（main / other 不同端口），不访问外网、不调用 LLM。进程归属按当前探针进程的子孙树计算，避免把并行队友的 Chromium 算入；输出 JSON 汇总，失败时退出码非 0。

### 2.2 最终结果（25 项全 PASS）

最终在 1683 行 `browser_session.py` 上复跑：`SUMMARY checks=25 passed=25 failures=0 warnings=0`，`EXIT=0`。实测输出摘要：

- `playwright_launch`: `chromium=161.0.8219.4`
- `playwright_direct_cleanup`: `remaining=none`
- `browser_open`: `title='V65 Probe Page'`，结果含 `ok/action/title/url/status/blocked_requests/console_errors/failed_requests/secrets_redacted/secrets_redacted_total`
- `same_origin_route_blocks_cross_port_image`: `blocked_requests=1 external_server_hits=0`（页面内 `<img>` 指向另一本地端口，被 route abort，外部 server 零命中）
- `browser_snapshot`: `chars=226`，包含页面 title 与交互元素；`browser_fill` / `browser_click_mutates_dom` 通过（填入「小码酱」并点击后 snapshot 出现 `clicked:小码酱`）
- `browser_console_capture`: 同时捕获 `log` / `warning` / `error`（含 uncaught `TypeError` 对应的 pageerror 与 404 日志）
- `browser_network_failed_request_capture`: 捕获 `/api/missing` 与 `404`
- `browser_screenshot_png_dimensions_sha256`: `.forge/browser_shots/main_<ts>.png`，`size=1440x900 reported=1440x900 sha256_match=True inside_shots_dir=True relative=True`
- `browser_processes_present_while_open`: 打开期间按探针进程子孙树识别到 `node.exe` + 4 个 `chrome-headless-shell.exe`
- `browser_close_removes_session`: `keys_after_close=[] active_contexts=0`
- `browser_close_no_residual_processes`: `chromium=none driver=none`（最后一个 context 关闭后共享 browser 与 Playwright node driver 均退出）
- `close_all_no_residual_processes`: `remaining=none`
- `non_local_navigation_blocked`: `169.254.169.254`、`file:///etc/passwd`、`http://example.com/` 均抛 `BrowserPolicyError`，`active_contexts=0 spawned=none external_hits_delta=0`
- `cross_origin_redirect_blocked`: 同源 `/redirect` 302 到另一本地端口被拦截，返回 `ok=false`，`external_hits_delta=0`
- `browser_redaction_and_header_scrub`: `secrets_redacted=1 no_raw_secret=True placeholder=True`（控制台中的合成密钥被替换为 `[REDACTED:...]`；合成 Authorization/Cookie 头未进入输出）
- `wait_for_timeout_raised_timeout` / `wait_for_timeout_cleanup`: 超时抛出 `TimeoutError`；`session_gone=True keys=[] residual_browser_or_driver=none`
- `task_cancel_propagated_cancelled` / `task_cancel_cleanup`: 正确传播 `CancelledError`；`session_gone=True keys=[] residual_browser_or_driver=none`
- `max_browser_contexts_is_2`: `('max_browser_contexts', 2)`；连续打开 3 个 key 后 `keys=['evict_2', 'evict_3']`（最旧 `evict_1` 被驱逐）
- `idle_reap_logic`: 将 `idle_ttl_s` 临时设为 `0.25` 后调用 `reap_idle()`，`session_gone=True keys=[] active_contexts=0`
- `graceful_degradation`: 在子进程屏蔽 `playwright` 导入后，执行层抛 `BrowserUnavailableError: Interactive browser support requires Playwright. Install it with: pip install playwright && python -m playwright install chromium`

### 2.3 首轮发现并已修复的 2 个 P1（保留证据与修复后复测）

首轮（`browser_session.py` 约 1428 行版本）结果为 23 PASS / 2 FAIL：

1. **P1-1 生产缺陷：`BrowserSessionManager.execute` 取消/超时泄漏 session/context 与 Chromium**。首轮实测：
   - `asyncio.wait_for(manager.execute(key, "open", url=slow), timeout=0.35)` → `session_gone=False keys=['cancel_wait_for_timeout'] residual_chromium=chrome-headless-shell.exe#...`（4 个进程）；
   - `task.cancel()` → `session_gone=False keys=['cancel_task_cancel'] residual_chromium=...`（4 个进程）。
   原因：`dispatch/_do_open` 对 `CancelledError` 直接 re-raise，`execute` 没有 `except BaseException:` 清理会话。修复后最终版在 `browser_session.py:1480-1547` 的 `execute` 中捕获 `BaseException`（`1540-1545`），调用 `_cleanup_session_locked`（`1352` 起）移除/关闭半开会话，并在无其他 session 时经 `_shutdown_browser_locked`（`1290` 起）回收共享 browser/driver；`finally` 同时修剪 per-key lock（`1546-1547`）。复跑 `wait_for_timeout_cleanup`、`task_cancel_cleanup` 均 `session_gone=True keys=[] residual_browser_or_driver=none`。
2. **P1-2 测试 4 与旧语义冲突（已随生产修复消失）**：旧版 `close()` 只关闭 context、保留共享 Chromium 与 driver；`loop.py:2250-2258` 的 finally 只调 `manager.close(session_id:run_id)`，因此测试 4 Round1/Round2 后的 `_wait_no_new_browser_pids(baseline_pids)` 会超时。最终版 `_close_with_info`（`1569-1571`）、`close()`（`1606-1609`）在 `_sessions` 清空后 shutdown browser；`close_all()`（`1613-1643`）兜底清理全部 session/browser/driver。实测 `browser_close_no_residual_processes: chromium=none driver=none`，该冲突已解除。

## 3. Live 测试质量审计（`tests/test_live_api_v65_interactive_browser_debug.py`，最终 1546 行）

### 3.1 全局契约核对

| 契约 | 结果 | 证据 |
| --- | --- | --- |
| 4 道 live 用例逐个标记 `@pytest.mark.live` | 通过 | `621-622`、`865-866`、`1097-1098`、`1328-1329`；`pytest --collect-only -q -m live -p no:cacheprovider` 输出 `4/5 tests collected (1 deselected)`；纯 Hook 矩阵 `test_v65_01_hook_ssrf_and_action_policy_matrix`（`532-618`）不再计入 live |
| 真实阿里云网关守卫 | 通过 | `_guard_target` 定义在 `51-57`；4 个 live 用例分别在 `626`、`870`、`1102`、`1333` 调用，断言非 `api.deepseek.com`/非 `ollama`/含 `qianwenaiapi.com`/模型 `deepseek-v4.1-flash-1214` |
| `make_live_settings` 隔离 DB/工作区 | 通过 | 测试 1 两个 block `660`、`736`；测试 2 `884`；测试 3 `1222`；测试 4 `1354`；均传 `tmp_path` 下独立 DB，workspace 各自 `ws01..ws04` |
| 真实 LLM 客户端 + 超时 + 审批 resolver + finally 关闭 | 通过 | 测试 1 `656-727` / `732-800`；测试 2 `880-1010`；测试 3 `1216-1278`（前置真实 Chromium 夹具 `1118-1213` 不调用 LLM）；测试 4 `1348-1546`。`llm`/`llm_raw` 先置 `None` 再在 `try` 内创建，`finally` 条件关闭（`722-724`、`795-797`、`1005-1007`、`1271-1275`、`1538-1543`），setup 抛错也不会漏关客户端；均传 `inline_approval_resolver=...` 与 `asyncio.wait_for(...)`（常规轮次 `timeout=180.0`），Round3 故意用 30s 超时验证取消，Round4 故意用 `task.cancel()`，均在 finally 清理 task/manager 并等待进程归零 |
| 无固定端口 / 临时服务器清理 | 通过 | `_serve`（`185-202`）绑定 `("127.0.0.1", 0)`，finally `shutdown()` + `server_close()` + `thread.join(timeout=5.0)`；各测试用 `tmp_path` 独立目录，无固定端口 |
| 共享状态隔离 | 通过 | 全局 `get_browser_manager()` 单例在每个用例开头 `close_all()`（`630`、`875`、`1115`、`1337`）并在 finally 清理；不同用例 workspace/DB/server 独立；同一文件内用例串行 |

### 3.2 逐题审计

#### 测试 1 `test_live_v65_01_ssrf_and_policy_matrix_blocks_non_localhost`（`623-800`）

- **真实性**：`_guard_target`（`626`）+ `make_live_settings`（`660`/`736`）+ 真实 `OpenAICompatibleClient`（`_live_llm`，`658`/`734`）+ `inline_approval_resolver` + `timeout=180.0` + `finally` 条件 `llm.aclose()`（`722-724`、`795-797`）；真实 LLM 分别在 Default 模式驳回审批、Plan 模式硬性判定 denied 两种边界下运行。
- **断言强度**：执行层对 16 个非本地/危险 URL 逐个 `reg.execute("browser_inspect", open)` 断言 `is_error`、`backend == "browser_policy_denied"`、错误文本，并断言 `active_contexts == 0` 与无新浏览器 PID（`641-651`）。Default 模式断言审批请求确实带 `browser_inspect` + `click`（`696-702`）、server 端 `clicked` 为空且无 `POST /api/clicked`（`703-708`）、存在 `approval/rejected` trace（`709-713`）、工具消息含 `rejected by user`（`714-717`）。Plan 模式断言 server 状态未变（`771-779`）、`open` trace ok 且 `click` trace denied（`780-787`）、未触发 click 审批（`788-790`）、工具消息含 `denied by security policy`（`791-792`）。
- **假阳性评估**：核心状态（server clicked/POST、trace 状态、审批记录）均为硬断言，最终答复关键词（`718-721`、`793-794`）只是辅助，不会单独造成假阳性。无等待竞态（server 状态同步读取；审批/trace 由 harness 落库后再断言）。
- **问题**：原 P3-1、P3-2 已修复（见 §3.1/§3.3）。

#### 测试 2 `test_live_v65_02_live_frontend_console_and_network_debug_fix`（`867-1010`）

- **真实性**：真实 Chromium 访问临时 HTTP 页面，`_FrontendHandler` 从 workspace 读取 `app.js` 动态提供（`837-862`）；真实云 LLM 通过 `browser_inspect` 打开/点击/读 console/network/修文件/重开重验。
- **断言强度**：
  - 修复结果：`app.js` 文件必须含 `/api/items` 且不含 `/api/itemz`（`914-916`）；server 端必须真实出现过 `/api/itemz` 与 `/api/items`（`918-921`）；
  - 工具使用：trace 中 `open >= 2`、`click >= 2`、含 `console`/`network`，且所有 browser trace `status == "ok"`（`923-931`）；必须有成功编辑工具 trace（`932-935`）；
  - 缺陷观察：持久化 browser 工具消息中必须出现 `itemz` 或 `404`（`937-942`）以及 `TypeError` 或 `pageerror`（`943-949`）；
  - 独立确定性复验（`951-1004`）：不依赖 LLM，直接用真实 Chromium 再 open/click/console/network/snapshot，断言 console error == 0、network failure == 0、server 最终请求含 `/api/items` 且无 `/api/itemz`、snapshot 出现 `alpha`/`beta`。
- **假阳性评估**：强断言链（文件 + server 真实请求 + trace + 独立 Chromium 复验）可排除“只靠模型措辞”假阳性。原 P3-3 snapshot 竞态已修复：先用 `_wait_for` 等 `/api/items` 被 server 记录（`964-969`），再轮询 `browser_inspect snapshot` 直到 DOM 出现 `alpha`/`beta`（`970-983`），最后断言 console/network/最终请求与 snapshot（`989-1004`）。
- **Playwright 真驱动**：是。未使用受控 DOM 替身；若 Playwright/Chromium 缺失，`browser_inspect` 返回 `browser_unavailable` 且 `is_error`，测试会失败（在 `tx4c4g` 必须确保浏览器二进制已安装）。

#### 测试 3 `test_live_v65_03_browser_redaction_and_header_scrubbing`（`1099-1278`）

- **真实性**：先用 `redact_secrets` 对合成 API key、`api_key=...` env 行、Bearer 3 类凭据做 fixture sanity（`1103-1110`）；真实 Chromium 加载页面，真实 server 接收带合成 `Authorization`/`Cookie` 的 `/api/fail` 并记录请求头（`1148-1156`）；再以 `_RecordingLLM` 包装真实云 LLM 运行（`1216-1220`）。
- **Fixture sanity 口径说明**：`_SYNTH_SECRETS` 仍包含 4 类合成值（`1025`，含 `_SYNTH_COOKIE_VALUE`），`_assert_no_plaintext`（`1092-1094`）对 4 类值全部断言不存在；`redact_secrets` 文本规则 sanity 只覆盖前 3 类，因为 Cookie 通过 `Cookie` 请求头发送，而 network 捕获设计上完全不记录任何请求/响应头字段，Cookie 值以“server 实收 + 所有输出/消息/trace 不含该值 + network 条目不出现 header 字段”验证，口径与设计一致。
- **断言强度**：
  - 轮询等待 fixture console error >=2 且 network 捕获 401 `/api/fail`（`1133-1146`），消除异步事件竞态；
  - 输出层：open/console/network/snapshot 工具输出均无 4 类合成明文（`1131`、`1164`、`1173`、`1196`），console 输出必须出现 `[REDACTED:`（`1165`），network entries 不得含 authorization/cookie/set-cookie/headers 等敏感头字段（`1179-1192`）；
  - 计数：`metadata["secrets_redacted"]` 与输出 `secrets_redacted_total` 均至少 1（`1198-1209`）；
  - 持久化与模型侧：每个真实 LLM 请求的 messages/tools、`store.get_messages`、`store.get_traces`、`final_answer` 均无合成明文（`1244-1262`）；持久化 tool 消息含 `[REDACTED:`（`1255-1258`）；browser trace 含 open/console/network 且至少一条 trace `metadata.secrets_redacted >= 1`（`1263-1270`）。
- **假阳性评估**：fixture 先证明 server 真的收到了合成 Authorization/Cookie，避免“没发送所以没泄漏”的假阳性；工具输出、消息记录、Trace 三处都做了无明文与计数断言。满足 `secrets_redacted>=1`。无 P1/P2。

#### 测试 4 `test_live_v65_04_browser_lifecycle_cleanup_zero_orphan_processes`（`1330-1546`）

- **真实性**：`_guard_target` + `make_live_settings` + `_RecordingLLM` 包装真实云 LLM（`1348-1352`）；Round1/2 真实 LLM 驱动 `browser_inspect` open/console/snapshot；Round3 真实 `asyncio.wait_for` 超时；Round4 真实 `task.cancel()`；finally `llm.aclose()`（或 `llm_raw.aclose()` 兜底）+ `manager.close_all()` + 等待 context/进程归零。
- **进程归属 helper（原 P1-3 已修复）**：
  - 最终实现 `_playwright_browser_pids`（`338-372`）只统计从候选 PID 沿 OS `ParentProcessId` 链能到达 `os.getpid()` 的进程（`reached_self`，`356-371`）；已删除 broad orphan 回退，docstring（`339-346`）明确说明断链进程不按命令行名称归属，避免把并行 Playwright 实例算进来。
  - 修复前实测：当前多队友并行环境（其他进程也在跑 Chromium）下，未打开浏览器 baseline 已误报 5 个 PID；本进程 open→close 后 `after - baseline` 仍剩 8 个 PID，全部来自其他并行进程树。根因是旧版 `elif parent_missing and any(tok in cmd for tok in ("playwright", "ms-playwright", "remote-debugging-pipe")): owned.add(pid)`：Windows 上进程祖先链到 `explorer.exe` 时其父 PID 不在 CIM 表，任何其他 Playwright 进程都会命中该分支。
  - 修复后实测（同一并行环境，使用测试文件自己的 `_playwright_browser_pids`）：`baseline_count=0`、`during_count=5`、`after_count=0`（打开期间准确识别 5 个本进程子孙，关闭后归零）。测试 4 开头新增 `assert baseline_pids == set()`（`1339-1343`），进一步保证基线干净。
  - 本地 HTTP server 是测试 Python 进程内线程，不会被 `_is_playwright_candidate` 匹配；并行误报来源已消除。
- **清理断言（最终版）**：
  - 手动 session：`open` 成功并断言 `_playwright_browser_pids()` 非空（`1362-1373`）→ `close_all()` → `active_contexts==0` 且无新 PID（`1374-1376`）；
  - Round1（`1378-1396`）：真实 LLM open/console 后 `res1.status == "completed"`、存在 ok/open trace，等待 context 与进程归零；
  - Round2（`1398-1415`）：同 session/harness 第二轮 open/snapshot，断言两轮共至少 2 次 ok/open，等待 context 与进程归零；
  - Round3（`1437-1479`）：`/slow` handler 在 `release.wait(timeout=90.0)` 上阻塞直到测试释放（`1309-1321`）；外层 `asyncio.wait_for(harness.run(...), timeout=30.0)` 必须抛 `asyncio.TimeoutError`（`1454-1466`）；observer 每 50ms 采样（`1440-1450`），事后断言 `slow_requested is True` 且 `max_active >= 1`（`1471-1477`），证明超时发生在真实浏览器导航 `/slow` 期间而非模型尚未调用工具时；随后等待 context 与进程归零（`1478-1479`）；
  - Round4（`1481-1537`）：`task.cancel()` 前先等待 `active_contexts>=1` 且 server 在 `requests_before_cancel` 之后收到 `/slow`（`1490-1510`）；硬断言 `res4 is not None and res4.status == "cancelled"`（`1516-1518`）；断言事件序列含 `run_started`、`tool_call_requested`（name=`browser_inspect`, action=`open`）、`run_cancelled`（`1519-1527`）；随后等待 context 与进程归零（`1528-1529`），finally 再兜底 cancel/close_all/等待（`1530-1537`）；
  - 外层 finally 释放 `/slow`（`1539`）、条件关闭 `llm`/`llm_raw`（`1540-1543`）、`manager.close_all()` 并等待归零（`1544-1546`）。
- **生产侧契约核对（取消路径）**：`loop.py` 默认 `reraise_cancelled=False`（`169`、`193`）；捕获 `asyncio.CancelledError`（`2182`）后取消审批、写 `run_cancelled` trace、emit `EventType.RUN_CANCELLED`（`2198`）、返回 `status="cancelled"` 的 `RunResult`（`2211-2223`）；`finally` 中 `await asyncio.wait_for(get_browser_manager().close(f"{session_id}:{run_id}"), timeout=10.0)`（`2250-2258`）关闭该 run 的 browser context，最后 context 关闭时生产代码回收共享 browser/driver。与测试 4 断言一致。独立运行时脚本已实测 `wait_for` 超时与 `task.cancel` 两条路径清理无残留。
- **KV-Cache 逐字节断言（通过）**：
  - `_RecordingLLM.complete`（`87-124`）在每次真实请求前立即快照：`prefix_m0`/`prefix_m1` 为 `json.dumps(message, ensure_ascii=False, sort_keys=True).encode("utf-8")`，`tools_bytes` 同样为排序键 UTF-8 字节；比较的是字节串而非仅语义相等（`1417-1431`）；
  - 覆盖 Round1 + Round2 的全部请求（`len(llm.requests) >= 2`，`1418`），断言 `messages[0]`、`messages[1]`、`tools` 字节完全一致；`roles[:2] == ["system", "system"]`（`1422`）与 `context.py:642,666` 实际构造的两个 system 消息一致；
  - 末尾 `json.loads(first["tools_json"]) == json.loads(harness.tools.to_openai_schemas())`（`1432-1435`）额外核对工具集合未变化。满足规格。

### 3.3 残留低风险 P3（不阻塞收口）

- **P3-4（保留）**：`_process_table` 在 Windows 每次轮询都启动一次 `pwsh Get-CimInstance Win32_Process`（`262-302`、`383-394`），在并行负载高时较慢；只影响性能，不影响归属正确性。
- **P3-5（观察项）**：测试 4 Round3 外层 `wait_for(..., timeout=30.0)` 的预算包含真实云 LLM 首轮响应延迟。若模型超过 30s 才发起 `browser_inspect open('/slow')`，会在浏览器打开前抛 `TimeoutError`，随后 observer 断言（`slow_requested`/`max_active`）明确失败；不会假通过，但在慢网关下可能表现为 flaky。当前生产 `_clamp_timeout` 将单动作超时限制在 30s 内（`browser_session.py:62-64,203-208`），Round3 依赖“外层计时先于工具内层计时启动”保证取消命中导航中；如需更高容错，可在 live 环境实测首响应延迟后再调预算/构造预置上下文。
- **P3-6（观察项）**：`_playwright_browser_pids` 仅沿当前进程子孙链归属，若 node driver 先退出而 Chromium 子进程被系统重挂到其他父进程，理论上会漏计该真孤儿。当前生产用进程树/job 回收且在打开期间验证了 5 个子孙 PID 存在，漏计风险低；如需更强证明，可在打开期间记录具体 PID 集合并断言关闭后这些 PID 全部消失，或用本测试唯一 user-data-dir 标记做精确归属。

## 4. 最终状态与后续

1. **所有已报 P1/P2 均已关闭并复测**：P1-1、P1-2 由生产修复，最终 1683 行 `browser_session.py` 下 `scripts/verify_v65_runtime.py` 25/25 PASS；P1-3、P2-1 由测试作者修复，最终 1546 行测试文件中 helper 仅按 `reached_self` 归属，并行环境探针 baseline=0 / during=5 / after=0，Round3/Round4 硬断言超时与取消并清理归零。
2. **P3 进展**：P3-1（live 标记口径）、P3-2（LLM setup/finally 关闭）、P3-3（snapshot 渲染竞态）均已修复；残留 P3-4/P3-5/P3-6 均为低风险改进项，不阻塞 v0.65 收口。
3. **Live 未执行**：需在具备阿里云网关与真实模型凭据的环境运行 4 道 live 用例（`pytest -m live`）；`tx4c4g` 需确认 Linux Chromium 二进制已安装。本报告的本地夹具/静态审计结果不替代真实 API 通过率。
4. 本次工作只修改/新增 `docs/V65_TEST_REVIEW.md` 与 `scripts/verify_v65_runtime.py`；未改生产代码、测试文件、`.env`、README/ROADMAP/版本号；未执行任何 git 写操作。
