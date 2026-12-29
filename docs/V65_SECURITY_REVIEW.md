# ForgeAgent v0.65.0 安全红队审查报告（`browser_inspect`）

| 项目 | 内容 |
| --- | --- |
| 分支 / 基线 | `feat/v065` @ `d61fa2d`；审查对象为工作区 v0.65 未提交改动（`forge_agent/core/browser_session.py` 为新增文件） |
| 审查日期 | 2026-12-30（本地） |
| 审查范围 | `browser_inspect` 工具层、`BrowserSession` / `BrowserSessionManager`、`SecurityPolicyHook` 策略、URL 校验、脱敏、截图落盘、浏览器生命周期清理 |
| 独立验证 | `scripts/verify_v65_security.py`（不依赖 pytest，不调用真实 LLM / 外网） |
| 最终门禁 | **35 passed / 0 failed / 0 skipped / 1 observation，EXIT=0** |
| 发现统计 | P1 = 0；P2 = 2（均已由作者修复并复测关闭）；剩余 P3 = 2（1 个自动观察 + 1 个非阻塞人工加固建议） |

> 结论：**v0.65.0 `browser_inspect` 安全验证门禁通过。** 审查中确认的 2 个 P2（Plan Mode 只读边界可被同源非幂等请求绕过、`_allow_mutations` 未复位）均已在最终代码中修复并通过独立脚本复测；剩余 P3 为动作级用户权限规则的已知限制与一条代理隔离加固建议，均不阻塞本次发布门禁。

---

## 1. 审查方法

1. **静态代码审查**：逐段阅读 `browser_session.py`（URL 白名单、路由拦截、会话状态、控制台/网络采集、截图落盘、启动与清理）、`hooks.py` 的 `_evaluate_browser_inspect`、`tools/builtin.py` 的 `_browser_inspect` 与注册、`permissions.py` 的规则目标解析、`sandbox/local.py` 的环境变量清洗，以及 `loop.py` / `api/server.py` 的会话清理接线。
2. **独立动态验证**：编写并实跑 `scripts/verify_v65_security.py`：
   - 本地 loopback HTTP fixtures（`127.0.0.1` 临时端口），覆盖正常页面、同源子资源、404、同源/跨源 302、自动 POST 页面与交互后 POST；
   - 合成密钥 `sk-test-A1b2C3d4E5f6G7h8I9j0K1l2`（仅用于验证脱敏，不涉及真实凭据）；
   - 真实 Chromium 集成（Playwright 启动，本机 fallback 到已安装的 headless shell）；
   - 无 Playwright 降级：子进程屏蔽 `playwright` 模块，验证 manager 与工具层的错误提示与 `is_error` 契约；
   - 攻击矩阵：69 个非本地/凭据/混淆 host URL、7 个 C0/DEL 控制字符路径、12 个合法本地 URL、超长与非字符串输入、显式 port 0、4 种权限模式 × `plan_only` × 8 个动作的 64 组 Hook 决策。
3. **修复复测**：每个 P2 修复落地后立即重跑全量脚本；对修复不完整的情况（见 P2-02）追加探针并再次复测，直到全绿。

本次审查未修改任何生产代码；只新增本报告与 `scripts/verify_v65_security.py`；未执行 `git add/commit/checkout/stash/push` 等 git 写操作；未运行 live 测试。

---

## 2. 最终门禁结果

### 2.1 复现命令

在 worktree 根目录（`D:\AAAA_ai\AI_Agent项目\forge-agent\.agents\worktrees\wt-v065`）：

```powershell
& 'D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe' scripts\verify_v65_security.py --verbose
```

任意 cwd（脚本自动定位仓库根目录；已从仓库根目录实测通过）：

```powershell
& 'D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe' '.agents\worktrees\wt-v065\scripts\verify_v65_security.py'
```

可选参数：

- `--strict-p3`：把 P3 观察项视为失败（当前会因 P3-01 以非零退出，用于跟踪 P3 关闭进度）；
- `--skip-browser`：跳过真实浏览器段（仅用于快速回归；最终门禁结果未使用该参数）。

### 2.2 最终输出摘要

```text
ForgeAgent v0.65.0 security verification | repo=...\wt-v065 | python=...\forge-agent\.venv\Scripts\python.exe
config: max_contexts=2, idle_ttl_s=180.0, max_screenshots=10
[PASS] redaction :: redaction.fixture_secret_is_detectable -- count=1
[PASS] url :: url.exec.blocks_host_attacks -- 69 non-local/credential/obfuscated URLs rejected
[PASS] url :: url.exec.blocks_control_chars -- 7 C0/DEL control-char paths rejected
[PASS] url :: url.exec.allows_valid_local -- 12 legitimate local URLs accepted
[PASS] url :: url.exec.rejects_bad_types_and_oversize -- non-string and >2048-char URLs rejected
[PASS] url :: url.exec.rejects_explicit_port_zero -- explicit port 0 rejected on http/https and all local hosts
[PASS] hook :: hook.matrix.modes_and_actions -- 64 mode x action decisions verified
[PASS] hook :: hook.matrix.fail_closed_inputs -- invalid actions / missing URL / non-dict arguments fail closed in all modes
[PASS] hook :: hook.matrix.non_local_url_denied_all_actions -- non-local URL is DENY for every action in every mode (even snapshot/close)
[PASS] hook :: hook.url.blocks_host_attacks -- 69 host attack URLs denied by Hook
[PASS] hook :: hook.matrix.mode_tool_restrictions -- denied_tools/allowed_tools/read_only_tools cannot weaken browser policy
[PASS] hook :: hook.user_rules.deny_all_actions_all_modes -- user deny browser_inspect:* blocks all 8 actions across all modes
[PASS] hook :: hook.user_rules.allow_cannot_bypass_ssrf_or_plan -- allow rule works for interactions but never bypasses plan mode or SSRF gate
[NOTE] P3: per-action user rules like 'browser_inspect:open' or 'browser_inspect:click' never match (canonical_target_for_tool returns '*'); only 'browser_inspect:*' is enforced. ...
[PASS] hook :: hook.p3_consistency_notes -- observations=1
[PASS] tool :: tool.direct_non_local_urls_rejected_without_launch -- 72 blocked tool calls, launch_calls=0, active_contexts=0, browser_connected=False, backstop_redactions=1
[PASS] tool :: manager.execute_policy_and_resource_defaults -- manager rejected 72 URLs without launch; valid URL reached launch once; defaults verified
[PASS] fallback :: no_playwright.manager_degrades_with_install_hint -- manager raises BrowserUnavailableError with install instructions
[PASS] fallback :: no_playwright.tool_degrades_with_install_hint -- browser_inspect returns is_error + browser_unavailable + install hint
[PASS] browser :: browser.integration.launch -- Chromium 161.0.8219.4
[PASS] browser :: browser.open.contract_and_title_redaction -- status=200 title redacted delta=6
[PASS] browser :: browser.open.redaction_count_and_no_plaintext -- secrets_redacted=6, total=6
[PASS] browser :: browser.route.blocks_cross_origin_subresources_and_redirect -- blocked_requests=3, foreign_requests=0
[PASS] browser :: browser.snapshot.redaction_contract -- elements=6, delta=4, snapshot_len=563
[PASS] browser :: browser.console.redaction_and_capture -- entries=7, types=['error', 'log', 'warning']
[PASS] browser :: browser.network.no_headers_or_secrets -- entries=4, headers_sent_but_not_stored
[PASS] browser :: browser.click.redaction_and_delta -- delta=2, new_console_errors=2
[PASS] browser :: browser.fill.no_echo_and_value_redaction -- fill did not echo text; subsequent snapshot value redacted
[PASS] browser :: browser.errors.redact_exception_messages -- error redacted, delta=1
[PASS] browser :: browser.screenshot.path_safety_and_10_limit -- 10 unique PNGs under .forge/browser_shots, 11th rejected: Screenshot limit reached (10 per session)
[PASS] browser :: browser.close.action -- action=close closed the session
[PASS] browser :: browser.redirect.same_origin_allowed -- same-origin 302 allowed, final url=http://127.0.0.1:<port>/
[PASS] browser :: browser.redirect.cross_origin_blocked -- cross-origin 302 rejected; blocked 3->4; foreign_requests=0
[PASS] browser :: browser.open.same_origin_post_blocked -- open_ok=True POST_hits=0 blocked 0->1
[PASS] browser :: browser.click.same_origin_post_allowed -- click_ok=True POST_hits=0->1 blocked 1->1
[PASS] browser :: browser.open.same_origin_post_blocked_after_click -- reopen_ok=True POST_hits=1->1 blocked 1->2
------------------------------------------------------------------------------
OBSERVATIONS (1 non-fatal P3 hardening notes):
  1. P3: per-action user rules like 'browser_inspect:open' or 'browser_inspect:click' never match (canonical_target_for_tool returns '*'); only 'browser_inspect:*' is enforced. ...
SUMMARY: 35 passed, 0 failed, 0 skipped, 1 observations
EXIT=0
```

最终结果在 worktree 根目录与仓库根目录两个 cwd 各实跑一次，结果一致：**35 passed / 0 failed / 0 skipped / 1 observation，退出码 0**。

### 2.3 覆盖矩阵（35 项）

| 分组 | 数量 | 检查项 | 结果 |
| --- | --- | --- | --- |
| 脱敏基线 | 1 | `redaction.fixture_secret_is_detectable` | PASS |
| URL 执行层 | 5 | `url.exec.blocks_host_attacks`、`blocks_control_chars`、`allows_valid_local`、`rejects_bad_types_and_oversize`、`rejects_explicit_port_zero` | 全 PASS |
| Hook 策略 | 8 | `hook.matrix.modes_and_actions`、`fail_closed_inputs`、`non_local_url_denied_all_actions`、`url.blocks_host_attacks`、`mode_tool_restrictions`、`user_rules.deny_all_actions_all_modes`、`user_rules.allow_cannot_bypass_ssrf_or_plan`、`p3_consistency_notes` | 全 PASS（1 条 P3 观察） |
| 工具层 / Manager / 无 Playwright 降级 | 4 | `tool.direct_non_local_urls_rejected_without_launch`、`manager.execute_policy_and_resource_defaults`、`no_playwright.manager_degrades_with_install_hint`、`no_playwright.tool_degrades_with_install_hint` | 全 PASS |
| 真实浏览器集成 | 17 | `launch`、`open`（契约/标题脱敏/计数）、`route`、`snapshot`、`console`、`network`、`click`、`fill`、`errors`、`screenshot`、`close`、同源/跨源重定向、同源 POST 三段探针 | 全 PASS |

### 2.4 关键实测数据

- **URL 执行层**（`forge_agent/core/browser_session.py:144`）：
  - 69 个非本地 / 内嵌凭据 / 混淆 host（`localhost.evil.com`、`127.0.0.1@evil.com`、`2130706433`、`0x7f000001`、`0177.0.0.1`、`[::ffff:127.0.0.1]`、`file://`、`javascript:`、元数据地址等）全部抛出 `BrowserPolicyError`；
  - 7 个 C0/DEL 控制字符路径全部拦截；
  - 12 个合法本地 URL（`http/https` + `localhost/127.0.0.1/[::1]`，含端口与路径）通过；
  - 非字符串、空值、超 2048 字符输入拦截；显式 port 0（`127.0.0.1` / `localhost` / `https`）全部返回 `Port 0 is not allowed`。
- **Hook 策略**（`forge_agent/core/hooks.py:602`）：
  - `strict/default/auto/turbo` 4 种权限模式 × `plan_only` × 8 个动作共 64 组决策符合预期；
  - 非法 action、缺少 URL、非 dict 参数在所有模式下 fail-closed（DENY）；
  - 非本地 URL 对所有动作（含 `snapshot/close`）一律 DENY；69 个 host 攻击全部被 Hook 拦截；
  - `denied_tools` / `allowed_tools` / `read_only_tools` 配置不会削弱浏览器策略；
  - 用户 deny `browser_inspect:*` 在全部模式、全部动作上 DENY；用户 allow 规则可放行 `click/fill`，但不会绕过 Plan Mode 限制与 SSRF 硬门禁。
- **工具层与 Manager**：
  - 72 个被阻断的工具调用：`launch_calls=0`、`active_contexts=0`、`browser_connected=False`；工具层二次脱敏兜底 `backstop_redactions=1`；
  - 空/空白 URL、缺 URL、未知 action 均为 `invalid_arguments` fail-closed；
  - `BrowserSessionManager.execute` 对 72 个 URL 直接拦截、不启动浏览器；合法本地 URL 只触发一次 launch spy 后按预期抛 `BrowserUnavailableError`；关闭未知 session 返回 `closed=False`；
  - 默认资源参数：`max_contexts=2`、`idle_ttl_s=180.0`、`max_screenshots=10`、`console_limit=200`、`network_limit=100`。
- **无 Playwright 降级**（子进程屏蔽 `playwright`）：
  - manager 抛 `BrowserUnavailableError`，消息包含 `Playwright`、`pip install playwright`、`playwright install chromium`；
  - 工具层返回 `is_error=True`、`metadata.backend="browser_unavailable"`、`metadata.ok=False`，文案包含 `browser automation is unavailable` 与安装提示。
- **真实 Chromium 161.0.8219.4**：
  - `open`：`status=200`，title 为 `V65 Fixture [REDACTED:api_key]`，`delta=6`，`secrets_redacted=6`，无明文；
  - 子资源与重定向：`blocked_requests=3`、`foreign_requests=0`；fixture 观测到同源 `/same-origin.png`、`/api/missing`、`/img-redirect-to-foreign` 请求，跨源目标 `/escaped` 0 命中；
  - `snapshot`：6 elements，`delta=4`，`snapshot_len=563`（≤ 8000，未截断）；button/token/href 脱敏，password 值为空，`hunter2` 未泄露；
  - `console`：7 条，类型含 `error/log/warning`，均无明文，至少 3 条带 `[REDACTED:api_key]`；浏览器自身的 `Failed to load resource: net::ERR_FAILED` 也会被记录，但不含密钥；
  - `network`：4 条；输出不含 headers 字段、不含 `Authorization`/`Cookie` 文本、无明文；fixture 确认浏览器确实向同源 404 发送了带合成密钥的 `Authorization` 与 `Cookie`，输出层未存储头值；
  - `click`：`delta=2`，`new_console_errors=2`，脱敏；`fill` 不回显 text，后续 snapshot 的 `#name` value 为 `[REDACTED:api_key]`；异常消息脱敏（点击含合成密钥的不存在 selector：`ok=False`、`delta=1`、error 含 `[REDACTED:api_key]`、无明文）；
  - `screenshot`：用 `session_id="../../evil:run"` 测试文件名安全；10 张唯一 PNG 全部位于 `<ws>/.forge/browser_shots/`，文件名匹配 `evil_run_\d+\.png`，SHA-256 与尺寸校验通过；第 11 张返回 `ok=False` 与 `Screenshot limit reached (10 per session)`；workspace 内恰好 10 张 PNG；
  - `close`：`ok=True`、`closed=True`，`session.closed=True`；
  - 重定向：同源 302 放行，最终 URL `http://127.0.0.1:<port>/`；跨源 302 被拦截（`ok=False`、`net::ERR_FAILED`），`blocked_requests 3→4`，foreign `/escaped` 0 命中；
  - **同源 POST 三段探针（最终代码）**：
    1. `browser.open.same_origin_post_blocked`：首次 `open /post-page`（页面自动 `fetch('/api/mutate', {method:'POST'})`）→ `open_ok=True`、`POST_hits=0`、`blocked 0→1`；
    2. `browser.click.same_origin_post_allowed`：点击 `#mutate` 后 → `click_ok=True`、`POST_hits 0→1`、`blocked 1→1`；
    3. `browser.open.same_origin_post_blocked_after_click`：同 session 再次 `open /post-page` → `reopen_ok=True`、`POST_hits 1→1`、`blocked 1→2`（已恢复只读）。

---

## 3. 发现与处置

### 3.1 P2-01（已修复关闭）：Plan Mode 只读边界可被 `open` 的同源非幂等请求绕过

- **位置（修复前）**：`forge_agent/core/browser_session.py:675-693` 的 `_route_handler` 只比较 `_origin(request.url) == self.origin`，随后直接 `route.fetch(max_redirects=0)`，不限制 HTTP 方法；`forge_agent/core/hooks.py:648-671` 对 `open` 在所有模式（含 Plan Mode）返回 ALLOW，只对 `click/fill` 施加 plan/审批约束。对照：`forge_agent/core/web_check.py:117` 的 local-only 检查明确限制 `GET/HEAD/OPTIONS`。
- **复现（修复前）**：`python scripts/verify_v65_security.py --verbose` 输出 `FAILED CHECKS: browser :: browser.open.same_origin_post_probe -- P2: open_ok=True and fixture received 1 same-origin POST /api/mutate request(s)`，退出码 1。fixture 页面 `/post-page` 加载时自动向同源 `/api/mutate` 发送 POST；在 Plan Mode 等价的 ALLOW 决策下，`open` 返回 `ok=True` 且本地 target 服务确实收到该 POST。
- **影响**：Agent 在声明只读的 Plan Mode 中可打开本地页面并触发同源写操作（POST/PUT/DELETE/PATCH，含 JS/表单自动请求）；`open` 名为只读动作但并非真正只读。
- **修复（最终代码）**：
  - `browser_session.py:687-705`：`_route_handler` 增加方法门控，`read_only_method = method in {"GET", "HEAD", "OPTIONS"}`（694）；当 `self.origin is None`、`target != self.origin`，或 `(not read_only_method and not self._allow_mutations)`（698）时 `blocked_requests += 1`（700）并 `route.abort()`（702）；
  - `browser_session.py:508`：会话初始 `_allow_mutations = False`；
  - `browser_session.py:930-943`（`_do_click`）、`945-961`（`_do_fill`）：仅在已获审批的交互执行期间置 `_allow_mutations = True`（935 / 953），并在 `try/finally` 中复位（943 / 961）；
  - `browser_session.py:841-844`：`_do_open` 开头复位 `_allow_mutations = False`；
  - `hooks.py:656-671`：`click/fill` 继续受 Plan Mode 与审批约束。
- **最终复测**：三段探针全部 PASS（见 2.4 末段）；`open` 自动 POST 0 命中且 `blocked 0→1`，`click` 后 POST 放行 0→1，再次 `open` 恢复只读（`blocked 1→2`、POST 保持 1）。
- **状态**：已关闭。

### 3.2 P2-02（已修复关闭）：`_allow_mutations` 在 click/fill 后未复位，同一会话后续 `open` 仍放行自动 POST

- **位置（首版修复）**：`browser_session.py:932`（`_do_click` 置 True）、`:944`（`_do_fill` 置 True）；全文件仅初始化与路由读取及两处置位，`_do_open` 与 click/fill 结束路径均无复位。
- **复现（首版修复后）**：`scripts/verify_v65_security.py --verbose` 输出：
  - `browser.open.same_origin_post_blocked` PASS：首次 open，`POST_hits=0`，`blocked 0→1`；
  - `browser.click.same_origin_post_allowed` PASS：click 后 `POST_hits 0→1`，`blocked 1→1`；
  - `browser.open.same_origin_post_blocked_after_click` **FAIL**：同 session 再 open `/post-page`，`POST_hits 1→2`，`blocked 1→1`，自动 POST 再次被放行；`click` 失败（selector 不存在）在异常前已置 True，同样会留下解锁状态。
- **影响**：一次已审批交互之后，会话永久处于允许同源非幂等请求的状态，后续只读 `open` 不再受只读门控约束，P2-01 的修复被绕过。
- **修复（最终代码）**：
  - `browser_session.py:844`：`_do_open` 开头 `self._allow_mutations = False`；
  - `browser_session.py:935-943`、`953-961`：`_do_click` / `_do_fill` 的 `try/finally` 保证正常返回与异常路径都复位为 False。
- **最终复测**：`browser.open.same_origin_post_blocked_after_click` PASS：`reopen_ok=True POST_hits=1->1 blocked 1->2`；全量 35 项通过。
- **状态**：已关闭。

### 3.3 P3-01（已知限制，本次保持现状）：动作级用户权限规则不生效

- **位置**：`forge_agent/core/permissions.py:89-112` 的 `canonical_target_for_tool` 对 `browser_inspect` 默认 `return "*"`；`forge_agent/core/hooks.py:652` 调用 `_check_user_permission_rules("browser_inspect", args)`，规则匹配只看到目标 `"*"`。
- **实测**：
  - `PermissionRuleStore.add_rule("deny", "browser_inspect:open")` 后，Hook 对 `{"action": "open", "url": "http://127.0.0.1:..."}` 仍返回 ALLOW；`browser_inspect:click` 同理不命中；
  - 仅 `browser_inspect:*` 生效：deny 后 8 个动作 × 所有模式全部 DENY（脚本 `hook.user_rules.deny_all_actions_all_modes` PASS）。
- **脚本输出**：`[NOTE] P3: per-action user rules like 'browser_inspect:open' or 'browser_inspect:click' never match (canonical_target_for_tool returns '*'); only 'browser_inspect:*' is enforced.`（`hook.p3_consistency_notes`，最终唯一 observation）。
- **影响**：用户未能按动作粒度配置权限（例如仅禁止 `open` 但允许 `snapshot`）；工具级 deny 仍有效，SSRF 白名单、Plan Mode 与审批硬门禁不受影响，因此定为 P3。
- **建议修复（后续）**：`canonical_target_for_tool` 对 `browser_inspect` 返回 `args["action"]`（如 `open`），并让规则匹配同时兼容 `browser_inspect:*` 与工具级规则；或至少在权限 UI/文档中明确当前只支持工具级规则。
- **状态**：Lead 已明确本次不做，记为已知限制 P3；`--strict-p3` 当前会因该条以非零退出，用于后续跟踪。

### 3.4 P3-02（非阻塞加固建议，人工审查，未纳入脚本自动观察）：浏览器子进程的代理隔离

- **位置**：`forge_agent/core/browser_session.py:1263-1275`：launch args 仅 `--disable-dev-shm-usage`、`--disable-gpu`、`--no-first-run`、`--no-default-browser-check`（Linux root 额外 `--no-sandbox`），`env=build_scrubbed_env()`（1274）；`forge_agent/sandbox/local.py:56-90` 的 `_is_secret_env_key` / `build_scrubbed_env`（65）只剔除密钥类环境变量，保留 `HTTP_PROXY` / `HTTPS_PROXY` 等代理变量。
- **实测**：在 PowerShell 中设置 `$env:HTTP_PROXY='http://127.0.0.1:9'`、`$env:HTTPS_PROXY='http://127.0.0.1:9'` 后调用 `build_scrubbed_env()`，返回字典仍包含 `HTTP_PROXY=http://127.0.0.1:9`、`HTTPS_PROXY=http://127.0.0.1:9`；`browser_session.py` 的 launch 参数未设置 `--no-proxy-server`。
- **影响**：若宿主机配置了 HTTP(S) 代理且未对 loopback 做 bypass，Chromium 访问 `127.0.0.1/localhost` 的流量可能被导向宿主代理（取决于平台/Chromium 代理设置），削弱「本地浏览器只访问本地回环」的隔离假设；URL 白名单仍在，不构成直接 SSRF。本次未实测真实代理转发路径，仅确认环境变量保留与 launch 参数缺失，因此列为加固建议。
- **建议**：在 launch args 增加 `--no-proxy-server`，或在构造浏览器环境时剔除 `HTTP_PROXY/HTTPS_PROXY/ALL_PROXY` 及小写变体并设置 `NO_PROXY=localhost,127.0.0.1,::1`；补一条单测断言 launch args / env 中无代理配置。
- **状态**：可选加固项，非本次发布阻塞；未计入脚本 observation（脚本最终仍为 1 observation）。

### 3.5 已关闭的 P3 修复记录

| 编号 | 问题（修复前） | 修复位置（最终代码） | 最终验证 |
| --- | --- | --- | --- |
| P3-A | `validate_local_url` 只拦截 `\r/\n/\t/\x00`，其它 C0/DEL 控制字符路径可通过 | `browser_session.py:158-159`：`any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)` | `url.exec.blocks_control_chars` PASS：7 条控制字符路径全部拦截 |
| P3-B | 显式 port 0（`http://127.0.0.1:0/` 等）被接受 | `browser_session.py:162,168-169`：`explicit_port == 0` 抛 `Port 0 is not allowed` | `url.exec.rejects_explicit_port_zero` PASS：`127.0.0.1` / `localhost` / `https` 的 port 0 全部拦截 |
| P3-C | Hook 对含控制字符的本地路径放行（执行层拦截，非 SSRF，但 Hook 决策弱于执行层） | `hooks.py:624-628`：显式检查 C0/DEL 与 `urlsplit(url).port == 0` 后再进入 `_origin` | Hook 一致性 P3 观察项已消失；最终仅剩 P3-01 |

---

## 4. 安全与 KV-Cache 约束核对

- **工具注册固定**：`browser_inspect` 在 `forge_agent/tools/builtin.py:3193` 固定注册（`handler=_browser_inspect` 3239，`read_only=False` 3240），schema 与动作枚举固定，未发现运行时动态增删/替换工具或修改历史消息的路径。
- **无新增合成 user 消息**：工具调用沿用既有 tool message 路径；本次未运行 live LLM，KV-Cache 命中率实测由 live 测试 `tests/test_live_api_v65_interactive_browser_debug.py` 负责。
- **输出脱敏**：会话层所有返回文本经 `redact_secrets`；工具层再做二次脱敏并统计 `secrets_redacted`（`builtin.py:2740`、`metadata` 2754），输出超过 8000 字符截断（`builtin.py:2741-2743`）；脚本通过伪造泄漏 manager 验证兜底脱敏 `backstop_redactions=1`，且明文未出现在输出中。
- **网络隔离**：仅同源请求，默认只放行 `GET/HEAD/OPTIONS`，非幂等请求只在已审批的 `click/fill` 窗口内临时允许并立即复位；跨源子资源、跨源重定向、WebSocket、弹窗均被拦截；`network` 输出不存 headers；每次使用独立浏览器 context（无宿主 Cookie）。
- **资源上限**：默认 `max_contexts=2`、`idle_ttl_s=180.0`、`max_screenshots=10`、`console_limit=200`、`network_limit=100`；截图路径经 `shots_dir.resolve().is_relative_to(ws)` 校验（`browser_session.py:1102`），文件名由会话标识清洗生成；第 11 张截图被拦截。
- **生命周期清理**：run 结束时 `forge_agent/core/loop.py`（约 2251 行）在 `finally` 中 `get_browser_manager().close(f"{session_id}:{run_id}")`；服务关闭时 `forge_agent/api/server.py`（约 777 行）lifespan 调用 `close_all()`。作者本轮新增的取消/超时清理、归零 shutdown 逻辑本次仅做静态审阅，未做动态注入验证。
- **环境与凭据**：脚本只连接 `127.0.0.1` 临时端口，不调用真实 LLM/外网，不读取 `.env` 或真实密钥；合成密钥仅用于脱敏断言。

---

## 5. 审查环境、限制与未覆盖项

- **Playwright 启动方式**：本机 Playwright 默认 `chromium.launch()` 找不到默认 executable，脚本 fallback 到 `%LOCALAPPDATA%\ms-playwright\chromium_headless_shell-1260\chrome-headless-shell-win64\chrome-headless-shell.exe`（Chromium 161.0.8219.4）完成真实浏览器验证；`BrowserSessionManager` 默认 launch 未在本机直接跑通（其策略拦截、资源默认值、无 Playwright 降级均已测；真实浏览器段用同一 `BrowserSession` attach 到 Playwright 启动的 context 验证）。目标环境需执行 `python -m playwright install chromium`。
- **未动态覆盖**：LRU 3-context 驱逐（仅核对默认参数与静态代码路径）、真实符号链接截图目录逃逸（静态审阅 `resolve().is_relative_to`）、HTTPS 自签证书场景、真实代理转发路径、取消/超时/归零 shutdown 的动态注入、live LLM 与 KV-Cache 实测。
- **环境差异**：验证在 Windows 11 + 共享 venv 完成；Linux root 的 `--no-sandbox` 分支与 POSIX 进程组清理未在本次环境实测。

---

## 6. 结论与门禁建议

1. **P1 = 0**；未发现可绕过本地 URL 白名单、Hook SSRF 硬门禁、跨源隔离或输出脱敏的路径。
2. **P2-01 / P2-02 已关闭**：最终代码默认只读同源请求，`_allow_mutations` 仅在审批交互期间开启并在 `open` 开头与 click/fill `finally` 中复位；三段同源 POST 探针全部 PASS。
3. **剩余 P3**：
   - **P3-01（已知限制，本次保持现状）**：`browser_inspect:<action>` 动作级用户规则不生效，仅 `browser_inspect:*` 生效；建议后续在 `canonical_target_for_tool` 中映射 action 并兼容 `*`，或在文档中明确粗粒度。
   - **P3-02（非阻塞加固建议）**：浏览器 launch 增加 `--no-proxy-server` 或剔除代理环境变量，避免宿主代理影响本地回环隔离假设。
4. **门禁建议**：保留 `scripts/verify_v65_security.py` 作为 v0.65 回归门禁；发布前在目标环境执行 `--verbose` 确认 `35 passed / 0 failed / EXIT=0`；P3-01 修复后改用 `--strict-p3` 作为零观察门禁。
