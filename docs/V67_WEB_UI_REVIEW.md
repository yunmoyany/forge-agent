# v0.67.0 Web UI「定时自动化」面板与前端安全自查

> 审计对象：`forge_agent/web/index.html`（本次唯一修改的生产文件）。未运行 pytest/live 测试，未调用真实 LLM 或外网，未执行 git 命令。

## 1. 改动位置

相对编辑前备份（8299 行）的逐行差异统计为 +282 / -2（其中 2 行为等长替换）；当前文件 8579 行。

| 位置（当前行号） | 内容 |
| --- | --- |
| `forge_agent/web/index.html:36-53` | 追加 v0.67 局部 `<style>`，仅作用于 `#schedulerPanel` / `.schedule-*`，无外部资源 |
| `forge_agent/web/index.html:373-386` | Skills 视图（`view-skills`）内、插件包面板之后新增「定时自动化」分区：`#schedulerPanel`、`#schedulerPanelTitle`、`#schedulesMeta`、`#refreshSchedulesBtn`（`data-action="schedule-refresh"`）、`#schedulesGrid`；初始显示「正在加载定时作业…」 |
| `forge_agent/web/index.html:1745` | `init()` 的 `Promise.all` 增加 `refreshSchedulesPanel()` |
| `forge_agent/web/index.html:3887` | `openSkillsModal()` 并行刷新技能、插件包与定时作业 |
| `forge_agent/web/index.html:4280-4521` | 定时自动化前端逻辑块 |
| `forge_agent/web/index.html:8519-8522` | 接入现有全局 `document.addEventListener('click', ...)` 的 `switch(action)`：`schedule-refresh`、`schedule-run-now`、`schedule-toggle`、`schedule-delete` |

逻辑块函数分布：
- `4294-4354`：`scheduleStatusInfo()`、`scheduleClip()`、`scheduleMoney()`、`scheduleInt()`、`schedulePayloadText()`、`scheduleRecentRun()`
- `4356-4363`：`renderSchedulesError()`（复用 `pluginErrorText()` 与 `esc()`）
- `4365-4437`：`renderSchedulesPanel()`
- `4439-4457`：`refreshSchedulesPanel()`（请求序号防并发乱序）
- `4459-4491`：`runScheduleNow()`
- `4493-4505`：`toggleScheduleJob()`
- `4507-4521`：`deleteScheduleJob()`

复用的现有能力：`esc()`（1486）、`showToast()`（1493，`el.textContent = msg`）、`api()`（1677-1714，含 422 `detail` 数组格式化）、`pluginErrorText()`（4153，240 字符截断与凭据脱敏）。

## 2. 展示与交互契约

- 刷新：`GET /api/schedules`，读取 `schedules` 数组；摘要显示作业总数与启用数。
- 立即触发：`POST /api/schedules/{encodeURIComponent(id)}/run-now`，无额外请求体。点击后按钮 `disabled`、文案改为「运行中…」并设置 `aria-busy="true"`；`scheduleRunningIds` 阻止重复触发。完成后 toast 显示 `status=`、`total_tokens=`、`cost_usd=` 与截断到 80 字符的 `summary=`；成功或失败都在 `finally` 中恢复按钮并刷新列表。
- 暂停/恢复：按钮带 `data-enabled`（当前 `enabled` 取反）；`data-enabled="true"` 调用 `POST /api/schedules/{encodeURIComponent(id)}/resume`，`data-enabled="false"` 调用 `.../pause`。全局委托读取 `el.dataset.enabled === 'true'`。完成后刷新列表。
- 删除：`confirm()` 纯文本确认后调用 `DELETE /api/schedules/{encodeURIComponent(id)}`；取消时不发请求；完成后刷新列表。
- 刷新按钮与错误重试按钮：`data-action="schedule-refresh"`，调用 `refreshSchedulesPanel(true)`，成功后 toast「已刷新定时作业列表」。

作业卡片展示字段：`name`、`id`、`job_type`、`cron_expr`、`enabled` 徽章（启用显示「运行中」，暂停显示「已暂停」）、`next_run_at`、`last_run_at`、`last_status` 状态徽章、`max_cost_usd`（单次上限）、`daily_budget_usd`（日度预算）、`permission_mode`、`payload`（JSON 序列化后截断展示）、`workspace`，以及可选最近一次运行信息。

`last_status` 状态映射：
- `running` → 「执行中」，`pill warm`
- `completed` → 「已完成」，`pill ok`
- `failed` → 「失败」，`pill err`
- `budget_blocked` → 「预算熔断」，`pill err`
- `skipped_overlap` → 「并发跳过」，`pill warn`
- 空值 → 「尚未运行」，中性 `pill`
- 其它未知值 → 原状态字符串经 `esc()` 后显示，中性 `pill`；通过 `hasOwnProperty` 查表，`__proto__` / `constructor` 等键走未知值分支

最近一次运行信息（如有）：优先读取作业的 `last_run` 对象，其次读取可选平铺字段（`last_cost_usd` / `last_run_cost_usd`、`last_total_tokens` / `last_run_tokens`、`last_summary` / `last_run_summary`、`last_error` / `last_run_error`），再回退到本次会话 `run-now` 返回结果缓存；仅当缓存状态与列表 `last_status` 一致时使用缓存。展示状态、费用、Token、摘要与错误文本。

## 3. XSS 转义检查

渲染路径：`api('/api/schedules')` → `schedulesData` → `renderSchedulesPanel()` 模板字符串 → `#schedulesGrid.innerHTML`。

- `id`：`data-schedule-id`、`data-arg`、`data-arg2` 及文本展示全部经 `esc(id)`。
- `name`：`title` 属性、可见名称、删除确认文本经 `esc(displayName)` 或 `textContent` / 纯文本 `confirm`。
- `job_type`、`cron_expr`、`workspace`、`next_run_at`、`last_run_at`、`permission_mode`：先 `String(...)` / `scheduleClip(...)`，再 `esc(...)`。
- `payload`：字符串直接使用；对象/数组经 `JSON.stringify(...)`（异常时回退 `String(...)`），压缩空白并截断到 220 字符，再 `esc(...)` 后输出；嵌套字段同样只作为该转义文本的一部分。
- `last_status` 与最近运行 `status`：已知状态输出静态中文标签与静态 class；未知状态原样经 `scheduleClip(..., 40)` / `trim()` 后 `esc(...)`；空值输出静态「尚未运行」。
- `summary` / `error`：`scheduleClip(..., 160)` 压缩空白并截断，再 `esc(...)`；toast 与错误提示中的摘要/错误使用 `showToast` 的 `textContent`。
- `max_cost_usd` / `daily_budget_usd`：`Number(...)` 校验有限非负数后 `toFixed(4)`，非数值输出「—」；`total_tokens` 同理取整。
- `enabled` 布尔值仅用于选择静态字符串与固定 class，不直接输出原始值。
- 错误路径：`renderSchedulesError()` 使用 `esc(pluginErrorText(e))`；toast 使用 `pluginErrorText(e)` 拼接后交给 `textContent`。`pluginErrorText()` 将 `Bearer ...`、`token=...`、`api_key=...`、`secret=...` 替换为 `[REDACTED]`，压缩空白并截断到 240 字符。

**Node VM 实测**（提取真实 `esc()`、`pluginErrorText()`、`showToast()` 与 v0.67 逻辑块，注入模拟 DOM 与 mock `api()`）：
- 作业 `name` 为 `<script>window.__xss=1</script>`、`last_status` 为 `"><img src=x onerror="window.__xss=2">`、`last_run.summary` 为 `<script>window.__xss=3</script>`、`last_run.error` 为 `"><img src=x onerror="window.__xss=4">`、`payload` 嵌套字段含脚本与图片标签、`id` 为 `evil" id`。
- 渲染结果包含 `&lt;script&gt;window.__xss=1&lt;/script&gt;`、`&lt;img src=x onerror=`、`&lt;script&gt;window.__xss=3&lt;/script&gt;`、`&lt;script&gt;window.__xss=5&lt;/script&gt;`；结果中无原始 `<script`、无原始 `<img`；`window.__xss` 保持 `undefined`。
- `id` 中的双引号转为 `&quot;`，按钮属性为 `data-action="schedule-toggle" data-arg="evil&quot; id" data-enabled="true"`，属性逃逸路径被阻断。
- 结果：`RENDER_AND_XSS_ESCAPE=PASS`。
- 错误路径注入含 `Bearer`、`token`、`api_key`、`secret` 的合成凭据、`<img src=x onerror=...>` 与 400 个填充字符：面板与 toast 均无明文凭据、均含 `[REDACTED]`、无原始标签、填充内容被截断；面板含重试按钮 `data-action="schedule-refresh"`，`schedulesMeta.textContent` 为「加载失败」。结果：`ERROR_ESCAPE_REDACT_TRUNCATE_RETRY=PASS`。

## 4. 无内联事件 / 无 CDN 证据

- 静态扫描范围：新增面板 HTML（373-386）、新增样式（36-53）、新增 JS 块（4280-4521）、新增 switch 分支（8519-8522）。结果：`onclick=` / `onchange=` / `onerror=` / `onload=` / `onmouseover=` / `onfocus=` / `onsubmit=` 命中数均为 **0**。
- 新增按钮仅使用 `data-action` + `data-arg` / `data-enabled` / `data-arg2`，并统一进入 `index.html:8437` 起的全局 click 委托；switch 分支位于 `8519-8522`，未新增独立事件绑定。
- 上述新增范围中 `http://`、`https://`、`//cdn` 命中数均为 **0**；整份 `index.html` 中 `<script src=...>` 命中数为 **0**，外部样式表 `<link href="http...">` 命中数为 **0**（仅保留原有本地 `/assets/workbench.css`）。
- 新增范围中双大括号占位符字面量命中数为 **0**。
- Node 结果：`INLINE_EVENT_HANDLERS_IN_NEW_CODE=0`、`EXTERNAL_URLS_IN_NEW_CODE=0`、`DOUBLE_BRACE_PLACEHOLDERS_IN_NEW_CODE=0`、`EXTERNAL_SCRIPT_OR_STYLESHEET=0`。

## 5. Node 语法检查与 VM 行为测试

- 内联脚本语法检查：`script#1: OK chars=360`、`script#2: OK chars=359227`、`inline_scripts=2 failed=0`、`NODE_EXIT=0`。
- VM 行为测试使用 mock `api()` 记录请求路径与方法；后端路由按给定 REST 契约接入，由并行队友实现。

测试输出：
```
RENDER_AND_XSS_ESCAPE=PASS
EMPTY_STATE=PASS
RUN_NOW_BUTTON_TOAST_REFRESH=PASS
TOGGLE_PAUSE_RESUME_ENCODED_REFRESH=PASS
DELETE_CONFIRM_ENCODED_REFRESH=PASS
REFRESH_ACTION_TOAST=PASS
ERROR_ESCAPE_REDACT_TRUNCATE_RETRY=PASS
INLINE_EVENT_HANDLERS_IN_NEW_CODE=0
EXTERNAL_URLS_IN_NEW_CODE=0
DOUBLE_BRACE_PLACEHOLDERS_IN_NEW_CODE=0
EXTERNAL_SCRIPT_OR_STYLESHEET=0
NODE_EXIT=0
```

行为测试覆盖：
- 加载中状态：`schedulesData` 为空时刷新先写入「正在加载定时作业…」，GET 返回后渲染卡片；摘要为「6 个定时作业 · 4 个运行中」。
- 空态：返回空数组时显示「暂无定时作业」，摘要归零；`EMPTY_STATE=PASS`。
- 卡片字段：`cron_expr`、`workspace`、`next_run_at`、`last_run_at`、`max_cost_usd`、`daily_budget_usd`、`permission_mode`、启用/暂停徽章、五种已知状态的中文标签与配色均按预期出现。
- 立即触发：POST 进行中按钮 `disabled=true`、文案「运行中…」、`aria-busy="true"`；返回 `status=completed`、`total_tokens=321`、`cost_usd=0.0123` 后 toast 包含对应字段，200 字符摘要截断到 80 字符；按钮恢复，随后发起 `GET /api/schedules` 刷新；刷新后的卡片显示缓存最近运行的 `$0.0123`、`Token 321` 与转义摘要；`RUN_NOW_BUTTON_TOAST_REFRESH=PASS`。
- 暂停/恢复：`job-1`（当前启用）传 `enabled=false` 调用 `POST /api/schedules/job-1/pause`；恶意 id `evil" id` 传 `enabled=true` 调用 `POST /api/schedules/evil%22%20id/resume`；两次均随后 GET 刷新并显示对应 toast；`TOGGLE_PAUSE_RESUME_ENCODED_REFRESH=PASS`。
- 删除：取消确认时 API 调用数不变；确认后调用 `DELETE /api/schedules/evil%22%20id`，随后 GET 刷新；toast 名称经 `textContent` 输出；`DELETE_CONFIRM_ENCODED_REFRESH=PASS`。
- 刷新动作：`refreshSchedulesPanel(true)` 调用 `GET /api/schedules` 并 toast「已刷新定时作业列表」；`REFRESH_ACTION_TOAST=PASS`。
- 错误路径：`schedulesMeta.textContent` 为「加载失败」，错误框与 toast 完成转义、脱敏、截断并保留重试按钮；`ERROR_ESCAPE_REDACT_TRUNCATE_RETRY=PASS`。

## 6. 范围说明

本次仅修改 `forge_agent/web/index.html` 并新增本审计文档；未运行离线 pytest 或 live 测试，未调用真实 LLM/外网，未执行任何 git 命令；`docs/ROADMAP.md`、README、版本号、`.env`、其它生产代码与测试文件保持原样。
