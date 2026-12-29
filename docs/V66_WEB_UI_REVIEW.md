# v0.66.0 Web UI「插件包」面板与前端安全自查

> 审计对象：`forge_agent/web/index.html`（唯一修改的生产文件）。未运行 live 测试，未执行 git 写操作。

## 1. 改动位置

| 位置（当前行号） | 内容 |
| --- | --- |
| `forge_agent/web/index.html:17-36` | 新增 `<style>`，仅作用于 `#pluginsPanel` / `.plugin-*` 的本地内联样式；无外部字体、图片或 CDN 引用 |
| `forge_agent/web/index.html:340-353` | Skills 视图（`view-skills`）内新增「插件包」分区：`#pluginsPanel`、`#pluginsMeta`、刷新按钮 `#refreshPluginsBtn`（`data-action="plugin-refresh"`）、列表容器 `#pluginsGrid` |
| `forge_agent/web/index.html:1712` | `init()` 并行加载插件包列表（失败在面板内显示错误，不阻塞启动） |
| `forge_agent/web/index.html:3852-3854` | `openSkillsModal()` 打开技能/扩展视图时并行刷新技能与插件包 |
| `forge_agent/web/index.html:4115-4245` | 插件包前端逻辑：`pluginErrorText()`、`renderPluginsError()`、`renderPluginsPanel()`、`refreshPluginsPanel()`、`togglePluginBundle()`、`removePluginBundle()` |
| `forge_agent/web/index.html:8240-8242` | 在现有全局 `document.addEventListener('click', ...)` 的 `switch (action)` 中接入 `plugin-refresh` / `plugin-toggle` / `plugin-remove`，参数读取 `data-arg` / `data-arg2` |

功能覆盖：展示 `name`、`id`、`version`、`description`、`author`（可选）、`components_count`、`enabled` 状态、`audit.ok` 审计徽章；`audit.errors` / `audit.warnings` 以转义文本展示（最多展示 3 条错误 / 2 条告警并标注剩余数量）；支持空态、加载中、加载失败与重试；支持启停与卸载确认。请求契约：
- 刷新：`GET /api/plugins`
- 启停：`POST /api/plugins/{encodeURIComponent(id)}/toggle`，body `{"enabled": true|false}`
- 卸载：`DELETE /api/plugins/{encodeURIComponent(id)}`

每次启停/卸载无论成功或失败都会重新拉取列表；错误通过现有 `api()` 解析（含 `detail` 数组的 422 格式化，`index.html:1644-1681`），面板与 toast 复用 `esc()` / `showToast()`（`showToast` 使用 `textContent`）。

## 2. XSS 转义检查

渲染路径：`api('/api/plugins')` → `pluginsData` → `renderPluginsPanel()` 模板字符串 → `#pluginsGrid.innerHTML`。

- `id`：`data-plugin-id`、`data-arg`、`data-arg2` 及文本展示均经 `esc(id)`；引号/尖括号被转为 `&quot;` / `&lt;` / `&gt;`，属性逃逸路径被阻断。
- `name`：`title` 属性、可见名称、`data-arg2` 均经 `esc(displayName)`。
- `version`：`v${esc(version)}`。
- `description`：`${esc(description)}`。
- `author`：条件片段内 `${esc(author)}`。
- `audit.errors` / `audit.warnings`：先 `String(x)`，逐条 `esc(x)` 后拼接。
- `components_count`：`Number(...)` 后校验有限非负数并取整，不直接拼原始对象。
- `enabled` / `audit.ok`：仅用于选择静态字符串（`已启用`/`已停用`、`审计通过`/`审计失败`）与固定 class，不输出原始值。
- 错误路径：`pluginErrorText()` 压缩空白、截断 240 字符，并将 `Bearer ...`、`token=...`、`api_key=...`、`secret=...` 替换为 `[REDACTED]`；面板错误 HTML 再经 `esc(...)`，toast 经 `textContent`。

**Node VM 实测**（提取真实 `esc()` 与插件面板代码，注入模拟 DOM 与 mock `api()`）：将插件 `description` 设为 `<script>alert(1)</script>`、`name` 设为 `<img src=x onerror=alert(1)>`、`version` 设为 `<script>alert(2)</script>`、`id` 含 `" onmouseover="alert(1)`、`audit.errors`/`warnings` 含脚本与图片标签后调用 `renderPluginsPanel()`：
- 输出包含 `&lt;script&gt;alert(1)&lt;/script&gt;`，不含原始 `<script` 或 `<img` 标签；
- `id` 中的双引号输出为 `&quot;`，未出现 `data-plugin-id="evil" onmouseover=` 的属性逃逸；
- 错误消息中的 `<img ...>` 输出为 `&lt;img ...&gt;`，合成 `token=...` 变为 `token=[REDACTED]`；
- 结果：`XSS_ESCAPE=PASS`、`ERROR_STATE_ESCAPE_REDACT=PASS`。

## 3. 无内联事件 / 无 CDN 证据

- 新增的静态面板 HTML（`340-353`）、新增 `<style>`（`17-36`）和新增 JS 块（`4115-4245`）经静态扫描：`onclick=` / `onchange=` / `onerror=` / `onload=` / `onmouseover=` / `onfocus=` / `onsubmit=` 出现次数均为 **0**。
- 所有新按钮仅使用 `data-action` + `data-arg`/`data-arg2`，并统一进入 `index.html:8161` 的全局 `document.addEventListener('click', ...)` 委托；未新增独立 `onclick` 绑定。
- 新增面板/样式/JS 中 `http://`、`https://`、`//cdn` 出现次数均为 **0**；整份 `index.html` 中 `<script src=...>` 数量为 **0**，外部样式表 `<link href="http...">` 数量为 **0**（仅保留原有本地 `/assets/workbench.css`）。
- Node 结果：`INLINE_EVENT_HANDLERS_IN_NEW_CODE=0`、`EXTERNAL_URLS_IN_NEW_CODE=0`、`EXTERNAL_SCRIPT_OR_STYLESHEET=0`。

## 4. 其他验证

- Node `vm.Script` 对 `index.html` 两个内联脚本做语法检查：`inline_scripts=2 failed=0`。
- Node VM 行为测试：空态文案出现；刷新发送 `GET /api/plugins`；启停发送 `POST /api/plugins/evil%22id/toggle` 且 body 为 `{"enabled":true}`，成功后刷新列表；卸载确认取消时不发请求，确认后发送 `DELETE /api/plugins/evil%22id` 并刷新；失败路径 toast/面板均脱敏并转义。结果：`EMPTY_STATE=PASS`、`REFRESH_GET_AND_TOAST=PASS`、`TOGGLE_POST_ENCODED_AND_REFRESH=PASS`、`REMOVE_DELETE_CONFIRM_AND_REFRESH=PASS`。
- `git diff --check -- forge_agent/web/index.html` 退出码 0；`index.html` 改动统计 `+172 / -2`。
