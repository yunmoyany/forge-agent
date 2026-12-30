# v0.69.0 定向对比：grep-only vs codebase_search + repo_map + code_symbols（真实云端 API）

- 运行时间（UTC）：2026-12-30T01:43:14.196591+00:00 → 2026-12-30T01:44:11.274285+00:00
- 模型：`deepseek-v4.1-flash-1214`（temperature=0.0，真实阿里云网关；不使用离线桩）
- 工具面：`grep_only` = grep_search, read_file；`code_intel` = codebase_search, repo_map, code_symbols, read_file
- 预算：max_steps=6，max_token_budget=0，每题独立会话，只读工作区快照（`forge_agent/` 临时副本）

## 汇总

| 指标 | grep_only | code_intel | Δ (code_intel − grep_only) |
|---|---:|---:|---:|
| 正确题数 / 题数 | 6/6 | 6/6 | +0 |
| 定位正确率 | 100.0% | 100.0% | +0.0pp |
| 首轮定位命中率 | 100.0% | 100.0% | +0.0pp |
| 平均步数 | 3.17 | 3.17 | +0.00 |
| 平均工具调用数 | 3.50 | 3.33 | -0.17 |
| 平均 Prompt Token | 20070 | 21438 | +1368 |
| Prompt Token 合计 | 120417 | 128628 | +8211 |
| 平均总 Token | 20447 | 21814 | +1366 |
| 估算费用合计 (USD) | $0.005104 | $0.005168 | $+0.000064 |
| 平均耗时 (s) | 3.86 | 5.63 | +1.77 |

口径说明：
- **正确** = 最终回答同时包含期望的规范相对路径（如 `forge_agent/core/audit.py`，可带 `:行号`）与期望符号名；仅出现裸文件名（`basename_mentioned=True`）不计为路径命中，`line_mentioned` 仅记录回答是否提到定义行号，二者均不计入正确率。
- **首轮定位命中** = 仅检查第 1 步的工具输出（`TOOL_RESULT.payload.output`，不含工具调用参数/请求入参，也不含最终回答；错误回显不计）：其中是否已出现目标符号名或目标文件名；第 1 步没有工具输出则为 False。
- **Prompt Token** 取自 harness `RunResult.prompt_tokens`（真实网关 usage 汇总），包含每步重发的上下文；不估算、不外推。
- 每个 (题目, 工具面) 组合使用独立 session；两臂共享同一工作区副本与同一模型客户端配置。

## 逐题明细

| 题目 | 期望位置（符号@行） | grep_only 结果/步数/Prompt Tokens/首轮命中 | code_intel 结果/步数/Prompt Tokens/首轮命中 | code_intel 工具 |
|---|---|---|---|---|
| `q1_sanitize_value` | `forge_agent/core/audit.py:112` `_sanitize_value` | PASS / 3 / 13105 / Y | PASS / 3 / 17535 / Y | code_symbols, codebase_search, read_file |
| `q2_audit_append` | `forge_agent/storage/store.py:3119` `append_audit_entry` | PASS / 3 / 32224 / Y | PASS / 5 / 37965 / Y | code_symbols, codebase_search, read_file |
| `q3_validate_remote_url` | `forge_agent/core/remote_client.py:117` `validate_remote_url` | PASS / 3 / 12488 / Y | PASS / 2 / 11157 / Y | code_symbols, codebase_search |
| `q4_cron_schedule` | `forge_agent/core/scheduler.py:105` `CronSchedule` | PASS / 3 / 18789 / Y | PASS / 2 / 17985 / Y | codebase_search, read_file |
| `q5_codebase_search_handler` | `forge_agent/tools/builtin.py:1828` `_codebase_search` | PASS / 4 / 28742 / Y | PASS / 3 / 19589 / Y | code_symbols, codebase_search, read_file |
| `q6_browser_manager` | `forge_agent/core/browser_session.py:1166` `BrowserSessionManager` | PASS / 3 / 15069 / Y | PASS / 4 / 24397 / Y | code_symbols, codebase_search, read_file |

## 边界与限制

- 本题集仅 6 道定位题（3 道显式符号题 + 3 道概念/职责题），衡量的是**单仓库定位阶段**的步数、Prompt Token 与首轮命中，不代表完整任务成功率。
- `code_symbols` 在本实验中主要走 AST definitions/callers 路径；未启用需要外部语言服务器进程的 hover/definition 模式。
- `grep_only` 臂不含 `glob_files`、`repo_map`、`codebase_search`、`code_symbols`；`code_intel` 臂不含 `grep_search`。两臂均仅可读工具。
- 结果来自单次运行（temperature=0.0），无多次重复采样；不将本表外推为统计显著结论。

## 结论与解读

- **运行事实**：本次在 `code_index.py` 重构与 `repomap.py`/`symbols.py` 修复合入后重跑，模型 `deepseek-v4.1-flash-1214`（temperature=0.0，真实阿里云千问网关 `maas.qianwenaiapi.com`），6 题 × 2 臂共 12 次真实调用，全部 `status=completed`，无 429/重试、无 `max_steps_exceeded`；12 个 (题目, 臂) 使用独立 `run_id`/`session_id`。脚本记录 UTC 起止 01:43:14.196591 → 01:44:11.274285（57.08s），逐题 `elapsed_s` 合计 56.93s（`grep_only` 23.16s / `code_intel` 33.77s），含解释器启动与工作区拷贝的墙钟约 59.3s。
- **正确率：两臂打平 6/6（100%），`code_intel` 修复了上次唯一的失分题 `q5`**：`grep_only` 6/6、`code_intel` 6/6（Δ 0）。对比修复前旧报告（`code_intel` 5/6，`q5_codebase_search_handler` 因 6 步 `max_steps_exceeded` 判 MISS，耗 6 步 / 9 次工具调用 / 54,094 Prompt Tokens），本次 `code_intel` 在 `q5` 以 3 步 / 4 次工具调用 / 19,589 Prompt Tokens 正确给出 `forge_agent/tools/builtin.py:1828 _codebase_search`（旧报告 `grep_only` 该题为 4 步 / 31,944 Prompt Tokens）；同次 `grep_only` 在 `q5` 为 4 步 / 6 次调用 / 28,742 Prompt Tokens，`code_intel` 少 1 步、少 2 次调用、少 9,153 Prompt Tokens（-31.9%）。这直接验证了索引重建/符号归一化修复对混合检索臂定位能力的正向作用。注意旧报告与本报告口径及索引冷热状态不同（见下），该对比仅作方向性参考。
- **逐题效率：`code_intel` 在 3 题更省、3 题更贵**：
  - `code_intel` 更优：`q3_validate_remote_url` 2 步 vs 3 步、Prompt Tokens 11,157 vs 12,488（-10.7%）；`q4_cron_schedule` 2 步 vs 3 步、工具调用 2 vs 4、Prompt Tokens 17,985 vs 18,789（-4.3%）；`q5_codebase_search_handler` 3 步 vs 4 步、工具调用 4 vs 6、Prompt Tokens 19,589 vs 28,742（-31.9%）。
  - `code_intel` 更贵：`q1_sanitize_value` 3 步持平、工具调用 3 vs 3、Prompt Tokens 17,535 vs 13,105（+4,430，+33.8%）；`q2_audit_append` 5 步 vs 3 步、工具调用 5 vs 3、Prompt Tokens 37,965 vs 32,224（+5,741，+17.8%）；`q6_browser_manager` 4 步 vs 3 步、工具调用 4 vs 3、Prompt Tokens 24,397 vs 15,069（+9,328，+61.9%）。
- **汇总效率**：平均步数持平（3.17 vs 3.17，两臂合计均 19 步）；平均工具调用 `code_intel` 3.33 vs `grep_only` 3.50（-0.17，-4.8%）；平均 Prompt Tokens 21,438 vs 20,070（+1,368，+6.8%），合计 128,628 vs 120,417（+8,211）；平均总 Token 21,814 vs 20,447（+1,366）；估算费用合计 $0.005168 vs $0.005104（+$0.000064，+1.25%，基本持平；逐题记录费用受网关 usage/缓存计费口径影响，与 Prompt Tokens 并非线性对应，例如 `q2` `code_intel` Token 更多但记录费用更低 $0.001349 vs $0.002061，故只报实测合计）；平均耗时 5.63s vs 3.86s（+1.77s，+45.8%），其中 `q1` 是 `code_intel` 本次首次调用，在隔离的临时索引目录里从零建索引（`codebase_search` 输出 `indexed_files=92 reparsed=92`，后续调用 `reparsed=0` 走增量），冷索引构建计入该题 8.04s；耗时同时受网关单次延迟波动影响，单次样本不作统计显著结论。
- **首轮定位命中率：两臂均 100%（6/6）**，但按新口径应理解为「第 1 步成功工具输出中已出现目标符号名或目标文件名」，不等于「第 1 步就精确给出定义」：例如 `code_intel` 的 `q4` 首轮 `codebase_search` 命中列表首位是 `forge_agent/core/scheduler.py:776-813 JobScheduler._tick`（凭目标文件名 `scheduler.py` 计命中），`q5` 首位是 `forge_agent/tools/builtin.py:2843-2921 build_default_registry`（凭 `builtin.py` 计命中），`q6` 首位是 `browser_session.py:1-112` 模块块（凭文件名计命中）；`grep_only` 的 `q6` 首个 `read_file` 只读了 `browser_session.py` 前 80 行（凭文件名命中，类定义在 1166 行，后续步才定位）。12 个 run 的最终回答全部同时满足规范相对路径（含 `path:line`）与符号名（`path_hit`、`symbol_hit`、`basename_mentioned`、`line_mentioned` 均为 12/12 True），说明新口径收紧后没有改变任何一题的判定。
- **口径与隔离变更说明（与旧报告不可逐项直接对比）**：① `first_turn_hit` 现在只统计第 1 步成功 `TOOL_RESULT.payload.output`（排除工具调用参数/请求入参、错误回显与最终回答）；② `path_hit` 只认规范相对路径（可带 `:行号`），裸文件名仅记入 `basename_mentioned` 辅助字段，不计入 `correct`；③ 运行期 `FORGE_INDEX_DIR` 指向 `tmp_root/indexes` 并在 `finally` 随临时目录删除——本次重跑后 AppData `C:\Users\17878\AppData\Roaming\ForgeAgent\indexes` 仍只有修复前遗留的 3 个孤儿库（`4c31b34db0adc85d.db` / `4e97a2faf4b06d04.db` / `b05c0fd189dc894a.db`，各 14,860,288 字节，mtime 与 SHA-256 均未变），仓库内未生成 `indexes/` 或 `.forge/`；④ 生产侧同时合入了 `code_index.py` 重构与 `repomap.py`/`symbols.py` 修复，且隔离后的索引库每次脚本运行都需在临时目录重建（旧报告的 `code_intel` 可能受益于 AppData 中已持久化的旧索引）。
- **结论**：重构修复后，`code_intel` 正确率由 5/6 恢复到 6/6（与 `grep_only` 持平），并在 `q3`/`q4`/`q5` 三题上以更少或持平步数、较低 Prompt Tokens 胜出（`q5` 改善最大，-31.9%）；但 `q1`/`q2`/`q6` 的混合检索输出仍更长，导致整体平均 Prompt Tokens 高 6.8%、平均耗时高 1.77s，平均工具调用少 4.8%、估算费用基本持平（+1.25%）。因此本次数据支持「修复后的 `code_intel` 在定位正确率上追平 `grep_only`，并在部分题目上降低步数与上下文成本」，但尚不支持「整体必然更省 Token/更快」；后续可在更大仓库、更多题目、多轮重复与冷/热索引分离计时下复验，并继续区分「首轮文件名命中」与「首轮精确定义命中」。
