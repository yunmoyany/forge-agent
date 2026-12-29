# v0.69.0 定向对比：grep-only vs codebase_search + repo_map + code_symbols（真实云端 API）

- 运行时间（UTC）：2026-12-29T19:24:13.080989+00:00 → 2026-12-29T19:25:03.539461+00:00
- 模型：`deepseek-v4.1-flash-1214`（temperature=0.0，真实阿里云网关；不使用离线桩）
- 工具面：`grep_only` = grep_search, read_file；`code_intel` = codebase_search, repo_map, code_symbols, read_file
- 预算：max_steps=6，max_token_budget=0，每题独立会话，只读工作区快照（`forge_agent/` 临时副本）

## 汇总

| 指标 | grep_only | code_intel | Δ (code_intel − grep_only) |
|---|---:|---:|---:|
| 正确题数 / 题数 | 6/6 | 5/6 | -1 |
| 定位正确率 | 100.0% | 83.3% | -16.7pp |
| 首轮定位命中率 | 100.0% | 83.3% | -16.7pp |
| 平均步数 | 3.33 | 3.83 | +0.50 |
| 平均工具调用数 | 3.50 | 4.50 | +1.00 |
| 平均 Prompt Token | 20174 | 31622 | +11448 |
| Prompt Token 合计 | 121043 | 189729 | +68686 |
| 平均总 Token | 20572 | 32161 | +11590 |
| 估算费用合计 (USD) | $0.004516 | $0.007100 | $+0.002584 |
| 平均耗时 (s) | 3.85 | 4.54 | +0.69 |

口径说明：
- **正确** = 最终回答同时包含期望相对路径（或其文件名）与期望符号名；`line_mentioned` 仅记录回答是否提到定义行号，不计入正确率。
- **首轮定位命中** = 仅统计第 1 步内模型的首个工具调用参数与工具输出（不含最终回答）：其中是否已出现目标符号名或目标文件名。
- **Prompt Token** 取自 harness `RunResult.prompt_tokens`（真实网关 usage 汇总），包含每步重发的上下文；不估算、不外推。
- 每个 (题目, 工具面) 组合使用独立 session；两臂共享同一工作区副本与同一模型客户端配置。

## 逐题明细

| 题目 | 期望位置（符号@行） | grep_only 结果/步数/Prompt Tokens/首轮命中 | code_intel 结果/步数/Prompt Tokens/首轮命中 | code_intel 工具 |
|---|---|---|---|---|
| `q1_sanitize_value` | `forge_agent/core/audit.py:112` `_sanitize_value` | PASS / 3 / 12997 / Y | PASS / 3 / 17397 / Y | code_symbols, codebase_search, read_file |
| `q2_audit_append` | `forge_agent/storage/store.py:3119` `append_audit_entry` | PASS / 3 / 25115 / Y | PASS / 4 / 45979 / Y | code_symbols, codebase_search, read_file |
| `q3_validate_remote_url` | `forge_agent/core/remote_client.py:117` `validate_remote_url` | PASS / 3 / 12421 / Y | PASS / 3 / 19350 / Y | code_symbols, codebase_search, read_file |
| `q4_cron_schedule` | `forge_agent/core/scheduler.py:105` `CronSchedule` | PASS / 3 / 16358 / Y | PASS / 4 / 32255 / Y | code_symbols, codebase_search, read_file |
| `q5_codebase_search_handler` | `forge_agent/tools/builtin.py:1828` `_codebase_search` | PASS / 4 / 31944 / Y | MISS / 6 / 54094 / N | code_symbols, codebase_search, read_file |
| `q6_browser_manager` | `forge_agent/core/browser_session.py:1166` `BrowserSessionManager` | PASS / 4 / 22208 / Y | PASS / 3 / 20654 / Y | code_symbols, read_file, repo_map |

## 边界与限制

- 本题集仅 6 道定位题（3 道显式符号题 + 3 道概念/职责题），衡量的是**单仓库定位阶段**的步数、Prompt Token 与首轮命中，不代表完整任务成功率。
- `code_symbols` 在本实验中主要走 AST definitions/callers 路径；未启用需要外部语言服务器进程的 hover/definition 模式。
- `grep_only` 臂不含 `glob_files`、`repo_map`、`codebase_search`、`code_symbols`；`code_intel` 臂不含 `grep_search`。两臂均仅可读工具。
- 结果来自单次运行（temperature=0.0），无多次重复采样；不将本表外推为统计显著结论。

## 结论与解读（如实披露负向结果）

- **定位正确率**：`grep_only` 6/6（100%），`code_intel` 5/6（83.3%）。`code_intel` 在 `q5_codebase_search_handler` 上达到 `max_steps_exceeded`（6 步 / 9 次工具调用 / 54,094 Prompt Tokens），最终回答为 `Stopped: reached maximum step limit (6).`，未给出目标文件与符号。该题首轮工具调用把工具名 `codebase_search` 当作符号名查询定义，且 `codebase_search` 首轮命中 `forge_agent/core/code_index.py` 等文件，未在第 1 步直接暴露目标 `_codebase_search` 定义。
- **平均步数与工具调用**：`code_intel` 平均 3.83 步 / 4.50 次工具调用，高于 `grep_only` 的 3.33 步 / 3.50 次（+0.50 步 / +1.00 次）。仅 `q6_browser_manager` 一题 `code_intel` 更快更省（3 步 / 20,654 Prompt Tokens，对比 `grep_only` 4 步 / 22,208 Prompt Tokens）；`q1`、`q3` 步数持平但 Token 更高；`q2`、`q4` 步数与 Token 均更高。
- **Prompt Token 消耗**：`code_intel` 平均 31,622 vs `grep_only` 20,174（+11,448 / +56.7%），合计 189,729 vs 121,043。主要原因是混合工具返回的代码片段、符号摘要与索引输出更长，每步重发上下文成本随之上升；在本仓库规模（`forge_agent/` 92 个索引文件）与 6 步预算下，语义工具的输出体量抵消了检索精度收益。
- **首轮定位命中率**：`grep_only` 100%（6/6）vs `code_intel` 83.3%（5/6），差异全部来自 `q5`。显式符号题（`q1`/`q3`）两臂均能在第 1 步命中；概念题（`q2`/`q4`/`q6`）两臂也均在第 1 步命中，但 `code_intel` 随后仍需额外读取确认，说明「首轮命中」与「最终收敛步数/Token」并不同向。
- **结论**：在这组 6 题、6 步预算、`forge_agent/` 仓库快照的真实 API 对比中，`grep_only` 在正确率、步数与 Prompt Token 上均优于 `code_intel`；本实验不支持「接入 `codebase_search` + `repo_map` + `code_symbols` 必然降低定位成本」的假设。后续应在更大仓库、更多题目、更高步数预算与多轮重复下复验，并优先治理检索输出长度与符号名归一化（如工具名 `codebase_search` 对应处理函数 `_codebase_search`）。
