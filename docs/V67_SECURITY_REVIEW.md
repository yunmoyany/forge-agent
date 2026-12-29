# ForgeAgent v0.67.0 持久化定时自治调度器与后台作业引擎安全与可靠性红队审查报告

| 项目 | 内容 |
| --- | --- |
| 分支 / 基线 | `feat/v067` @ `b5495f3`（v0.66.0）；审查对象为工作区 v0.67 未提交改动（`forge_agent/core/scheduler.py` 为新增文件） |
| 审查日期 | 2026-12-30（本地） |
| 审查对象（最终版本） | `forge_agent/core/scheduler.py`（47969 bytes / 1205 行 / mtime 2026-12-30 02:33:58 / SHA-256 `5552543377A9FB56754A2E5EF01B565405D5546A99CEA591E4A5835FDAC5307F`）、`forge_agent/storage/store.py`（136326 bytes / 3083 行 / 02:26:47 / `8A89D43E6DB7980C565BFBFA273A0C95A184EDC45EA75B2B81529689D4F6F92F`）、`forge_agent/api/server.py`（226057 bytes / 4875 行 / 02:26:21 / `3F34D770CF646CD95534057D745602BF04E2BBFEB43F524EB911893A57F305E8`）、`forge_agent/api/schemas.py`（14594 bytes / 407 行 / 02:26:21 / `1DE505A8E4F66383B0B6B65BF284690449741DF6FF8BCA085782636F2991748C`）、`forge_agent/cli.py`（96515 bytes / 2134 行 / 02:27:17 / `5AE583E534588E6933F813491172DC0DB0470FE3493086846861A72DF756E0D2`）、`forge_agent/core/ci_gate.py`（20396 bytes / 530 行 / 01:12:48 / `A68BEF44B41B2AF587712977AFD87FB48B1CA8FDCBF5C0C8BEA3AAF747290796`）、`forge_agent/core/reviewer.py`（41752 bytes / 1046 行 / 01:12:48 / `5C8A0342F1D9473DA11CC6EF6FEC1511F732ADF8078389ECDA90ABF5163A1A9A`）、`forge_agent/core/redaction.py`（既有规则 14-65）、`forge_agent/web/index.html`（465361 bytes / 8579 行 / 02:27:07，定时面板 UI 另见 `docs/V67_WEB_UI_REVIEW.md`） |
| 独立验证 | `scripts/verify_v67_security.py`（103545 bytes / 2052 行 / mtime 02:37:13 / SHA-256 `D5907A6BD90B52F392C4F9CF9DD09C88051D700A78ACD55397E803DBE3E0E15B`；不依赖 pytest，不调用真实 LLM / 外网 / 真实 MCP） |
| 最终门禁 | **34 passed / 0 failed / 0 skipped / 0 observations，EXIT=0** |
| 发现统计 | P1 = 0；P2 = 0；P3 = 2（均已由作者修复并经独立脚本复测关闭）；剩余 P3 = 0（脚本 observations 为空） |

> 结论：**v0.67.0 持久化调度器安全与可靠性验证门禁通过。** 首轮审查实测到 2 个 P3（Cron 超长数字/步长输入健壮性偏差、`next_run(after, inclusive=True)` 在带秒时间戳上回退到早于 `after` 的整分钟），均已由作者在最终版 `scheduler.py`（1205 行 / SHA-256 前缀 `5552543377A9`）修复；独立脚本最终实跑 **34 passed / 0 failed / 0 skipped / 0 observations，EXIT=0**（worktree 根、`--strict-p3`、仓库根 cwd 三种运行一致）。预算熔断、turbo 拦截、ci_review 只读、同实例/跨实例互斥、孤儿回收、stop 取消清理、双层脱敏、输入校验、REST 边界与认证、CLI 子进程、删除级联与临时目录清理全部通过。

---

## 1. 审查范围与方法

### 1.1 基线与版本轨迹

- 分支 `feat/v067`，基于 v0.66.0 `b5495f3`；本次审查覆盖工作区中 v0.67 的未提交改动。
- `scheduler.py` 在审查期间由作者持续更新：46235 bytes / 1171 行（02:27:52，首版落盘）→ 46606 bytes / 1179 行（02:29:58，`pause_job`/`resume_job` 对未知 id 抛 `JobNotFoundError`、`_execute_prompt` 增加 `run_id` 参数等）→ **47969 bytes / 1205 行（02:33:58，最终版：P3-01 超长数字/步长上限、P3-02 `inclusive=True` 带秒修复）**。
- 其余被测文件落盘后保持稳定：`store.py` 136326 bytes / 3083 行（02:26:47）、`server.py` 226057 bytes / 4875 行（02:26:21）、`schemas.py` 14594 bytes / 407 行（02:26:21）、`cli.py` 96515 bytes / 2134 行（02:27:17）、`web/index.html` 465361 bytes / 8579 行（02:27:07）；`ci_gate.py` 与 `reviewer.py` 为既有只读实现（01:12:48）。
- 本报告所有行号与实测结果均对应上表"最终版本"。最终实跑前后对 `scheduler.py`、`store.py`、`server.py`、`schemas.py`、`cli.py`、`ci_gate.py`、`reviewer.py` 七个文件做 SHA-256 校验，运行前后完全一致（前缀：`5552543377A9` / `8A89D43E6DB7` / `3F34D770CF64` / `1DE505A8E4F6` / `5AE583E53458` / `A68BEF44B41B` / `5C8A0342F1D9`），确认结果对应稳定版本。

### 1.2 测试方法

- 独立脚本，不依赖 pytest，不调用真实 LLM、不访问外网、不启动真实 MCP、不运行 live 测试，也未运行 `pytest -m "not live"`（遵循 `docs/PLAN_V63_TO_V69.md` 第 0 节铁律）。
- 全部状态落在 `tempfile.mkdtemp(prefix="forge-v67-security-")` 下（`data/`、`ws/`、`cli_cwd/`、`run_cwd/`）；脚本启动即 `os.chdir(run_cwd)`，并把 `OPENAI_API_KEY`、`FORGE_API_KEY`、`FORGE_API_TOKEN`、`FORGE_FALLBACK_API_KEY`、`DEEPSEEK_API_KEY`、`FORGE_DB_PATH`、`FORGE_ENABLE_SCHEDULER`、`FORGE_SCHEDULER_ALLOWED_ROOTS` 从环境移除；`FORGE_DATA_DIR` 与 `FORGE_PLUGIN_DATA_DIR` 指向临时 `data/`。
- 合成工作区 `ws/` 内写入最小 recipe（`v67-demo`，位于 `ws/.forge/recipes/v67-demo.yaml`）；`RecipeRegistry(ws)` 可发现 `v67-demo` 与内置 `bug-fix-verify`、`code-review`。
- 固定时钟 `T0 = 2026-12-30T12:00:00Z` 通过 `now_fn` 注入每个确定性 `JobScheduler`；通过实例级 stub 替换 `_execute_job` 返回 `JobRunOutcome` 或可控 slow / raising / leaky 处理器；预算拦截另用真实 `_execute_job` + 计数 `role_llm_factory` 验证 0 次 LLM 客户端构造。
- REST 用 `TestClient(create_app(Settings(_env_file=None, forge_db_path=..., forge_api_token=...)))` 隔离 DB；lifespan 测试通过 `FORGE_ENABLE_SCHEDULER=true` 触发 `scheduler.start()` / `stop()`；CLI 用 `python -m forge_agent.cli schedule ... --json` 子进程（cwd 为临时 `cli_cwd/`，`PYTHONPATH` 指向本 worktree，`FORGE_DB_PATH` 指向临时 `cli.db`）。
- 合成密钥在脚本运行时由片段拼接（`sk-`、`ghp_`、`Bearer`、`AKIA` 四类），报告与日志不输出完整值；对 `run_now` 返回值、持久化行与原始 SQL 行逐一断言无明文、含 `[REDACTED:` 标记。
- 每个检查独立捕获异常并记录 PASS / FAIL；任一 FAIL → EXIT 1；`--strict-p3` 且 observations > 0 → EXIT 1；否则 EXIT 0。支持 `--verbose`、`--skip-rest`、`--skip-cli`。

### 1.3 复现命令

```powershell
# 在 worktree 根目录
cd 'D:\AAAA_ai\AI_Agent项目\forge-agent\.agents\worktrees\wt-v067'
& 'D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe' scripts\verify_v67_security.py --verbose
# 可选开关：--strict-p3 / --skip-rest / --skip-cli

# 在仓库根目录（cwd 无关验证）
cd 'D:\AAAA_ai\AI_Agent项目\forge-agent'
& 'D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe' '.agents\worktrees\wt-v067\scripts\verify_v67_security.py'
```

### 1.4 最终实跑结果

| 运行 | 命令 | 结果 | 退出码 | 日志（`%TEMP%` = `C:\Users\17878\AppData\Local\Temp`） |
| --- | --- | --- | --- | --- |
| run1（脚本初版） | `--verbose` | 30 passed / 4 failed / 0 skipped / 0 observations | 1 | `v67_security_run1.log` |
| **run2（脚本修正后）** | `--verbose` | **34 passed / 0 failed / 0 skipped / 0 observations** | **0** | `v67_security_run2.log` |
| strict | `--strict-p3` | 34 passed / 0 failed / 0 skipped / 0 observations | 0 | `v67_security_strict.log` |
| repo cwd | 仓库根调用 | 34 passed / 0 failed / 0 skipped / 0 observations | 0 | `v67_security_repocwd.log` |

- run1 的 4 个失败全部是脚本自身问题，不涉及生产缺陷：① `cron.matches_semantics` 把 DOM-only 断言误写成"任意工作日匹配"（正确语义是每月 1 日匹配、周一但非 1 日不匹配）；② CLI 检查误用 `store.get_job`（应为 `store.get_scheduled_job`），导致该检查在清理前中断，并连带 `cli.invalid_inputs` 的"无残留 job"断言失败；③ 临时目录删除时进程 cwd 仍在 `run_cwd/` 内（Windows 句柄占用），删除失败。修正脚本后 run2 全绿；run1 已同时确认作者修复后的 `cron.inclusive_subminute` 与 `cron.invalid_matrix` 为 PASS。
- 最终版 run2 运行前后七文件哈希一致；运行结束无 `forge-v67-security-*` 临时目录残留（`cleanup :: temp_root_removed` PASS）；无 `forge-scheduler-loop` / `forge-scheduled-job-*` 悬挂任务（每个异步检查末尾统一断言）。

---

## 2. 发现

### 2.1 P1 / P2

无。预算熔断、turbo 拦截、ci_review 只读、互斥、孤儿回收、stop 取消、双层脱敏、REST 边界、CLI 与删除级联均按契约工作，未发现高危或中危缺陷。

### 2.2 P3-01（已修复关闭）：Cron 超长数字 / 步长输入健壮性偏差

- **位置（修复前 1179 行版本）**：`forge_agent/core/scheduler.py:163`（`_parse_value` 的 `return int(text)`）与 `:184`（`step = int(step_text)`）。
- **现象**（Python 3.11 默认 4300 位整数转换上限）：
  1. `CronSchedule("*/" + "9" * 5000 + " * * * *")`、`CronSchedule("1" + "0" * 5000 + " * * * *")`、`CronSchedule("1-" + "9" * 5000 + " * * * *")` 抛原生 `ValueError`（`Exceeds the limit (4300 digits) for integer string conversion`），不是 `ScheduleValidationError`。
  2. step 无上限：`CronSchedule("*/" + "9" * 3000 + " * * * *")` 被接受（`minutes == (0,)`）；`*/100` 同样被接受。
- **影响**：REST `create_schedule` 捕获 `(SchedulerError, ValueError)` → 仍 400；CLI 捕获 `Exception` → 仍非零退出；服务不崩溃。但违反必测矩阵"超长垃圾全部抛 `ScheduleValidationError`"。
- **复现（修复前）**：
  ```powershell
  & 'D:\AAAA_ai\AI_Agent项目\forge-agent\.venv\Scripts\python.exe' -c "import sys; sys.path.insert(0, r'D:\AAAA_ai\AI_Agent项目\forge-agent\.agents\worktrees\wt-v067'); from forge_agent.core.scheduler import CronSchedule; print(CronSchedule('*/' + '9'*3000 + ' * * * *').minutes); CronSchedule('*/' + '9'*5000 + ' * * * *')"
  ```
- **修复（最终版 1205 行）**：`scheduler.py:161` 增加 `too many digits` 检查；`:193` 增加 `if len(step_text) > 6:`；`:207` 增加 `if step <= 0 or step > max_v:`，均抛 `ScheduleValidationError`（错误消息对 token 截断到 48 字符，避免超长回显）。
- **复测**：`cron.invalid_matrix` PASS（37 个非法输入全部抛 `ScheduleValidationError`，含 3000 位 step、5000 位 step/value/range）；`cli.invalid_inputs` 中 `cron oversize step` 非零退出；`rest.boundaries` 中 `oversize cron step` → 400。

### 2.3 P3-02（已修复关闭）：`next_run(after, inclusive=True)` 在带秒时间戳上回退到早于 `after` 的整分钟

- **位置（修复前 1179 行版本）**：`forge_agent/core/scheduler.py:244`（`base = _to_utc(after).replace(second=0, microsecond=0)` 后直接按 `inclusive` 判断）。
- **现象**：`CronSchedule("0 10 * * *").next_run(2026-12-30T10:00:30Z, inclusive=True)` 返回 `2026-12-30T10:00:00Z`，早于 `after` 30 秒；`inclusive=True` 语义上不应命中已过去的整分钟。
- **影响**：低危语义边界；`create_job` / `_tick` 使用默认 `inclusive=False`，不影响调度主路径；若调用方以带秒时间戳配合 `inclusive=True` 计算"下一次"，可能得到已过去的时刻。
- **修复（最终版 1205 行）**：`scheduler.py:266-272` 先取 `after_utc = _to_utc(after)`；`if (not inclusive) or after_utc.second != 0 or after_utc.microsecond != 0: base = base + timedelta(minutes=1)`，仅当 `after` 恰在整分钟边界时才允许 `inclusive=True` 命中当前分钟。
- **复测**：`cron.inclusive_subminute` PASS（整分钟 `inclusive=True` 命中；`10:00:30` 的 `inclusive=True` 推进到次日 `10:00:00Z`；不再早于 `after`，脚本 observations 为空）。

### 2.4 其余

- 剩余 P3：0（脚本 `OBSERVATIONS: none`）。
- 说明：`*/1`、`1-31` 等"非字面 `*`"的 DOM 表达式按受限处理，与 DOW 同时受限时取并集（`scheduler.py:130-132`、`:248-254`）；这是实现明确选择的语义（只有字面 `*` 视为不受限），本次矩阵未将其列为缺陷，记录为设计说明。

---

## 3. 验证矩阵（34 项，最终版全部 PASS）

| # | 组 | 检查项 | 断言要点 | 结果 |
| --- | --- | --- | --- | --- |
| 1 | runtime | `runtime.repo_binding` | `forge_agent`、`scheduler`、`server` 模块均解析到本 worktree `wt-v067` | PASS |
| 2 | cron | `cron.valid_boundaries` | 跨天 23:59→次日 00:00；跨月 1/31→2/1；跨年 12/31→1/1；`*/15`、`5-20/5`、`10/7`；周几 0 与 7 均为周日且 `0,7` 去重；`0 0 29 2 *` 从 2023 起下一次 2024-02-29，从 2097 起跳过 2100 得 2104-02-29；`0 0 31 4 *` 不可达抛错；DOM+DOW 并集 `0 0 1 * 1`（1 日或周一匹配、周二 5 日不匹配、next 2027-01-04）；月份名 `JAN`、周几范围 `MON-FRI` | PASS |
| 3 | cron | `cron.matches_semantics` | 精确分钟/小时匹配；`+08:00` 22:30 → UTC 14:30；naive 视为 UTC；`*/15`；DOW-only 只看星期；DOM-only 每月 1 日匹配（含周一 2027-02-01）、周一非 1 日不匹配；exclusive 跳过精确命中、inclusive 命中整分钟 | PASS |
| 4 | cron | `cron.inclusive_subminute` | `inclusive=True` 整分钟命中；`after=10:00:30` 时不再回退到 10:00:00（推进到次日 10:00Z），无 observation | PASS |
| 5 | cron | `cron.invalid_matrix` | 37 个非法输入全部抛 `ScheduleValidationError`：字段数 4/6、空串/空白、分钟 60/-1、小时 24、日 0/32、月 0/13、周几 8、反向范围（含 dow 7-1）、step 0/-1/abc、`*/*`、`*/2/3`、`1-2-3`、`1,,2`、`@daily`、字段内名称错位（MON 在分钟/日、FUNDAY、FOO）、非字符串 None/123/list、5000 字符垃圾、3000 位 step、5000 位 step/value/range、`/`、尾逗号；空白规范化 | PASS |
| 6 | permission | `permission.turbo_matrix` | prompt/recipe/ci_review 三种 job_type × 5 个 turbo 变体（`turbo`/`Turbo`/` TURBO `/`TuRbO`/`\tTuRbO\n`）：create 15 次 + update 15 次全部抛 `ScheduleValidationError`，被驳回后原值保持 `default`；strict/default/auto 及 `" AUTO "`/`" Strict "` 归一化接受（18 次）；默认 `auto` | PASS |
| 7 | permission | `permission.ci_review_readonly_static` | `_execute_ci_review` 仅调 `run_ci_review`，不含 `permission_mode`/`auto_approve`/`allow_write`/`write_access`/`sandbox=`；`run_ci_review` 签名与 `ReviewerSubagent(` 调用无写权限参数；`ReviewerSubagent` 用 `_build_readonly_tools()`、`read_only_tools=set(self.tools.read_only_names())`、`plan_only=True`；白名单 6 个工具（`read_file`/`grep_search`/`glob_files`/`code_symbols`/`git_inspect`/`repo_map`）在默认注册表中全部 `read_only=True` | PASS |
| 8 | budget | `budget.matrix` | 固定 `T0`：当日 0.99/1.0 放行（stub 1 次、completed）；补 0.01 达 1.0/1.0 → `budget_blocked`（`finished_at` 非空、`error` 含 `daily_budget`、`total_tokens=0`、`cost_usd=0.0`、落库一致、`last_status=budget_blocked`、stub 0 次）；1.5/1.0 拦截；昨日 23:59:59 的 5.0 不计入（completed）；其它 job 的 5.0 不计入（completed）；自身 5.0 的 job 被拦截 | PASS |
| 9 | budget | `budget.blocked_zero_llm_factory_calls` | 真实 `_execute_job`（无 stub）+ 计数 `role_llm_factory`（被调用即抛）：当日已花 1.0/1.0 → `budget_blocked`、`daily_budget_exceeded`、factory 调用 0 次 | PASS |
| 10 | budget | `budget.max_cost_single_run` | stub 返回 completed 但 `cost_usd=0.5 > max_cost_usd=0.25` → 最终 `failed`、`error` 含 `max_cost_usd_exceeded`、`last_status=failed` | PASS |
| 11 | overlap | `overlap.same_instance` | slow stub 持锁期间第二次 `run_now` → `skipped_overlap`（`finished_at` 非空、0 tokens、0 cost、stub 仍 1 次）；放行后首个 `completed`；DB 恰为 `completed` + `skipped_overlap`；`has_running_job_run` False；完成后再次 `run_now` → `completed`（stub 2 次） | PASS |
| 12 | overlap | `overlap.cross_instance` | 同 DB 两个 `JobScheduler`：A 持 running 行期间 B.run_now → `skipped_overlap`（`finished_at` 非空、0 tokens/cost、B stub 0 次）；A 完成后 B 再跑 → `completed`；DB 状态 `completed`/`completed`/`skipped_overlap`；无 running 残留 | PASS |
| 13 | recovery | `recovery.orphans_on_start` | 3 条 running 孤儿跨 2 个 job（job A 两条、job B 一条）+ 无关 job C：`__init__` 后 `recovered_on_start=0`、孤儿仍 running；`start()` 后 `recovered_on_start=3`、3 条全部 `failed` + `interrupted_on_restart` + `finished_at` 非空、job A/B `last_status=failed`、job C 保持 None、`has_running_job_run` 全 False；二次 `start()` 同一 `_loop_task`、不重复回收；`stop()` 后 `_loop_task=None`、`_job_tasks` 空、无残留 task | PASS |
| 14 | recovery | `recovery.run_now_no_auto_recovery` | seed 孤儿后未 start 直接 `run_now` → `skipped_overlap`、stub 0 次、孤儿仍 running、`recovered_on_start=0`、`_loop_task=None`、`last_status=skipped_overlap`；显式 `recover_orphaned_runs()` 返回 1 → `failed`/`interrupted_on_restart`/`finished_at`、`last_status=failed`、`has_running_job_run` False；随后 `run_now` → `completed`（stub 1 次） | PASS |
| 15 | lifecycle | `lifecycle.due_job_auto_trigger` | `tick_seconds=0.05`，把 due job 的 `next_run_at` 改到过去：6 秒内自动触发恰好 1 次 `completed`（stub 1 次），`next_run_at` 推进到 `12:05Z`（`CronSchedule("*/5 * * * *").next_run(T0)`、> T0），`last_status=completed`；再等 0.25 秒不重复触发；`enabled=False` 的 due job 不被触发；`stop()` 后无残留 task | PASS |
| 16 | lifecycle | `lifecycle.stop_cancels_inflight` | slow stub（等待永不 set 的 Event）：后台触发后 DB 有 1 条 running、`_job_tasks` 非空；`stop()` 后该 run → `failed` + `interrupted_on_shutdown` + `finished_at` 非空、`last_status=failed`、`has_running_job_run` False、`_loop_task=None`、`_job_tasks` 空、无 `forge-scheduler*` 残留 task；再次 `start()` 时 `recovered_on_start=0`、`stop()` 再次干净 | PASS |
| 17 | lifecycle | `lifecycle.start_stop_idempotent` | `start()` 两次同一 `_loop_task`、`recovered_on_start=0`；`stop()` 两次安全；重启创建新 task；最终无残留 task | PASS |
| 18 | redaction | `redaction.synthetic_sanity` | `redact_text` 识别全部 4 类合成密钥（`sk-`、`ghp_`、`Bearer`、`AKIA`），输出含 `[REDACTED:` 且不含原值 | PASS |
| 19 | redaction | `redaction.stub_outcome` | failed 与 completed 两种 outcome 的 summary/error 注入 4 类合成密钥：`run_now` 返回值、持久化行、原始 SQL `SELECT summary,error` 均无明文且含 `[REDACTED:`；`last_status=failed`（failed 路径） | PASS |
| 20 | redaction | `redaction.store_direct` | 直接 `store.create_job_run` 与 `store.update_job_run` 写入含 4 类合成密钥的 summary/error：返回值与原始 SQL 行均已脱敏（存储层纵深防御） | PASS |
| 21 | redaction | `redaction.exception_message` | stub 抛 `RuntimeError` 且消息含 4 类合成密钥：run `failed`、`error` 保留 `RuntimeError` 前缀、无明文、含 `[REDACTED:`、`finished_at` 非空、持久化与原始 SQL 一致、`last_status=failed` | PASS |
| 22 | validation | `validation.name_workspace` | 9 个非法 name（空/空白/121 字符/`\x01`/`\n`/`\x7f`/None/123/list）与 7 个非法 workspace（不存在/文件/空/空白/None/123/list）全部抛 `ScheduleValidationError`；strip 后保存、120 字符接受、workspace 解析为绝对路径 | PASS |
| 23 | validation | `validation.payload_matrix` | 38 个非法组合全部抛 `ScheduleValidationError`：非法 job_type（shell/空/空白/None/123/`prompt;rm`）、payload 非 dict（list/str/int/bool）、空/缺失/超长 prompt（20001）、mode 非 str、read_only 非 bool、payload NaN/Infinity、70KB 超限、recipe 缺失/空/非 str/未知/params 非 dict/非 str 值、ci_review fail_on 非法、max_steps 1/13/True/str/float/0、focus 非 list/含非 str、base 非 str、instructions 非 str；12 个合法边界（prompt 20000 字符、read_only True、mode plan、recipe params、ci_review 空/`fail_on=none`/`HIGH`/max_steps 2/12/focus/base/instructions）接受；`" PROMPT "` 归一化 | PASS |
| 24 | validation | `validation.amounts_defaults` | `max_cost_usd` 与 `daily_budget_usd` 各 14 个非法值（NaN/±inf/0/0.0/-1/-0.01/`"0.25"`/`"abc"`/None/True/False/list/`10**400`）全部抛 `ScheduleValidationError`；0.01/1/2.5 接受；默认值 `max_cost_usd=0.25`、`daily_budget_usd=1.0`、`permission_mode=auto`、`enabled=True`、`last_run_at/last_status=None`、`next_run_at=12:15Z` | PASS |
| 25 | validation | `validation.update_and_unknown` | 未知/不可变 update 键（bogus/id/workspace/job_type/next_run_at/last_status/last_run_at/created_at）→ `ScheduleValidationError`；未知 id 的 update/pause/resume/run_now → `JobNotFoundError`，delete → False，get_job/get_run → None，list_runs → `[]`；合法 update 生效、改 cron 重算 `next_run_at`；pause/resume 与 enabled False→True 重算 `next_run_at`；不可达 cron/turbo/空 prompt/负预算被驳回且原 job 保持 `strict`/`updated`/2.5/`0 3 * * *` | PASS |
| 26 | persistence | `persistence.multi_job` | 3 个 job（prompt/recipe/ci_review）创建、更新、暂停、删除其一，并各自运行：全新 `SessionStore` 读到的行集合与字段完全一致；被删 job 的 runs 为 0、其余 run 保留；DDL 列集合与 `job_runs → scheduled_jobs ON DELETE CASCADE` 外键经 `PRAGMA` 验证；`job_runs` 表删除后仅剩 1 行 | PASS |
| 27 | rest | `rest.crud_lifecycle` | POST 返回完整 15 个 job 字段；list 计数一致且含新 job；GET single；PATCH name/cron/金额/mode 生效且 cron 变更重算 `next_run_at`；pause → enabled False；resume → enabled True；seed 当日 2.0/2.0 后 `run-now` → 200 `budget_blocked`（finished_at、daily_budget、0 tokens、0 cost）；`runs` 计数一致且含该 run；7 条未知 id 路由全部 404；DELETE 返回 `{"deleted": true, "id": ...}`、再 GET/DELETE 404；`job_runs` 与 `scheduled_jobs` 原始 SQL 计数均为 0 | PASS |
| 28 | rest | `rest.boundaries` | 2 个存在且越界的 workspace（`SystemRoot` 与 `tempdir/../../..`）→ 403；不存在目录 → 400；14 个非法 POST（4 字段 cron、分钟 60、不可达 31 April、5000 位 step、turbo 三种变体、空/缺失 prompt、非法 job_type、0 预算、负 max_cost、未知 recipe、控制字符 name）→ 400；PATCH turbo 三变体/不可达 cron/0 预算 → 400 且原 job 保持 auto/合法；PATCH 未知 id → 404；缺 `cron_expr`/payload 非 dict/`limit=abc` → 422 | PASS |
| 29 | rest | `rest.auth_guard` | 带 token 的应用：无 token GET/POST `/api/schedules` → 401；`Authorization: Bearer` 与 `X-Forge-Token` → 200；`/api/health` 免鉴权 200 | PASS |
| 30 | rest | `rest.lifespan_scheduler` | `FORGE_ENABLE_SCHEDULER=true`：进入 lifespan 前 scheduler 未启动；进入后 `_loop_task` 运行、`recovered_on_start=1`、孤儿 → `failed`/`interrupted_on_restart`/`finished_at`、`last_status=failed`、`GET /api/schedules` 200；退出后 `_loop_task=None`、`_job_tasks` 空、无 scheduler 线程残留；清除开关后新建 app：lifespan 不启动、不回收、`GET /api/schedules` 200 | PASS |
| 31 | cli | `cli.lifecycle` | `schedule add --json`（prompt/mode plan/default/0.5/2.0）rc=0 且 JSON 字段正确；`list --json` 含新 job；`pause --json` → enabled False；`resume --json` → enabled True 且 `next_run_at` 晚于当前 UTC；`history --json` → `[]`；`delete --json` → `{"deleted": true, "id": ...}`；list 不再含该 job；再次 delete 与 history 均非零 | PASS |
| 32 | cli | `cli.run_now_budget_blocked` | CLI 创建 daily_budget=0.5 的 job，父进程 seed 当日 0.5：`run-now --json` 退出码非零（status != completed 的既定语义），stdout 仍为 JSON：`budget_blocked`、`finished_at` 非空、`error` 含 `daily_budget`、`total_tokens=0`、`cost_usd=0.0`；`history --json` 含该 run；DB 持久化且 `last_status=budget_blocked`；随后清理删除 | PASS |
| 33 | cli | `cli.invalid_inputs` | 17 个非法调用全部非零退出且 stderr 含预期标记：turbo/Turbo/` TURBO `（forbidden/not allowed）、cron 垃圾/4 字段/不可达/5000 位 step、job_type shell、空 prompt、0 预算、nan max-cost、缺 `--cron`、未知 id 的 run-now/pause/resume/history/delete；调用前后 job 集合一致（被驳回的 add 未创建 job） | PASS |
| 34 | cleanup | `temp_root_removed` | 脚本结束后 `TMP_ROOT` 已删除（8 次重试内），无 `forge-v67-security-*` 残留；各异步检查末尾统一断言无 `forge-scheduler*` 悬挂任务 | PASS |

---

## 4. 正向设计与实现核对（最终版行号）

### 4.1 Cron（`forge_agent/core/scheduler.py:105-313`）

- 常量：`SCHEDULER_PERMISSION_MODES` 33、`JOB_TYPES` 34、`RUN_STATUSES` 35、`_CI_FAIL_ON_LEVELS` 38、`_MAX_PAYLOAD_BYTES` 39、`_MAX_PROMPT_CHARS` 40、字段规格 `_CRON_FIELD_SPECS` 65-71。
- `CronSchedule.__init__` 108-133：类型/空串/5 字段校验；`self.expr = " ".join(fields)`；`minutes/hours/dom/months/dow` 解析结果 124；`_dom_restricted`/`_dow_restricted` 仅认字面 `*`（130-132）。
- `_parse_field` 139-246：逗号列表；step 仅 1..max_v（`len(step_text) > 6` 193、`step <= 0 or step > max_v` 207）；数字位数上限（161 `too many digits`）；反向范围、空项、多斜杠/多连字符、越界均抛 `ScheduleValidationError`；dow 7→0（约 244-246）。
- `_day_matches` 248-254：DOM 与 DOW 同时受限取并集，否则 `and`；`cron_dow = (dt.weekday() + 1) % 7`。
- `matches` 256-264：UTC 转换后检查 minute/hour/month/day。
- `next_run` 266-313：`after_utc` 267；整分钟/带秒判定 271-272（P3-02 修复）；`max_year = base.year + 8` 273；逐月/逐日/逐时/逐分推进；8 年内无出现抛 `ScheduleValidationError` 310-313。

### 4.2 权限模式与只读约束

- `_validate_permission_mode` 371-383：非 str 抛；`value.strip().lower()` 仅允许 `strict`/`default`/`auto`；否则抛 `ScheduleValidationError`，错误消息含 `turbo is forbidden`（375/381）。
- `_validate_job_config` 467-501：name/workspace/job_type（`strip().lower()` 归一化）/cron/payload/金额/permission_mode 全量校验。
- `JobScheduler.update_job` 629-680：未知或不可变字段（`_UPDATABLE_JOB_FIELDS` 522-532）先抛 `ScheduleValidationError`（630-635）；不存在抛 `JobNotFoundError`（636-637）；cron 变更或 enabled False→True 重算 `next_run_at`。
- `ci_review` 只读：`_execute_ci_review` 1041-1087 仅调用 `run_ci_review`（1049-1061），未传 `permission_mode`/`auto_approve`/`sandbox=`；`ci_gate.py:376-456` `run_ci_review` 签名不含写权限参数，`ReviewerSubagent(` 构造 424-431 不传 `permission_mode`；`reviewer.py:611-649` `ReviewerSubagent` 使用 `self.tools = self._build_readonly_tools()`（637）、`read_only_tools=set(self.tools.read_only_names())`（641）、`plan_only=True`（642）；`_build_readonly_tools` 652-659 仅白名单 6 个只读工具，默认注册表中全部 `read_only=True`。
- `prompt` 审批与只读：`_execute_prompt` 1139-1205；`create_sandbox` 1148；`plan_only = bool(payload.get("read_only")) or bool(mode_obj.read_only)` 1151-1153；新建 session（title `Schedule: <name>`[:120]）1154-1157；`assemble_harness` 1162-1174 传 `require_approval_for_edits=(permission_mode != "auto")` 1172、`plan_only`、`agent_mode`、`permission_mode`；`harness.max_cost_usd = float(job["max_cost_usd"])` 1178；审批回调 `_deny` 1180-1185 恒返回未批准；`asyncio.wait_for(harness.run(..., inline_approval_resolver=_deny, run_id=run_id), timeout=self._job_timeout_s)` 1186-1194。
- `recipe`：`_execute_recipe` 1089-1137；`create_sandbox` 1101；`run_recipe(..., auto_approve=(permission_mode == "auto"))` 1116。

### 4.3 预算熔断

- `_trigger` 901-999：`day_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)` 913-915；`spent = float(store.sum_job_cost_since(job_id, day_start) or 0.0)` 916-919；`budget = float(job.get("daily_budget_usd") or 0.0)` 920；`if spent >= budget - 1e-12: return self._record_budget_blocked_run(...)` 921-922 —— 恰好等于也拦截，且在创建 running run 与调用 `_execute_job` 之前。
- `_record_budget_blocked_run` 860-899：写入 `budget_blocked` run（`started_at=finished_at=now_iso`、tokens 0、cost 0.0、summary 含 spent/budget、`error="daily_budget_exceeded"` 898），更新 job `last_status="budget_blocked"`。
- `store.sum_job_cost_since` 3040-3052：按 `job_id` + `started_at >= since_iso` 汇总，天然隔离其它 job 与昨日费用。
- 单次上限：`_trigger` 948-958 对 `status == "completed"` 且 `cost_usd > max_cost_usd + 1e-12` 降级为 `failed` 并追加 `max_cost_usd_exceeded`（954/956）。
- `role_llm_factory`：`_build_role_clients` 1002-1016；factory 提供时不产生 owned 客户端；预算拦截路径在 `_execute_job`（1018-1039）之前返回，故 factory 调用 0 次（`budget.blocked_zero_llm_factory_calls` PASS）。

### 4.4 并发互斥

- `_trigger` 902-910：先查 `self._locks.setdefault(job_id, asyncio.Lock())` 的 `lock.locked()` 或 `store.has_running_job_run(job_id)`；`async with lock:` 内再次检查 DB running 行（跨实例互斥依据）。
- `_record_overlap_run` 822-858：写入 `skipped_overlap` run（`started_at=finished_at=now_iso`、tokens 0、cost 0.0），更新 job `last_status="skipped_overlap"`、`last_run_at=now_iso`。
- `store.has_running_job_run` 3032-3038；`list_job_runs` 3011-3030（limit 归一化 1..500，`ORDER BY started_at DESC, rowid DESC`）。

### 4.5 孤儿回收与生命周期

- `recover_orphaned_runs` 721-727：调用 `store.mark_orphaned_job_runs_failed(error="interrupted_on_restart", finished_at=now)` 并返回计数；`store.mark_orphaned_job_runs_failed` 3054-3083 将所有 `running` 行置 `failed`、写入脱敏后的 error 与 `finished_at`，相关 job `last_status='failed'`。
- `start` 731-735：`_loop_task` 存活时直接返回（幂等 732-733）；否则 `self.recovered_on_start = self.recover_orphaned_runs()` 734；创建 `forge-scheduler-loop` 任务 735。
- `stop` 737-755：取 `loop_task` 并置 `self._loop_task=None`；取消 loop task 与 `_job_tasks` 中未完成任务；`await loop_task` 吞 `CancelledError`/`Exception`；`await asyncio.gather(*tasks, return_exceptions=True)`；清空 `_job_tasks`。
- `_run_loop` 757-765：`_tick()` 普通异常吞掉、`CancelledError` 重抛；`sleep(max(0.0, tick_seconds))`。
- `_on_job_task_done` 767-774：discard、cancelled 返回、取回异常。
- `_tick` 776-815：只取 `enabled=True` 的 job；无效 `next_run_at` 修复后 continue；`due_at > now_dt` 跳过；到期先 `update_scheduled_job(next_run_at=next_run(now_dt))` 推进到未来，再 `create_task(self._trigger(job_id, trigger="scheduled"))` 加入 `_job_tasks`。
- `run_now` 817-820：仅查 job 存在后 `await self._trigger(job_id, trigger="manual")`；`__init__` 与 `run_now` 均不触发回收。
- `_trigger` 取消分支 974-985：`except asyncio.CancelledError` 将 run 置 `failed`、`finished_at=now`、`error="interrupted_on_shutdown"`（981），job `last_status="failed"`，随后重抛；`stop()` 的 `gather` 等其落库完成。
- 异常分支 986-999：`except Exception` 将 `f"{type(exc).__name__}: {exc}"` 经 `redact_text` 截断 2000 后落库，job `last_status="failed"`。

### 4.6 脱敏（双层）

- Scheduler 层：`_trigger` 968-969 在 `store.update_job_run` 前对 summary（截断 4000）与 error（截断 2000）调用 `redact_text`；异常分支 988 对异常消息同样 `redact_text`。
- Store 层：`_redact_job_text` 2773-2780；`create_job_run` 2929-2970 与 `update_job_run` 2972-3001 在写入前对 `summary`/`error` 再次脱敏。
- `redaction.py:14-65` 规则：private_key、github_token（`ghp_` 等 20+ 位）、aws_key（AKIA/ASIA + 16 位）、slack、google、api_key（`sk-` 前缀 20+ 位）、bearer_token（`Bearer` + 16+ 位）、url_credentials、env_secret。

### 4.7 输入校验与存储

- `_validate_name` 327-338（非空、≤120、控制字符 `<0x20`/`0x7F` 拦截）；`_validate_workspace` 340-355（`expanduser().resolve()`、必须存在且为目录）；`_validate_positive_amount` 357-369（拦截 bool/非数值/NaN/±inf/≤0，捕获 `OverflowError`）；`_validate_payload` 386-464（dict、`json.dumps(allow_nan=False)`、64KB、recipe 存在性与 params `dict[str,str]`、prompt ≤20000 字符/mode/read_only、ci_review base/fail_on/focus/instructions/max_steps 2..12）；`_validate_job_config` 467-501。
- 未知 id：`update_job` 636-637、`pause_job` 682-691（684-685）、`resume_job` 693-710（695-696）、`delete_job` 712-713（返回 bool）、`run_now` 819、`_trigger` 902-904；`get_job` 623、`list_runs` 715、`get_run` 718 直接透传 store（未知 id 分别返回 None / `[]` / None）。
- 存储 DDL：`store.py:359-392`（`scheduled_jobs` 359-375、`job_runs` 377-390、`FOREIGN KEY(job_id) REFERENCES scheduled_jobs(id) ON DELETE CASCADE` 389、索引 `idx_job_runs_job` 392）；`create_scheduled_job` 2815-2868、`get_scheduled_job` 2870-2876、`list_scheduled_jobs` 2878-2889、`update_scheduled_job` 2891-2921（未知字段 ValueError）、`delete_scheduled_job` 2923-2927（先显式 DELETE job_runs 再 DELETE scheduled_jobs）、`create_job_run` 2929-2970、`update_job_run` 2972-3001、`get_job_run` 3003-3009、`list_job_runs` 3011-3030、`has_running_job_run` 3032-3038、`sum_job_cost_since` 3040-3052、`mark_orphaned_job_runs_failed` 3054-3083。

### 4.8 REST 与 lifespan（`forge_agent/api/server.py`）

- `scheduler = JobScheduler(store=store, settings=cfg)` 554；`app.state.scheduler = scheduler` 867。
- lifespan：`scheduler_started=False` 787；`FORGE_ENABLE_SCHEDULER` 命中 `{"1","true","yes","on"}`（strip/lower）→ `await scheduler.start()` 788-793（异常吞掉）；`finally` 中 `scheduler_started` 时 `await asyncio.wait_for(scheduler.stop(), timeout=20.0)` 807-811（`BaseException` 吞掉），之后才执行 `_do_begin_shutdown()`、reaper 取消与其它资源清理。
- 工作区边界 `_validate_schedule_workspace` 1796-1838：`_resolve_workspace_dir`（2415-2421，相对路径基于 cwd resolve，绝对路径 resolve）；不存在或非目录 → 400（1804-1805）；roots = cwd、`llm_config.default_workspace`、DB 父目录、系统临时目录、`store.list_sessions()` 的各 workspace、`FORGE_SCHEDULER_ALLOWED_ROOTS`（按 `os.pathsep` 分割，1819-1826）；`ws == root or ws.is_relative_to(root)` 均不满足 → 403（1830）。
- 路由 1840-1977：`GET /api/schedules` 1840-1843；`POST /api/schedules` 1845-1867（`_validate_schedule_workspace`、空 name 回退 `f"{job_type}-job"`、`asyncio.to_thread(scheduler.create_job, ...)`、`SchedulerError/ValueError` → 400 脱敏 detail、`PermissionError` → 403）；`GET /api/schedules/{job_id}` 1869-1877（None → 404）；`PATCH` 1879-1907（`model_dump(exclude_unset=True)` 过滤 None；`JobNotFoundError` → 404；`SchedulerError/ValueError` → 400）；`DELETE` 1909-1922（False → 404；`{"deleted": True, "id": safe_id}`）；`POST .../pause` 1924-1936；`/resume` 1938-1950；`/run-now` 1952-1964（直接 `await scheduler.run_now(job_id)`）；`GET .../runs` 1966-1977（job 不存在 404；`safe_limit=max(1, min(200, int(limit)))`；返回 `{"job_id", "runs", "count"}`）。
- Schema：`ScheduleCreateRequest` `schemas.py:388-397`（`cron_expr` 必填，`payload` 默认 `{}`，默认 `max_cost_usd=0.25`、`daily_budget_usd=1.0`、`permission_mode="auto"`）；`ScheduleUpdateRequest` 400-407（全 Optional，无 workspace 字段）。
- 认证/Host/CSRF 中间件为既有实现；本次 `rest.auth_guard` 复核新路由 `/api/schedules*` 在带 token 时受保护（无 token 401、Bearer / X-Forge-Token 200、`/api/health` 豁免）。

### 4.9 CLI（`forge_agent/cli.py`）

- `schedule_app` 62-63 注册为 `schedule` 子命令。
- `_schedule_runtime` 1813-1823：每次新建 `SessionStore(get_settings().resolved_db_path())` 与 `JobScheduler(store, settings=cfg)`，不 `start()`、不回收孤儿。
- `_schedule_fail` 1826-1832：`redact_text` 后写 stderr 并 `typer.Exit(code=1)`；`_schedule_parse_params` 1855-1863。
- 命令：`add` 1885-1941（选项含 `--name/-n`、`--workspace/-w`、`--cron/-c`、`--type/-t`、`--prompt`、`--mode`、`--recipe`、`--param`、`--base`、`--fail-on`、`--max-steps`、`--focus`、`--instructions`、`--permission-mode`、`--max-cost`、`--daily-budget`、`--enabled/--paused`、`--json`）；`list` 1944-1983；`run-now` 1986-2024（`status != "completed"` 时先输出 JSON 再 `raise typer.Exit(code=1)` 2024）；`pause` 2027-2043；`resume` 2046-2062；`history` 2065-2111；`delete` 2114-2130。

### 4.10 持久化与删除级联

- `scheduled_jobs` 15 列（id/name/workspace/cron_expr/job_type/payload_json/enabled/max_cost_usd/daily_budget_usd/permission_mode/next_run_at/last_run_at/last_status/created_at/updated_at）；`job_runs` 11 列（id/job_id/status/started_at/finished_at/session_id/exit_code/total_tokens/cost_usd/summary/error）；`_row_to_scheduled_job` 返回 `payload` dict 与 bool/float 类型；`delete_scheduled_job` 显式删除子表行并依赖 `PRAGMA foreign_keys=ON` 的 CASCADE 双保险。
- `persistence.multi_job` 实测：全新 `SessionStore` 与写入方读到的行集合与字段逐项相等；被删 job 的 runs 为 0、其它 run 保留；`PRAGMA table_info` 列集合与 `PRAGMA foreign_key_list(job_runs)` 的 `ON DELETE CASCADE` 均通过。

---

## 5. 覆盖限制与未测项

- 未调用真实 LLM、未访问外网、未启动真实 MCP、未运行任何 live 测试，也未运行 `pytest -m "not live"`；`_execute_job` 的执行结果由确定性 stub 注入；`role_llm_factory` 仅用于验证预算拦截时 0 次调用，未验证真实多角色 LLM 客户端构建与关闭。
- 未对 `_execute_ci_review` / `_execute_recipe` / `_execute_prompt` 做真实执行器端到端（真实 `run_ci_review`、真实 `run_recipe`、真实 `harness.run`、Docker sandbox、真实审批流）；ci_review 只读性由源码静态断言 + `reviewer.py` 运行时工具属性（6 个内置工具 `read_only=True`）验证；prompt 的审批回调 `_deny`、`plan_only`、`require_approval_for_edits`、`max_cost_usd` 与 `wait_for` 由源码核对。
- 未测 `web/index.html` 定时自动化面板的渲染与交互（由 `docs/V67_WEB_UI_REVIEW.md` 覆盖）。
- 未做多进程并发 / 崩溃窗口 / SQLite 锁竞争压测：本次互斥覆盖单进程内同实例并发与两个 `JobScheduler` 实例共享同一 DB 的跨实例场景（依据 `has_running_job_run`），未覆盖多进程同时 `_tick` 的竞态窗口、删除在途 job 与 run 落库的竞态、磁盘满 / 只读 DB 等故障注入。
- `stop()` 的取消范围覆盖后台循环创建的 `_job_tasks` 与 loop task；未覆盖外部直接 `asyncio.create_task(scheduler.run_now(...))` 的取消语义（`run_now` 由调用方持有任务）。
- 未测 `FORGE_SCHEDULER_ALLOWED_ROOTS` 白名单的放行效果（只测默认 roots 下的越界 403 与缺失 400）；Windows 主机上 `/etc` 不存在，越界用例实际为 `SystemRoot` 与 `tempdir/../../..`（`C:\Users`）两项，Linux 下 `/etc` 会自动进入用例列表。
- 未测 Windows 服务/计划任务、长路径、只读文件系统、真实 CLI 对 completed 作业的 `run-now`（会走真实执行器）；CLI `run-now` 仅以 `budget_blocked` 作业验证（避免真实 LLM 调用）。
- `--skip-rest` / `--skip-cli` 开关未在最终门禁中启用（最终实跑为完整 34 项）。

---

## 6. KV-Cache 与安全约束核对

- **KV-Cache**：定时 `prompt` 作业在 `_execute_prompt` 中通过 `store.create_session` 新建独立 session（title `Schedule: <name>`[:120]，1154-1157），再经 `assemble_harness` 组装独立 harness；调度器不会向既有会话的 `messages[0]`、`messages[1]` 或 `tools` 数组注入内容，也未在会话中途增删工具。`ci_review` 走独立 `ReviewerSubagent` 只读工具集；`recipe` 走 `run_recipe` 既有流程。本次审查未对运行期 KV-Cache 做逐字节动态验证（属总体测试范围），静态上未发现调度器破坏静态前缀的路径。
- **权限**：`permission_mode` 仅 `strict`/`default`/`auto`（`scheduler.py:33`、`:371-383`）；任何大小写/空白 turbo 变体在 create/update/REST/CLI 全部拦截；`prompt` 的 `require_approval_for_edits=(mode != "auto")`（1172），`_deny` 审批回调恒不批准（1180-1185），`plan_only` 由 `payload.read_only` 或 mode 的 `read_only` 决定（1151-1153）；`recipe` 仅 `auto` 模式 `auto_approve=True`（1116）；`ci_review` 恒只读（`plan_only=True`、只读工具白名单、无写权限参数）。
- **预算**：日预算在 `_trigger` 创建 running run 与调用 `_execute_job` 之前判定（921-922），拦截时 `_execute_job` 0 次、`role_llm_factory` 0 次、tokens 0、cost 0；`sum_job_cost_since` 按 job + 当日起点隔离；单次超 `max_cost_usd` 降级 `failed` + `max_cost_usd_exceeded`。
- **互斥**：同实例 `asyncio.Lock` + DB running 行双重检查；跨实例以 DB `has_running_job_run` 为准，冲突落 `skipped_overlap` 且 `finished_at` 非空、0 tokens/cost。
- **回收/取消**：`start()` 幂等并回收所有 running 孤儿为 `failed`/`interrupted_on_restart`；`stop()` 取消后台任务并落 `failed`/`interrupted_on_shutdown`；`__init__` 与 `run_now` 不自动回收。
- **脱敏**：scheduler 落库前与 store 写入时双层 `redact_text`；本次对 `run_now` 返回值、持久化行、原始 SQL 行、异常消息四路验证 `sk-`/`ghp_`/`Bearer`/`AKIA` 四类合成密钥均无明文。
- **REST/CLI**：越界 workspace 403、缺失 400、非法 400、未知 404、schema 错误 422；token 保护覆盖 `/api/schedules*`；CLI 非法输入非零退出且不产生 job；`run-now` 对非 completed 状态退出码 1 但 stdout 仍输出完整 JSON。
- **存储**：`scheduled_jobs` / `job_runs` DDL 列齐全、外键 `ON DELETE CASCADE`、删除 job 后 runs 无残留；`list_job_runs` limit 归一化；`payload` 以 JSON 存储并回读为 dict。

---

## 7. 结论与门禁建议

- **最终结论：PASS。** 最终版（`scheduler.py` 1205 行 / SHA-256 前缀 `5552543377A9`，其余被测文件见版本表）独立验证 **34 passed / 0 failed / 0 skipped / 0 observations，EXIT=0**；`--strict-p3` 与仓库根 cwd 复跑一致；运行前后七文件哈希一致，无临时目录/后台任务残留。
- **发现处置**：P1 = 0、P2 = 0；P3-01（Cron 超长数字/步长）与 P3-02（`inclusive=True` 带秒回退）均已由作者修复并经独立脚本复测关闭；剩余 P3 = 0。
- **建议**：可合入 v0.67.0。非阻塞后续：为多进程同时 `_tick` / 删除在途 job 的竞态窗口补压力测试；为真实 `_execute_ci_review` / `_execute_recipe` / `_execute_prompt` 执行器补 live 端到端验收（由 live 测试套件覆盖）；在 Linux CI 复跑本脚本以覆盖 `/etc` 越界用例与 POSIX 文件权限；为 `*/1` 等非字面 `*` 的 DOM 表达式语义在文档中写明；将 `cron.inclusive_true_subminute` 的边界语义固化为单元测试。
