# ForgeAgent × Terminal-Bench 外部能力评测报告（30 题精选集）

> 评测日期：2026-12-29  
> 评测执行机：腾讯云 `tx4c4g`（OpenCloudOS 9.6，4 vCPU / 3.6 GiB 内存，Docker 29.7.0）  
> 被测模型：`deepseek-v4.1-flash-1214`（阿里云千问 OpenAI 兼容网关 `maas.qianwenaiapi.com/compatible-mode/v1`）  
> 评测器版本：Harbor `0.32.0`（官方隔离 Docker 环境 + 各题原生 `tests/test.sh` 隐藏判分）

---

## 1. 核心结论

> **2026-12-29 干净零宿主挂载隔离正式重跑（`forge_tb30_clean_v2`，推荐引用口径）**：在完成第 6.5 节全部 6 项内核/桥接修复并改用**零宿主目录挂载**（`compose-overlay-isolated.yaml` + `--ve` 仅 Verifier 阶段注入镜像）后，全量 30 题一次性单跑取得 **Pass@1 = 28/30（93.3%）**，整体 KV-Cache 命中率 **98.32%**（759 次热请求 **0 次静态前缀击穿**），估算总 API 费用 **$0.7006（约 ¥5）**，全部审计指标归零（`hook_errs=0`、`denied=0`、`mount_hits=0`、`budget_exceeded=0`、容器文件工具崩溃 `=0`）。详见 [第 1.5 节](#15-干净零宿主挂载隔离正式重跑forge_tb30_clean_v2--2830--933)。

以下 1～6 节同步保留早期 Run A / Run B 历史对照与审计排查全过程，不做覆盖篡改：

1. **早期 Run A（修复前，含 80 万累计 Token 硬顶与宿主机挂卷）：25/30（83.3%）**。分母包含全部 30 题（含 2 道验证器超时题，不做剔除；Harbor 终端表格的 Mean 会剔除异常题，本报告统一按 `reward==1.0 题数 / 全部题数` 统计）。
2. **强项高度集中且稳定**：干净隔离 v2 中系统管理 **4/4（100%）**、安全 **4/4（100%）**、数据处理 **3/3（100%）**、调试 **2/2（100%）**、科学计算 **1/1**、数据查询 **1/1**、机器学习 **1/1**、数学 **1/1**、easy 难度 **2/2（100%）**、medium 难度 **22/23（95.7%）**、hard 难度 **4/5（80.0%）**。
3. **缓存与成本控制极佳**：干净隔离 v2 累计总 Token **34,262,592**，其中未缓存输入仅 **559,480**、有效 Token（未缓存输入+输出）**1,506,944**，整体 KV-Cache 命中率 **98.32%**（较 Run A 96.51% 再升 +1.81pp），估算总 API 成本仅 **$0.7006（约 ¥5）**；平均 **26.3 步**、中位数耗时 **152.75s**（均耗 335.86s）。
4. **严禁将不同轮次混算成统一 Pass@1**：早期 Run A（25/30 = 83.3%）、定向补测 Run B（4/5）与修复后的干净隔离全量单跑 `forge_tb30_clean_v2`（**28/30 = 93.3%**）分开留档，严格各自按 `通过题数 / 全量 30 题` 独立口径披露。

---

## 1.5 干净零宿主挂载隔离正式重跑（`forge_tb30_clean_v2` · 28/30 = 93.3%）

在修复 [0428890](https://github.com/yunmoyany/forge-agent/commit/0428890) 的 6 项工程问题（`remote_filesystem` 远端守卫、容器内 `allow_container_secrets`、无 Python 容器 POSIX 文件工具回退、`budget_counts_cached_tokens=False`、`step_budget_guard`、`reraise_cancelled=True`）并将验证器镜像改为**零宿主目录挂载**（`compose-overlay-isolated.yaml` 仅加 `host.docker.internal`，`INSTALLER_DOWNLOAD_URL` / `UV_PYTHON_INSTALL_MIRROR` / `UV_INDEX_URL` 仅通过 Harbor `--ve` 在 Verifier 阶段注入，Agent 阶段对宿主机零可见）后，对全部 30 题一次性统一重跑：

### 修复前后与隔离审计对比（30 题全量单跑）

| 指标 | 早期 Run A（修复前） | **干净隔离 v2（`forge_tb30_clean_v2`）** |
|---|---:|---:|
| **严格单次统一 Pass@1** | 25 / 30（83.3%） | **28 / 30（93.3%，+10.0pp）** |
| 按难度（easy / medium / hard） | 2/2 · 20/23 · 3/5 | **2/2 (100%) · 22/23 (95.7%) · 4/5 (80.0%)** |
| 整体 KV-Cache 命中率 / 热请求前缀击穿 | 96.51% / - | **98.32% / 0 次（0 / 759）** |
| 累计总 Token / 有效 Token（未缓存输入+输出） | 11,504,626 / - | **34,262,592 / 1,506,944**（未缓存输入 559,480） |
| 估算总 API 费用（30 题合计） | $0.4064 | **$0.7006（约 ¥5）** |
| 平均步数 / 中位耗时（均耗） | 19.3 步 / 156.4s (192.9s) | **26.3 步 / 152.75s (335.86s)** |
| `PostToolUse` 宿主机误报（`hook_errs`） | 77 | **0** |
| `SecurityPolicyHook` 容器误拦（`denied`） | 14 | **0** |
| `/root/bench` 宿主机挂载泄露（`mount_hits`） | 多题 | **0** |
| `budget_exceeded` 缓存误计截断 | 8 题 | **0** |
| 容器文件工具崩溃（无 Python 镜像等） | 6 题崩溃 | **0 崩溃**（2 次常规模型调用报错：1 次幻觉工具名、1 次 `old_text` 未匹配） |

> **透明边界披露**：
> - 此前最难/双轮失败的 5 题本次**全部通过**，其中 `gcode-to-text`（59 步、545.37s、`completed`）、`llm-inference-batching-scheduler`（63 步、655.20s、`completed`）、`extract-elf`（14 步、147.78s、`completed`）、`multi-source-data-merger`（7 步、36.09s、`completed`）均干净完赛；
> - `model-extraction-relu-logits` 在 **888.98s / 900s** 正常 `completed` 通过（因超过 93% 阈值被报告脚本保守标注 `timeout`，实际无超时异常）；
> - `schemelike-metacircular-eval` 在 **2400.04s** 触发 `AgentTimeoutError`（`n_exceptions=1`，超时异常如实上抛不再被吞），超时前已完成落盘并通过官方验证器（`PASS (timeout)`）；严格无异常完赛口径为 `27/30（90.0%）`，全量 30 题统一 Pass@1 为 **`28/30（93.3%）`**；
> - 仅剩 2 题未过且均正常 `completed` 结束，属于单条业务断言细节：`cancel-async-tasks`（5/6 子测试通过，仅 `test_tasks_cancel_above_max_concurrent` 漏打印 `Cleaned up.`）与 `large-scale-text-editing`（4/5 子测试通过，宏输出与预期文件等价，仅 `test_apply_macros_well_formed` 缺字面量 `:wq` 或 `:x`）。

### 干净隔离 v2 逐题明细（30 题全量）

| 题目 | 结果 | 类别 / 难度 | 步数 | 工具调用 | 总 Token | 有效 Token | 缓存命中率 | Agent 耗时(s) | 说明 |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `break-filter-js-from-html` | PASS | security / medium | 9 | 9 | 55,304 | 6,408 | 95.0% | 30.43 | passed |
| `cancel-async-tasks` | **FAIL** | software-engineering / hard | 14 | 15 | 299,753 | 31,913 | 97.2% | 151.55 | 5/6 通过；仅 `test_tasks_cancel_above_max_concurrent` 失败 |
| `cobol-modernization` | PASS | software-engineering / easy | 41 | 42 | 2,333,089 | 108,897 | 98.4% | 413.95 | passed |
| `configure-git-webserver` | PASS | system-administration / hard | 28 | 31 | 419,624 | 28,776 | 97.4% | 183.42 | passed |
| `db-wal-recovery` | PASS | file-operations / medium | 11 | 12 | 65,991 | 10,119 | 91.7% | 29.68 | passed |
| `extract-elf` | PASS | file-operations / medium | 14 | 20 | 287,795 | 35,123 | 96.4% | 147.78 | passed |
| `fix-git` | PASS | software-engineering / easy | 14 | 20 | 94,406 | 11,014 | 92.0% | 27.92 | passed |
| `gcode-to-text` | PASS | file-operations / medium | 59 | 59 | 3,715,531 | 155,147 | 98.4% | 545.37 | passed |
| `git-leak-recovery` | PASS | software-engineering / medium | 9 | 14 | 55,976 | 9,448 | 89.9% | 25.34 | passed |
| `git-multibranch` | PASS | system-administration / medium | 44 | 52 | 874,271 | 43,871 | 97.6% | 176.88 | passed |
| `headless-terminal` | PASS | software-engineering / medium | 56 | 55 | 2,026,065 | 76,561 | 98.3% | 806.39 | passed |
| `kv-store-grpc` | PASS | software-engineering / medium | 25 | 27 | 186,334 | 16,926 | 95.4% | 648.99 | passed |
| `large-scale-text-editing` | **FAIL** | file-operations / medium | 22 | 29 | 538,251 | 46,219 | 98.3% | 1055.73 | 4/5 通过；仅 `test_apply_macros_well_formed` 缺 `:wq`/`:x` |
| `llm-inference-batching-scheduler` | PASS | machine-learning / hard | 63 | 64 | 4,194,202 | 126,170 | 98.8% | 655.20 | passed |
| `log-summary-date-ranges` | PASS | data-processing / medium | 13 | 14 | 91,082 | 9,546 | 94.2% | 33.88 | passed |
| `merge-diff-arc-agi-task` | PASS | debugging / medium | 16 | 17 | 149,609 | 17,321 | 95.3% | 124.60 | passed |
| `model-extraction-relu-logits` | PASS (near-timeout) | mathematics / hard | 60 | 60 | 5,941,621 | 162,677 | 99.1% | 888.98 | passed（`status=completed`，888.98s/900s 无异常） |
| `modernize-scientific-stack` | PASS | scientific-computing / medium | 15 | 23 | 165,588 | 18,772 | 93.0% | 52.29 | passed |
| `multi-source-data-merger` | PASS | data-processing / medium | 7 | 7 | 47,356 | 8,700 | 93.7% | 36.09 | passed |
| `nginx-request-logging` | PASS | system-administration / medium | 13 | 15 | 95,246 | 11,406 | 93.0% | 160.76 | passed |
| `openssl-selfsigned-cert` | PASS | security / medium | 14 | 13 | 73,228 | 10,060 | 92.5% | 31.92 | passed |
| `polyglot-c-py` | PASS | software-engineering / medium | 17 | 17 | 317,375 | 26,559 | 98.1% | 153.96 | passed |
| `pypi-server` | PASS | software-engineering / medium | 28 | 38 | 405,529 | 30,233 | 96.0% | 337.55 | passed |
| `regex-log` | PASS | data-processing / medium | 10 | 10 | 243,962 | 32,570 | 98.6% | 143.85 | passed |
| `sanitize-git-repo` | PASS | security / medium | 43 | 46 | 1,347,430 | 62,310 | 97.0% | 232.00 | passed |
| `schemelike-metacircular-eval` | PASS (timeout) | software-engineering / medium | 64 | 65 | 8,389,119 | 286,143 | 99.1% | 2400.04 | passed（`AgentTimeoutError`，超时前已交付并通过验分） |
| `sparql-university` | PASS | data-querying / hard | 12 | 12 | 124,264 | 15,464 | 92.9% | 81.93 | passed |
| `sqlite-db-truncate` | PASS | debugging / medium | 9 | 9 | 102,700 | 23,340 | 88.3% | 69.11 | passed |
| `sqlite-with-gcov` | PASS | system-administration / medium | 50 | 62 | 1,540,030 | 71,294 | 97.3% | 408.32 | passed |
| `vulnerable-secret` | PASS | security / medium | 9 | 12 | 81,861 | 13,957 | 86.3% | 22.00 | passed |

---

## 2. 集成架构与防污染措施

- 集成代码：`integrations/harbor_bridge/forge_harbor_agent.py`（`ForgeAgentHarborAgent`，继承 Harbor `BaseAgent` 外部 Agent 模式）。
- 运行方式：ForgeAgent 原生生产 `AgentHarness`（Loop、`ContextManager` 动态上下文压缩、Doom-loop/Stuck 护栏、SQLite Trace/Usage 记录、`RuntimeLLMConfig` 路由与重试）运行在宿主机 `harbor-venv` 中。
- 工具桥接：所有操作通过 Harbor `environment.exec` 落到题目容器内部执行，不使用宿主机文件路径直接读写容器文件：
  - `run_bash` 直接复用 ForgeAgent 内置同名工具 handler，底层 `SandboxBackend` 代理到 `environment.exec`（并加 `asyncio.wait_for` 超时兜底）。
  - `read_file` / `write_file` / `edit_file` / `multi_edit` / `grep_search` / `glob_files` 保持与内置工具**相同的名称与 JSON Schema**，由容器内 Python 脚本执行并返回结构化 JSON（编辑类返回 unified diff，非唯一 `old_text` 拒绝覆盖，`multi_edit` 原子失败回滚）。
- 防泄题与防作弊：
  - 显式注销 `web_fetch` 等联网检索工具，要求模型仅基于本地工作区解题。
  - 不向模型暴露 `tests/`、`solution/`、`task.toml` 中的 oracle 脚本；测试只在 Agent 结束后由 Harbor 官方验证器执行。
  - 文件工具不设 `workspace_root` 沙箱白名单（因为 Terminal-Bench 部分系统运维题需改 `/etc/nginx`、`/usr/sbin` 等系统路径），所有改动均在每题独立 Docker 容器内，跑完销毁。
  - Harbor 容器网络/超时策略保持原生默认。

---

## 3. 评测基建问题排查与修复记录（不改测试断言）

首轮跑 `oracle` 官方参考解时发现 2/2 得 0 分，逐层排查后确认三处纯环境/网络问题并全部在不修改题目测试文件与判分逻辑的前提下修复：

1. **GitHub Releases 容器内下载超时（~135s）**  
   几乎所有 `tests/test.sh` 都通过 `curl -LsSf https://astral.sh/uv/0.9.5/install.sh | sh` 安装 `uv`，安装脚本再请求 `github.com/astral-sh/uv/releases/...`，在容器内超时断流。  
   修复：在宿主机下载官方 `uv` 0.9.5 tar 包并用 `python3 -m http.server 18765` 提供本地 HTTP 服务，通过 Harbor `--extra-docker-compose` 注入 `INSTALLER_DOWNLOAD_URL=http://host.docker.internal:18765`。验证器耗时从 ~135s 降至 10–30s。
2. **Python 3.13 运行时与公共依赖预置**  
   78/80 个测试脚本固定 `uvx -p 3.13 ...`（部分 Ubuntu 24.04 镜像系统 Python 仅 3.12）。通过宿主机预装 `cpython-3.13.18` 并将 `UV_PYTHON_INSTALL_DIR` 与 `UV_CACHE_DIR` 挂载到容器内相同路径（兼容绝对软链接），避免容器内下载 Python 运行时。
3. **容器内 `uv` 访问默认 PyPI 源下载卡死（VerifierTimeoutError 900s）**  
   Run A 中 `multi-source-data-merger` 的 Agent 仅用 25 秒完成并正常退出，但验证器执行 `uvx -w pandas==2.3.3 -w pyarrow==22.0.0 ...` 时卡满 900 秒超时（oracle 在该题同样 `VerifierTimeoutError`）。排查 `uv -v` 日志确认：`uv`（Rust reqwest）在容器内从 `files.pythonhosted.org` 拉取 `pyarrow`（45.5MB）/ `numpy` 时吞吐为 0，而同容器 Python `urllib` 下载正常。  
   修复：在 Compose overlay 注入 `UV_INDEX_URL` / `UV_DEFAULT_INDEX` 指向腾讯云 HTTPS PyPI 镜像 `https://mirrors.cloud.tencent.com/pypi/simple`。切换后同样依赖在容器内 **2.77s** 安装完成。所有 9 种测试依赖组合均已预暖缓存。

---

## 4. Run A 详细结果（30 题统一预算 Pass@1 = 83.3%）

统一参数：`max_steps=80`、`max_token_budget=800,000`、`compact_threshold_tokens=0`（动态上下文窗口压缩）、`doom_loop_threshold=4`、`tool_output_max_chars=16000`；并发 `-n 3 --n-concurrent-agents 2`；题目超时遵循各题 `task.toml` 原生值（多数 900s，个别 1800s）。所有镜像在测试前已通过 oracle 预检预热缓存。

### 4.1 按难度

| 难度 | 通过 / 总数 | 通过率 |
|---|---:|---:|
| easy | 2/2 | 100.0% |
| medium | 20/23 | 87.0% |
| hard | 3/5 | 60.0% |
| **合计** | **25/30** | **83.3%** |

### 4.2 按类别

| 类别 | 通过 / 总数 | 通过率 |
|---|---:|---:|
| software-engineering | 9/9 | 100.0% |
| system-administration | 4/4 | 100.0% |
| security | 4/4 | 100.0% |
| debugging | 2/2 | 100.0% |
| scientific-computing | 1/1 | 100.0% |
| data-querying | 1/1 | 100.0% |
| data-processing | 2/3 | 66.7% |
| file-operations | 2/4 | 50.0% |
| machine-learning | 0/1 | 0.0% |
| mathematics | 0/1 | 0.0% |

### 4.3 逐题明细

| 题目 | 结果 | 类别 / 难度 | 步数 | 工具调用 | 总 Token | 缓存命中率 | Agent 耗时(s) | 结束状态 / 失败说明 |
|---|---|---|---:|---:|---:|---:|---:|---|
| `break-filter-js-from-html` | PASS | security / medium | 11 | 12 | 101,906 | 95.2% | 65.3 | completed |
| `cancel-async-tasks` | PASS | software-engineering / hard | 19 | 21 | 835,752 | 98.1% | 432.9 | budget_exceeded（已交付） |
| `cobol-modernization` | PASS | software-engineering / easy | 30 | 31 | 835,365 | 97.4% | 395.5 | budget_exceeded（已交付） |
| `configure-git-webserver` | PASS | system-administration / hard | 35 | 41 | 835,865 | 97.8% | 216.2 | budget_exceeded（已交付） |
| `db-wal-recovery` | PASS | file-operations / medium | 13 | 16 | 117,620 | 92.8% | 40.0 | completed |
| `extract-elf` | **FAIL** | file-operations / medium | 16 | 20 | 401,406 | 95.4% | 197.6 | 测试未过：地址覆盖率 0%（要求 ≥75%） |
| `fix-git` | PASS | software-engineering / easy | 10 | 14 | 60,524 | 88.7% | 19.1 | completed |
| `gcode-to-text` | **FAIL** | file-operations / medium | 35 | 40 | 806,957 | 96.5% | 212.5 | budget_exceeded，未写出 `/app/out.txt` |
| `git-leak-recovery` | PASS | software-engineering / medium | 9 | 13 | 55,267 | 87.7% | 26.1 | completed |
| `git-multibranch` | PASS | system-administration / medium | 37 | 49 | 746,416 | 97.8% | 188.1 | completed |
| `headless-terminal` | PASS | software-engineering / medium | 14 | 16 | 223,714 | 96.9% | 185.2 | completed |
| `kv-store-grpc` | PASS | software-engineering / medium | 15 | 15 | 102,591 | 93.8% | 445.5 | completed |
| `large-scale-text-editing` | PASS | file-operations / medium | 32 | 37 | 811,588 | 98.3% | 420.3 | budget_exceeded（已交付） |
| `llm-inference-batching-scheduler` | **FAIL** | machine-learning / hard | 21 | 22 | 801,203 | 97.4% | 320.6 | budget_exceeded，5 项测试未过 |
| `log-summary-date-ranges` | PASS | data-processing / medium | 8 | 7 | 69,320 | 88.4% | 16.6 | completed |
| `merge-diff-arc-agi-task` | PASS | debugging / medium | 26 | 25 | 301,939 | 96.1% | 100.3 | completed |
| `model-extraction-relu-logits` | **FAIL** | mathematics / hard | 11 | 11 | 264,530 | 97.5% | 900.0 | Agent 超时 + VerifierTimeoutError（验证器拉包卡死） |
| `modernize-scientific-stack` | PASS | scientific-computing / medium | 11 | 17 | 89,106 | 92.1% | 47.2 | completed |
| `multi-source-data-merger` | **FAIL** | data-processing / medium | 6 | 5 | 35,002 | 88.7% | 24.9 | **VerifierTimeoutError**（Agent 25s 已完成，验证器拉包卡死） |
| `nginx-request-logging` | PASS | system-administration / medium | 14 | 17 | 93,594 | 92.1% | 44.6 | completed |
| `openssl-selfsigned-cert` | PASS | security / medium | 34 | 33 | 416,117 | 96.7% | 123.6 | completed |
| `polyglot-c-py` | PASS | software-engineering / medium | 21 | 20 | 355,777 | 97.2% | 157.6 | completed |
| `pypi-server` | PASS | software-engineering / medium | 16 | 20 | 110,353 | 92.3% | 133.2 | completed |
| `regex-log` | PASS | data-processing / medium | 12 | 11 | 388,873 | 98.5% | 180.8 | completed |
| `sanitize-git-repo` | PASS | security / medium | 25 | 30 | 819,760 | 94.8% | 138.5 | budget_exceeded（已交付） |
| `schemelike-metacircular-eval` | PASS | software-engineering / medium | 18 | 25 | 808,810 | 96.2% | 254.1 | budget_exceeded（已交付） |
| `sparql-university` | PASS | data-querying / hard | 20 | 20 | 294,571 | 95.2% | 155.2 | completed |
| `sqlite-db-truncate` | PASS | debugging / medium | 13 | 14 | 153,347 | 95.2% | 67.2 | completed |
| `sqlite-with-gcov` | PASS | system-administration / medium | 34 | 38 | 491,149 | 96.0% | 258.0 | completed |
| `vulnerable-secret` | PASS | security / medium | 12 | 11 | 76,204 | 87.3% | 19.6 | completed |

> 注：Oracle 官方参考解预检在同一子集上的最终结果为 27/30，未通过的 3 题为：`break-filter-js-from-html`（reward=0.0，参考解在容器内 Chromium 未触发预期 alert；ForgeAgent 实测通过，证明题目本身可解）、`gcode-to-text`（AgentTimeoutError，参考解安装并运行 OCR 方案超时）、`multi-source-data-merger`（VerifierTimeoutError，与 ForgeAgent 相同地卡在验证器拉包环节，确证为当时未走镜像源的环境问题）。另外早期一次 `git-multibranch` oracle 日志曾见其参考解末尾调用镜像未预装的 `tmux` 以退出码 127 结束，但其最终预检记录为通过。

---

## 5. Run B 对照补测（Run A 非通过的 5 题）

目的：区分“模型不会做”与“被 80 万 Token 硬顶截断 / 验证器拉包超时”。  
参数差异：`max_token_budget=0`（关闭累计 Token 上限，仍保留 `max_steps=80`、原题时间上限、动态压缩与 Stuck 护栏），验证器使用修复后的腾讯云镜像源缓存。5 题并行 `-n 5`，独立运行，不混入 Run A Pass@1。

| 题目 | Run A 结果 / 原因 | Run B 结果 | Run B 步数 | Run B 总 Token | Run B 缓存命中率 | Agent 耗时(s) | Run B 说明 |
|---|---|---|---:|---:|---:|---:|---|
| `multi-source-data-merger` | FAIL（验证器拉包超时） | **PASS** | 8 | 62,167 | 92.4% | 33.0 | 验证器 32s 正常跑完并通过 |
| `extract-elf` | FAIL（按 `0x400000` 扁平文件映射，覆盖率 0.00%） | **PASS** | 15 | 379,617 | 94.8% | 120.3 | 解析 ELF `PT_LOAD` 段并同时输出基址 `0` 与 `0x400000` 两组地址键后通过测试 |
| `llm-inference-batching-scheduler` | FAIL（Token 硬顶截断） | **PASS** | 59 | 3,985,184 | 99.0% | 1800.0 | 越过原 21 步截断点，达到时间上限时已生成交付物并通过测试 |
| `model-extraction-relu-logits` | FAIL（900s 超时+验证器超时） | **PASS** | 14 | 800,695 | 99.1% | 900.0 | 达到 900s 截止时已写盘结果通过官方测试 |
| `gcode-to-text` | FAIL（Token 硬顶截断） | **FAIL** | 80 | 6,142,231 | 98.7% | 645.7 | 跑满 80 步 `max_steps_exceeded`，仍未生成 `/app/out.txt` |

### 关键洞察

- **Token 预算口径**：`max_token_budget` 累加的是**每轮 prompt_tokens（含命中缓存的部分）**。当 KV-Cache 命中率达 96%–99% 时，实际未命中增量 Token 很少，但累计账面 Token 每轮涨 2–4 万，30 步左右就撞 80 万上限。因此在跑长程 Terminal-Bench 类任务时，应默认 `max_token_budget=0`（交给 `max_steps` 和墙钟超时约束）。
- **长任务不中断能力**：取消 Token 硬顶后，单题可连续推进到 59–80 步、累计处理 400–600 万 Token 而上下文结构不崩，缓存命中率稳定在 **98.7%–99.1%**，说明 ForgeAgent 的静态前缀保持在超长终端任务中工作正常（注：本次单次请求上下文未触达动态压缩阈值，动态压缩 0 次触发，详见 6.5 节审计披露）。

---

## 6. 失败案例归因与 Harness 改进建议

1. **`gcode-to-text`（两轮均未通过）——感知解码循环 + 未做保底交付**  
   原题要求根据 Prusa MK4s 的 `text.gcode` 推断打印出的文字并写入 `/app/out.txt`。模型在 80 步内反复尝试 G-code 解析、绘图或渲染路线，工具调用消耗 80 次，但在达到 `max_steps_exceeded` 时**连一个最佳猜测的 `/app/out.txt` 都没写**（连 oracle 用 OCR 方案也超时）。  
   改进建议：在 Harness 层引入「临近步数/时间预算耗尽时优先落盘交付物」的护栏（例如剩余 20% 步数时提醒必须写出要求的结果文件，并用最后 1–2 步强制收尾）；对重复可视化/渲染工具调用做更强的 StuckDetector 判定。
2. **`extract-elf`（Run A 失败 / Run B 通过）——扁平基址误判与双基址兼容输出**  
   Run A（`extract-elf__6GzUhjf`）直接把整个二进制当作加载在标准基址 `0x400000` 的扁平文件镜像（按 `0x400000 + fileOffset` 输出 `4194304..4210260` 的 4 字节词，放弃了 ELF 段解析），在验证器测试中参考地址键匹配率为 `0.00%`（要求 ≥75%）而失败。Run B（`extract-elf__c5CftfS`）正确解析了 ELF `PT_LOAD` 程序头并按段/页映射 `.bss` 与零填充，同时将每个 4 字节词**并发输出到基址 `0`（原始 `p_vaddr`）和偏移 `0x400000` 两套地址键下**；由于官方测试仅要求参考键覆盖率 ≥75% 且交集地址值一致、不对额外键扣分，Run B 顺利通过。这说明该题在规格未明确约定 PIE 基址时存在采样轨迹波动（Pass@1 与 Pass@k 的差异来源）。
3. **验证器环境网络脆弱性**  
   经典题库测试脚本普遍在线安装 `uv` 和第三方测试包，跨境 CDN 抖动会直接造成 VerifierTimeoutError。本地镜像 + 内网 PyPI 镜像 + 预热缓存是跑 Terminal-Bench 高分稳定性的必要前提。

---

## 6.5 评测工程审计发现与后续修复

对 2026-12-29 两轮归档日志（`forge_traces.json`、`forge_summary.json`、`result.json`）做跑后代码与行为审计时，发现以下必须透明披露的工程问题与实验局限：

1. **宿主机挂载路径对 Agent 可见与容器内探测行为**  
   为加速验证器安装，Compose overlay 将宿主机 `/root/bench/uv-bundle` 挂载入容器且在 Agent 运行期同样可见：`merge-diff-arc-agi-task` 中 Agent 发现容器缺少 Python 后主动将宿主预置解释器（`/root/bench/uv-bundle/python/.../python3.13`）软链至 `/usr/local/bin/python3`；`extract-elf` 与 `git-multibranch` 中也出现对 `/root/bench` 的探测；另外 `extract-elf` Run A 第 9 步曾执行 `ls -la /logs/agent /logs/artifacts /logs/verifier` 与 `grep -rl "4194304" /` 尝试检索判分目录或全盘线索（测试脚本在 Agent 结束后才挂载执行，未造成直接泄题，但暴露了挂载隔离边界缺陷）。
2. **桥接器与 Harness 运行期工程缺陷**  
   - **`PostToolUse` `diagnostics:ast` 误报**：Hook 在宿主机侧校验容器内 `/app/...` 路径，导致 **77/77 次** 全部误报；
   - **`SecurityPolicyHook` 容器内误拦**：本地敏感文件策略在隔离容器内拦截 `.key` / `.pem` / `.ssh` 等题目合法交付文件共 **14 次**（其中 `openssl-selfsigned-cert` 单题被拦 **10 次**）；
   - **无 Python 容器导致桥接文件工具报错**：30 题中有 **6/30** 个题目镜像未预装 Python，导致依赖容器内 Python 的桥接文件工具报错，迫使 Agent 退回 `run_bash`；
   - **超时 `CancelledError` 被吞掉**：`AgentHarness.run()` 捕获并吞掉了超时触发的 `CancelledError`，导致 Run B 中 **2 题**（`llm-inference-batching-scheduler` 1800.0s、`model-extraction-relu-logits` 900.0s）虽已达时间上限（`status="cancelled"`），但未向 Harbor 抛出 `AgentTimeoutError`（`exception_type=null`，掩盖了超时事实）；
   - **Token 预算误计入缓存命中 Token**：`max_token_budget` 将 KV-Cache 命中 Token 计入消耗，导致 Run A **8/30 题** 触顶 `budget_exceeded`（6 题因已落盘交付物判过，2 题被提前截断）。
3. **评测实验设计局限性**  
   - 本次运行关闭了 Skills、Explorer、Worker 与 TodoWrite，且全程动态上下文压缩与 `StuckDetector` 均 **0 次触发**，结果不能直接代表这些组件的独立贡献；
   - 缺少同题目集上的消融对照组（裸 ReAct vs 完整 Harness），无法将通过率严格归因拆解；
   - 题目容器未断网（沿用 Harbor 默认网络），且 30 题子集抽样自 `legacy/`（共 106 题），官方 Oracle 参考解在同一子集上仅通过 **27/30**。
4. **后续修复与干净隔离复测闭环**  
   上述桥接器、Harness 及汇总脚本（`scripts/summarize_harbor_run.py` 已移除硬编码模型名与网关标签、按 `--tasks-dir` 严格补全缺失 trial 分母、单独统计并显式标注 `PASS (timeout)` / `PASS (budget_exceeded)` 以及未缓存/有效 Token 拆分）等 6 项缺陷已在提交 [0428890](https://github.com/yunmoyany/forge-agent/commit/0428890) 中全部修复，并已完成零宿主挂载隔离的全量 30 题干净重跑 **`forge_tb30_clean_v2`（Pass@1 = 28/30 = 93.3%，`hook_errs=0`、`denied=0`、`mount_hits=0`、`budget_exceeded=0`、0 缓存击穿）**，完整结果见本文 [第 1.5 节](#15-干净零宿主挂载隔离正式重跑forge_tb30_clean_v2--2830--933)。

---

## 7. 复现方式

本地仓库相关文件：
- `integrations/harbor_bridge/forge_harbor_agent.py`：Harbor 外部 Agent 桥接器（支持 `baseline_react` / `minimal` / `full_harness` 档位切换与 `capabilities.skills = True`）
- `scripts/summarize_harbor_run.py`：严格分母汇总与 `--compare-json` 成对消融报告脚本

服务器（`tx4c4g`）上零宿主挂载隔离复现命令（`compose-overlay-isolated.yaml` 不挂载任何宿主机目录，镜像源仅 `--ve` 注入 Verifier 阶段）：

```bash
# 确保本地 uv + Python 3.13.9 镜像 HTTP 服务在跑（供 Verifier 阶段拉取）
cd /root/bench
pgrep -f "http.server 18765" || nohup python3 -m http.server 18765 --bind 0.0.0.0 --directory /root/bench/uv-release > /root/bench/uv-http.log 2>&1 &

# 零宿主挂载隔离全量 30 题评测
PYTHONPATH=/root/bench:/root/forge-agent /root/harbor-venv/bin/harbor run \
  -p /root/bench/subset30 \
  -a integrations.harbor_bridge.forge_harbor_agent:ForgeAgentHarborAgent \
  -m deepseek-v4.1-flash-1214 \
  -n 3 --n-concurrent-agents 2 \
  --job-name forge_tb30_clean_repro \
  --jobs-dir /root/bench/jobs \
  --memory ignore \
  --extra-docker-compose /root/bench/compose-overlay-isolated.yaml \
  --ve INSTALLER_DOWNLOAD_URL=http://host.docker.internal:18765 \
  --ve UV_PYTHON_INSTALL_MIRROR=http://host.docker.internal:18765/python-mirror \
  --ve UV_INDEX_URL=https://mirrors.cloud.tencent.com/pypi/simple \
  --ve UV_DEFAULT_INDEX=https://mirrors.cloud.tencent.com/pypi/simple \
  --ak max_steps=80 \
  --ak max_token_budget=0 \
  --ak compact_threshold_tokens=0 \
  --ak tool_output_max_chars=16000 \
  --yes

# 汇总（严格按通过题数 / 全部题目数）
python3 /root/bench/summarize_harbor_run.py \
  --job-dir /root/bench/jobs/forge_tb30_clean_repro \
  --tasks-dir /root/bench/subset30 \
  --provider-label "阿里云千问 OpenAI 兼容网关" \
  --out-json /root/bench/repro_summary.json \
  --out-md /root/bench/repro_report.md
```
