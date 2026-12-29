# ForgeAgent Harbor 成对消融报告（baseline_react vs full_harness · 15 题）

- 基线模型 / 档位：`deepseek-v4.1-flash-1214` / `baseline_react`
- 对比模型 / 档位：`deepseek-v4.1-flash-1214` / `full_harness`
- 分母一致性校验：严格一致（共 15 题）

## 核心指标对照

| 指标 | baseline_react | full_harness | 差值（Harness - Baseline） |
|---|---:|---:|---:|
| Pass@1 | 13/15 (86.7%) | 13/15 (86.7%) | 0 题 (0.00pp) |
| KV-Cache 命中率 | 94.70% | 95.56% | +0.86pp |
| 有效 Token（未缓存输入+输出） | 335,076 | 331,021 | -4055 (-1.2%) |
| 估算总费用 (USD) | $0.1276 | $0.1250 | -$0.0026 (-2.0%) |
| 平均步数 | 15.47 | 15.73 | +0.26 |
| 平均耗时 (s) | 85.08 | 93.61 | +8.53s |
| Agent 超时题数 | 0 | 0 | 0 |

## 翻转矩阵（Per-Task Flips）

- **FIXED（基线失败 → Harness 通过）**（1 题）：`db-wal-recovery`
- **REGRESSED（基线通过 → Harness 失败）**（1 题）：`nginx-request-logging`
- **BOTH_PASS**：12 题 ｜ **BOTH_FAIL**：1 题

## 逐题对照表

| 题目 | 类别 / 难度 | 翻转状态 | baseline_react | full_harness | 步数变化 | 有效 Token 变化 | 归因对比 |
|---|---|---|---|---|---:|---:|---|
| `break-filter-js-from-html` | security / medium | **BOTH_PASS** | PASS | PASS | +1.0 | +105 | passed -> passed |
| `cancel-async-tasks` | software-engineering / hard | **BOTH_PASS** | PASS | PASS | +12.0 | +12436 | passed -> passed |
| `configure-git-webserver` | system-administration / hard | **BOTH_PASS** | PASS | PASS | -8.0 | -14242 | passed -> passed |
| `db-wal-recovery` | file-operations / medium | **FIXED** | FAIL | PASS | -15.0 | -25956 | verification_failed -> passed |
| `extract-elf` | file-operations / medium | **BOTH_FAIL** | FAIL | FAIL | +4.0 | +8243 | verification_failed -> verification_failed |
| `fix-git` | software-engineering / easy | **BOTH_PASS** | PASS | PASS | -1.0 | -2590 | passed -> passed |
| `kv-store-grpc` | software-engineering / medium | **BOTH_PASS** | PASS | PASS | +2.0 | +2123 | passed -> passed |
| `log-summary-date-ranges` | data-processing / medium | **BOTH_PASS** | PASS | PASS | 0.0 | +3259 | passed -> passed |
| `merge-diff-arc-agi-task` | debugging / medium | **BOTH_PASS** | PASS | PASS | +5.0 | -365 | passed -> passed |
| `multi-source-data-merger` | data-processing / medium | **BOTH_PASS** | PASS | PASS | +7.0 | +7342 | passed -> passed |
| `nginx-request-logging` | system-administration / medium | **REGRESSED** | PASS | FAIL | +1.0 | +394 | passed -> verification_failed |
| `openssl-selfsigned-cert` | security / medium | **BOTH_PASS** | PASS | PASS | -6.0 | -5217 | passed -> passed |
| `pypi-server` | software-engineering / medium | **BOTH_PASS** | PASS | PASS | 0.0 | -3185 | passed -> passed |
| `sanitize-git-repo` | security / medium | **BOTH_PASS** | PASS | PASS | +3.0 | +13981 | passed -> passed |
| `vulnerable-secret` | security / medium | **BOTH_PASS** | PASS | PASS | -1.0 | -383 | passed -> passed |

## 实验配置（真实运行记录）

- **主机 / 环境**：腾讯云 `tx4c4g`（OpenCloudOS 9.6，Linux 6.6，Docker 29.7.0，Harbor 0.32.0，3.6 GB 内存），零宿主挂载隔离 `compose-overlay-isolated.yaml`；镜像源仅通过 `--ve` 注入 Verifier 阶段，本地 uv / Python 3.13.9 镜像由 `host.docker.internal:18765` 提供。
- **代码版本**：远程 `/root/forge-agent` 检出本地提交 `254fe73`（v0.68.0，含 v0.61 引入的 Harbor 档位切换与 v0.65–v0.68 全部能力），通过 git bundle 同步；`PYTHONPATH=/root/bench:/root/forge-agent`。
- **冻结模型**：`deepseek-v4.1-flash-1214`（阿里云千问 OpenAI 兼容网关，两档完全相同）。
- **Harbor 命令参数**（两档仅 `--ak harness_profile` 不同）：
  `harbor run -p /root/bench/v69_subset15 -a integrations.harbor_bridge.forge_harbor_agent:ForgeAgentHarborAgent -m deepseek-v4.1-flash-1214 -n 3 --n-concurrent-agents 2 --memory ignore --extra-docker-compose /root/bench/compose-overlay-isolated.yaml --ve INSTALLER_DOWNLOAD_URL=http://host.docker.internal:18765 --ve UV_PYTHON_INSTALL_MIRROR=http://host.docker.internal:18765/python-mirror --ve UV_INDEX_URL=https://mirrors.cloud.tencent.com/pypi/simple --ve UV_DEFAULT_INDEX=https://mirrors.cloud.tencent.com/pypi/simple --ak harness_profile=<profile> --ak max_steps=80 --ak max_token_budget=0 --ak tool_output_max_chars=16000 --yes`
- **档位定义**（`integrations/harbor_bridge/forge_harbor_agent.py` 的 `_HARNESS_PROFILE_DEFAULTS`）：
  - `baseline_react`：工具仅 `run_bash` / `read_file` / `write_file` / `edit_file`；关闭 todo、失败反思、步骤预算护栏、编辑后诊断与自动压缩（`compact_threshold_tokens=-1`），doom-loop 阈值 999。
  - `full_harness`：工具在基础四项上增加 `multi_edit` / `grep_search` / `glob_files`；启用 todo、失败反思、步骤预算护栏、编辑后诊断与自动压缩（`compact_threshold_tokens=0`），doom-loop 阈值 4。
- **15 题分层抽样**（从 Terminal-Bench 30 题中按类别配额抽取，排除已知 900s+ 超时风险题 `gcode-to-text` / `llm-inference-batching-scheduler` / `model-extraction-relu-logits` / `schemelike-metacircular-eval`）：
  - security（4）：`break-filter-js-from-html`、`vulnerable-secret`、`openssl-selfsigned-cert`、`sanitize-git-repo`
  - software-engineering（4）：`fix-git`（easy）、`cancel-async-tasks`（hard）、`kv-store-grpc`、`pypi-server`
  - system-administration（2）：`configure-git-webserver`（hard）、`nginx-request-logging`
  - file-operations（2）：`db-wal-recovery`、`extract-elf`
  - data-processing（2）：`log-summary-date-ranges`、`multi-source-data-merger`
  - debugging（1）：`merge-diff-arc-agi-task`
- **真实运行时间线（Asia/Shanghai）**：
  - `baseline_react`（job `forge_v69_ablation_base`）：03:21:03 START → 03:33:20 END，rc=0（约 12 分 17 秒），15/15 产生 trial 结果。
  - `full_harness`（job `forge_v69_ablation_full`）：03:33:20 START → 03:46:41 END，rc=0（约 13 分 21 秒），15/15 产生 trial 结果。
  - 汇总由 `scripts/summarize_harbor_run.py --compare-json` 生成；原始脱敏 summary JSON 留档于 `docs/eval_v69/forge_v69_ablation_base_summary.json` 与 `docs/eval_v69/forge_v69_ablation_full_summary.json`，成对对比数据留档于 `docs/eval_v69/ablation_compare.json`。

## 补充口径：单成功成本、Token 结构与稳定性

| 指标 | baseline_react | full_harness | 差值 |
|---|---:|---:|---:|
| 通过题数 / 总题数 | 13/15 | 13/15 | 0 |
| 异常终止 / Agent 超时 / 预算触顶 / 缺失 trial | 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 | 0 |
| 总 Token（含缓存命中） | 3,233,828 | 3,944,397 | +710,569（+22.0%） |
| 未缓存输入 Token | 162,367 | 167,941 | +5,574（+3.4%） |
| 有效 Token（未缓存输入 + 输出） | 335,076 | 331,021 | -4,055（-1.2%） |
| 平均单题总 Token | 215,588.53 | 262,959.80 | +47,371.27 |
| 估算总费用 (USD) | $0.1276 | $0.1250 | -$0.0026（-2.0%） |
| **单成功成本**（估算总费用 ÷ 通过题数） | **$0.009815** | **$0.009615** | **-$0.000200（-2.0%）** |
| 单成功有效 Token（有效 Token ÷ 通过题数） | 25,775.1 | 25,463.2 | -311.9（-1.2%） |
| 平均步数 | 15.47 | 15.73 | +0.26 |
| 平均耗时（中位数） | 85.08s（46.64s） | 93.61s（44.39s） | +8.53s（-2.25s） |
| KV-Cache 命中率 | 94.70% | 95.56% | +0.86pp |

> 口径说明：总 Token 包含缓存命中的 prompt tokens；`full_harness` 的缓存命中率更高、总 Token 反而更高，是因为其平均步数略多且单题上下文体量更大。有效 Token 仅计「未缓存输入 + 输出」，更接近真实计费消耗，因此与估算费用同向（约 -1.2% 至 -2.0%）。

## 零凭据泄露校验

对下列 6 个文件做字节级扫描：`docs/eval_v69/forge_v69_ablation_base_summary.json`（21,323 bytes）、`docs/eval_v69/forge_v69_ablation_full_summary.json`（21,276 bytes）、`docs/eval_v69/ablation_compare.json`（11,402 bytes）、`docs/EVAL_HARNESS_ABLATION_V69.md`、`base_report.md`（3,120 bytes）、`full_report.md`（3,107 bytes）。结果：

- 仓库 `.env` 中真实值（排除 `FORGE_MODEL` / `FORGE_DB_PATH` / `FORGE_DOCKER_IMAGE` 三个公开默认值与长度小于 8 的短配置）：**0 命中**；
- `sk-` + 20 位以上、`ghp_` + 20 位以上、`AKIA` + 16 位、`-----BEGIN ... PRIVATE KEY-----` 私钥块、`Bearer <20+ 字符>`：**全部 0 命中**；
- 双大括号占位符：**0 命中**。

结论：留档的 Harbor 汇总与成对消融报告不含任何真实或合成凭据明文，校验通过。

## 解读与限制（如实披露）

- **Pass@1 持平**：两档均为 13/15（86.7%），净增益 0 题。`full_harness` 将 `db-wal-recovery` 从 FAIL 翻为 PASS（FIXED），但把 `nginx-request-logging` 从 PASS 翻为 FAIL（REGRESSED，失败项 `test_outputs.py::test_index_page_content` 等 2 项）；`extract-elf` 两档均 FAIL（`test_outputs.py::test_output_matches_reference`）。因此「完整 Harness 必然提升通过率」在这组 15 题单轮样本上不成立。
- **效率指标小幅同向改善**：`full_harness` 的 KV-Cache 命中率高 0.86pp、有效 Token 低 1.2%、估算费用低 2.0%、单成功成本低 2.0%；但平均步数高 0.26、平均墙钟耗时高 8.53s，且中位耗时反而低 2.25s，说明耗时分布受个别长尾题影响。
- **样本与统计限制**：15 题分层样本、每档单次运行；Harbor 桥接器未显式传递 temperature 覆盖，采样参数沿用默认 Settings，因此单题翻转可能包含采样波动；本报告不做显著性声明，也不将本表与 TB30 干净隔离复跑（`forge_tb30_clean_v2` 28/30 = 93.3%，不同题集/时间/运行）混算。
- **回归归因提示**：`nginx-request-logging` 的失败仅说明 `full_harness` 档位下该题输出未通过隐藏测试；后续可针对该题对比两档的 todo/压缩/诊断注入差异与最终文件内容，定位是否为自动压缩或诊断反馈导致的上下文偏移。

