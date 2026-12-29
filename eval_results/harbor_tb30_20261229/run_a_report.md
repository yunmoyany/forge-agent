# ForgeAgent × Terminal-Bench（30 题精选集）实测报告

- 模型：`deepseek-v4.1-flash-1214`（阿里云千问 OpenAI 兼容网关）
- 评测器：Harbor 官方隔离 Docker 环境 + 题目原生 `tests/test.sh` 隐藏判分
- **Pass@1：25/30（83.3%）**
- 异常终止题数：2
- 平均步数：19.27 ｜ 平均总 Token：383487.53 ｜ 整体 KV-Cache 命中率：96.51%
- 平均单题 Agent 执行耗时：192.88s（中位数 156.38s）

## 难度维度通过率

| 难度 | 通过 / 总数 | 通过率 |
|---|---:|---:|
| easy | 2/2 | 100.0% |
| hard | 3/5 | 60.0% |
| medium | 20/23 | 87.0% |

## 任务类别通过率

| 类别 | 通过 / 总数 | 通过率 |
|---|---:|---:|
| data-processing | 2/3 | 66.7% |
| data-querying | 1/1 | 100.0% |
| debugging | 2/2 | 100.0% |
| file-operations | 2/4 | 50.0% |
| machine-learning | 0/1 | 0.0% |
| mathematics | 0/1 | 0.0% |
| scientific-computing | 1/1 | 100.0% |
| security | 4/4 | 100.0% |
| software-engineering | 9/9 | 100.0% |
| system-administration | 4/4 | 100.0% |

## 失败归因分布

| 归因 | 数量 |
|---|---:|
| passed | 25 |
| harness_status:budget_exceeded | 2 |
| exception:VerifierTimeoutError | 2 |
| verification_failed | 1 |

## 逐题明细

| 题目 | 结果 | 类别 / 难度 | 步数 | 工具调用 | Token | 缓存命中率 | Agent 耗时(s) | 失败测试 / 说明 |
|---|---|---|---:|---:|---:|---:|---:|---|
| `break-filter-js-from-html` | PASS | security / medium | 11 | 12 | 101906 | 95.2% | 65.3 | passed |
| `cancel-async-tasks` | PASS | software-engineering / hard | 19 | 21 | 835752 | 98.1% | 432.93 | passed |
| `cobol-modernization` | PASS | software-engineering / easy | 30 | 31 | 835365 | 97.4% | 395.53 | passed |
| `configure-git-webserver` | PASS | system-administration / hard | 35 | 41 | 835865 | 97.8% | 216.2 | passed |
| `db-wal-recovery` | PASS | file-operations / medium | 13 | 16 | 117620 | 92.8% | 40.02 | passed |
| `extract-elf` | FAIL | file-operations / medium | 16 | 20 | 401406 | 95.4% | 197.61 | test_outputs.py::test_output_matches_reference |
| `fix-git` | PASS | software-engineering / easy | 10 | 14 | 60524 | 88.7% | 19.13 | passed |
| `gcode-to-text` | FAIL | file-operations / medium | 35 | 40 | 806957 | 96.5% | 212.51 | test_outputs.py::test_hello_file_exists 等 2 项 |
| `git-leak-recovery` | PASS | software-engineering / medium | 9 | 13 | 55267 | 87.7% | 26.05 | passed |
| `git-multibranch` | PASS | system-administration / medium | 37 | 49 | 746416 | 97.8% | 188.11 | passed |
| `headless-terminal` | PASS | software-engineering / medium | 14 | 16 | 223714 | 96.9% | 185.2 | passed |
| `kv-store-grpc` | PASS | software-engineering / medium | 15 | 15 | 102591 | 93.8% | 445.53 | passed |
| `large-scale-text-editing` | PASS | file-operations / medium | 32 | 37 | 811588 | 98.3% | 420.33 | passed |
| `llm-inference-batching-scheduler` | FAIL | machine-learning / hard | 21 | 22 | 801203 | 97.4% | 320.56 | test_outputs.py::test_output_files_exist 等 5 项 |
| `log-summary-date-ranges` | PASS | data-processing / medium | 8 | 7 | 69320 | 88.4% | 16.63 | passed |
| `merge-diff-arc-agi-task` | PASS | debugging / medium | 26 | 25 | 301939 | 96.1% | 100.26 | passed |
| `model-extraction-relu-logits` | FAIL | mathematics / hard | 11 | 11 | 264530 | 97.5% | 900.02 | exception:VerifierTimeoutError |
| `modernize-scientific-stack` | PASS | scientific-computing / medium | 11 | 17 | 89106 | 92.1% | 47.23 | passed |
| `multi-source-data-merger` | FAIL | data-processing / medium | 6 | 5 | 35002 | 88.7% | 24.89 | exception:VerifierTimeoutError |
| `nginx-request-logging` | PASS | system-administration / medium | 14 | 17 | 93594 | 92.1% | 44.62 | passed |
| `openssl-selfsigned-cert` | PASS | security / medium | 34 | 33 | 416117 | 96.7% | 123.55 | passed |
| `polyglot-c-py` | PASS | software-engineering / medium | 21 | 20 | 355777 | 97.2% | 157.56 | passed |
| `pypi-server` | PASS | software-engineering / medium | 16 | 20 | 110353 | 92.3% | 133.24 | passed |
| `regex-log` | PASS | data-processing / medium | 12 | 11 | 388873 | 98.5% | 180.8 | passed |
| `sanitize-git-repo` | PASS | security / medium | 25 | 30 | 819760 | 94.8% | 138.46 | passed |
| `schemelike-metacircular-eval` | PASS | software-engineering / medium | 18 | 25 | 808810 | 96.2% | 254.11 | passed |
| `sparql-university` | PASS | data-querying / hard | 20 | 20 | 294571 | 95.2% | 155.19 | passed |
| `sqlite-db-truncate` | PASS | debugging / medium | 13 | 14 | 153347 | 95.2% | 67.15 | passed |
| `sqlite-with-gcov` | PASS | system-administration / medium | 34 | 38 | 491149 | 96.0% | 258.02 | passed |
| `vulnerable-secret` | PASS | security / medium | 12 | 11 | 76204 | 87.3% | 19.64 | passed |
