# ForgeAgent × Terminal-Bench（5 题精选集）实测报告

- 模型：`deepseek-v4.1-flash-1214`（阿里云千问 OpenAI 兼容网关）
- 评测器：Harbor 官方隔离 Docker 环境 + 题目原生 `tests/test.sh` 隐藏判分
- **Pass@1：4/5（80.0%）**
- 异常终止题数：0
- 平均步数：35.2 ｜ 平均总 Token：2273978.8 ｜ 整体 KV-Cache 命中率：98.67%
- 平均单题 Agent 执行耗时：699.79s（中位数 645.65s）

## 难度维度通过率

| 难度 | 通过 / 总数 | 通过率 |
|---|---:|---:|
| hard | 2/2 | 100.0% |
| medium | 2/3 | 66.7% |

## 任务类别通过率

| 类别 | 通过 / 总数 | 通过率 |
|---|---:|---:|
| data-processing | 1/1 | 100.0% |
| file-operations | 1/2 | 50.0% |
| machine-learning | 1/1 | 100.0% |
| mathematics | 1/1 | 100.0% |

## 失败归因分布

| 归因 | 数量 |
|---|---:|
| passed | 4 |
| harness_status:max_steps_exceeded | 1 |

## 逐题明细

| 题目 | 结果 | 类别 / 难度 | 步数 | 工具调用 | Token | 缓存命中率 | Agent 耗时(s) | 失败测试 / 说明 |
|---|---|---|---:|---:|---:|---:|---:|---|
| `extract-elf` | PASS | file-operations / medium | 15 | 19 | 379617 | 94.8% | 120.29 | passed |
| `gcode-to-text` | FAIL | file-operations / medium | 80 | 80 | 6142231 | 98.7% | 645.65 | test_outputs.py::test_hello_file_exists 等 2 项 |
| `llm-inference-batching-scheduler` | PASS | machine-learning / hard | 59 | 60 | 3985184 | 99.0% | 1800.03 | passed |
| `model-extraction-relu-logits` | PASS | mathematics / hard | 14 | 14 | 800695 | 99.1% | 900.02 | passed |
| `multi-source-data-merger` | PASS | data-processing / medium | 8 | 7 | 62167 | 92.4% | 32.98 | passed |
