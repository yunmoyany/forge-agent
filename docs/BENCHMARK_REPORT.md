# ForgeAgent Mini-SWE-Bench 评测报告 (`eval_2c8cad5068`)

- **评测时间**: `2026-12-07T06:21:00.526050+00:00`
- **模型配置**: `openai / deepseek-chat`
- **沙箱模式**: `local`
- **题库规模**: `6` 道隔离 BugFix 用例（客观 `pytest` 退出码判题）

## 一、策略量化对比总览

| 策略 (Strategy) | Pass@1 | 通过题数 | 平均步数 | 平均 Token | 相对基线 Token 变化 | KV-Cache 命中率 | 平均耗时 (ms) | 总预估成本 | 子代理 / 技能激活 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline ReAct** (`baseline_react`) | **100.0%** | 6/6 | 5.17 | 12788.7 | baseline | 84.6% | 14182.2 | $0.0125 | 0 sub / 0 skill |
| **Full ForgeAgent Harness** (`full_harness`) | **100.0%** | 6/6 | 6.33 | 19142.2 | +49.7% | 89.3% | 16718.0 | $0.0168 | 0 sub / 1 skill |
| **Adaptive Complexity Harness** (`adaptive_harness`) | **100.0%** | 6/6 | 5.33 | 13679.8 | +7.0% | 86.6% | 14740.3 | $0.0130 | 0 sub / 0 skill |

## 二、逐题通过矩阵（Per-Task Matrix）

| 题目 ID | 难度 | 分类 | baseline_react | full_harness | adaptive_harness |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `bug-01-calculator` | easy | boundary | PASS (4s / 9096t / 81%kv) | PASS (4s / 10456t / 85%kv) | PASS (4s / 9072t / 81%kv) |
| `bug-04-lru-cache` | medium | data_structure | PASS (5s / 11743t / 84%kv) | PASS (7s / 21634t / 90%kv) | PASS (5s / 11842t / 85%kv) |
| `bug-09-multifile-ledger` | hard | multi_file | PASS (6s / 13563t / 89%kv) | PASS (8s / 23599t / 91%kv) | PASS (7s / 16643t / 89%kv) |
| `bug-10-event-dedup` | hard | multi_file | PASS (5s / 11117t / 86%kv) | PASS (8s / 24301t / 91%kv) | PASS (5s / 11066t / 86%kv) |
| `bug-11-microservice-order` | hard | large_repo | PASS (6s / 18606t / 84%kv) | PASS (6s / 20706t / 90%kv) | PASS (6s / 20848t / 90%kv) |
| `bug-12-noisy-pipeline-spill` | hard | context_spill | PASS (5s / 12607t / 83%kv) | PASS (5s / 14157t / 85%kv) | PASS (5s / 12608t / 83%kv) |
