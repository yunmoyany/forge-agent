# ForgeAgent Mini-SWE-Bench 评测报告 (`eval_5a4e91ed5f`)

- **评测时间**: `2026-12-09T12:50:01.284977+00:00`
- **模型配置**: `openai / deepseek-chat`
- **沙箱模式**: `local`
- **判分协议**: `clean-workspace-v1`
- **题库规模**: `14` 道跨语言隔离 BugFix 用例（`pytest` / `node --test` + 100% 隐藏边界测试客观判题）

## 一、策略量化对比总览

| 策略 (Strategy) | Pass@1 | 通过题数 | 平均步数 | 平均 Token | 相对基线 Token 变化 | KV-Cache 命中率 | 平均耗时 (ms) | 总预估成本 | 子代理 / 技能激活 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline ReAct** (`baseline_react`) | **100.0%** | 14/14 | 5.79 | 22161.0 | baseline | 90.5% | 9362.1 | $0.0392 | 0 sub / 0 skill |
| **Adaptive Complexity Harness** (`adaptive_harness`) | **100.0%** | 14/14 | 4.5 | 18029.9 | -18.6% | 91.3% | 8051.0 | $0.0320 | 0 sub / 0 skill |

## 二、逐题通过矩阵（Per-Task Matrix）

| 题目 ID | 难度 | 分类 | baseline_react | adaptive_harness |
| :--- | :---: | :---: | :---: | :---: |
| `bug-01-calculator` | easy | boundary | PASS (4s / 14554t / 88%kv) | PASS (4s / 14636t / 89%kv) |
| `bug-02-pagination` | easy | logic | PASS (4s / 12776t / 89%kv) | PASS (4s / 12563t / 90%kv) |
| `bug-03-mutable-default` | easy | state | PASS (4s / 12626t / 90%kv) | PASS (4s / 12645t / 92%kv) |
| `bug-04-lru-cache` | medium | data_structure | PASS (4s / 13314t / 89%kv) | PASS (4s / 13119t / 94%kv) |
| `bug-05-token-bucket` | medium | rate_limit | PASS (4s / 13320t / 89%kv) | PASS (4s / 13199t / 93%kv) |
| `bug-06-path-guard` | medium | security | PASS (4s / 12378t / 90%kv) | PASS (4s / 12414t / 93%kv) |
| `bug-07-merge-intervals` | medium | algorithm | PASS (6s / 20801t / 91%kv) | PASS (4s / 12152t / 94%kv) |
| `bug-08-retry-backoff` | medium | resilience | PASS (4s / 13589t / 88%kv) | PASS (4s / 13599t / 94%kv) |
| `bug-09-multifile-ledger` | hard | multi_file | PASS (12s / 53714t / 94%kv) | PASS (5s / 17784t / 88%kv) |
| `bug-10-event-dedup` | hard | multi_file | PASS (7s / 28328t / 91%kv) | PASS (6s / 23139t / 92%kv) |
| `bug-11-microservice-order` | hard | large_repo | PASS (6s / 28993t / 88%kv) | PASS (7s / 38833t / 90%kv) |
| `bug-12-noisy-pipeline-spill` | hard | context_spill | PASS (8s / 34427t / 90%kv) | PASS (6s / 24268t / 90%kv) |
| `bug-13-js-rate-window` | medium | javascript | PASS (8s / 30185t / 92%kv) | PASS (7s / 27297t / 92%kv) |
| `bug-14-js-query-parser` | medium | javascript | PASS (6s / 21249t / 91%kv) | PASS (0s / 16770t / 90%kv) |
