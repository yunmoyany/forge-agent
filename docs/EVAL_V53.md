# ForgeAgent v0.53 真实工单评测报告（E1–E4）

- **生成时间**: `2026-12-22T16:39:21.627755+00:00`
- **ForgeAgent 版本**: `v0.53.0`
- **测试模型 / 网关**: `deepseek-v4.1-flash-1214` @ `maas.qianwenaiapi.com`（价格状态：`unknown`）
- **判分协议**: `clean-patch-v2`（干净基线工作区、仅应用允许范围候选补丁、独立检查范围外改动与测试篡改、隐藏测试客观判题）
- **冻结预算与超时**: 真实工单 `max_steps=18` / `max_token_budget=400,000` / `max_cost_usd=$0.25` / `timeout=300.0s`；8/9 文件发票对 `max_steps=12` / `max_token_budget=80,000` / `timeout=120.0s`
- **可追溯原始数据**: [eval-v53.csv](eval-v53.csv)（共 `84` 条：真实工单 `72` 条 + 8/9 文件发票对照 `12` 条，已校验零凭据与零源码泄露）

## 一、E1 十二道真实历史工单与 E2 独立判分预检

全部 12 题均取自 `yunmoyany/forge-agent` 公开历史提交，覆盖 **单文件缺陷**（3 题）、**多文件联动**（3 题）、**工具调用**（3 题）和 **中断恢复**（3 题），互不重叠。工作区通过 `git archive <base_commit>` 导出（不含 `.git` 目录，杜绝通过 `git log` 窥探未来修复提交）。

| 题号 | 分类 | 难度 | 起始提交 (`base`) | 公开修复提交 (`source`) | 允许改动范围 (`allowed_paths`) | 隐藏验收测试 | E2 预检（基线复现 / 参考修复通过） |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- | :---: |
| `rt-01-config-secret-repr` | `single_file` | easy | `0e5f2dc` | [`c30c290`](https://github.com/yunmoyany/forge-agent/commit/c30c290) | `forge_agent/config.py` | `tests/test_v53_accept_rt01.py` | 复现 / 通过 |
| `rt-02-ratelimit-atomic-quota` | `single_file` | medium | `4d879fc` | [`4ad35cd`](https://github.com/yunmoyany/forge-agent/commit/4ad35cd) | `forge_agent/core/ratelimit.py` | `tests/test_v53_accept_rt02.py` | 复现 / 通过 |
| `rt-03-shadow-sha-guard` | `single_file` | easy | `599f572` | [`ecaabc5`](https://github.com/yunmoyany/forge-agent/commit/ecaabc5) | `forge_agent/core/shadow_git.py` | `tests/test_v53_accept_rt03.py` | 复现 / 通过 |
| `rt-04-rewind-fork-compaction` | `multi_file` | hard | `02ea1b4` | [`aea008a`](https://github.com/yunmoyany/forge-agent/commit/aea008a) | `forge_agent/core/context.py`, `forge_agent/storage/store.py` | `tests/test_v53_accept_rt04.py` | 复现 / 通过 |
| `rt-05-failover-endpoint-diag` | `multi_file` | hard | `d7ffc0f` | [`4680541`](https://github.com/yunmoyany/forge-agent/commit/4680541) | `forge_agent/core/llm.py`, `forge_agent/core/router.py`, `forge_agent/core/loop.py` | `tests/test_v53_accept_rt05.py` | 复现 / 通过 |
| `rt-06-subagent-budget-accounting` | `multi_file` | hard | `09304f4` | [`d9f2e7a`](https://github.com/yunmoyany/forge-agent/commit/d9f2e7a) | `forge_agent/tools/registry.py`, `forge_agent/core/subagent.py`, `forge_agent/core/loop.py`, `forge_agent/storage/store.py` | `tests/test_v53_accept_rt06.py` | 复现 / 通过 |
| `rt-07-webfetch-ssrf-redirect` | `tool_call` | hard | `85e1ff7` | [`0c71c83`](https://github.com/yunmoyany/forge-agent/commit/0c71c83) | `forge_agent/tools/web_fetch.py` | `tests/test_v53_accept_rt07.py` | 复现 / 通过 |
| `rt-08-binary-huge-file-guard` | `tool_call` | medium | `eeab6e5` | [`85e1ff7`](https://github.com/yunmoyany/forge-agent/commit/85e1ff7) | `forge_agent/tools/builtin.py` | `tests/test_v53_accept_rt08.py` | 复现 / 通过 |
| `rt-09-tool-args-validation` | `tool_call` | hard | `5622dea` | [`bd309c6`](https://github.com/yunmoyany/forge-agent/commit/bd309c6) | `forge_agent/tools/validation.py`, `forge_agent/tools/registry.py`, `forge_agent/core/loop.py` | `tests/test_v53_accept_rt09.py` | 复现 / 通过 |
| `rt-10-overflow-emergency-recovery` | `interruption_recovery` | hard | `c4c5bd1` | [`eeab6e5`](https://github.com/yunmoyany/forge-agent/commit/eeab6e5) | `forge_agent/core/llm.py`, `forge_agent/core/loop.py` | `tests/test_v53_accept_rt10.py` | 复现 / 通过 |
| `rt-11-router-stream-reset` | `interruption_recovery` | medium | `3b305e3` | [`02ea1b4`](https://github.com/yunmoyany/forge-agent/commit/02ea1b4) | `forge_agent/core/router.py` | `tests/test_v53_accept_rt11.py` | 复现 / 通过 |
| `rt-12-worktree-reuse-head` | `interruption_recovery` | medium | `1952dc5` | [`fd0603b`](https://github.com/yunmoyany/forge-agent/commit/fd0603b) | `forge_agent/sandbox/worktree.py` | `tests/test_v53_accept_rt12.py` | 复现 / 通过 |

## 二、E3/E4 真实工单成对三轮对照总览（12 题 × 2 策略 × 3 轮 = 72 条）

策略按轮次交错执行（第 1 轮 `baseline_react → adaptive_harness`，第 2 轮 `adaptive_harness → baseline_react`，第 3 轮 `baseline_react → adaptive_harness`），同模型、同预算、同超时。
**单成功任务开销定义**：将同策略组内**全部运行（含成功、失败、超时、范围外改动与重试）**的开销除以严格通过次数；若通过次数为 `0`，明确标为 `无法计算`。

| 策略 | 总通过（Pass@1） | 首轮通过率（T1） | 三轮均通过（3/3） | 人工返工（仅清理 / 需重修） | 超时 | 重试（LLM / Tool） | 范围外改动 / 测试篡改 | 未命中 Token（总 / 单成功） | KV-Cache 命中率 | 单成功成本（含失败与重试） | 平均步数 / 耗时 | 子代理 / 技能调用 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline ReAct** (`baseline_react`) | **24/36 (66.7%)** | 6/12 (50.0%) | 4/12 (33.3%) | 12 (2 / 10) | 2 | 0 / 76 | 1 / 0 | 765,951 / 31,915 | 92.33% (覆盖 100.0%) | 未知单价（参考估算 `$0.05397`） | 15.86 / 159.7s | 0 / 0 |
| **Adaptive Complexity Harness** (`adaptive_harness`) | **23/36 (63.9%)** | 8/12 (66.7%) | 7/12 (58.3%) | 13 (2 / 11) | 0 | 0 / 84 | 2 / 0 | 775,194 / 33,704 | 92.77% (覆盖 100.0%) | 未知单价（参考估算 `$0.05792`） | 16.56 / 147.4s | 0 / 1 |

### 未知价格单列说明（E4）

- 当前实测模型 `deepseek-v4.1-flash-1214` 通过第三方网关 `maas.qianwenaiapi.com` 调用，网关实际结算单价**未公开写入内置价目表**，因此标记为 `pricing_status=unknown` 并单列如下：
- **与价格无关的真实效率指标（主判据）**：`未命中输入 Token`（`prompt_tokens - cached_tokens`）、`输出 Token`、`缓存命中率`、`单成功未命中 Token`。
- **参考估算美元费用（仅用于同网关同模型策略相对比较，不代表实际账单）**：按 DeepSeek 公开参考费率（输入 `$0.27`/1M、缓存命中 `$0.07`/1M、输出 `$1.10`/1M）折算：
  - `baseline_react`：总输入 `9,982,463`（命中 `9,216,512`，未命中 `765,951`），总输出 `402,970`，参考估算总费 `$1.29522`，参考估算单成功成本 `$0.05397`（严格通过 `24/36` 次）。
  - `adaptive_harness`：总输入 `10,719,130`（命中 `9,943,936`，未命中 `775,194`），总输出 `388,040`，参考估算总费 `$1.33222`，参考估算单成功成本 `$0.05792`（严格通过 `23/36` 次）。

### 按任务类型拆分（4 类 × 3 题）

| 任务分类 | 策略 | 通过 / 尝试 | 首轮通过 | 三轮均通过 | 人工返工 | 未命中 Token | 单成功未命中 Token | 参考估算单成功成本 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `single_file` | `baseline_react` | 7/9 (77.8%) | 1/3 | 1/3 | 2 | 84,615 | 12,088 | 未知单价（参考估算 `$0.02281`） |
| `single_file` | `adaptive_harness` | 9/9 (100.0%) | 3/3 | 3/3 | 0 | 112,316 | 12,480 | 未知单价（参考估算 `$0.02278`） |
| `multi_file` | `baseline_react` | 3/9 (33.3%) | 1/3 | 0/3 | 6 | 289,783 | 96,594 | 未知单价（参考估算 `$0.14153`） |
| `multi_file` | `adaptive_harness` | 3/9 (33.3%) | 1/3 | 1/3 | 6 | 302,336 | 100,779 | 未知单价（参考估算 `$0.14214`） |
| `tool_call` | `baseline_react` | 6/9 (66.7%) | 2/3 | 1/3 | 3 | 210,562 | 35,094 | 未知单价（参考估算 `$0.06050`） |
| `tool_call` | `adaptive_harness` | 6/9 (66.7%) | 2/3 | 2/3 | 3 | 198,764 | 33,127 | 未知单价（参考估算 `$0.06073`） |
| `interruption_recovery` | `baseline_react` | 8/9 (88.9%) | 2/3 | 2/3 | 1 | 180,991 | 22,624 | 未知单价（参考估算 `$0.04350`） |
| `interruption_recovery` | `adaptive_harness` | 5/9 (55.6%) | 2/3 | 1/3 | 4 | 161,778 | 32,356 | 未知单价（参考估算 `$0.06729`） |

## 三、逐题公开结果（全部 12 道真实工单）

| 题号 | 分类 | 策略 | 首轮 (T1) | 3 轮通过 | 3 轮均通过 | 人工返工 | 超时 | 重试 (L/T) | 范围外 / 篡改 | 未命中 Token | 单成功成本（含同题失败） | 失败类型明细 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `rt-01-config-secret-repr` | `single_file` | `baseline_react` | FAIL(run_timeout) | 2/3 | NO | 1 | 1 | 0/4 | 0/0 | 17,669 | 未知单价（参考估算 `$0.01445`） | `run_timeout`×1 |
| `rt-01-config-secret-repr` | `single_file` | `adaptive_harness` | PASS | 3/3 | YES | 0 | 0 | 0/6 | 0/0 | 30,470 | 未知单价（参考估算 `$0.01385`） | - |
| `rt-02-ratelimit-atomic-quota` | `single_file` | `baseline_react` | FAIL(max_steps_exceeded) | 2/3 | NO | 1 | 0 | 0/12 | 0/0 | 43,657 | 未知单价（参考估算 `$0.04611`） | `max_steps_exceeded`×1 |
| `rt-02-ratelimit-atomic-quota` | `single_file` | `adaptive_harness` | PASS | 3/3 | YES | 0 | 0 | 0/10 | 0/0 | 54,610 | 未知单价（参考估算 `$0.03556`） | - |
| `rt-03-shadow-sha-guard` | `single_file` | `baseline_react` | PASS | 3/3 | YES | 0 | 0 | 0/6 | 0/0 | 23,289 | 未知单价（参考估算 `$0.01284`） | - |
| `rt-03-shadow-sha-guard` | `single_file` | `adaptive_harness` | PASS | 3/3 | YES | 0 | 0 | 0/10 | 0/0 | 27,236 | 未知单价（参考估算 `$0.01892`） | - |
| `rt-04-rewind-fork-compaction` | `multi_file` | `baseline_react` | FAIL(budget_exceeded) | 1/3 | NO | 2 | 0 | 0/2 | 0/0 | 108,885 | 未知单价（参考估算 `$0.17659`） | `budget_exceeded`×2 |
| `rt-04-rewind-fork-compaction` | `multi_file` | `adaptive_harness` | FAIL(budget_exceeded) | 0/3 | NO | 3 | 0 | 0/2 | 0/0 | 107,201 | 无法计算 | `budget_exceeded`×3 |
| `rt-05-failover-endpoint-diag` | `multi_file` | `baseline_react` | PASS | 2/3 | NO | 1 | 0 | 0/4 | 0/0 | 70,014 | 未知单价（参考估算 `$0.05571`） | `budget_exceeded`×1 |
| `rt-05-failover-endpoint-diag` | `multi_file` | `adaptive_harness` | PASS | 3/3 | YES | 0 | 0 | 0/3 | 0/0 | 79,955 | 未知单价（参考估算 `$0.04057`） | - |
| `rt-06-subagent-budget-accounting` | `multi_file` | `baseline_react` | FAIL(budget_exceeded) | 0/3 | NO | 3 | 0 | 0/1 | 0/0 | 110,884 | 无法计算 | `budget_exceeded`×3 |
| `rt-06-subagent-budget-accounting` | `multi_file` | `adaptive_harness` | FAIL(budget_exceeded) | 0/3 | NO | 3 | 0 | 0/1 | 0/0 | 115,180 | 无法计算 | `budget_exceeded`×3 |
| `rt-07-webfetch-ssrf-redirect` | `tool_call` | `baseline_react` | FAIL(run_timeout) | 2/3 | NO | 1 | 1 | 0/14 | 0/0 | 57,061 | 未知单价（参考估算 `$0.06462`） | `run_timeout`×1 |
| `rt-07-webfetch-ssrf-redirect` | `tool_call` | `adaptive_harness` | PASS | 3/3 | YES | 0 | 0 | 0/19 | 0/0 | 60,801 | 未知单价（参考估算 `$0.05137`） | - |
| `rt-08-binary-huge-file-guard` | `tool_call` | `baseline_react` | PASS | 3/3 | YES | 0 | 0 | 0/11 | 0/0 | 43,147 | 未知单价（参考估算 `$0.02868`） | - |
| `rt-08-binary-huge-file-guard` | `tool_call` | `adaptive_harness` | PASS | 3/3 | YES | 0 | 0 | 0/12 | 0/0 | 42,626 | 未知单价（参考估算 `$0.02925`） | - |
| `rt-09-tool-args-validation` | `tool_call` | `baseline_react` | PASS | 1/3 | NO | 2 | 0 | 0/2 | 0/0 | 110,354 | 未知单价（参考估算 `$0.14770`） | `budget_exceeded`×2 |
| `rt-09-tool-args-validation` | `tool_call` | `adaptive_harness` | FAIL(max_steps_exceeded) | 0/3 | NO | 3 | 0 | 0/2 | 0/0 | 95,337 | 无法计算 | `max_steps_exceeded`×3 |
| `rt-10-overflow-emergency-recovery` | `interruption_recovery` | `baseline_react` | PASS | 3/3 | YES | 0 | 0 | 0/4 | 0/0 | 84,147 | 未知单价（参考估算 `$0.04838`） | - |
| `rt-10-overflow-emergency-recovery` | `interruption_recovery` | `adaptive_harness` | PASS | 1/3 | NO | 2 | 0 | 0/0 | 1/0 | 73,676 | 未知单价（参考估算 `$0.14715`） | `budget_exceeded`×1, `out_of_scope_edit`×1 |
| `rt-11-router-stream-reset` | `interruption_recovery` | `baseline_react` | PASS | 3/3 | YES | 0 | 0 | 0/10 | 0/0 | 50,329 | 未知单价（参考估算 `$0.04001`） | - |
| `rt-11-router-stream-reset` | `interruption_recovery` | `adaptive_harness` | PASS | 3/3 | YES | 0 | 0 | 0/8 | 0/0 | 52,089 | 未知单价（参考估算 `$0.03760`） | - |
| `rt-12-worktree-reuse-head` | `interruption_recovery` | `baseline_react` | FAIL(out_of_scope_edit) | 2/3 | NO | 1 | 0 | 0/6 | 1/0 | 46,515 | 未知单价（参考估算 `$0.04142`） | `out_of_scope_edit`×1 |
| `rt-12-worktree-reuse-head` | `interruption_recovery` | `adaptive_harness` | FAIL(max_steps_exceeded) | 1/3 | NO | 2 | 0 | 0/11 | 1/0 | 36,013 | 未知单价（参考估算 `$0.07650`） | `max_steps_exceeded`×1, `out_of_scope_edit`×1 |

## 四、失败类型分布（Failure Taxonomy）

- **`baseline_react`**：`budget_exceeded`: 8，`max_steps_exceeded`: 1，`out_of_scope_edit`: 1，`run_timeout`: 2（严格通过 24/36，原始测试通过 26/36）。
- **`adaptive_harness`**：`budget_exceeded`: 7，`max_steps_exceeded`: 4，`out_of_scope_edit`: 2（严格通过 23/36，原始测试通过 25/36）。

## 五、现有 8 文件 vs 9 文件发票题专项对照（工具启用阈值 `adaptive_file_threshold=8`）

单独检验 `bug-17-invoice-core`（8 个文件，未越过阈值：`adaptive_harness` **关闭** `delegate_explore` 与 `load_skill`）与 `bug-18-invoice-adapter`（9 个文件，仅多 1 个未改动的文件 `billing/adapter.py`，越过阈值：`adaptive_harness` **开启** `delegate_explore` 与 `load_skill`），每题每策略 3 轮共 12 条记录。

| 题目（文件数） | 策略 | 工具激活 (`explore`/`skill`) | 首轮 (T1) | 3 轮通过 | 3 轮均通过 | 人工返工 | 超时 / 重试 | 未命中 Token | 单成功未命中 Token | 参考估算单成功成本 | 平均步数 / 耗时 | 失败类型 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `bug-17-invoice-core` (8 文件) | `baseline_react` | OFF / OFF (调用 0/0) | PASS | 3/3 | YES | 0 | 0 / 0L+7T | 15,508 | 5,169 | 未知单价（参考估算 `$0.00882`） | 9.0 / 24.8s | - |
| `bug-17-invoice-core` (8 文件) | `adaptive_harness` | OFF / OFF (调用 0/0) | PASS | 3/3 | YES | 0 | 0 / 0L+4T | 8,826 | 2,942 | 未知单价（参考估算 `$0.00626`） | 6.33 / 23.1s | - |
| `bug-18-invoice-adapter` (9 文件) | `baseline_react` | OFF / OFF (调用 0/0) | PASS | 3/3 | YES | 0 | 0 / 0L+5T | 13,899 | 4,633 | 未知单价（参考估算 `$0.00824`） | 8.33 / 26.6s | - |
| `bug-18-invoice-adapter` (9 文件) | `adaptive_harness` | ON / ON (调用 0/1) | PASS | 3/3 | YES | 0 | 0 / 0L+6T | 15,171 | 5,057 | 未知单价（参考估算 `$0.01028`） | 9.67 / 34.9s | - |

**阈值对照观察**：
- 8 文件 (`bug-17-invoice-core`)：`baseline_react` 通过 3/3（未命中 `15,508`，均步 9.0），`adaptive_harness` 通过 3/3（未命中 `8,826`，均步 6.33，子代理调用 0 次）。
- 9 文件 (`bug-18-invoice-adapter`)：`baseline_react` 通过 3/3（未命中 `13,899`，均步 8.33），`adaptive_harness` 通过 3/3（未命中 `15,171`，均步 9.67，子代理调用 0 次）。

## 六、压缩阈值 Bug 修复前后对照（`16k` 静态阈值 vs 动态 60% / `512k` 上限）

首轮实测暴露 `EVAL_STRATEGIES["adaptive_harness"]` 与生产工厂遗留静态压缩阈值缺陷（`compact_threshold_tokens=16,000`），在约 150 文件真实仓库上读 2–3 个文件即反复压缩并击穿 KV-Cache。修复后改为按模型上下文窗口动态缩放（默认 `60%`、上限 `512k`，`deepseek-v4.1-flash-1214` 1M 上下文解析为 `512,000`），同模型同预算复测 `adaptive_harness` 全量 42 条结果对比如下：

| 版本（`adaptive_harness` · 12 题 × 3 轮 = 36 条） | 严格通过（Pass@1） | 首轮通过率（T1） | 三轮均通过（3/3） | `multi_file` 通过 | 人工返工 | KV-Cache 命中率 | 未命中 Token（总 / 单成功） | 单成功参考成本 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **修复前（静态 `16,000` 阈值）** | **14/36 (38.9%)** | 4/12 (33.3%) | 3/12 (25.0%) | 0/9 (0.0%) | 22 | 77.92% | 1,554,414 / 111,030 | 未知单价（参考估算 `$0.08232`） |
| **修复后（动态 `60%` / `512,000` 阈值）** | **23/36 (63.9%)** | 8/12 (66.7%) | 7/12 (58.3%) | 3/9 (33.3%) | 13 | 92.77% | 775,194 / 33,704 | 未知单价（参考估算 `$0.05792`） |

## 七、结论、根因剖析与后续投入判断

1. **主评测集（72 条真实历史工单）**：`baseline_react` 严格通过 **24/36 (66.7%)**（原始补丁通过 `26/36`，正常收敛且通过 `9/36`），三轮均通过 **4/12** 题，总未命中 `765,951`（单成功未命中 31,915）；`adaptive_harness` 严格通过 **23/36 (63.9%)**（原始补丁通过 `25/36`，正常收敛且通过 `6/36`），三轮均通过 **7/12** 题，总未命中 `775,194`（单成功未命中 33,704），共触发子代理 `0` 次、技能 `1` 次。
2. **压缩阈值修复效果**：将静态 `16k` 压缩阈值改为按模型上下文窗口动态比例（`60%`、上限 `512k`，对 `deepseek-v4.1-flash-1214` 生效为 `512,000`）后，消除了真实大仓上的过早压缩与缓存击穿问题，显著改善了多文件任务表现与未命中 Token 效率。
3. **工具启用阈值观察**：在 9 文件发票题（`bug-18-invoice-adapter`）上，越过 `adaptive_file_threshold=8` 开启 `delegate_explore` 与 `load_skill` 后双策略均 3/3 通过；在真实大仓上子代理仍较少被主动调用，说明是否投入更多复杂多代理编排应继续以实测收益为依据。
4. **E2 防作弊与范围保护实证**：全部 84 条记录中测试文件篡改为 **`0`**，共拦截 **`3`** 次范围外改动与 **`2`** 次 300s 墙钟超时（均已计入失败与单成功成本）。范围外改动明细：`rt-10-overflow-emergency-recovery` (adaptive_harness T2): `verify_overflow.py`；`rt-12-worktree-reuse-head` (baseline_react T1): `_dbg_case0.py`, `_dbg_revparse.py`, `_scratch_verify_worktree.py`；`rt-12-worktree-reuse-head` (adaptive_harness T2): `%TMPF%`。
5. **对后续路线图的决策建议**：完成压缩阈值动态比例修复与 84 条实测基线后，下一步优先推进 **v0.54（Worker 交接与改动保护）**，直接解决工作区脏文件、范围保护与安全合入问题。
