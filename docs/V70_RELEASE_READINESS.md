# ForgeAgent v0.70.0 发布就绪报告（v1.0.0 前置收口）

> 生成时间：2026-12-30（Asia/Shanghai）。本报告只登记已经真实运行的命令与实验输出；v0.70.0 是 v1.0.0 发布前的收口检查点，正式 Release Tag、双端打包终验与 154 题单次连续大通关仍归属 v1.0.0 门禁。

## 1. 收口结论

- **版本状态**：6 处版本清单（`pyproject.toml`、`forge_agent/__init__.py`、`desktop/package.json`、`desktop/src-tauri/Cargo.toml`、`desktop/src-tauri/tauri.conf.json`、`uv.lock` 的 `forge-agent` 包）全部同步为 `0.70.0`；README 徽章同步为 `v0.70.0`。
- **自动化发布门禁**：`scripts/verify_v70_release.py --expected-version 0.70.0 --check-collect` 最终实跑 **`SUMMARY: 49 passed / 0 failed`**，退出码 0（含版本一致性、关键交付文件、文档卫生、秘密扫描与 live 收集数）。
- **真实真 API 回归**：在 v0.69.0 树上复验 v0.68 真 API 套件 **`4 passed in 16.46s`**（无 429、无重试）；`pytest --collect-only -q -m live -p no:cacheprovider` 收集 **`154/522 tests collected (368 deselected)`**。
- **分支状态**：全部工作提交在本地 `feat/v069` → `dsh-forge-agent` 历史；未 push、未合并到 `main`、未打 tag、未提交 `.env`。

## 2. 发布门禁实跑记录

### 2.1 发布就绪门禁

```text
python scripts/verify_v70_release.py --expected-version 0.70.0 --check-collect
SUMMARY: 49 passed / 0 failed
EXIT=0
```

覆盖项：
- 版本：`forge_agent.__version__ == 0.70.0`，五个清单文件与 `uv.lock` 的 `forge-agent` 包版本均为 `0.70.0`；
- 交付文件：v0.63 → v0.69 核心模块、LSP 客户端、调度器、浏览器会话、插件包、审计/远程客户端、v0.69 实验脚本与报告、v0.68 审查报告与真 API 测试文件均存在且非空；
- 文档卫生：README / ROADMAP 双大括号占位符 0；定位对比与全量 live 报告包含约定真实证据关键字；
- 秘密与卫生：`.env` 未被跟踪；改动/新增文本文件扫描 `sk-`、`ghp_`、`AKIA`、私钥块、双大括号、`.env` 真实值（排除 3 个公开默认值与短配置）全部 0 命中；
- live 收集：`154/522 tests collected (368 deselected)`。

### 2.2 真 API 回归

```text
python -m pytest tests/test_live_api_v68_audit_auth_and_remote.py -q -p no:cacheprovider
4 passed in 16.46s
EXIT=0
```

说明：本次在 v0.69.0 提交树上执行，作为版本升级后的真 API 冒烟回归；无 429、无重试。v0.69.0 本身未新增 pytest 题目，真 API 题库保持 154 题。

## 3. v0.69.0 真实实验结论（已归档）

### 3.1 Harbor 15 题 × 2 档成对消融（`tx4c4g`，零宿主挂载隔离 Docker）

- 冻结模型 `deepseek-v4.1-flash-1214`；`baseline_react` 与 `full_harness` 仅 `--ak harness_profile` 不同；`-n 3 --n-concurrent-agents 2`，`max_steps=80`、`max_token_budget=0`、`tool_output_max_chars=16000`。
- 结果：两档均 **13/15（86.7%）**，净增益 0 题；**FIXED** `db-wal-recovery`（基线 FAIL → Harness PASS）；**REGRESSED** `nginx-request-logging`（基线 PASS → Harness FAIL，`test_outputs.py::test_index_page_content` 等 2 项）；BOTH_PASS 12 题；BOTH_FAIL `extract-elf`（`test_outputs.py::test_output_matches_reference`）。
- 效率：KV-Cache **94.70% → 95.56%（+0.86pp）**；有效 Token **335,076 → 331,021（-1.2%）**；估算总费用 **$0.1276 → $0.1250（-2.0%）**；单成功成本 **$0.009815 → $0.009615（-2.0%）**；平均步数 15.47 → 15.73（+0.26）；平均耗时 85.08s → 93.61s（+8.53s）。
- 稳定性：两档 0 异常终止 / 0 Agent 超时 / 0 预算触顶 / 0 缺失 trial；零凭据泄露扫描（summary JSON、compare JSON、报告 6 文件）env 命中 0、凭据模式 0、双大括号 0。
- 原始脱敏数据：[docs/eval_v69/](eval_v69/)；完整报告：[EVAL_HARNESS_ABLATION_V69.md](EVAL_HARNESS_ABLATION_V69.md)。

### 3.2 本地 6 题 × 2 臂定位对比（真实阿里云 API）

- `grep_only`（`grep_search` + `read_file`）：6/6 正确，平均 3.33 步 / 3.50 次工具调用 / 20,174 Prompt Tokens，首轮定位命中率 100%。
- `code_intel`（`codebase_search` + `repo_map` + `code_symbols` + `read_file`）：5/6 正确，平均 3.83 步 / 4.50 次工具调用 / 31,622 Prompt Tokens（+56.7%），首轮定位命中率 83.3%；`q5_codebase_search_handler` 达到 `max_steps_exceeded`（6 步 / 9 次工具调用 / 54,094 Prompt Tokens）。
- 仅 `q6_browser_manager` 一题 `code_intel` 更省（3 步 / 20,654 Prompt Tokens vs 4 步 / 22,208）。该样本上混合索引臂未显示步数与 Token 优势，如实披露。完整报告：[EVAL_V69_LOCALIZATION.md](EVAL_V69_LOCALIZATION.md)。

## 4. 遗留限制与开放项

| 编号 | 等级 | 状态 | 说明与处置 |
|---|---|---|---|
| R1 | P0（v1.0.0 门禁） | 未完成 | 154 题 `suite="live"` 单次连续真云端大通关未执行：`tx4c4g` 的 venv 缺少 `playwright`/`aiohttp`，且与 Harbor 消融争抢内存/配额；详见 [EVAL_V69_FULL_LIVE.md](EVAL_V69_FULL_LIVE.md)。未产生本次连续运行的 `run_id`/通过率/耗时，不引用估算数字。 |
| R2 | 观察项（既有设计边界） | 开放 | 无外部锚定的 SHA-256 哈希链对「尾部截断」与「尾部重算」两类攻击固有不可检出（v0.68 安全红队 2 条 observation，0 P1/P2/P3）；可通过外部锚定/定期签名进一步加固。 |
| R3 | P3（既有规则范围） | 开放观察 | `redaction.py` 不匹配自由文本中的通用 `token=`/`secret=` 赋值（值无厂商特征时原样保留）；敏感 dict 键与带厂商特征值已由 `audit.py`/`redaction.py` 覆盖。 |
| R4 | 实验观察 | 待后续定位 | Harbor 15 题样本中 `full_harness` 相对 `baseline_react` 出现 1 题回归（`nginx-request-logging`）与 1 题修复（`db-wal-recovery`），Pass@1 持平；单轮 15 题样本不做显著性结论，回归原因待查。 |
| R5 | 实验观察 | 待扩大样本 | 本地定位对比仅 6 题 × 单次运行（temperature=0.0），`code_intel` 正确率 5/6、Prompt Token 更高；需在更大仓库、更多题目与更高步数预算下复验，并治理检索输出长度与符号名归一化。 |
| R6 | 发布流程 | 按约定保持 | 未 push、未合并到 `main`、未打 tag；未执行 v1.0.0 双端打包终验与白皮书发布。 |
| R7 | 历史存量扫描 | 仅登记 | `scripts/verify_v70_release.py --all-tracked` 会命中仓库历史文档/工作流/测试夹具中的模式示例（如 GitHub Actions 表达式、测试假密钥）；默认门禁仅扫描改动/新增文件（0 命中），存量清理不纳入 v0.70.0 改动面。 |

## 5. 复现命令

```powershell
# 发布门禁（含 live 收集，不调用 LLM）
python scripts/verify_v70_release.py --expected-version 0.70.0 --check-collect

# v0.68 真 API 回归（会调用真实阿里云网关，需 .env）
python -m pytest tests/test_live_api_v68_audit_auth_and_remote.py -q -p no:cacheprovider

# v0.69 本地定位对比（真实阿里云 API，12 次调用）
python scripts/eval_localization_v69.py

# v0.69 Harbor 成对报告重建（基于 docs/eval_v69/ 原始脱敏 summary）
python scripts/summarize_harbor_run.py --compare-json docs/eval_v69/forge_v69_ablation_base_summary.json docs/eval_v69/forge_v69_ablation_full_summary.json --baseline-label baseline_react --harness-label full_harness --model deepseek-v4.1-flash-1214 --out-json docs/eval_v69/ablation_compare.json --out-md docs/EVAL_HARNESS_ABLATION_V69.md
```

## 6. 最终判定

v0.70.0 工程收口完成：版本一致、文档与实证数据齐备、发布门禁 0 失败、真 API 回归通过、工作树干净。v1.0.0 正式发布仍需补齐 R1（154 题单次连续大通关）、完成双端打包终验与 Release Tag 流程。
