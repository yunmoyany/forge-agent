# v0.52.0 真实开发提示缓存验证报告

本报告记录 ForgeAgent `v0.52.0` 在真实代码仓库中连续读文件、改代码、跑 `pytest`、跨会话重启与触发上下文压缩时的云端提示缓存表现，并与未修改的基线版本 `v0.51.0`（`a4754cbf8f1dbf25bef1219b8fd7ad02964f2916`）在完全相同的冻结条件下逐轮对照。

本报告与 [v0.51.0 本地固定回放验证](CACHE.md) 以及 [14 题历史评测](BENCHMARK_REPORT.md) 条件不同，分开保留，不混算对比。所有输出均已去除源码正文与凭据，仅保留逐轮脱敏指标与结构性前缀变化归因。

[逐轮脱敏数据](cache-v52.csv) · [基准运行脚本](../scripts/benchmark_cache_real.py) · [汇总与脱敏校验脚本](../scripts/summarize_cache_v52.py)

---

## C1 · 冻结对照条件

| 条件项 | 冻结配置 |
| :--- | :--- |
| **目标仓库与提交** | `yunmoyany/forge-agent @ a4754cbf8f1dbf25bef1219b8fd7ad02964f2916`（每次试验经 `git archive` 解压至独立临时目录并初始化干净 Git 仓库，含 130 个 Python 文件） |
| **对照基线与候选版** | 基线 `v0.51.0`（独立子进程加载 `git archive a4754cb forge_agent skills`） vs 候选 `v0.52.0` |
| **云端接口与模型** | 阿里云千问 OpenAI 兼容网关（`https://maas.qianwenaiapi.com/compatible-mode/v1`）：<br>1. `deepseek-v4.1-flash-1214`（DeepSeek 系列，64-token 缓存分页）<br>2. `qwen4-35b-a3b`（Qwen 系列，256-token 缓存分页） |
| **数据不足 / 未复测项** | - `qwen3-coder-flash-2025-07-28`：实测探活 `cache_reported=False`（不返回缓存命中字段），标记为 **数据不足**<br>- DeepSeek 官方接口（`api.deepseek.com` · `deepseek-chat`）：仅完成部分 `v0.51.0` 基线（连续开发热缓存 94.208%，6/6）后因账号余额不足（HTTP 402）且切换至阿里云托管网关，未作 `v0.52.0` 复测，标记为 **待补充** |
| **工具列表** | 固定 20 项排序工具（`apply_patch`、`code_symbols`、`delegate_explore`、`delegate_task`、`edit_file`、`git_inspect`、`glob_files`、`grep_search`、`load_skill`、`lsp_diagnostics`、`multi_edit`、`process_kill`、`process_list`、`process_output`、`read_file`、`repo_map`、`run_bash`、`todo_write`、`web_fetch`、`write_file`），Schema 11,809 字符，SHA-256 `a779a172cdd7...` |
| **上下文上限与护栏** | `short_qa` / `continuous_dev` / `cross_session_resume`：`compact_threshold_tokens=64000`、`max_token_budget=400000`；`compaction_trigger`：`compact_threshold_tokens=11000`；`tool_output_max_chars=4000`、`temperature=0.0`、`adaptive_gating_threshold=8` |
| **并发与费用上限** | 单模型串行 `concurrency=1`；每组组合独立重复 3 次；单次试验成本上限 `$0.25`，单模型分组上限 `$1.50` |

---

## C2 · 四类真实开发任务

1. **`short_qa`（短问答，2 轮，只读无修改）**：读取 `cache_metrics.py` 与 `llm.py` 回答诊断返回值及缓存字段优先级，客观校验回答关键词与工作区零修改。
2. **`continuous_dev`（连续读写与测试，7 轮）**：单会话内连续读文件、使用 `todo_write` 追踪 7 项任务、编辑 `cache_metrics.py`、新建 `cache_report.py`（触发工作区 AST 索引增量更新）、补充单元测试并多次执行 `python -m pytest`，客观校验导入行为与 `pytest` 通过。
3. **`cross_session_resume`（跨会话重启续跑，5 轮）**：每轮之间完整关闭并重建 `SessionStore` 与 `AgentHarness` 恢复同一 `session_id`，连续迭代 `redaction.py` 与 `tests/test_v30_redaction_and_git_inspect.py` 并运行 `pytest`。
4. **`compaction_trigger`（触发上下文压缩，4 轮，阈值 `11000`）**：多文件长段读取触发真实上下文压力与 LLM 语义压缩，随后在压缩后上下文继续编辑 `cache_metrics.py` 与补测并通过 `pytest`（要求至少触发 1 次真实压缩）。

---

## C3 · 分模型对照结果与验收判定

### 1. 连续开发场景验收（`continuous_dev` + `cross_session_resume`，各 3 轮共 6 次独立试验）

验收口径：后续主请求（`warm_main`）输入覆盖率须为 **100%**，且未经四舍五入的整数比 `cached_tokens * 100 >= 95 * reported_prompt_tokens`。

| 模型 | 版本 | 后续主请求命中率 | 覆盖率 | 含首次整体命中率 | 总输入 Token | 未命中 Token | 成功率 | 总费用 | 单成功任务成本 | 验收判定 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | :--- |
| `deepseek-v4.1-flash-1214` | v0.51.0 | 94.378% | 100.000% | 94.263% | 3,383,282 | 194,098 | 5/6 (83.3%) | $0.38362 | $0.07672 | 未达 95% |
| **`deepseek-v4.1-flash-1214`** | **v0.52.0** | **96.409%** | **100.000%** | **96.242%** | **3,558,774** | **133,750 (-31.1%)** | **5/6 (83.3%)** | **$0.36932 (-3.7%)** | **$0.07386 (-3.7%)** | **达标 (>=95%)** |
| `qwen4-35b-a3b` | v0.51.0 | 94.503% | 100.000% | 94.316% | 2,232,500 | 126,900 | 6/6 (100.0%) | $0.25117 | $0.04186 | 未达 95% |
| `qwen4-35b-a3b` | v0.52.0 | 94.526% | 100.000% | 94.292% | 1,790,525 | 102,205 (-19.5%) | 5/6 (83.3%) | $0.20013 (-20.3%) | $0.04003 (-4.4%) | 未达 95%（见下说明） |

**异常与差异透明说明**：
- **`deepseek-v4.1-flash-1214`**：合并连续开发后续主请求达 **96.409%**（其中 `continuous_dev` 3 轮分别为 96.656% / 95.959% / 96.625%，成功率从 `v0.51.0` 的 2/3 升至 **3/3**，单成功成本从 `$0.11000` 降至 `$0.07798` **-29.1%**）。`cross_session_resume` 第 3 轮在 Turn 1 触发 `max_steps_exceeded`，拉低该组成功率至 2/3（总体 5/6，与基线持平，但总成本与单成功成本均下降 3.7%）。
- **`qwen4-35b-a3b`**：`v0.52.0` 已实现 **100% 零客户端前缀失效**（连续开发 134/134 次热请求均为 `pure_append`，每次命中精确等于 `floor(prev_prompt / 256) * 256`），总未命中下降 **-19.5%**、总费用下降 **-20.3%**、单成功成本下降 **-4.4%**。其比例停留在 `94.526%` 而未达 95% 源于两项外部与分母因素：一是 `qwen4-35b-a3b` 服务端 KV 缓存采用 **256-token** 分页（较 DeepSeek 64-token 粗 4 倍，单次请求平均产生 ~128 token 分页对齐余数，单独拉低 ~0.85 个百分点）；二是 `v0.52.0` 步数更少、总输入下降 19.8%，相同的新增代码量落在更小的分母上。此外 `cross_session_resume` 第 3 轮在 Turn 4 触发 `max_steps_exceeded`（编辑片段匹配重试耗尽步数），导致成功率由 6/6 降至 5/6，已保留对照记录。

---

### 2. 分场景与分请求类别明细（短问答与压缩场景单列）

| 模型 | 场景 | 版本 | 首次请求命中 | 后续主请求命中 | 摘要压缩请求（未命中） | 子代理请求 | 含首次整体 | 未命中总量 | 成功率 | 单成功成本 |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: |
| `deepseek-v4.1-flash-1214` | `short_qa`（单列） | v0.51.0 | 46.081% | 88.606% | 0 (0) | 0 | 81.506% | 14,769 | 3/3 | $0.00470 |
| `deepseek-v4.1-flash-1214` | `short_qa`（单列） | v0.52.0 | 80.648% | 89.095% | 0 (0) | 0 | 88.179% | 14,534 | 3/3 | $0.00574 |
| `deepseek-v4.1-flash-1214` | `continuous_dev` | v0.51.0 | 79.881% | 94.427% | 0 (0) | 0 | 94.326% | 110,483 | 2/3 | $0.11000 |
| `deepseek-v4.1-flash-1214` | `continuous_dev` | v0.52.0 | 72.290% | **96.440%** | 0 (0) | 0 | **96.298%** | **84,296** | **3/3** | **$0.07798** |
| `deepseek-v4.1-flash-1214` | `cross_session_resume` | v0.51.0 | 80.012% | 94.311% | 0 (0) | 0 | 94.177% | 83,615 | 3/3 | $0.05454 |
| `deepseek-v4.1-flash-1214` | `cross_session_resume` | v0.52.0 | 76.207% | **96.354%** | 0 (0) | 0 | **96.143%** | **49,454** | 2/3 | $0.06770 |
| `deepseek-v4.1-flash-1214` | `compaction_trigger`（单列） | v0.51.0 | 80.012% | 74.636% | 17 (33,109) | 0 | 71.492% | 217,538 | 3/3 | $0.04713 |
| `deepseek-v4.1-flash-1214` | `compaction_trigger`（单列） | v0.52.0 | 80.012% | **86.782%** | **8 (18,951)** | 0 | **83.949%** | **98,312** | **3/3** | **$0.03116** |
| `qwen4-35b-a3b` | `short_qa`（单列） | v0.51.0 | 53.191% | 87.999% | 0 (0) | 0 | 80.580% | 12,278 | 3/3 | $0.00324 |
| `qwen4-35b-a3b` | `short_qa`（单列） | v0.52.0 | 79.786% | 88.215% | 0 (0) | 0 | 86.415% | 8,572 | 3/3 | $0.00291 |
| `qwen4-35b-a3b` | `continuous_dev` | v0.51.0 | 79.041% | 94.820% | 0 (0) | 0 | 94.683% | 83,417 | 3/3 | $0.05830 |
| `qwen4-35b-a3b` | `continuous_dev` | v0.52.0 | 79.041% | 94.767% | 0 (0) | 0 | 94.581% | **62,220** | **3/3** | **$0.04282** |
| `qwen4-35b-a3b` | `cross_session_resume` | v0.51.0 | 79.222% | 93.744% | 0 (0) | 0 | 93.447% | 43,483 | 3/3 | $0.02542 |
| `qwen4-35b-a3b` | `cross_session_resume` | v0.52.0 | 79.222% | **94.089%** | 0 (0) | 0 | **93.775%** | **39,985** | 2/3 | $0.03583 |
| `qwen4-35b-a3b` | `compaction_trigger`（单列） | v0.51.0 | 79.129% | 71.559% | 20 (31,594) | 0 | 68.358% | 209,030 | 2/3 | $0.06550 |
| `qwen4-35b-a3b` | `compaction_trigger`（单列） | v0.52.0 | 79.105% | **82.266%** | **10 (20,607)** | 0 | **79.287%** | **118,038** | 2/3 | **$0.04632** |

> 注：以上 48 组试验中模型均直接用 `read_file`/`grep_search`/`edit_file` 完成任务，未触发 `delegate_explore`/`delegate_task` 子代理调用（`subagent=0`）；`short_qa` `deepseek-v4.1-flash-1214` 单成功成本略有上升（`$0.00470 → $0.00574`）因 `v0.52.0` 试验 1/3 多发起了几轮只读检查（总调用 19 vs 14 次），而未命中量仍微降（`14,769 → 14,534`）。

---

## C4 · 未命中根因排序与代码修复

汇总两模型全部 48 组试验（`v0.51.0` 547 次请求 vs `v0.52.0` 531 次请求），按未命中 Token 降序定位并逐项修复：

| 归因 (`diff_cause`) | v0.51.0 请求数 | v0.51.0 未命中 | v0.52.0 请求数 | v0.52.0 未命中 | 变化 | 对应修复 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `tail_todo_shifted` | 260 | 217,712 | **0** | **0** | **-100.0%** | [context.py](../forge_agent/core/context.py)：当前待办与活跃 `todo_write` 工具结果一致时不再重复尾部注入 |
| `compaction_rebase` | 38 | 214,562 | **18** | **52,588** | **-75.5%** | [context.py](../forge_agent/core/context.py)：`_plan_compaction_split` 计入工具 Schema 开销、动态缩减保留窗并加防抖阈值；`bind_session` 跨压缩保留工作区基线 |
| `compaction`（摘要调用） | 37 | 64,703 | **18** | **39,558** | **-38.9%** | 消除连续压缩风暴（两模型压缩总次数从 37 次降至 18 次） |
| `user_todo_annotation_mutated` | 58 | 62,318 | **0** | **0** | **-100.0%** | 同 `todo_write` 去重，消除 Step 1 → Step 2 对用户回合内容的原地改写 |
| `tier1_tool_pruned` | 11 | 38,213 | **0** | **0** | **-100.0%** | [context.py](../forge_agent/core/context.py)：Tier-1 过期工具裁剪改为持久化水位线批量推进（75% 触发），消除每步滑动破缓存 |
| `pure_append` | 119 | 147,021 | **471** | 359,838 | 非压缩热请求 100% 零失效 | 剩余未命中全部归为不可避免的新增对话内容与服务端分页余数 |
| `cold_first_request` | 24 | 30,084 | 24 | 23,427 | -22.1% | 首次请求冷启动基准 |
| **合计** | **547** | **774,613** | **531** | **475,411** | **-38.6%** | 全量未命中减少 **299,202 Token** |

**同期补齐的协议与稳定性加固**（见 [test_v52_cache_hardening.py](../tests/test_v52_cache_hardening.py)）：
1. **线上传回 `reasoning_content` 瘦身与自动回退**（[llm.py](../forge_agent/core/llm.py)）：仅对显式推理模型（`reasoner`/`r1`/`qwq`/`thinking`）默认回传 `reasoning_content`，避免 `deepseek-v4.1-flash-*` 等模型每步额外携带数千未命中思考 Token；如遇网关 400 要求该字段则自动翻转并记住会话策略，同时记录服务端真实 `response_model` 与 `endpoint`。
2. **路由切换端点追踪**（[router.py](../forge_agent/core/router.py)、[loop.py](../forge_agent/core/loop.py)）：`ModelRouterClient` 故障切换至备用端点时透传实际服务 `endpoint`，确保 `diagnose()` 正确标出 `cache_reason="route"` 并按实际端点计费。
3. **`@file` 用户回合锚定与自适应工具集锁定**（[context.py](../forge_agent/core/context.py)、[factory.py](../forge_agent/core/factory.py)）：将 `@file` 片段锚定在触发用户回合内避免多步漂移；为既有会话锁定 `complex_repo` 判定，避免中途新增文件跨越阈值导致工具列表与 `skills_catalog` 突变。
4. **基础可靠性修复**（[store.py](../forge_agent/storage/store.py)、[local.py](../forge_agent/sandbox/local.py)）：解除 `store.py` 与 `core.context` 之间的模块循环导入；`LocalSandbox` 子进程显式设置 `stdin=DEVNULL` 防止 Windows 命令等待标准输入挂起。

---

## 复现方式

在 `.env` 配置支持缓存读数的 OpenAI 兼容网关（`OPENAI_API_KEY`、`OPENAI_BASE_URL`、`FORGE_MODEL`）后，从仓库根目录运行：

```sh
# 1. 运行未修改的 v0.51.0 对照基线
uv run python scripts/benchmark_cache_real.py \
  --git-ref a4754cbf8f1dbf25bef1219b8fd7ad02964f2916 \
  --providers aliyun_deepseek,aliyun_qwen --trials 3 \
  --output .forge/v51-real.json --csv-output .forge/v51-real.csv

# 2. 运行当前工作树（v0.52.0）复测
uv run python scripts/benchmark_cache_real.py \
  --git-ref worktree \
  --providers aliyun_deepseek,aliyun_qwen --trials 3 \
  --output .forge/v52-real.json --csv-output .forge/v52-real.csv

# 3. 汇总对比、验证零凭据泄露并导出脱敏 CSV
uv run python scripts/summarize_cache_v52.py \
  --before .forge/v51-real.json --after .forge/v52-real.json \
  --csv-output docs/cache-v52.csv
```
