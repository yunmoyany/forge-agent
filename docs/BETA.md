# ForgeAgent v0.55.0 试用指南

开发分支为 `feat/forge-reliability`。本轮没有发布 PyPI 包或 GitHub Release。v0.55.0 新增规则来源透明视图、规则变更缓存诊断解释、三种进程中断安全恢复与桌面端实测记录（见 [v0.55.0 桌面端验收记录](DESKTOP_ACCEPTANCE_V55.md)）；v0.54.0 新增 Worker Worktree 交接基线、冲突预览、选择采纳、撤销与复验；真实历史工单 84 条成对实测见 [v0.53.0 真实工单评测报告](EVAL_V53.md) 与 [eval-v53.csv](eval-v53.csv)，真实开发云端缓存对照见 [v0.52.0 提示缓存报告](CACHE_V52.md)，本地固定回放与迁移细节见 [v0.51.0 提示缓存验证](CACHE.md)。

## 从源码构建并安装

准备 Python 3.11 或 3.12 和 uv。在仓库根目录执行以下命令。

```sh
uv build --wheel
uv venv --python 3.12 .venv-beta
uv pip install --python .venv-beta dist/forge_agent-0.55.0-py3-none-any.whl
```

Windows PowerShell 用 `.\.venv-beta\Scripts\Activate.ps1` 激活环境，Linux 用 `source .venv-beta/bin/activate`。进入一个可写的空目录，运行以下命令。

```sh
forge skills
forge map
forge serve
```

打开 [工作台](http://127.0.0.1:8000/) 和 [评测页](http://127.0.0.1:8000/eval)。这几步无需模型密钥。内置技能包括 code-review、python-debugging 和 test-writing。计算器示例含两个故意保留的错误，适合修复练习。修改真实项目时，请在工作台选择项目目录或在命令行指定 `--workspace`。

- 在源码根目录启动时沿用 `examples/buggy_calculator`。安装 wheel 后从空目录启动，示例放在当前目录的 `.forge/examples/buggy_calculator`，再次启动保留已有内容。换到另一个目录时，默认数据库和示例会随启动目录变化。
- 桌面端沿用用户目录作为初始工作区，首次运行先选择具体项目。已保存的 Web 默认工作区优先。
- 如需离线浏览器检查，在源码中执行 `uv sync --locked --extra browser` 和 `uv run --extra browser playwright install chromium`。保持本地服务运行，在另一终端从仓库根目录执行 `uv run --extra browser forge verify web examples/verify-workbench.json`，命令会输出本地 HTML 报告路径。

## 升级与回退

1. 等待任务退出并关闭所有 ForgeAgent 进程。备份工作区、整个数据目录及自定义配置。源码和 wheel 默认使用启动目录的 `.forge`。Windows 桌面端默认使用 `%APPDATA%\ForgeAgent`，Linux 桌面端通常使用 `~/.local/share/forge-agent`。若自定义了数据库路径，请以 `/api/health` 返回的 `data_dir` 和实际配置为准。备份应包含 SQLite 数据库及其 WAL 文件、加密配置和密钥，请妥善保管。
2. 用独立环境启动新版。首次连接数据库会增加草稿、验收版本、快照和全局用量相关结构。旧轨迹只回填一次。升级前已经删除的轨迹无法还原。检查会话、排队消息和累计用量。
3. 旧验收缺少文件摘要时会提示重新验收。旧快照缺少运行结束时的文件基线时，无法自动恢复。请先核对差异和本地备份。
4. 如需回退，关闭新版，另存试用期间的数据与文件。切回原版本并恢复升级前的完整备份。新版产生的会话、草稿和文件改动需另行保留。避免让旧版直接打开升级后的数据库，旧版无法区分待发送队列与草稿。

## 验证范围和限制

- Windows 本地已验证 wheel 独立安装、CLI、Web、Chrome、旧数据库升级和 PyInstaller 后端启动。以上检查不涉及真实模型计费。
- Windows 和 Linux 桌面安装包由 [桌面构建任务](https://github.com/yunmoyany/forge-agent/actions/workflows/release.yml) 分别构建，在两端启动打包后的后端，检查安装文件存在且非空。桌面界面的安装、启动与卸载仍需在目标系统实际验收。仅版本标签触发公开发布。
- 「验收通过」仅覆盖配置的命令和可核对文件。新增或改动未完成的任务会中止自动交付。外部修改后重新打开会话检查状态。具体范围见 [交付验收与会话恢复](../README.md#交付验收与会话恢复)。
