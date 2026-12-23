# ForgeAgent v0.55.0 桌面端实际验收记录（R4）

本记录对应路线图 [ROADMAP.md](ROADMAP.md) 中的 **v0.55 · R4（完成桌面端实际验收）**，如实记录 Windows 与 Linux 平台的实际验证环境、安装包产物、五项核心步骤（全新安装、选择工作区、旧库升级、退出重启、卸载与回退）、发现的问题/限制，以及按实测划定的当前支持范围。

---

## 1. 验收结论与当前支持范围

| 平台与形态 | 当前支持状态 | 实测覆盖项 | 已知限制与说明 |
| :--- | :--- | :--- | :--- |
| **Windows 11 x64（NSIS `-setup.exe` / MSI `.msi` + Sidecar）** | **实测通过（推荐）** | 全新安装（NSIS 静默 `/S /D=...` + MSI 管理解包 `/a /qn`）、原生 Tauri WebView2 窗口启动、选择工作区与 R1 规则来源视图、pre-v0.49 旧库原地升级、正常关闭窗口（零残留进程）与重启持久化、静默卸载（目录零残留）、旧库备份回退 | `Stop-Process -Force` 强杀桌面壳进程会绕过 `RunEvent::ExitRequested`，需正常关闭窗口；公开 Release 仍未签名（SmartScreen 需手动信任） |
| **Linux x64（`.AppImage` / 独立 Sidecar）** | **受限支持（已在 Ubuntu 26.04 WSL2/WSLg 实测，CI 构建与 Sidecar 验收集成于 Ubuntu 22.04）** | `.AppImage` 解包与 WSLg 实际拉起 Tauri GUI + `forge-backend` 健康检查、独立 Linux `forge-backend` 全 5 步生命周期（首次启动、选择工作区、pre-v0.49 旧库升级、退出重启、备份回退） | 未在原生 Linux 物理机桌面（GNOME/KDE）手工点击完整 GUI 卸载向导；无 FUSE 环境或容器需 `APPIMAGE_EXTRACT_AND_RUN=1`；WSLg/无硬件 GPU 环境建议设置 `WEBKIT_DISABLE_DMABUF_RENDERER=1` |
| **Linux x64（`.deb`）** | **依赖系统 WebKitGTK 4.1（实测暴露前置依赖条件）** | `dpkg-deb --info` / `--contents` / `-x` 校验、提取 `usr/bin/forge-backend` 完成全 5 步生命周期验收 | `.deb` 声明依赖 `libwebkit2gtk-4.1-0, libgtk-3-0`；在未预装 WebKitGTK 4.1 的精简 Ubuntu 26.04 环境，`ldd usr/bin/forge-agent-desktop` 报缺少 `libwebkit2gtk-4.1.so.0` / `libsoup-3.0.so.0` / `libjavascriptcoregtk-4.1.so.0`，**必须通过 `sudo apt install ./ForgeAgent_*.deb` 自动补齐依赖**，不可仅用 `dpkg -i` |
| **Python Wheel（跨平台 CLI + Web）** | **实测通过** | 独立空虚拟环境安装 `forge_agent-0.55.0-py3-none-any.whl`，验证 `forge skills`、`forge map`、`forge serve`、内置 3 项技能与可写示例目录 | 无原生桌面窗口，通过浏览器访问 `http://127.0.0.1:8000` |

---

## 2. 验收环境与实测安装包清单

| 项目 | Windows 验收环境 | Linux 验收环境 |
| :--- | :--- | :--- |
| **操作系统** | Windows 11 x64（`Windows-10-10.0.26300-SP0`，AMD64） | Ubuntu 26.04 LTS on WSL2（`Linux 6.18.33.2-microsoft-standard-WSL2 x86_64`，glibc 2.43，WSLg `DISPLAY=:0`） |
| **GitHub Actions 构建基线** | `windows-latest`（[Run #51232050403](https://github.com/yunmoyany/forge-agent/actions/runs/51232050403)）+ 本地 `v0.55.0` PyInstaller 6.22.3 构建 | `ubuntu-22.04`（[Run #51232050403](https://github.com/yunmoyany/forge-agent/actions/runs/51232050403)） |
| **验收脚本** | [verify_desktop_v55.py](../scripts/verify_desktop_v55.py)、[smoke_package.py](../scripts/smoke_package.py)（已集成至 [release.yml](../.github/workflows/release.yml) 双端自动门禁） | 同左 |

### 实测制品与摘要

| 制品文件 | 大小 | SHA-256 前 16 位 | 来源 |
| :--- | :---: | :---: | :--- |
| `forge-backend-x86_64-pc-windows-msvc.exe`（`v0.55.0` 本地 Sidecar） | 28.87 MB (`30,275,731 B`) | `79b9abe7975511bd` | 本地 `uv run --locked --extra desktop python scripts/build_sidecar.py` |
| `forge_agent-0.55.0-py3-none-any.whl` | 独立 Wheel | — | 本地 `uv build --wheel`（隔离 venv 安装并通过 `smoke_package.py`） |
| `ForgeAgent_0.54.0_x64-setup.exe`（Windows NSIS） | 30.67 MB | `F913138C97235A04` | CI `forge-agent-windows-x64`（Run #51232050403） |
| `ForgeAgent_0.54.0_x64_en-US.msi`（Windows MSI） | 31.94 MB | `55EDF9C22B8B2E9F` | CI `forge-agent-windows-x64`（Run #51232050403） |
| `ForgeAgent_0.54.0_amd64.deb`（Linux DEB） | 41.92 MB | `DA2E300D4750539C` | CI `forge-agent-linux-x64`（Run #51232050403） |
| `ForgeAgent_0.54.0_amd64.AppImage`（Linux AppImage） | 116.30 MB | `768776137026D55E` | CI `forge-agent-linux-x64`（Run #51232050403） |
| `forge-backend-x86_64-unknown-linux-gnu`（Linux Sidecar） | 37.06 MB (`38,860,208 B`) | `758f7f683dbdf0c6` | CI `forge-agent-linux-x64`（Run #51232050403） |

> 注：本机无本地 Rust/Cargo 工具链，Tauri 壳安装包（`.msi` / `-setup.exe` / `.deb` / `.AppImage`）由 GitHub Actions `release.yml` 双端构建。`v0.55.0` 推送到 `feat/forge-reliability` 后，[release.yml](../.github/workflows/release.yml) 将自动在 `windows-latest` 与 `ubuntu-22.04` 上构建 `v0.55.0` 全套安装包并执行 [verify_desktop_v55.py](../scripts/verify_desktop_v55.py) 门禁。

---

## 3. 逐项实测结果

### 3.1 Windows 11 x64

| 检查项 | 执行步骤与观察结果 | 状态 |
| :--- | :--- | :---: |
| **1. 全新安装与首次启动** | ① NSIS 静默安装 `ForgeAgent_0.54.0_x64-setup.exe /S /D=<isolated_dir>` 返回 `exit=0`，落盘 `forge-agent-desktop.exe`、`forge-backend.exe`、`uninstall.exe`。<br>② MSI 管理解包 `msiexec /a ForgeAgent_0.54.0_x64_en-US.msi /qn TARGETDIR=...` 返回 `exit=0`，结构完整。<br>③ 启动原生 Tauri 窗口 `forge-agent-desktop.exe`（隔离 `FORGE_DATA_DIR`）：主窗口标题渲染为 `ForgeAgent`，拉起 `msedgewebview2.exe` 与 `forge-backend.exe`（双进程树），监听 `127.0.0.1:61808`，`/api/health` 返回 `200 OK`（`desktop_mode: true`, `skills_count: 3`）。<br>④ 本地 `v0.55.0` Sidecar 在空目录启动，`/api/health` 返回 `version: "0.55.0"`、`desktop_mode: true`，3 项内置技能齐全，`/` 含 `ruleProvenanceDetails` 规则来源视图。 | **通过** |
| **2. 选择工作区** | `POST /api/config/settings` 切换 `default_workspace` 至自定义项目目录（含 `FORGE.md`、`AGENTS.md`），创建会话并保存草稿；调用 `/api/workspace/rules/provenance` 准确识别 `FORGE.md` 生效、`AGENTS.md` 被覆盖跳过（共 3 条规则来源记录）。 | **通过** |
| **3. 旧库升级** | 构造真实 **pre-v0.49 旧版 `forge.db`**（缺失 `prompt_queue.draft`、`run_progress.revision`、`usage_ledger`、`store_migrations`、`worker_handoffs`、`approval_requests`、`session_prefix`、`messages.reasoning_content`），预置 1 会话、2 消息、1 轨迹（`prompt=1500, cached=900, completion=120`）、1 排队消息与旧 `verified` 进度。使用 `v0.55.0` Sidecar 打开后自动迁移成功：2 条消息与 1 条排队消息完整保留，全局累计用量准确回填 `1620` Token（`900` 缓存命中），缺失 `revision` 的旧验收自动标为 `stale` 提示重验，新接口 `/handoffs` 与 `/recovery` 正常工作。 | **通过** |
| **4. 退出与重启** | ① **正常关闭 Tauri 窗口**：调用 `CloseMainWindow()` 返回 `True`、`appExited=True`，关闭前 `forge-backend.exe` 为 2 个进程，关闭后立即归零（`sidecarCount=0`），**零僵尸后端进程**。<br>② **Sidecar 重启持久化**：端口 `64646` 退出后重启于新端口 `64657`，已选择的 `default_workspace` 与已保存草稿均 100% 保留。 | **通过** |
| **5. 卸载与回退** | ① **NSIS 静默卸载**：运行 `uninstall.exe /S` 返回 `exit=0`，安装目录完全移除（`dirExists=False`）。<br>② **升级前备份回退**：清理 WAL/SHM 后将 `forge.db.pre_upgrade.bak` 还原回原位，核验表结构恢复至旧版（无 `usage_ledger` / `approval_requests`）且原会话记录零丢失，临时数据目录彻底清除。 | **通过** |

### 3.2 Linux x64（Ubuntu 26.04 LTS on WSL2 / WSLg）

| 检查项 | 执行步骤与观察结果 | 状态 |
| :--- | :--- | :---: |
| **1. 全新安装与首次启动** | ① **`.deb` 校验**：`dpkg-deb --info` 确认包名 `forge-agent`、`Architecture: amd64`、`Depends: libwebkit2gtk-4.1-0, libgtk-3-0`，内含 `usr/bin/forge-agent-desktop`（19.7 MB）、`usr/bin/forge-backend`（38.9 MB）、`.desktop` 与多尺寸图标。<br>② **`.AppImage` 校验与 GUI 启动**：设置 `APPIMAGE_EXTRACT_AND_RUN=1` 与 `WEBKIT_DISABLE_DMABUF_RENDERER=1` 启动 `ForgeAgent_0.54.0_amd64.AppImage`，成功在 WSLg 下启动 `forge-agent-desktop`（内置打包 `libwebkit2gtk-4.1.so.0` 与 `libgtk-3.so.0`，无缺库），自动拉起 `forge-backend`（PID `537` -> `566`）监听 `127.0.0.1:40113`，`/api/health` 返回 `200 OK`（`desktop_mode: true`, `skills_count: 3`）。<br>③ 提取的 Linux `forge-backend` 独立在空数据目录启动并通过健康与 3 技能检查。 | **部分通过（AppImage/Sidecar 通过；`.deb` 需 APT 补齐 WebKitGTK 4.1）** |
| **2. 选择工作区** | Linux `forge-backend` 通过 `POST /api/config/settings` 持久化切换 `default_workspace` 至自定义目录，创建会话与排队消息均成功。 | **通过** |
| **3. 旧库升级** | 同款 pre-v0.49 旧版 `forge.db` 在 Linux `forge-backend` 下自动迁移通过：保留 2 条历史消息、1 条排队消息，回填 `1620` Token，旧验收自动标为 `stale`。 | **通过** |
| **4. 退出与重启** | ① Linux `forge-backend` 从端口 `60495` 终止后重启于端口 `32963`，工作区设置与排队数据完整持久化。<br>② **实测暴露并已修复的缺陷**：见第 4 节（Linux Tauri `kill_pid_tree` 原为空实现）。 | **Sidecar 通过；Tauri 壳已修复待 CI 新包复测** |
| **5. 卸载与回退** | ① `.AppImage` 删除单文件与隔离数据目录即完成卸载（无系统残留）。<br>② 旧库备份还原核验表结构与原会话完整恢复；`.deb` 因测试机未预装 `libwebkit2gtk-4.1-0` 未执行系统级 `apt install` / `apt remove`。 | **AppImage 与备份回退通过；`.deb` 卸载待原生 Ubuntu 桌面补充** |

---

## 4. 验收中发现的问题、修复与回退记录

1. **Linux 桌面壳退出时未清理 PyInstaller 子进程树（已修复）**
   - **现象**：在 WSLg 下实测 `ForgeAgent_0.54.0_amd64.AppImage` 时发现，Linux PyInstaller `--onefile` 与 Windows 一样会衍生两级进程（bootloader PID `537` -> uvicorn worker PID `566`），而 [lib.rs](../desktop/src-tauri/src/lib.rs) 中非 Windows 平台的 `kill_pid_tree` 原为空实现；此外向 AppImage 外层包装进程发 `SIGTERM` 不会自动关闭内层 Tauri 窗口。
   - **修复**：在 [lib.rs](../desktop/src-tauri/src/lib.rs) 为 `#[cfg(unix)]` 实现 `kill_pid_tree(pid)`，在退出阶段先向子进程树发送 `pkill -TERM -P <pid>` 与 `kill -TERM <pid>`，等待 250ms 后兜底 `pkill -KILL -P <pid>`，防止 Linux 下退出桌面应用时遗留孤儿 `forge-backend` 进程。
2. **Ubuntu 26.04 精简环境安装 `.deb` 的系统库前置要求（已记录）**
   - **现象**：`ldd usr/bin/forge-agent-desktop` 显示 `.deb` 依赖系统 `libwebkit2gtk-4.1.so.0`、`libsoup-3.0.so.0` 与 `libjavascriptcoregtk-4.1.so.0`；相比之下 `.AppImage` 已内置 WebKitGTK 4.1 共享库，开箱即用。
   - **建议**：Linux 用户优先使用 `.AppImage`，或通过 `sudo apt install ./ForgeAgent_*.deb` 自动解析依赖；在 WSLg/无 GPU 虚拟化环境遇到 EGL/DMABUF 警告时设置 `WEBKIT_DISABLE_DMABUF_RENDERER=1`。
3. **强制终止 Windows 桌面壳进程时的副作用（已记录）**
   - **现象**：正常关闭窗口（`WM_CLOSE`）触发 `RunEvent::ExitRequested`，2 个 `forge-backend.exe` 进程均归零；但若在任务管理器中直接强杀 `forge-agent-desktop.exe`（绕过退出事件），子进程可能残留在后台。
   - **应对**：正常从标题栏或托盘退出；若遇到强杀后的意外中断，重启后由 v0.55 R3 故障恢复机制自动检测并清理失效审批、列出已完成动作，防止重复执行。
4. **回退演练结果（通过）**
   - 按 [BETA.md](BETA.md#升级与回退) 步骤停止服务、清除 `.db-wal`/`.db-shm` 并恢复升级前备份 `forge.db.pre_upgrade.bak` 后，Windows 与 Linux 双端均验证旧表结构与历史会话 100% 还原、零损坏。
