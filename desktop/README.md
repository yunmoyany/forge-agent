# ForgeAgent Desktop (Tauri 2 + Rust + Python Sidecar)

跨平台桌面客户端外壳，基于 **Tauri 2 (Rust)** 与 **PyInstaller Sidecar** 构建，支持打包为：
- **Windows**：NSIS 安装包（`.exe`）与 MSI 安装包（`.msi`）
- **Linux**：`.AppImage`、`.deb`、`.rpm` 以及独立无头后端二进制

## 架构说明

1. 启动时，Rust 进程自动分配本地空闲端口（`127.0.0.1:0`），拉起内置的 `forge-backend` Sidecar 进程（`--desktop` 模式）。
2. Python 后端在桌面模式下自动将数据库、配置与用户技能存入系统用户数据目录：
   - Windows: `%APPDATA%\ForgeAgent`
   - Linux: `~/.local/share/forge-agent`
   - macOS: `~/Library/Application Support/ForgeAgent`
3. 后端 `/api/health` 就绪后，主窗口自动加载本地 Web 工作台，并通过 Tauri 2 IPC 暴露原生系统文件夹选择器（`pick_workspace_folder`）。
4. 窗口关闭时，Rust 自动回收 Sidecar 进程，不留后台残留进程。

## 本地开发与构建前置条件

### Windows
1. 安装 **Rust Toolchain**：`winget install Rustlang.Rustup`（或访问 https://rustup.rs ）
2. 安装 **Visual Studio C++ Build Tools**（勾选「使用 C++ 的桌面开发」）
3. 安装 **Node.js 20+** 与 **uv**

### Linux (Ubuntu / Debian)
```bash
sudo apt-get update
sudo apt-get install -y \
  libwebkit2gtk-4.1-dev build-essential curl wget file \
  libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev patchelf
```

## 快速构建步骤

```bash
# 1. 安装打包依赖并生成当前平台的 Python Sidecar 二进制
uv pip install -e ".[desktop]"
uv run python scripts/build_sidecar.py

# 2. 安装 Tauri CLI 并构建原生桌面安装包
cd desktop
npm install
npm run build
```

构建完成后，安装包位于 `desktop/src-tauri/target/release/bundle/`：
- Windows: `bundle/nsis/*.exe`、`bundle/msi/*.msi`
- Linux: `bundle/appimage/*.AppImage`、`bundle/deb/*.deb`

## 本地联调（免重复打包 Python）

在 `debug` 模式下，如果尚未编译 Sidecar，Rust 端会自动回退通过 `uv run python -m forge_agent.desktop_entry` 拉起本地源码后端：

```bash
cd desktop
npm install
npm run dev
```

## 云端一键双平台构建（无需本机安装 Rust）

推送代码到 GitHub 后：
- 在仓库 **Actions → Build & Release Desktop (Windows & Linux)** 点击 **Run workflow**，即可在云端同时编译并下载 Windows 和 Linux 安装包；
- 或者推送版本标签（例如 `git tag v0.33.0 && git push origin v0.33.0`），自动发布 GitHub Release。
