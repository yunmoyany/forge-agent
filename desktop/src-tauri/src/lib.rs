use serde::Serialize;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, RunEvent, State};
use tauri_plugin_dialog::{DialogExt, FilePath};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

const MAX_LOG_LINES: usize = 80;
const STARTUP_TIMEOUT_SECS: u64 = 45;

enum ManagedChild {
    Sidecar(CommandChild),
    Std(std::process::Child),
}

#[cfg(target_os = "windows")]
fn kill_pid_tree(pid: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(unix)]
fn kill_pid_tree(pid: u32) {
    let pid_str = pid.to_string();
    // PyInstaller --onefile spawns a bootloader parent + unpacked Python child on Linux/macOS.
    // Terminate descendants before SIGKILL so no orphan forge-backend server survives app exit.
    let _ = std::process::Command::new("pkill")
        .args(["-TERM", "-P", &pid_str])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = std::process::Command::new("kill")
        .args(["-TERM", &pid_str])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    std::thread::sleep(Duration::from_millis(250));
    let _ = std::process::Command::new("pkill")
        .args(["-KILL", "-P", &pid_str])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(any(target_os = "windows", unix)))]
fn kill_pid_tree(_pid: u32) {}

impl ManagedChild {
    fn kill(self) {
        match self {
            ManagedChild::Sidecar(child) => {
                kill_pid_tree(child.pid());
                let _ = child.kill();
            }
            ManagedChild::Std(mut child) => {
                kill_pid_tree(child.id());
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

struct BackendState {
    generation: u64,
    port: u16,
    url: String,
    ready: bool,
    error: Option<String>,
    logs: VecDeque<String>,
    child: Option<ManagedChild>,
}

impl Default for BackendState {
    fn default() -> Self {
        Self {
            generation: 0,
            port: 0,
            url: String::new(),
            ready: false,
            error: None,
            logs: VecDeque::with_capacity(MAX_LOG_LINES),
            child: None,
        }
    }
}

impl BackendState {
    fn push_log(&mut self, line: String) {
        let trimmed = line.trim_end().to_string();
        if trimmed.is_empty() {
            return;
        }
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(trimmed);
    }
}

type SharedBackend = Arc<Mutex<BackendState>>;

#[derive(Serialize)]
struct BackendStatusDto {
    ready: bool,
    port: u16,
    url: String,
    error: Option<String>,
    logs: Vec<String>,
}

fn find_free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("无法绑定本地空闲端口: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("无法读取本地端口: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn is_backend_healthy(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = format!(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => break,
        }
    }
    if total == 0 {
        return false;
    }
    let head = String::from_utf8_lossy(&buf[..total]);
    let status_ok = head
        .lines()
        .next()
        .map(|line| line.contains(" 200 "))
        .unwrap_or(false);
    status_ok && (head.contains("\"desktop_mode\"") || head.contains("\"status\":\"ok\""))
}

fn stop_backend_inner(state: &SharedBackend) {
    if let Ok(mut guard) = state.lock() {
        if let Some(child) = guard.child.take() {
            child.kill();
        }
        guard.ready = false;
    }
}

fn try_spawn_dev_fallback(port: u16) -> Result<std::process::Child, String> {
    let port_str = port.to_string();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let mut cmd = std::process::Command::new("uv");
    cmd.current_dir(&repo_root)
        .args([
            "run",
            "python",
            "-m",
            "forge_agent.desktop_entry",
            "--host",
            "127.0.0.1",
            "--port",
            &port_str,
            "--desktop",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    cmd.spawn()
        .map_err(|e| format!("开发模式回退启动 `uv run python -m forge_agent.desktop_entry` 失败: {e}"))
}

fn launch_backend(app: &AppHandle, state: &SharedBackend) -> Result<(), String> {
    stop_backend_inner(state);
    let port = match find_free_port() {
        Ok(p) => p,
        Err(err) => {
            if let Ok(mut guard) = state.lock() {
                guard.push_log(err.clone());
                guard.error = Some(err.clone());
            }
            return Err(err);
        }
    };
    let url = format!("http://127.0.0.1:{port}/");

    let generation = {
        let mut guard = state.lock().map_err(|_| "后端状态锁异常".to_string())?;
        guard.generation += 1;
        guard.port = port;
        guard.url = url.clone();
        guard.ready = false;
        guard.error = None;
        guard.logs.clear();
        guard.generation
    };

    let port_str = port.to_string();
    let sidecar_attempt = app.shell().sidecar("forge-backend").and_then(|cmd| {
        cmd.args([
            "--host",
            "127.0.0.1",
            "--port",
            &port_str,
            "--desktop",
        ])
        .spawn()
    });

    match sidecar_attempt {
        Ok((mut rx, child)) => {
            if let Ok(mut guard) = state.lock() {
                guard.child = Some(ManagedChild::Sidecar(child));
                guard.push_log(format!("[desktop] Launched sidecar on 127.0.0.1:{port}"));
            }
            let log_state = Arc::clone(state);
            tauri::async_runtime::spawn(async move {
                while let Some(event) = rx.recv().await {
                    let Ok(mut guard) = log_state.lock() else {
                        break;
                    };
                    if guard.generation != generation {
                        break;
                    }
                    match event {
                        CommandEvent::Stdout(bytes) => {
                            guard.push_log(String::from_utf8_lossy(&bytes).into_owned());
                        }
                        CommandEvent::Stderr(bytes) => {
                            guard.push_log(String::from_utf8_lossy(&bytes).into_owned());
                        }
                        CommandEvent::Error(err) => {
                            guard.push_log(format!("[sidecar error] {err}"));
                            if !guard.ready {
                                guard.error = Some(format!("后端进程异常: {err}"));
                            }
                        }
                        CommandEvent::Terminated(payload) => {
                            guard.push_log(format!(
                                "[sidecar exited] code={:?} signal={:?}",
                                payload.code, payload.signal
                            ));
                            let was_ready = guard.ready;
                            guard.ready = false;
                            if guard.error.is_none() {
                                guard.error = Some(if was_ready {
                                    format!("后端服务意外中断（退出码 {:?}），请点击重试重启服务。", payload.code)
                                } else {
                                    format!("后端服务提前退出（退出码 {:?}）", payload.code)
                                });
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
        Err(sidecar_err) => {
            if cfg!(debug_assertions) {
                match try_spawn_dev_fallback(port) {
                    Ok(std_child) => {
                        if let Ok(mut guard) = state.lock() {
                            guard.child = Some(ManagedChild::Std(std_child));
                            guard.push_log(format!(
                                "[desktop-dev] Sidecar unavailable ({sidecar_err}); running via `uv` on 127.0.0.1:{port}"
                            ));
                        }
                    }
                    Err(dev_err) => {
                        let msg = format!("无法启动后端：{sidecar_err}；{dev_err}");
                        if let Ok(mut guard) = state.lock() {
                            guard.push_log(msg.clone());
                            guard.error = Some(msg.clone());
                        }
                        return Err(msg);
                    }
                }
            } else {
                let msg = format!("无法启动内置 Python 后端 Sidecar: {sidecar_err}");
                if let Ok(mut guard) = state.lock() {
                    guard.push_log(msg.clone());
                    guard.error = Some(msg.clone());
                }
                return Err(msg);
            }
        }
    }

    // Background readiness probe thread
    let probe_state = Arc::clone(state);
    let probe_app = app.clone();
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(STARTUP_TIMEOUT_SECS);
        while Instant::now() < deadline {
            {
                let Ok(guard) = probe_state.lock() else {
                    return;
                };
                if guard.generation != generation || guard.error.is_some() {
                    return;
                }
            }
            if is_backend_healthy(port) {
                if let Ok(mut guard) = probe_state.lock() {
                    if guard.generation != generation {
                        return;
                    }
                    guard.ready = true;
                }
                if let Some(win) = probe_app.get_webview_window("main") {
                    if let Ok(parsed) = tauri::Url::parse(&url) {
                        let _ = win.navigate(parsed);
                    }
                }
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if let Ok(mut guard) = probe_state.lock() {
            if guard.generation == generation && !guard.ready && guard.error.is_none() {
                guard.error = Some(format!(
                    "等待本地后端（127.0.0.1:{port}）就绪超时（{STARTUP_TIMEOUT_SECS}s）。"
                ));
            }
        }
    });

    Ok(())
}

#[tauri::command]
fn get_backend_status(state: State<'_, SharedBackend>) -> Result<BackendStatusDto, String> {
    let guard = state.lock().map_err(|_| "无法读取后端状态".to_string())?;
    Ok(BackendStatusDto {
        ready: guard.ready,
        port: guard.port,
        url: guard.url.clone(),
        error: guard.error.clone(),
        logs: guard.logs.iter().cloned().collect(),
    })
}

#[tauri::command]
fn restart_backend(app: AppHandle, state: State<'_, SharedBackend>) -> Result<(), String> {
    launch_backend(&app, state.inner())
}

#[tauri::command]
async fn pick_workspace_folder(
    app: AppHandle,
    initial_path: Option<String>,
) -> Result<Option<String>, String> {
    let mut builder = app
        .dialog()
        .file()
        .set_title("选择 ForgeAgent 工作区文件夹");
    if let Some(raw) = initial_path {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            if candidate.is_dir() {
                builder = builder.set_directory(candidate);
            }
        }
    }

    let picked = tauri::async_runtime::spawn_blocking(move || builder.blocking_pick_folder())
        .await
        .map_err(|e| format!("文件夹选择器调用失败: {e}"))?;

    let resolved = picked.map(|fp| match fp {
        FilePath::Path(path) => path.to_string_lossy().into_owned(),
        FilePath::Url(url) => url
            .to_file_path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| url.to_string()),
    });
    Ok(resolved)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let backend_state: SharedBackend = Arc::new(Mutex::new(BackendState::default()));
    let managed_state = Arc::clone(&backend_state);

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(managed_state)
        .invoke_handler(tauri::generate_handler![
            get_backend_status,
            restart_backend,
            pick_workspace_folder
        ])
        .setup(|app| {
            let handle = app.handle().clone();
            let state = app.state::<SharedBackend>().inner().clone();
            let _ = launch_backend(&handle, &state);
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building ForgeAgent desktop application");

    app.run(move |_app_handle, event| {
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            stop_backend_inner(&backend_state);
        }
    });
}
