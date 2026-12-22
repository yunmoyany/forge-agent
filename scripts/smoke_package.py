"""Launch an installed wheel or a packaged Tauri sidecar outside the source tree."""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

SKILLS = {"code-review", "test-writing", "python-debugging"}


def smoke(sidecar: Path | None, cwd: Path) -> None:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("FORGE_", "OPENAI_", "PYTHONPATH", "PYTHONHOME"))}
    env.update(PYTHONUTF8="1", COLUMNS="180", NO_COLOR="1", NO_PROXY="127.0.0.1")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    if sidecar:
        command = [str(sidecar.resolve()), "--desktop", "--data-dir", str(cwd / "data")]
    else:
        forge = Path(sys.executable).parent / ("forge.exe" if os.name == "nt" else "forge")
        catalog = subprocess.check_output([forge, "skills"], cwd=cwd, env=env, timeout=60).decode()
        assert all(name in catalog for name in SKILLS), catalog
        command = [str(forge), "serve"]

    def get(path: str) -> bytes:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
            return response.read()

    server = subprocess.Popen([*command, "--port", port], cwd=cwd, env=env)
    try:
        deadline = time.monotonic() + 90
        while True:
            if server.poll() is not None:
                raise RuntimeError(f"Server exited with {server.returncode}")
            try:
                health = json.loads(get("/api/health"))
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.25)
        assert health["status"] == "ok" and health["desktop_mode"] == bool(sidecar)
        assert Path(health["data_dir"]).resolve().is_relative_to(cwd.resolve())
        assert {s["name"] for s in json.loads(get("/api/skills"))["skills"]} == SKILLS
        assert b"promptInput" in get("/") and b"ForgeAgent" in get("/eval")
        assert len(get("/assets/workbench.css")) > 100
        if not sidecar:
            workspace = Path(health["default_workspace"])
            assert workspace.resolve().is_relative_to(cwd.resolve())
            assert (workspace / "test_calculator.py").is_file()
            sample = workspace / "calculator.py"
            assert "def apply_discount" in sample.read_text(encoding="utf-8")
            sample.write_text("user_edit = True\n", encoding="utf-8")
            subprocess.run([forge, "map"], cwd=cwd, env=env, timeout=60, check=True)
            assert sample.read_text(encoding="utf-8") == "user_edit = True\n"
        print("Verified", health["version"], "desktop" if sidecar else "wheel", sorted(SKILLS))
    finally:
        if server.poll() is None:
            if os.name == "nt":
                # PyInstaller and console-script launchers can each spawn a child.
                subprocess.run(["taskkill", "/PID", str(server.pid), "/T", "/F"], check=True)
            else:
                server.terminate()
        server.wait(timeout=30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sidecar", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        smoke(args.sidecar, Path(tmp))
