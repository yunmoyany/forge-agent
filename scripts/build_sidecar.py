"""Build the standalone Python backend sidecar binary for Tauri (`externalBin`).

Usage:
    uv run python scripts/build_sidecar.py
    uv run python scripts/build_sidecar.py --target x86_64-unknown-linux-gnu
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BINARIES_DIR = REPO_ROOT / "desktop" / "src-tauri" / "binaries"
BUILD_WORK_DIR = REPO_ROOT / "build" / "sidecar"
DIST_WORK_DIR = REPO_ROOT / "dist" / "sidecar"


def detect_target_triple() -> str:
    """Detect the Rust target triple expected by Tauri externalBin."""
    rustc = shutil.which("rustc")
    if rustc:
        try:
            proc = subprocess.run(
                [rustc, "-vV"],
                check=True,
                capture_output=True,
                text=True,
            )
            for line in proc.stdout.splitlines():
                if line.startswith("host:"):
                    return line.split(":", 1)[1].strip()
        except (OSError, subprocess.CalledProcessError):
            pass

    system = platform.system().lower()
    machine = platform.machine().lower()
    arch_map = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "x64": "x86_64",
        "arm64": "aarch64",
        "aarch64": "aarch64",
    }
    arch = arch_map.get(machine, machine)

    if system == "windows":
        return f"{arch}-pc-windows-msvc"
    if system == "linux":
        return f"{arch}-unknown-linux-gnu"
    if system == "darwin":
        return f"{arch}-apple-darwin"
    raise RuntimeError(f"Unsupported platform for sidecar build: {system}/{machine}")


def build_sidecar(target_triple: str, clean: bool = True) -> Path:
    sep = ";" if os.name == "nt" else ":"
    exe_suffix = ".exe" if "windows" in target_triple else ""
    output_name = f"forge-backend-{target_triple}"

    if clean:
        for path in (BUILD_WORK_DIR, DIST_WORK_DIR):
            if path.exists():
                shutil.rmtree(path)

    BINARIES_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_WORK_DIR.mkdir(parents=True, exist_ok=True)
    DIST_WORK_DIR.mkdir(parents=True, exist_ok=True)

    entry_script = REPO_ROOT / "forge_agent" / "desktop_entry.py"
    web_dir = REPO_ROOT / "forge_agent" / "web"
    skills_dir = REPO_ROOT / "skills"
    demo_mcp = REPO_ROOT / "examples" / "mcp_demo_server.py"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--onefile",
        "--name",
        output_name,
        "--distpath",
        str(DIST_WORK_DIR),
        "--workpath",
        str(BUILD_WORK_DIR),
        "--specpath",
        str(BUILD_WORK_DIR),
        "--add-data",
        f"{web_dir}{sep}forge_agent/web",
    ]
    if skills_dir.is_dir():
        cmd.extend(["--add-data", f"{skills_dir}{sep}skills"])
    if demo_mcp.is_file():
        cmd.extend(["--add-data", f"{demo_mcp}{sep}examples"])

    hidden_imports = [
        "uvicorn.logging",
        "uvicorn.loops",
        "uvicorn.loops.auto",
        "uvicorn.loops.asyncio",
        "uvicorn.protocols",
        "uvicorn.protocols.http",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.http.h11_impl",
        "uvicorn.protocols.http.httptools_impl",
        "uvicorn.protocols.websockets",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.lifespan",
        "uvicorn.lifespan.on",
        "uvicorn.lifespan.off",
        "anyio._backends._asyncio",
        "pydantic_settings",
        "cryptography",
        "cryptography.hazmat.primitives.ciphers.aead",
        "email_validator",
        "multipart",
    ]
    for mod in hidden_imports:
        cmd.extend(["--hidden-import", mod])

    cmd.extend(["--collect-submodules", "forge_agent"])
    cmd.extend(["--collect-submodules", "cryptography"])
    cmd.append(str(entry_script))

    print(f"[build_sidecar] Target triple : {target_triple}")
    print(f"[build_sidecar] Running       : {' '.join(cmd)}")
    subprocess.run(cmd, cwd=str(REPO_ROOT), check=True)

    built_bin = DIST_WORK_DIR / f"{output_name}{exe_suffix}"
    if not built_bin.is_file():
        raise FileNotFoundError(f"Expected PyInstaller output not found: {built_bin}")

    dest_bin = BINARIES_DIR / built_bin.name
    shutil.copy2(built_bin, dest_bin)
    if os.name != "nt":
        dest_bin.chmod(dest_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    size_mb = dest_bin.stat().st_size / (1024 * 1024)
    print(f"[build_sidecar] Ready         : {dest_bin} ({size_mb:.1f} MB)")
    return dest_bin


def main() -> int:
    parser = argparse.ArgumentParser(description="Build ForgeAgent Python sidecar for Tauri.")
    parser.add_argument(
        "--target",
        default="",
        help="Override Rust target triple (default: auto-detected from rustc or host OS)",
    )
    parser.add_argument(
        "--no-clean",
        action="store_true",
        help="Reuse previous PyInstaller build cache",
    )
    args = parser.parse_args()

    target = args.target.strip() or detect_target_triple()
    build_sidecar(target, clean=not args.no_clean)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
