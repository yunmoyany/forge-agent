"""Sidecar entrypoint for the Tauri desktop shell (and standalone binary launches).

Designed for PyInstaller one-file / one-dir bundling:
- Uses direct FastAPI app object instead of dynamic module string imports.
- Marks desktop mode so databases/settings live in OS user data directories.
- Emits a structured readiness line and exits cleanly on SIGTERM/SIGINT.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import uvicorn

from forge_agent.api.server import create_app
from forge_agent.paths import get_app_data_dir


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge-backend",
        description="ForgeAgent desktop backend sidecar",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument(
        "--desktop",
        action="store_true",
        help="Enable desktop mode (stores SQLite/config in OS user data directory)",
    )
    parser.add_argument(
        "--data-dir",
        default="",
        help="Explicit writable directory for SQLite DB, LLM config, and user skills",
    )
    parser.add_argument(
        "--log-level",
        default="info",
        choices=["critical", "error", "warning", "info", "debug"],
        help="Uvicorn log level",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.desktop or getattr(sys, "frozen", False):
        os.environ["FORGE_DESKTOP_MODE"] = "1"
    if args.data_dir:
        data_dir = Path(args.data_dir).expanduser().resolve()
        data_dir.mkdir(parents=True, exist_ok=True)
        os.environ["FORGE_DATA_DIR"] = str(data_dir)
    elif os.environ.get("FORGE_DESKTOP_MODE") == "1":
        # Ensure OS app data directory exists before loading Settings/.env
        get_app_data_dir()

    app = create_app()
    config = uvicorn.Config(
        app,
        host=args.host,
        port=args.port,
        log_level=args.log_level,
        access_log=False,
    )
    server = uvicorn.Server(config)
    server.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
