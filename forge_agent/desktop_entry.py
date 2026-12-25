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
from typing import Any

import uvicorn

from forge_agent.api.server import create_app
from forge_agent.paths import get_app_data_dir


def _ensure_safe_stdio() -> bool:
    """Guard against windowless Windows launches (`pythonw`/PyInstaller `--noconsole`) where stdio is None.

    Returns whether ANSI color logging is safe to enable.
    """
    stderr_was_none = sys.stderr is None
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if stderr_was_none:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
        # Note: Windows `NUL` (`os.devnull`) reports `isatty() == True` as a character device; never enable colors!
        return False
    try:
        return bool(hasattr(sys.stderr, "isatty") and sys.stderr.isatty())
    except Exception:
        return False


class _ForgeDesktopServer(uvicorn.Server):
    """Uvicorn server subclass that immediately tears down open SSE streams & tasks on exit signal."""

    def handle_exit(self, sig: int, frame: Any) -> None:
        begin_shutdown = getattr(getattr(self.config.app, "state", None), "begin_shutdown", None)
        if callable(begin_shutdown):
            try:
                begin_shutdown()
            except Exception:
                pass
        super().handle_exit(sig, frame)


def _build_server(app: Any, args: argparse.Namespace) -> _ForgeDesktopServer:
    use_colors = _ensure_safe_stdio()
    config = uvicorn.Config(
        app,
        host=args.host,
        port=args.port,
        log_level=args.log_level,
        access_log=False,
        use_colors=use_colors,
        timeout_graceful_shutdown=3,
    )
    return _ForgeDesktopServer(config)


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
    _ensure_safe_stdio()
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
    server = _build_server(app, args)
    server.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
