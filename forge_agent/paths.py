"""Cross-platform path helpers supporting both source checkouts and frozen/desktop builds."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller / frozen executable bundle."""
    return bool(getattr(sys, "frozen", False))


def is_desktop_mode() -> bool:
    """Return True when launched by the Tauri desktop shell or as a frozen binary."""
    flag = os.environ.get("FORGE_DESKTOP_MODE", "").strip().lower()
    if flag in {"1", "true", "yes", "on"}:
        return True
    if flag in {"0", "false", "no", "off"}:
        return False
    return is_frozen()


def get_bundle_root() -> Path:
    """Return the root directory containing bundled static resources (`forge_agent/web`, `skills`)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parent.parent


def get_web_dir() -> Path:
    """Locate the directory containing `index.html` and `eval.html`."""
    candidates = [
        get_bundle_root() / "forge_agent" / "web",
        Path(__file__).resolve().parent / "web",
    ]
    for candidate in candidates:
        if (candidate / "index.html").is_file():
            return candidate
    return candidates[0]


def get_bundled_skills_dir() -> Path:
    """Locate the built-in `skills/` directory across source and PyInstaller bundles."""
    packaged = get_bundle_root() / "forge_agent" / "bundled_skills"
    return packaged if packaged.is_dir() else get_bundle_root() / "skills"


def get_app_data_dir() -> Path:
    """Return the OS-standard per-user writable data directory for desktop/frozen runs."""
    override = os.environ.get("FORGE_DATA_DIR", "").strip()
    if override:
        base = Path(override).expanduser()
        base.mkdir(parents=True, exist_ok=True)
        return base

    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA", "").strip()
        base = (Path(appdata) if appdata else Path.home() / "AppData" / "Roaming") / "ForgeAgent"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / "ForgeAgent"
    else:
        xdg = os.environ.get("XDG_DATA_HOME", "").strip()
        base = (Path(xdg) if xdg else Path.home() / ".local" / "share") / "forge-agent"

    base.mkdir(parents=True, exist_ok=True)
    return base


def get_default_workspace() -> str:
    """Return the sensible default workspace path for the current runtime mode."""
    if is_desktop_mode():
        return str(Path.home())
    checkout = Path("examples/buggy_calculator")
    demo = get_bundle_root() / "forge_agent" / "bundled_demo"
    if checkout.is_dir() or not demo.is_dir():
        return checkout.as_posix()

    # The installed package can be read-only. Never replace an existing user copy.
    target = Path.cwd() / ".forge" / checkout
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target.parent) as stage:
            copy = Path(stage) / "demo"
            copy.mkdir()
            for name in ("calculator.py", "test_calculator.py"):
                shutil.copyfile(demo / name, copy / name)
            try:
                copy.rename(target)
            except OSError:
                if not target.is_dir():
                    raise
    if not target.is_dir():
        raise NotADirectoryError(target)
    return str(target)
