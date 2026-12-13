"""Cross-platform path helpers supporting both source checkouts and frozen/desktop builds."""

from __future__ import annotations

import os
import sys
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
    return get_bundle_root() / "skills"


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
    if not is_desktop_mode():
        return "examples/buggy_calculator"
    return str(Path.home())
