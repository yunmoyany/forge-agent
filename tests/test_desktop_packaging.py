"""Tests for desktop/frozen runtime path adaptation, Tauri config integrity, and sidecar entrypoint."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from forge_agent import paths
from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.desktop_entry import _build_parser
from forge_agent.skills.loader import default_skill_dirs


def test_desktop_mode_resolves_db_and_default_workspace(monkeypatch, tmp_path: Path) -> None:
    data_dir = tmp_path / "app-data"
    monkeypatch.setenv("FORGE_DESKTOP_MODE", "1")
    monkeypatch.setenv("FORGE_DATA_DIR", str(data_dir))

    assert paths.is_desktop_mode() is True
    assert paths.get_app_data_dir() == data_dir
    assert paths.get_default_workspace() == str(Path.home())

    cfg = Settings()
    db_path = cfg.resolved_db_path()
    assert db_path == data_dir / "forge.db"

    llm_cfg = RuntimeLLMConfig(cfg)
    assert llm_cfg.default_workspace == str(Path.home())


def test_frozen_bundle_paths_use_meipass(monkeypatch, tmp_path: Path) -> None:
    bundle = tmp_path / "meipass_bundle"
    web_dir = bundle / "forge_agent" / "web"
    web_dir.mkdir(parents=True)
    (web_dir / "index.html").write_text("<html>ok</html>", encoding="utf-8")
    (bundle / "skills").mkdir(parents=True)

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)
    monkeypatch.delenv("FORGE_DESKTOP_MODE", raising=False)

    assert paths.is_frozen() is True
    assert paths.is_desktop_mode() is True
    assert paths.get_bundle_root() == bundle.resolve()
    assert paths.get_web_dir() == web_dir.resolve()
    assert default_skill_dirs()[0] == (bundle / "skills").resolve()


def test_health_exposes_desktop_metadata_and_tauri_picker_hook(monkeypatch, tmp_path: Path) -> None:
    data_dir = tmp_path / "desktop-data"
    monkeypatch.setenv("FORGE_DESKTOP_MODE", "1")
    monkeypatch.setenv("FORGE_DATA_DIR", str(data_dir))

    app = create_app()
    with TestClient(app) as client:
        resp = client.get("/api/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["desktop_mode"] is True
        assert body["default_workspace"] == str(Path.home())
        assert Path(body["data_dir"]) == data_dir

        html = client.get("/").text
        assert "pick_workspace_folder" in html
        assert "wsBrowseBtn" in html


def test_desktop_entry_cli_parser_defaults() -> None:
    args = _build_parser().parse_args(["--port", "18123", "--desktop"])
    assert args.host == "127.0.0.1"
    assert args.port == 18123
    assert args.desktop is True


def test_tauri_project_configuration_integrity() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    tauri_dir = repo_root / "desktop" / "src-tauri"

    conf = json.loads((tauri_dir / "tauri.conf.json").read_text(encoding="utf-8"))
    assert conf["productName"] == "ForgeAgent"
    assert conf["app"]["withGlobalTauri"] is True
    assert "binaries/forge-backend" in conf["bundle"]["externalBin"]

    for rel_icon in conf["bundle"]["icon"]:
        icon_file = tauri_dir / rel_icon
        assert icon_file.is_file(), f"Missing Tauri icon: {icon_file}"
        assert icon_file.stat().st_size > 100

    caps = json.loads((tauri_dir / "capabilities" / "default.json").read_text(encoding="utf-8"))
    assert "http://127.0.0.1:*/*" in caps["remote"]["urls"]
    assert "dialog:default" in caps["permissions"]
    assert "shell:default" in caps["permissions"]

    assert (tauri_dir / "Cargo.toml").is_file()
    assert (tauri_dir / "src" / "lib.rs").is_file()
    assert (tauri_dir / "src" / "main.rs").is_file()
    assert (repo_root / "desktop" / "dist" / "index.html").is_file()
    assert (repo_root / ".github" / "workflows" / "release.yml").is_file()
