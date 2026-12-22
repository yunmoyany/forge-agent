"""Package resources and a real Web session without an API key."""

import json
import os
import socket
import time
from pathlib import Path
from threading import Thread

import pytest
import uvicorn
from fastapi.testclient import TestClient

from forge_agent import paths
from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.post_hooks import PostHookStore


def test_msi_upgrade_order():
    root = Path(__file__).resolve().parents[1]
    config = json.loads((root / "desktop/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
    if "-beta." in config["version"]:
        msi = config["bundle"]["windows"]["wix"]["version"]
        current = tuple(map(int, msi.split(".")))
        release = tuple(map(int, config["version"].split("-")[0].split(".")))
        # MSI compares only three integer components. Leave room for the stable release.
        assert len(current) == 3 and (0, 49, 0) < current < release
        assert current[0] <= 255 and current[1] <= 255 and current[2] <= 65535
    else:
        assert not config["bundle"]["windows"].get("wix", {}).get("version")


def test_installed_sample_is_writable_and_never_replaced(tmp_path, monkeypatch):
    package = tmp_path / "site-packages" / "forge_agent"
    demo = package / "bundled_demo"
    demo.mkdir(parents=True)
    (package / "bundled_skills").mkdir()
    for name in ["calculator.py", "test_calculator.py"]:
        (demo / name).write_text("original")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FORGE_DESKTOP_MODE", "0")
    monkeypatch.setattr(paths, "get_bundle_root", lambda: package.parent)
    assert paths.get_bundled_skills_dir() == package / "bundled_skills"
    app = create_app(Settings(_env_file=None))
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        workspace = Path(client.get("/api/health").json()["default_workspace"])
        assert workspace.is_relative_to(tmp_path / ".forge")
        assert client.post("/api/sessions", json={}).json()["session"]["workspace"] == str(workspace)
        assert client.get("/api/workspace/repomap").json()["workspace"] == str(workspace)
        (workspace / "calculator.py").write_text("edited")
        assert (Path(paths.get_default_workspace()) / "calculator.py").read_text() == "edited"
        assert (demo / "calculator.py").read_text() == "original"


@pytest.mark.skipif(not os.environ.get("FORGE_TEST_BROWSER"), reason="Set FORGE_TEST_BROWSER to run Chromium")
def test_browser_drafts_and_recheck(tmp_path):
    from playwright.sync_api import sync_playwright

    app = create_app(Settings(_env_file=None, forge_db_path=str(tmp_path / "test.db")))
    ws = tmp_path / "demo"
    ws.mkdir()
    store = app.state.store
    sid = store.create_session(title="demo", workspace=str(ws))["id"]
    store.queue_prompt(sid, "keep me")
    store.rewind_session(sid, 0)
    store.begin_run(sid, "run", "test")
    store.record_progress(sid, "run", "completed", 2, acceptance="verified", revision="old")
    store.add_trace(sid, "run", 1, "llm", "local", "ok", prompt_tokens=100, metadata={
        "cache_reported": True, "cached_tokens": 95, "cache_warm": True, "cache_reason": "stable",
        "cache_hit_rate": 95,
    })
    PostHookStore(tmp_path / "hooks.json").add_hook(name="ok", matcher="*", event="Stop", command="python -V")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning", port=port))
        thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(.05)
            assert server.started
            with sync_playwright() as play:
                channel = os.environ["FORGE_TEST_BROWSER"]
                browser = play.chromium.launch(channel=None if channel == "chromium" else channel)
                page = browser.new_page()
                page.set_default_timeout(10000)
                page.on("dialog", lambda d: d.accept())
                page.goto(f"http://127.0.0.1:{port}/")
                status = page.locator("#acceptanceStatus")
                status.filter(has_text="请重新验收").wait_for()
                assert page.locator("#statCacheHit").text_content() == "95.00%"
                assert "95% · 达标" in page.locator("#cacheDetails").text_content()
                assert "历史前缀稳定" in page.locator(".trace-sub").first.text_content()
                page.click('[data-action="copy-draft"]')
                assert page.input_value("#promptInput") == "keep me"
                page.click('[data-action="delete-draft"]')
                page.wait_for_selector('[data-action="copy-draft"]', state="detached")
                assert not store.drafts(sid) and not store.queued_prompts(sid)
                page.click('[data-action="reverify"]')
                status.filter(has_text="验收通过").wait_for()
                browser.close()
        finally:
            server.should_exit = True
            thread.join(8)
