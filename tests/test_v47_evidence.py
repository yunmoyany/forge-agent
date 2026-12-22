import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
from typer.testing import CliRunner

from forge_agent.cli import app
from forge_agent.core import web_check
from forge_agent.core.evidence import junit_summary
from forge_agent.core.web_check import WebCheck, run_check, snapshot


def spec(**kwargs):
    data = dict(title="Test <script>", url="http://localhost:4444/",
                steps=[{"action": "visible", "selector": "#ready"}])
    return WebCheck.model_validate({**data, **kwargs})


@pytest.mark.parametrize("url", ["https://example.org", "file:///test", "http://user@localhost/",
                                 "http://127.0.0.1/?token=abc"])
def test_local_urls_only(url):
    with pytest.raises(ValueError):
        spec(url=url)


def test_check_requires_an_assertion():
    with pytest.raises(ValueError):
        spec(steps=[{"action": "click", "selector": "#go"}])


def test_bound_report_and_stale_source(tmp_path, monkeypatch):
    source = tmp_path / "app.py"
    source.write_text("start")
    check = spec(files=["app.py"])

    def edit_during_check(check, folder, channel, result):
        source.write_text("changed")
        result["steps"][0]["status"] = "passed"

    monkeypatch.setattr(web_check, "_exercise", edit_during_check)
    folder, result = run_check(check, tmp_path)
    assert not result["passed"] and "版本" in result["errors"][0]
    html = (folder / "index.html").read_text(encoding="utf-8")
    assert "Test &lt;script&gt;" in html and "forge verify web" in html
    assert json.loads((folder / "result.json").read_text(encoding="utf-8")) == result
    assert WebCheck.model_validate_json((folder / "scenario.json").read_bytes()) == check


def test_only_selected_sources_are_in_report(tmp_path):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init")
    for name in ("include.py", "other.py"):
        (tmp_path / name).write_bytes(b"original\n")
    git("add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-m", "base")
    (tmp_path / "include.py").write_bytes(b"edited\n")
    (tmp_path / "other.py").write_bytes(b"unrelated\n")
    record = snapshot(tmp_path, ["include.py"])
    assert record["head"] and "+edited" in record["patch"] and "unrelated" not in record["patch"]
    for path in ["../other.py", ".env", ".git/config", ".forge/forge.db"]:
        with pytest.raises(ValueError):
            snapshot(tmp_path, [path])


def test_junit_cli_read_only_and_redacted(tmp_path):
    report = tmp_path / "tests.xml"
    report.write_text('<testsuites><testsuite><testcase name="one"/><testcase name="two">'
                      '<error message="API_KEY=samplecredential"/></testcase><testcase name="three">'
                      '<skipped/></testcase></testsuite></testsuites>')
    original = report.read_bytes()
    result = CliRunner().invoke(app, ["verify", "junit", str(report)])
    assert result.exit_code == 1 and "samplecredential" not in result.stdout
    data = json.loads(result.stdout)
    assert data["passed"] == data["skipped"] == 1 and data["failures"][0]["test"] == "two"
    assert report.read_bytes() == original
    report.write_text("<testsuite><testcase name='x'/></testsuite>")
    assert CliRunner().invoke(app, ["verify", "junit", str(report)]).exit_code == 0
    report.write_text("<testsuite/>")
    with pytest.raises(ValueError):
        junit_summary(report)


@pytest.mark.skipif(not os.environ.get("FORGE_TEST_BROWSER"), reason="Set FORGE_TEST_BROWSER to run local Chromium")
def test_browser_red_green_and_comparison(tmp_path):
    class Page(BaseHTTPRequestHandler):
        fixed = False
        attempted_write = False

        def do_POST(self):
            Page.attempted_write = True
            self.send_response(200)
            self.end_headers()

        def do_GET(self):
            if self.path == "/write":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"""<p>waiting</p><script>fetch('/save',{method:'POST'})
                    .catch(()=>document.querySelector('p').textContent='blocked')</script>""")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            text = "ready" if self.fixed else "broken"
            self.wfile.write(f"""<button onclick="document.querySelector('p').textContent='{text}'">
                Run</button><p>initial</p>""".encode())

    with ThreadingHTTPServer(("127.0.0.1", 0), Page) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            check = spec(url=f"http://127.0.0.1:{server.server_port}/", timeout_ms=1500, steps=[
                {"action": "visible", "selector": "button"},
                {"action": "click", "selector": "button"},
                {"action": "text", "selector": "p", "expected": "ready"},
            ])
            channel = os.environ["FORGE_TEST_BROWSER"]
            old, result = run_check(check, tmp_path, channel)
            assert not result["passed"] and (old / "failure.png").is_file()
            Page.fixed = True
            new, result = run_check(check, tmp_path, channel, old)
            assert result["passed"], result["errors"]
            assert (new / "baseline.png").read_bytes() == (old / "failure.png").read_bytes()
            assert (new / "step-03.png").is_file()
            readonly = spec(url=check.url + "write", steps=[
                {"action": "text", "selector": "p", "expected": "blocked"},
            ])
            _, denied = run_check(readonly, tmp_path, channel)
            assert not denied["passed"] and denied["blocked_requests"] == 1
            assert denied["steps"][0]["status"] == "passed" and not Page.attempted_write
        finally:
            server.shutdown()
            thread.join(5)
