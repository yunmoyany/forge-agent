"""Local browser acceptance checks. Playwright is an optional CLI dependency."""
from __future__ import annotations

import difflib
import hashlib
import json
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urljoin, urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from forge_agent import __version__
from forge_agent.core.hooks import SecurityPolicyHook
from forge_agent.core.redaction import redact_text, redact_value
from forge_agent.sandbox.base import SAFE_GIT_GLOBAL_FLAGS


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["visible", "click", "text"]
    selector: str = Field(min_length=1, max_length=500)
    expected: str | None = Field(default=None, min_length=1, max_length=500)

    @model_validator(mode="after")
    def validate_expected(self):
        if (self.action == "text") != (self.expected is not None):
            raise ValueError("Only text assertions require expected")
        return self


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    if (parts.scheme not in {"http", "https"} or parts.hostname not in {"localhost", "127.0.0.1", "::1"}
            or parts.username is not None or parts.password is not None or "\\" in url):
        raise ValueError("Use a local HTTP(S) URL without credentials")
    return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


class WebCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=120)
    url: str
    steps: list[Step] = Field(min_length=1, max_length=30)
    files: list[str] = Field(default_factory=list, max_length=30)
    not_covered: list[str] = Field(default_factory=list, max_length=30)
    timeout_ms: int = Field(default=5000, ge=250, le=30000)

    @model_validator(mode="after")
    def validate_check(self):
        _origin(self.url)
        if urlsplit(self.url).query or urlsplit(self.url).fragment:
            raise ValueError("Start URL cannot contain query parameters or fragments")
        if self.steps[-1].action == "click":
            raise ValueError("Finish with a visible or text assertion")
        return self


def _git(root: Path, *args: str) -> bytes | None:
    try:
        proc = subprocess.run(
            ["git", *SAFE_GIT_GLOBAL_FLAGS, "--literal-pathspecs", *args],
            cwd=root,
            capture_output=True,
            timeout=10,
        )
    except FileNotFoundError:
        return None
    return proc.stdout if proc.returncode == 0 else None


def snapshot(root: Path, files: list[str]) -> dict:
    """Bind evidence to explicit paths only. Never gather the user's entire working tree."""
    root = root.resolve()
    head = (_git(root, "rev-parse", "--verify", "HEAD") or b"").decode().strip()
    versions = {}
    patches = []
    for name in files:
        path = root / name
        if (Path(name).is_absolute() or not name or ".." in Path(name).parts
                or any(p.lower() in {".git", ".forge"} for p in Path(name).parts)
                or path.resolve() != path or not path.resolve().is_relative_to(root)
                or any(p.search(name) for p in SecurityPolicyHook.DENY_PATH_PATTERNS)):
            raise ValueError("Choose a relative source file in this workspace")
        if path.exists() and (not path.is_file() or path.stat().st_size > 1_000_000):
            raise ValueError(f"Expected a source file under 1 MB: {name}")
        data = path.read_bytes() if path.exists() else None
        rel = path.relative_to(root).as_posix()
        versions[rel] = hashlib.sha256(data).hexdigest() if data is not None else None
        if head and _git(root, "ls-tree", "--name-only", "HEAD", "--", rel):
            diff = _git(root, "diff", "--relative", "--no-ext-diff", "--no-textconv",
                        "--no-renames", "HEAD", "--", rel)
            if diff is None:
                raise ValueError(f"Cannot compare {rel} with HEAD")
            patches.append(diff.decode("utf-8", errors="replace"))
        elif data is None:
            raise ValueError(f"File not found: {rel}")
        elif head:
            patches.append("".join(difflib.unified_diff(
                [], data.decode("utf-8").splitlines(True), "/dev/null", rel
            )))
    return {"head": head, "files": versions, "patch": redact_text("\n".join(patches))[:120000]}


def _exercise(check: WebCheck, folder: Path, channel: str, result: dict) -> None:
    from playwright.sync_api import Error, expect, sync_playwright

    origin = _origin(check.url)

    def local_only(route):
        request = route.request
        try:
            allowed = _origin(request.url) == origin and request.method in {"GET", "HEAD", "OPTIONS"}
        except ValueError:
            allowed = False
        if allowed:
            # Playwright may follow redirects without a second route callback.
            try:
                response = route.fetch(max_redirects=0, timeout=check.timeout_ms)
            except Error as exc:
                result["errors"].append(str(exc)[:500])
                route.abort()
                return
            location = response.headers.get("location")
            if not location or not 300 <= response.status < 400:
                route.fulfill(response=response)
                return
            try:
                if _origin(urljoin(request.url, location)) == origin:
                    route.fulfill(response=response)
                    return
            except ValueError:
                pass
        result["blocked_requests"] += 1
        route.abort()

    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=None if channel == "chromium" else channel, headless=True)
        try:
            result["browser_version"] = browser.version
            ctx = browser.new_context(viewport={"width": 1440, "height": 900},
                                      service_workers="block", accept_downloads=False)
            ctx.set_default_timeout(check.timeout_ms)
            ctx.route("**/*", local_only)

            def block_socket(socket):
                result["blocked_requests"] += 1
                socket.close()

            ctx.route_web_socket("**/*", block_socket)
            page = ctx.new_page()
            page.on("pageerror", lambda error: result["errors"].append(str(error)[:500]))
            page.on("console", lambda msg: result["console"].append(msg.text[:500]) if msg.type == "error" else None)
            try:
                response = page.goto(check.url, wait_until="domcontentloaded")
                if not response or not response.ok:
                    raise ValueError(f"Page load failed ({response.status if response else 'no response'})")
                for index, step in enumerate(check.steps):
                    entry = result["steps"][index]
                    entry["status"] = "failed"
                    locator = page.locator(step.selector)
                    if step.action == "click":
                        locator.click()
                    else:
                        expect(locator).to_be_visible(timeout=check.timeout_ms)
                        if step.action == "text":
                            expect(locator).to_contain_text(step.expected, timeout=check.timeout_ms)
                    entry["status"] = "passed"
                    if step.action != "click":
                        filename = f"step-{index + 1:02d}.png"
                        page.screenshot(path=folder / filename, animations="disabled")
                        entry["image"] = filename
            except Exception:
                if not page.is_closed():
                    page.screenshot(path=folder / "failure.png", animations="disabled")
                raise
        finally:
            browser.close()


def _baseline(root: Path, check: WebCheck, previous: Path) -> tuple[Path, str]:
    previous = previous.resolve(strict=True)
    if previous.parent != (root / ".forge" / "evidence").resolve():
        raise ValueError("Select a previous run directory under .forge/evidence")
    spec = previous / "scenario.json"
    if spec.is_symlink() or WebCheck.model_validate_json(spec.read_bytes()) != check:
        raise ValueError("Baseline scenario must match the current check")
    image = previous / "failure.png"
    if not image.exists():
        image = previous / f"step-{len(check.steps):02d}.png"
    if image.is_symlink() or not image.is_file() or image.stat().st_size > 15_000_000:
        raise ValueError("Missing or invalid baseline screenshot")
    return image, previous.name


def run_check(check: WebCheck, root: Path, channel: str = "chromium",
              baseline: Path | None = None) -> tuple[Path, dict]:
    from forge_agent.core.evidence import render_report

    root = root.resolve(strict=True)
    prior = _baseline(root, check, baseline) if baseline else None
    before = snapshot(root, check.files)
    started = datetime.now(timezone.utc)
    folder = root / ".forge" / "evidence" / (started.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8])
    if not folder.resolve().is_relative_to(root):
        raise ValueError("Evidence directory must be inside the workspace")
    folder.mkdir(parents=True)
    result = {
        "version": __version__, "title": check.title, "url": check.url, "browser": channel,
        "started": started.isoformat(), "revision": before, "not_covered": check.not_covered,
        "steps": [dict(**step.model_dump(), status="skipped") for step in check.steps],
        "errors": [], "console": [], "blocked_requests": 0,
    }
    if prior:
        image, result["baseline"] = prior
        shutil.copyfile(image, folder / "baseline.png")
    try:
        _exercise(check, folder, channel, result)
    except ImportError:
        result["errors"].append("Install the browser extra with uv sync --extra browser")
    except Exception as exc:
        result["errors"].append(str(exc)[:1800])
    try:
        if snapshot(root, check.files) != before:
            result["errors"].append("验收期间代码版本发生变化，请重新运行。")
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        result["errors"].append(str(exc))
    result["passed"] = not result["errors"] and not result["console"] and not result["blocked_requests"] and all(
        s["status"] == "passed" for s in result["steps"]
    )
    result["duration_ms"] = int((datetime.now(timezone.utc) - started).total_seconds() * 1000)
    result = redact_value(result)
    scenario = json.dumps(redact_value(check.model_dump()), ensure_ascii=False, indent=2)
    (folder / "scenario.json").write_text(scenario, encoding="utf-8")
    (folder / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (folder / "index.html").write_text(render_report(folder, result), encoding="utf-8")
    return folder, result
