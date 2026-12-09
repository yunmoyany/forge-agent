"""Offline verification tests for v0.15.0:
1. Isolated Git Worktree manager (list, create under .forge/worktrees/, remove, path-escape guard, REST API).
2. SSRF-protected `web_fetch` tool (blocks localhost, 127.0.0.1, 169.254.169.254, RFC1918 private IPs, file://;
   HTML-to-text extraction; domain allowlist rule `web_fetch:docs.python.org*`).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.permissions import PermissionRuleStore, derive_permission_rule
from forge_agent.sandbox.worktree import create_worktree, list_worktrees, remove_worktree
from forge_agent.tools.web_fetch import html_to_readable_text, validate_public_url


def test_web_fetch_ssrf_guard_html_extraction_and_domain_permissions(tmp_path: Path) -> None:
    # 1. SSRF guard rejects private, loopback, metadata, and non-HTTP schemes
    for bad_url in [
        "http://127.0.0.1:8000/api/health",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/router",
        "http://[::1]/secret",
        "file:///etc/passwd",
        "http://metadata.google.internal/computeMetadata/v1/",
    ]:
        ok, reason = validate_public_url(bad_url)
        assert not ok, f"Expected SSRF block for {bad_url}"
        assert reason

    # Public documentation URL passes validation
    ok_pub, _ = validate_public_url("https://docs.python.org/3/library/ast.html")
    assert ok_pub

    # 2. HTML-to-readable-text strips script/style cleanly
    html = "<html><head><style>body{color:red}</style></head><body><h1>Title</h1><script>alert(1)</script><p>Hello <b>World</b></p></body></html>"
    txt = html_to_readable_text(html)
    assert "Title" in txt and "Hello World" in txt
    assert "alert(1)" not in txt and "color:red" not in txt

    # 3. Domain permission rules integrate with SecurityPolicyHook (SSRF DENY always beats user ALLOW!)
    perm_store = PermissionRuleStore(tmp_path / "permissions.json")
    rule = derive_permission_rule("web_fetch", {"url": "https://docs.python.org/3/library/ast.html"})
    assert rule == "web_fetch:docs.python.org*"

    hook = SecurityPolicyHook(permission_store=perm_store)
    assert hook.evaluate("web_fetch", {"url": "https://docs.python.org/3/"}).action == HookAction.REQUIRE_APPROVAL

    perm_store.add_rule("allow", rule)
    assert hook.evaluate("web_fetch", {"url": "https://docs.python.org/3/library/ast.html"}).action == HookAction.ALLOW

    # Even with wildcard allow, SSRF internal URLs remain strictly DENIED
    perm_store.add_rule("allow", "web_fetch:*")
    assert hook.evaluate("web_fetch", {"url": "http://127.0.0.1:8000/"}).action == HookAction.DENY
    assert hook.evaluate("web_fetch", {"url": "http://169.254.169.254/"}).action == HookAction.DENY


@pytest.mark.asyncio
async def test_git_worktree_lifecycle_and_rest_api(tmp_path: Path) -> None:
    repo = tmp_path / "demo_repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "forge@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeAgent"], cwd=repo, check=True, capture_output=True)
    (repo / "main.py").write_text("print('hi')\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    # 1. Core create / list / path-escape guard / remove
    wt = await create_worktree(repo, "exp-feature")
    assert wt.branch == "forge/exp-feature"
    assert wt.is_forge_managed is True
    assert Path(wt.path).exists()

    _, listed = await list_worktrees(repo)
    assert len(listed) == 2

    # Safety invariant: cannot remove main repo directory
    with pytest.raises(PermissionError):
        await remove_worktree(repo, str(repo))

    await remove_worktree(repo, wt.path)
    assert not Path(wt.path).exists()

    # 2. REST API lifecycle
    cfg = Settings(forge_db_path=str(tmp_path / ".forge" / "test.db"), forge_llm_provider="openai")
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        c = await client.post("/api/workspace/worktrees", json={"workspace": str(repo), "name": "api-wt"})
        assert c.status_code == 200
        wt_path = c.json()["worktree"]["path"]

        g = await client.get("/api/workspace/worktrees", params={"workspace": str(repo)})
        assert g.status_code == 200
        assert g.json()["is_git_repo"] is True
        assert any(w["branch"] == "forge/api-wt" for w in g.json()["worktrees"])

        d = await client.delete("/api/workspace/worktrees", params={"workspace": str(repo), "path": wt_path})
        assert d.status_code == 200
        assert not Path(wt_path).exists()
