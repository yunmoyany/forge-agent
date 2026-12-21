import subprocess

from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.config import Settings


def test_selected_commit_and_stale_preview(tmp_path):
    repo = tmp_path / "repo"
    pkg = repo / "pkg"
    pkg.mkdir(parents=True)

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()

    git("init")
    git("config", "user.name", "Local")
    git("config", "user.email", "test@example.org")
    a, b, c = repo / "A", pkg / "B", pkg / "C draft"
    a.write_text("base")
    b.write_text("base")
    git("add", ".")
    git("commit", "-m", "base")
    a.write_text("manual")
    git("add", "A")
    b.write_text("agent")
    c.write_text("draft")
    with TestClient(create_app(Settings(forge_db_path=str(tmp_path / "db"))),
                    base_url="http://127.0.0.1:8000") as client:
        def preview():
            return client.get("/api/workspace/diff", params={"workspace": str(pkg)}).json()

        def commit(p, paths):
            return client.post("/api/workspace/git/commit", json={
                "workspace": str(pkg), "message": "selected", "paths": paths, "preview_id": p["preview_id"],
            })

        p = preview()
        assert {f["path"] for f in p["files"]} == {"B", "C draft"}
        assert any("+draft" in f["diff"] for f in p["files"])
        assert commit(p, ["../A"]).status_code == 409
        b.write_text("updated")
        assert commit(p, ["B"]).status_code == 409
        assert commit(preview(), ["B"]).status_code == 200
        assert git("diff", "--name-only", "HEAD^", "HEAD") == "pkg/B"
        assert git("show", ":A") == "manual"
        assert git("status", "--porcelain") == "M  A\n?? \"pkg/C draft\""
        assert commit(preview(), ["C draft"]).status_code == 200
        assert git("diff", "--cached", "--name-only") == "A"
        b.write_text("staged")
        git("add", "pkg/B")
        b.write_text("mixed")
        assert commit(preview(), ["B"]).status_code == 409
        assert git("show", ":pkg/B") == "staged"
