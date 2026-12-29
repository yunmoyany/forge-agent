"""ForgeAgent v0.23.0 tests: parameterized YAML Recipes, Skill L3 bundled resources & directory install,
Hunk-level diff parsing & selective revert API, cross-language JS eval tasks, and failure attribution.
"""

from __future__ import annotations

import difflib
import shutil
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.diff_hunks import parse_diff_hunks, revert_single_hunk
from forge_agent.core.llm import LLMResponse
from forge_agent.core.recipes import RecipeRegistry, parse_recipe_yaml, run_recipe
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.eval.tasks import get_tasks
from forge_agent.sandbox import LocalSandbox
from forge_agent.skills.loader import SkillRegistry, build_load_skill_tool, install_skill_from_directory
from forge_agent.storage.store import SessionStore
from forge_agent.tools.registry import ToolContext


# ---------------------------------------------------------------------------
# 1. Parameterized Multi-Stage YAML Recipes (`forge recipe run`)
# ---------------------------------------------------------------------------


async def test_yaml_recipe_parsing_execution_and_verify_gate(tmp_path: Path) -> None:
    recipes_dir = tmp_path / ".forge" / "recipes"
    recipes_dir.mkdir(parents=True)
    (recipes_dir / "release-check.yaml").write_text(
        "name: release-check\n"
        "description: Two-stage verification pipeline\n"
        "mode: code\n"
        "parameters:\n"
        "  - name: module\n"
        "    required: true\n"
        "  - name: tag\n"
        "    default: v1\n"
        "steps:\n"
        "  - id: stage_analyze\n"
        "    prompt: Analyze {{module}} for release {{tag}}\n"
        "  - id: stage_verify\n"
        "    prompt: Finalize checklist for {{module}}\n"
        '    verify_cmd: "python -c \\"import sys; sys.exit(0)\\""\n',
        encoding="utf-8",
    )

    reg = RecipeRegistry(tmp_path)
    spec = reg.get("release-check")
    assert spec is not None
    assert len(spec.steps) == 2

    with pytest.raises(ValueError, match="Missing required recipe parameter"):
        spec.resolve_params({})

    seen_prompts: list[str] = []

    class _RecipeStubLLM:
        model = "recipe-stub"

        async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], **kwargs: Any) -> LLMResponse:
            user_msgs = [m["content"] for m in messages if m.get("role") == "user"]
            seen_prompts.append(str(user_msgs[-1]))
            return LLMResponse(content=f"Done: {user_msgs[-1]}", prompt_tokens=50, completion_tokens=15, model=self.model)

    cfg = Settings(forge_provider="openai", forge_db_path=str(tmp_path / "rec.db"))
    store = SessionStore(tmp_path / "rec.db")
    res = await run_recipe(
        spec,
        params={"module": "billing.py"},
        cfg=cfg,
        llm=_RecipeStubLLM(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
    )
    assert res.status == "completed"
    assert len(res.step_outcomes) == 2
    assert res.step_outcomes[1].verify_exit_code == 0
    assert "billing.py" in seen_prompts[0] and "v1" in seen_prompts[0]


# ---------------------------------------------------------------------------
# 2. Skill Directory Package Resources (L3) & One-Click Directory Install
# ---------------------------------------------------------------------------


async def test_skill_bundled_resource_loading_and_dir_install(tmp_path: Path) -> None:
    src_pkg = tmp_path / "src_pkg"
    (src_pkg / "references").mkdir(parents=True)
    (src_pkg / "SKILL.md").write_text(
        "---\nname: sql-migrator\ndescription: Safe SQL migrations\ntags: [sql]\n---\n\nAlways backup first.\n",
        encoding="utf-8",
    )
    (src_pkg / "references" / "checklist.md").write_text("# Checklist\n1. Take snapshot\n", encoding="utf-8")

    dest_root = tmp_path / "installed_skills"
    installed = install_skill_from_directory(src_pkg, dest_root)
    assert installed.name == "sql-migrator"

    reg = SkillRegistry([dest_root])
    tool = build_load_skill_tool(reg)
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1")

    # L2 body lists bundled resources
    l2 = await tool.handler({"name": "sql-migrator"}, ctx)
    assert not l2.is_error
    assert "references/checklist.md" in l2.output

    # L3 resource load returns reference content
    l3 = await tool.handler({"name": "sql-migrator", "resource": "references/checklist.md"}, ctx)
    assert not l3.is_error
    assert "Take snapshot" in l3.output

    # Traversal outside references/scripts/templates is blocked
    bad = await tool.handler({"name": "sql-migrator", "resource": "../SKILL.md"}, ctx)
    assert bad.is_error


# ---------------------------------------------------------------------------
# 3. Hunk-Level Diff Parsing & Selective Single-Hunk Revert (Unit + API)
# ---------------------------------------------------------------------------


async def test_hunk_level_selective_revert_api(tmp_path: Path) -> None:
    before = "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n"
    after = "line1_mod\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10_mod\n"
    diff_text = "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile="a/sample.txt",
            tofile="b/sample.txt",
            n=1,
        )
    )
    hunks = parse_diff_hunks(diff_text)
    assert len(hunks) == 2

    # Revert ONLY hunk #0 -> line1 restored, line10_mod preserved!
    partial = revert_single_hunk(after, hunks[0])
    assert partial.startswith("line1\n")
    assert partial.endswith("line10_mod\n")

    # Verify via FastAPI `/api/workspace/diff/revert-hunk`
    target = tmp_path / "sample.txt"
    target.write_text(after, encoding="utf-8")
    app = create_app(Settings(forge_provider="openai", forge_db_path=str(tmp_path / "hunk.db")))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/workspace/diff/revert-hunk",
            json={"workspace": str(tmp_path), "path": "sample.txt", "diff": diff_text, "hunk_index": 1},
        )
        assert resp.status_code == 200
        # Hunk #1 reverted -> line1_mod stays, line10 restored!
        final_txt = target.read_text(encoding="utf-8")
        assert final_txt.startswith("line1_mod\n")
        assert final_txt.endswith("line10\n")

        # Also verify `/api/recipes` endpoint
        rec_resp = await client.get("/api/recipes", params={"workspace": str(tmp_path)})
        assert rec_resp.status_code == 200
        assert any(r["name"] == "code-review" for r in rec_resp.json()["recipes"])


# ---------------------------------------------------------------------------
# 4. Cross-Language JS Eval Tasks (`node --test`) & Failure Attribution
# ---------------------------------------------------------------------------


async def test_cross_language_js_eval_tasks(tmp_path: Path) -> None:
    if not shutil.which("node"):
        pytest.skip("Node.js not available on host")
    from forge_agent.eval.grader import grade_submission

    js_tasks = get_tasks(["bug-13-js-rate-window", "bug-14-js-query-parser"])
    assert len(js_tasks) == 2

    for task in js_tasks:
        ws = tmp_path / task.id
        ws.mkdir()
        for rel, content in task.files.items():
            p = ws / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        # Buggy starter must fail grading
        bad = await grade_submission(task, ws.resolve(), "local", "unused")
        assert bad.exit_code != 0, f"{task.id} buggy starter unexpectedly passed"
        # Reference edits must pass both visible & hidden node --test cases
        for edit in task.reference_edits:
            p = ws / edit["path"]
            p.write_text(p.read_text(encoding="utf-8").replace(edit["old_text"], edit["new_text"]), encoding="utf-8")
        good = await grade_submission(task, ws.resolve(), "local", "unused")
        assert good.exit_code == 0, f"{task.id} failed: {good.stdout}\n{good.stderr}"
