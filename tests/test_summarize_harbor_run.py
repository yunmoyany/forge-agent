"""Offline tests for scripts/summarize_harbor_run.py statistics and anti-bias rules."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.summarize_harbor_run import main, render_markdown, summarize


def _write_task_toml(
    tasks_dir: Path,
    name: str,
    *,
    category: str = "debugging",
    difficulty: str = "medium",
    timeout_sec: int = 900,
) -> None:
    d = tasks_dir / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "task.toml").write_text(
        f'[metadata]\ncategory = "{category}"\ndifficulty = "{difficulty}"\n[agent]\ntimeout_sec = {timeout_sec}\n',
        encoding="utf-8",
    )


def _write_trial(
    job: Path,
    dirname: str,
    task: str,
    reward: float | None,
    exc: str | None,
    steps: int = 10,
    *,
    model: str | None = "deepseek-v4.1-flash-1214",
    config_model: str | None = None,
    status: str = "completed",
    started_at: str = "2026-12-29T02:00:00Z",
    finished_at: str = "2026-12-29T02:01:00Z",
    prompt_tokens: int = 9000,
    completion_tokens: int = 1000,
    cached_tokens: int = 7200,
    write_forge_summary: bool = True,
) -> None:
    td = job / dirname
    (td / "agent").mkdir(parents=True)
    (td / "verifier").mkdir(parents=True)
    cfg: dict[str, object] = {"task": {"name": f"terminal-bench/{task}"}}
    if config_model is not None:
        cfg["agent"] = {"model_name": config_model}
    (td / "result.json").write_text(
        json.dumps(
            {
                "config": cfg,
                "verifier_result": {"rewards": {"reward": reward}},
                "exception_info": {"exception_type": exc} if exc else None,
                "agent_execution": {
                    "started_at": started_at,
                    "finished_at": finished_at,
                },
            }
        ),
        encoding="utf-8",
    )
    if reward is not None:
        (td / "verifier" / "reward.txt").write_text(str(int(reward)), encoding="utf-8")
    if write_forge_summary:
        f_summary: dict[str, object] = {
            "status": status,
            "steps": steps,
            "total_tokens": prompt_tokens + completion_tokens,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "cached_tokens": cached_tokens,
            "cache_prompt_tokens": prompt_tokens,
            "estimated_cost_usd": 0.01,
        }
        if model is not None:
            f_summary["model"] = model
        (td / "agent" / "forge_summary.json").write_text(
            json.dumps(f_summary),
            encoding="utf-8",
        )


def test_summarize_counts_exceptions_in_denominator(tmp_path: Path) -> None:
    job = tmp_path / "job"
    tdir = tmp_path / "tasks"
    job.mkdir()
    for name in ("task-a", "task-b", "task-c"):
        _write_task_toml(tdir, name)

    _write_trial(job, "task-a__1", "task-a", 1.0, None, steps=8)
    _write_trial(job, "task-b__1", "task-b", 0.0, None, steps=20)
    _write_trial(job, "task-c__1", "task-c", None, "CancelledError", steps=5)

    s = summarize(job, tdir)
    assert s["n_total"] == 3
    assert s["n_passed"] == 1
    assert s["pass_rate"] == round(1 / 3, 4)  # NOT 1/2 as Harbor CLI mean-over-completed would give
    assert s["n_exceptions"] == 1
    assert s["n_missing_trials"] == 0
    assert s["overall_kv_cache_hit_rate"] == 0.8
    assert s["by_difficulty"]["medium"]["total"] == 3

    md = render_markdown(s)
    assert "1/3（33.3%）" in md
    assert "`task-c`" in md
    assert "阿里云千问" not in md


def test_main_preserves_detected_model_and_optional_provider_label(tmp_path: Path) -> None:
    job = tmp_path / "job"
    tdir = tmp_path / "tasks"
    job.mkdir()
    _write_task_toml(tdir, "task-a")
    _write_trial(job, "task-a__1", "task-a", 1.0, None, model="claude-sonnet-4")

    out_json = tmp_path / "summary.json"
    out_md = tmp_path / "report.md"
    main(
        [
            "--job-dir",
            str(job),
            "--tasks-dir",
            str(tdir),
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ]
    )

    loaded = json.loads(out_json.read_text(encoding="utf-8"))
    md = out_md.read_text(encoding="utf-8")
    assert loaded["model"] == "claude-sonnet-4"
    assert "`claude-sonnet-4`" in md
    assert "deepseek-v4.1-flash-1214" not in md
    assert "阿里云千问" not in md

    # Fallback to result.json config.agent.model_name when forge_summary omits model
    job_fb = tmp_path / "job_fb"
    job_fb.mkdir()
    _write_trial(
        job_fb,
        "task-a__1",
        "task-a",
        1.0,
        None,
        model=None,
        config_model="gpt-5-codex",
    )
    assert summarize(job_fb, tdir)["model"] == "gpt-5-codex"

    # Explicit --model and --provider-label flags override/append only when given
    out_json2 = tmp_path / "summary2.json"
    out_md2 = tmp_path / "report2.md"
    main(
        [
            "--job-dir",
            str(job),
            "--tasks-dir",
            str(tdir),
            "--model",
            "custom-override-model",
            "--provider-label",
            "Custom Gateway",
            "--out-json",
            str(out_json2),
            "--out-md",
            str(out_md2),
        ]
    )
    assert json.loads(out_json2.read_text(encoding="utf-8"))["model"] == "custom-override-model"
    assert "`custom-override-model`（Custom Gateway）" in out_md2.read_text(encoding="utf-8")


def test_summarize_counts_missing_trials_in_strict_denominator(tmp_path: Path) -> None:
    job = tmp_path / "job"
    tdir = tmp_path / "tasks"
    job.mkdir()
    _write_task_toml(tdir, "task-ok", category="security", difficulty="easy")
    _write_task_toml(tdir, "task-build-crash", category="debugging", difficulty="hard")
    _write_task_toml(tdir, "task-never-ran", category="file-operations", difficulty="medium")

    _write_trial(job, "task-ok__1", "task-ok", 1.0, None)
    # Directory exists without result.json (e.g. Docker build crash)
    (job / "task-build-crash__1").mkdir(parents=True)

    s = summarize(job, tdir)
    assert s["n_total"] == 3
    assert s["n_passed"] == 1
    assert s["pass_rate"] == round(1 / 3, 4)
    assert s["n_missing_trials"] == 2
    assert s["failure_breakdown"]["missing_trial_result"] == 2

    by_task = {o["task"]: o for o in s["outcomes"]}
    for missing_name, expected_cat, expected_diff in (
        ("task-build-crash", "debugging", "hard"),
        ("task-never-ran", "file-operations", "medium"),
    ):
        entry = by_task[missing_name]
        assert entry["reward"] is None
        assert entry["passed"] is False
        assert entry["exception_type"] == "MissingTrialResult"
        assert entry["failure_class"] == "missing_trial_result"
        assert entry["category"] == expected_cat
        assert entry["difficulty"] == expected_diff
        assert entry["uncached_prompt_tokens"] is None
        assert entry["effective_tokens"] is None


def test_swallowed_timeout_and_token_breakdown_surfaced(tmp_path: Path) -> None:
    job = tmp_path / "job"
    tdir = tmp_path / "tasks"
    job.mkdir()
    _write_task_toml(tdir, "task-timeout-pass", timeout_sec=900)
    _write_task_toml(tdir, "task-budget-pass", timeout_sec=900)

    # Swallowed timeout: reward=1.0, exception_info=None, status=cancelled, elapsed=900s
    _write_trial(
        job,
        "task-timeout-pass__1",
        "task-timeout-pass",
        1.0,
        None,
        status="cancelled",
        started_at="2026-12-29T02:00:00Z",
        finished_at="2026-12-29T02:15:00Z",
        prompt_tokens=100000,
        cached_tokens=90000,
        completion_tokens=5000,
    )
    _write_trial(
        job,
        "task-budget-pass__1",
        "task-budget-pass",
        1.0,
        None,
        status="budget_exceeded",
        started_at="2026-12-29T02:00:00Z",
        finished_at="2026-12-29T02:02:00Z",
        prompt_tokens=200000,
        cached_tokens=195000,
        completion_tokens=3000,
    )

    s = summarize(job, tdir)
    assert s["n_total"] == 2
    assert s["n_passed"] == 2
    assert s["n_agent_timeouts"] == 1
    assert s["n_budget_exceeded"] == 1
    assert s["total_uncached_prompt_tokens"] == 15000
    assert s["total_effective_tokens"] == 23000

    by_task = {o["task"]: o for o in s["outcomes"]}
    assert by_task["task-timeout-pass"]["failure_class"] == "passed"
    assert by_task["task-timeout-pass"]["agent_timed_out"] is True
    assert by_task["task-timeout-pass"]["uncached_prompt_tokens"] == 10000
    assert by_task["task-timeout-pass"]["effective_tokens"] == 15000
    assert by_task["task-budget-pass"]["agent_timed_out"] is False
    assert by_task["task-budget-pass"]["uncached_prompt_tokens"] == 5000
    assert by_task["task-budget-pass"]["effective_tokens"] == 8000

    md = render_markdown(s)
    assert "Agent 超时题数：1" in md
    assert "预算触顶题数：1" in md
    assert "15,000" in md
    assert "23,000" in md
    assert "PASS (timeout)" in md
    assert "PASS (budget_exceeded)" in md
