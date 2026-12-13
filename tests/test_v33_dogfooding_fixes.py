"""ForgeAgent v0.33.0 dogfooding regression tests (discovered on real 92-file Java+Vue repo):
- CLI non-TTY stdin deadlock guard when positional prompt is provided
- Production-tuned default context/tool-output/budget thresholds for multi-file repos
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from typer.testing import CliRunner

from forge_agent.cli import app as cli_app
from forge_agent.config import Settings


class _BlockingStdin(io.StringIO):
    """Simulates a non-TTY pipe whose stdin stays open and would hang forever if .read() is called."""

    def isatty(self) -> bool:
        return False

    def read(self, *args, **kwargs) -> str:  # type: ignore[override]
        raise AssertionError("CLI must NOT block on sys.stdin.read() when a positional prompt is already provided!")


def test_cli_does_not_block_on_non_tty_stdin_when_prompt_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setattr("sys.stdin", _BlockingStdin())

    runner = CliRunner()
    # Passing a positional prompt must bypass sys.stdin.read() and fail fast on missing API key instead of hanging
    res = runner.invoke(
        cli_app,
        [
            "run",
            "audit workspace",
            "--workspace", str(tmp_path),
            "--headless",
            "--output-format", "json",
            "--bare",
        ],
    )
    assert res.exit_code != 0
    assert "must NOT block" not in f"{res.output}\n{res.exception or ''}"


def test_real_repo_tuned_default_thresholds() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.forge_tool_output_max_chars >= 12000
    assert cfg.forge_compact_threshold_tokens >= 64000
    assert cfg.forge_max_token_budget >= 400000
    assert cfg.forge_max_steps >= 25
    # Verify API keys are redacted from Settings repr
    cfg_secret = Settings(_env_file=None, openai_api_key="sk-secret-never-in-repr-1234567890")
    assert "sk-secret-never-in-repr" not in repr(cfg_secret)
