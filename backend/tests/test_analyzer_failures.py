"""Tests for analyzer failure, timeout, missing binary, and malformed JSON handling."""

from pathlib import Path
from unittest.mock import patch

from app.core.security import SubprocessOutcome
from app.engines.analyzers.bandit_adapter import BanditAdapter
from app.engines.analyzers.ruff_adapter import RuffAdapter
from app.engines.analyzers.semgrep_adapter import SemgrepAdapter


def test_missing_binary_reports_unavailable():
    adapter = SemgrepAdapter()
    with patch.object(adapter, "executable", return_value=None):
        res = adapter.run(Path("."), {"by_language": {"Python": {}}}, timeout=10)
    assert res.status == "unavailable"
    assert res.findings == []


def test_timeout_handled_gracefully():
    adapter = BanditAdapter()
    with (
        patch.object(adapter, "executable", return_value="bandit"),
        patch.object(adapter, "get_version", return_value="bandit 1.9"),
        patch("app.engines.analyzers.bandit_adapter.run_safe_subprocess") as mocked_run,
    ):
        mocked_run.return_value = SubprocessOutcome(
            returncode=-1,
            stdout="",
            stderr="",
            timed_out=True,
            error="Process exceeded timeout",
        )
        res = adapter.run(Path("."), {"by_language": {"Python": {}}}, timeout=1)
    assert res.status == "timeout"
    assert res.findings == []


def test_malformed_json_reports_failed_without_fabricating_findings():
    adapter = RuffAdapter()
    with (
        patch.object(adapter, "executable", return_value="ruff"),
        patch.object(adapter, "get_version", return_value="ruff 0.17"),
        patch("app.engines.analyzers.ruff_adapter.run_safe_subprocess") as mocked_run,
    ):
        mocked_run.return_value = SubprocessOutcome(
            returncode=0, stdout="{broken json", stderr=""
        )
        res = adapter.run(Path("."), {"by_language": {"Python": {}}}, timeout=10)
    assert res.status == "failed"
    assert res.findings == []
