"""Registry of all static analyzer adapters."""

from __future__ import annotations

from app.engines.analyzers.bandit_adapter import BanditAdapter
from app.engines.analyzers.base import AnalyzerAdapter, AnalyzerResult
from app.engines.analyzers.gitleaks_adapter import GitleaksAdapter
from app.engines.analyzers.npm_audit_adapter import NpmAuditAdapter
from app.engines.analyzers.pip_audit_adapter import PipAuditAdapter
from app.engines.analyzers.ruff_adapter import RuffAdapter
from app.engines.analyzers.semgrep_adapter import SemgrepAdapter


def get_all_adapters() -> list[AnalyzerAdapter]:
    """Return instantiated analyzer adapters in recommended execution order."""
    return [
        SemgrepAdapter(),
        BanditAdapter(),
        RuffAdapter(),
        GitleaksAdapter(),
        PipAuditAdapter(),
        NpmAuditAdapter(),
    ]


def get_analyzer_availability() -> list[dict]:
    """Inspect host availability and versions for every adapter without running scans."""
    items: list[dict] = []
    for adapter in get_all_adapters():
        available = adapter.is_available()
        version = adapter.get_version() if available else None
        items.append(
            {
                "name": adapter.name,
                "display_name": adapter.display_name,
                "target_languages": adapter.target_languages,
                "available": available and bool(version),
                "executable_found": available,
                "version": version,
            }
        )
    return items


__all__ = ["AnalyzerAdapter", "AnalyzerResult", "get_all_adapters", "get_analyzer_availability"]
