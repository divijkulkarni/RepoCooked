"""Keep the test suite away from developer data and provider credentials."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

_db_root = TemporaryDirectory(prefix="codeguard_tests_", ignore_cleanup_errors=True)
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_db_root.name) / "test.db").as_posix()
os.environ["AI_PROVIDER"] = "deterministic"
os.environ["ALLOW_LOCAL_SAMPLES"] = "true"
for key in ("GROQ_API_KEY", "GITHUB_TOKEN", "GEMINI_API_KEY", "OPENAI_API_KEY"):
    os.environ[key] = ""


def pytest_sessionfinish(session, exitstatus):
    from app.core.database import engine

    engine.dispose()
    _db_root.cleanup()
