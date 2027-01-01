from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import BackgroundTasks, HTTPException
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.api import routes
from app.core.database import Base
from app.models.entities import Scan
from app.schemas.api import CreateScanRequest


def test_quota_across_repositories_and_accounts(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    identity = ["github:1"]
    monkeypatch.setattr(routes, "account", lambda: identity[0])
    monkeypatch.setattr(routes, "quota_lock", lambda db: None)
    monkeypatch.setattr(
        routes,
        "get_settings",
        lambda: SimpleNamespace(
            app_env="production",
            allowed_github_host_set={"github.com"},
            daily_scan_limit=5,
            global_queue_limit=20,
        ),
    )
    with Session(engine) as db:

        def submit(n):
            return routes.create_scan(
                CreateScanRequest(url=f"https://github.com/example/repo{n}"),
                None,
                BackgroundTasks(),
                db,
            )

        for n in range(5):
            result = submit(n)
            db.get(Scan, result.id).status = "completed"
            db.commit()
        with pytest.raises(HTTPException) as exc:
            submit(6)
        assert exc.value.status_code == 429
        assert "Daily scan quota" in exc.value.detail
        db.rollback()
        assert db.scalar(select(func.count(Scan.id))) == 5
        identity[0] = "github:2"
        result = submit(6)
        assert result.id
        identity[0] = "github:1"
        oldest = db.scalar(select(Scan).order_by(Scan.created_at))
        oldest.created_at = datetime.now(UTC) - timedelta(hours=25)
        db.commit()
        assert submit(7).id
    engine.dispose()
