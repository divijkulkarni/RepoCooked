"""SQLAlchemy database engine, session factory, and declarative base."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import JSON, create_engine, event, inspect, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings

# Portable JSON type: native JSONB on PostgreSQL, JSON text on SQLite.
JSONBType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    """Base ORM class for CodeGuard AI models."""


def _build_engine(database_url: str):
    is_sqlite = database_url.startswith("sqlite")
    connect_args = {"check_same_thread": False} if is_sqlite else {}
    engine = create_engine(
        database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
    )
    if is_sqlite:

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return engine


settings = get_settings()
engine = _build_engine(settings.database_url)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create tables if they do not exist (Alembic is preferred for migrations)."""
    import app.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    if settings.app_env != "production":
        from app.services.incremental import snapshots

        snapshots.create(engine, checkfirst=True)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_local_history ON scans (repository_id, status, created_at DESC, id DESC)"
                )
            )
    if engine.dialect.name == "sqlite":
        with engine.begin() as conn:
            if "reason" not in {c["name"] for c in inspect(conn).get_columns("triage")}:
                conn.execute(text("ALTER TABLE triage ADD COLUMN reason VARCHAR(500)"))
            if "account_id" not in {
                c["name"] for c in inspect(conn).get_columns("repositories")
            }:
                conn.execute(
                    text(
                        "ALTER TABLE repositories ADD COLUMN account_id VARCHAR(80) NOT NULL DEFAULT 'local'"
                    )
                )
            if "job_options" not in {
                c["name"] for c in inspect(conn).get_columns("scans")
            }:
                conn.execute(
                    text(
                        "ALTER TABLE scans ADD COLUMN job_options JSON NOT NULL DEFAULT '{}'"
                    )
                )


@event.listens_for(SessionLocal, "before_flush")
def _track_changes(session, context, objects):
    session.info["dashboard_dirty"] = True


@event.listens_for(SessionLocal, "do_orm_execute")
def _track_statement(state):
    if state.is_insert or state.is_update or state.is_delete:
        state.session.info["dashboard_dirty"] = True


@event.listens_for(SessionLocal, "after_commit")
def _expire_summary(session):
    if session.info.pop("dashboard_dirty", False):
        from app.api.routes import invalidate_dashboard

        invalidate_dashboard()
