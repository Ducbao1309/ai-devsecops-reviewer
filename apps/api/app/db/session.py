"""Async SQLAlchemy engine, session factory, and safe schema initialization."""

from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import get_settings
from app.db.models import Base

_engine = None
_session_factory = None

_REPO_EXTRA_COLUMNS: list[tuple[str, str, str]] = [
    (
        "owner_username",
        "VARCHAR(120) NOT NULL DEFAULT 'Ducbao1309'",
        "TEXT NOT NULL DEFAULT 'Ducbao1309'",
    ),
    (
        "min_score_alert",
        "DOUBLE PRECISION NOT NULL DEFAULT 75.0",
        "REAL NOT NULL DEFAULT 75.0",
    ),
    (
        "alert_on_severities",
        "JSONB NOT NULL DEFAULT '[\"CRITICAL\", \"HIGH\"]'",
        "JSON NOT NULL DEFAULT '[\"CRITICAL\", \"HIGH\"]'",
    ),
    (
        "slack_webhook_url",
        "VARCHAR(400) NOT NULL DEFAULT ''",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "discord_webhook_url",
        "VARCHAR(400) NOT NULL DEFAULT ''",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "telegram_bot_token",
        "VARCHAR(200) NOT NULL DEFAULT ''",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "telegram_chat_id",
        "VARCHAR(80) NOT NULL DEFAULT ''",
        "TEXT NOT NULL DEFAULT ''",
    ),
]

_FINDING_EXTRA_COLUMNS: list[tuple[str, str, str]] = [
    (
        "confidence",
        "DOUBLE PRECISION NOT NULL DEFAULT 0.85",
        "REAL NOT NULL DEFAULT 0.85",
    ),
]

_TENANT_EXTRA_COLUMNS: list[tuple[str, str, str]] = [
    (
        "plan",
        "VARCHAR(24) NOT NULL DEFAULT 'free'",
        "TEXT NOT NULL DEFAULT 'free'",
    ),
]

_SCAN_EXTRA_COLUMNS: list[tuple[str, str, str]] = [
    (
        "delivery_id",
        "VARCHAR(80)",
        "TEXT",
    ),
]


def get_engine():
    """Return lazily created async SQLAlchemy engine."""
    global _engine
    if _engine is None:
        settings = get_settings()
        connect_args = {}
        if settings.database_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
        _engine = create_async_engine(
            settings.database_url,
            echo=False,
            future=True,
            connect_args=connect_args,
        )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return lazily created async session maker."""
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
        )
    return _session_factory


async def reset_engine() -> None:
    """Dispose existing engine and clear cached factory (primarily for tests)."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None


async def _ensure_table_columns(
    conn,
    table_name: str,
    columns: list[tuple[str, str, str]],
) -> None:
    """Backfill schema columns safely across pre-existing SQLite and PostgreSQL DBs."""
    dialect = conn.dialect.name
    if dialect == "sqlite":
        rows = (await conn.execute(text(f"PRAGMA table_info({table_name})"))).fetchall()
        existing = {row[1] for row in rows}
        for col_name, _, sqlite_type in columns:
            if col_name not in existing:
                await conn.execute(
                    text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {sqlite_type}")
                )
    elif dialect == "postgresql":
        for col_name, pg_type, _ in columns:
            await conn.execute(
                text(f"ALTER TABLE {table_name} ADD COLUMN IF NOT EXISTS {col_name} {pg_type}")
            )


async def init_db() -> None:
    """Create database tables and backfill new columns if needed."""
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await _ensure_table_columns(conn, "repositories", _REPO_EXTRA_COLUMNS)
        await _ensure_table_columns(conn, "security_findings", _FINDING_EXTRA_COLUMNS)
        await _ensure_table_columns(conn, "tenant_users", _TENANT_EXTRA_COLUMNS)
        await _ensure_table_columns(conn, "pull_request_scans", _SCAN_EXTRA_COLUMNS)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding an async DB session."""
    factory = get_session_factory()
    async with factory() as session:
        yield session
