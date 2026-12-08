"""Shared pytest fixtures for DevSecOps PR Reviewer tests."""

from pathlib import Path

import httpx
import pytest

from app.core.config import get_settings
from app.db.session import reset_engine
from app.main import create_app


@pytest.fixture
async def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide an isolated AsyncClient backed by a fresh SQLite database."""
    db_file = tmp_path / "test_devsecops.db"
    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "test_webhook_secret")
    monkeypatch.setenv("AEGISGATE_API_KEY", "")

    get_settings.cache_clear()
    await reset_engine()

    app = create_app()
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            yield ac

    await reset_engine()
    get_settings.cache_clear()
