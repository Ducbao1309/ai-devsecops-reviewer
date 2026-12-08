"""ARQ worker entrypoint: `arq app.worker.main.WorkerSettings`."""

from arq.connections import RedisSettings

from app.core.config import get_settings
from app.db.session import init_db, reset_engine
from app.services.queue.scan_pipeline import execute_scan_job


async def run_scan_task(
    ctx: dict,
    scan_id: str,
    *,
    local_path: str | None = None,
    inline_files: dict[str, str] | None = None,
    diff_text: str = "",
    run_ai_review: bool = True,
    delivery_id: str = "",
) -> dict[str, str]:
    """ARQ background task executing static security scans and AI review for a PR."""
    await execute_scan_job(
        scan_id,
        local_path=local_path,
        inline_files=inline_files,
        diff_text=diff_text,
        run_ai_review=run_ai_review,
        delivery_id=delivery_id,
    )
    return {"scan_id": scan_id, "status": "done"}


async def startup(ctx: dict) -> None:
    """Initialize DB tables when the ARQ worker starts."""
    await init_db()


async def shutdown(ctx: dict) -> None:
    """Dispose SQLAlchemy engine gracefully on worker exit."""
    await reset_engine()


def _build_redis_settings() -> RedisSettings:
    settings = get_settings()
    dsn = settings.redis_url or "redis://localhost:6379/0"
    return RedisSettings.from_dsn(dsn)


class WorkerSettings:
    """ARQ configuration class discovered by the `arq` CLI."""

    functions = [run_scan_task]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = _build_redis_settings()
    max_jobs = 10
    job_timeout = 180
