"""Queue dispatcher supporting Redis + ARQ and local asyncio fallback."""

import asyncio

from arq import create_pool
from arq.connections import RedisSettings

from app.core.config import get_settings
from app.services.queue.scan_pipeline import execute_scan_job

_background_tasks: set[asyncio.Task[None]] = set()


async def enqueue_scan_job(
    scan_id: str,
    *,
    local_path: str | None = None,
    inline_files: dict[str, str] | None = None,
    diff_text: str = "",
    run_ai_review: bool = True,
    wait: bool = False,
    delivery_id: str = "",
) -> str:
    """Dispatch scan job to ARQ Redis queue or run in local asyncio mode."""
    settings = get_settings()
    if settings.redis_url and not wait:
        redis_pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        try:
            await redis_pool.enqueue_job(
                "run_scan_task",
                scan_id,
                local_path=local_path,
                inline_files=inline_files,
                diff_text=diff_text,
                run_ai_review=run_ai_review,
                delivery_id=delivery_id,
            )
            return "arq_redis"
        finally:
            await redis_pool.aclose()

    if wait:
        await execute_scan_job(
            scan_id,
            local_path=local_path,
            inline_files=inline_files,
            diff_text=diff_text,
            run_ai_review=run_ai_review,
            delivery_id=delivery_id,
        )
        return "inline_sync"

    task = asyncio.create_task(
        execute_scan_job(
            scan_id,
            local_path=local_path,
            inline_files=inline_files,
            diff_text=diff_text,
            run_ai_review=run_ai_review,
            delivery_id=delivery_id,
        )
    )
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return "local_async"
