"""Webhook delivery_id and (repo, pr_number, head_sha) idempotency checks (Redis + DB)."""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models import PullRequestScan, WebhookDelivery

_IDEMPOTENCY_TTL_SECONDS = 86400


async def _check_and_mark_redis(key: str) -> bool:
    """Return True if key already existed in Redis; fail open when Redis is disabled/offline."""
    settings = get_settings()
    if not settings.redis_url or not key:
        return False
    try:
        import redis.asyncio as aioredis

        client = aioredis.from_url(settings.redis_url, decode_responses=True)
        try:
            inserted = await client.set(key, "1", ex=_IDEMPOTENCY_TTL_SECONDS, nx=True)
            return not bool(inserted)
        finally:
            await client.aclose()
    except Exception:
        return False


async def is_duplicate_delivery(db: AsyncSession, delivery_id: str | None) -> bool:
    """Check whether X-GitHub-Delivery was already processed via Redis or SQL."""
    if not delivery_id:
        return False
    if await _check_and_mark_redis(f"devsecops:delivery:{delivery_id}"):
        return True
    existing = (
        await db.execute(
            select(WebhookDelivery.id).where(WebhookDelivery.delivery_id == delivery_id)
        )
    ).scalar_one_or_none()
    return existing is not None


async def find_existing_pr_scan_by_sha(
    db: AsyncSession,
    *,
    repository_id: str,
    pr_number: int,
    head_sha: str,
) -> PullRequestScan | None:
    """Return existing scan when (repo, pr_number, commit_sha) was already processed."""
    if not head_sha or head_sha == "HEAD":
        return None
    return (
        await db.execute(
            select(PullRequestScan)
            .where(
                PullRequestScan.repository_id == repository_id,
                PullRequestScan.pr_number == pr_number,
                PullRequestScan.head_sha == head_sha,
                PullRequestScan.status.in_(["queued", "running", "completed"]),
            )
            .order_by(PullRequestScan.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def record_webhook_delivery(
    db: AsyncSession,
    *,
    delivery_id: str | None,
    event_type: str,
    repo_full_name: str,
    pr_number: int = 0,
    commit_sha: str = "",
    status: str = "processed",
) -> None:
    """Persist processed delivery_id into SQLite/PostgreSQL idempotency ledger."""
    if not delivery_id:
        return
    existing = (
        await db.execute(
            select(WebhookDelivery.id).where(WebhookDelivery.delivery_id == delivery_id)
        )
    ).scalar_one_or_none()
    if existing is None:
        db.add(
            WebhookDelivery(
                delivery_id=delivery_id,
                event_type=event_type,
                repo_full_name=repo_full_name,
                pr_number=pr_number,
                commit_sha=commit_sha[:64],
                status=status,
            )
        )
