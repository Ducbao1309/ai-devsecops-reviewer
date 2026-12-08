"""SaaS tenant plan & monthly quota enforcement (Free vs Pro tiers)."""

from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import PullRequestScan, Repository, TenantUser

PLAN_LIMITS: dict[str, dict[str, int]] = {
    "free": {"max_repos": 2, "max_monthly_prs": 20},
    "pro": {"max_repos": 100, "max_monthly_prs": 5000},
}


def _month_start_utc() -> datetime:
    now = datetime.now(UTC)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


async def get_tenant_quota_status(db: AsyncSession, owner_username: str) -> dict:
    """Compute tracked repository & monthly PR scan consumption for a tenant."""
    user = (
        await db.execute(select(TenantUser).where(TenantUser.username == owner_username))
    ).scalar_one_or_none()
    plan = (user.plan if user and getattr(user, "plan", None) else "free").lower()
    limits = PLAN_LIMITS.get(plan, PLAN_LIMITS["free"])

    repos_used = int(
        (
            await db.execute(
                select(func.count(Repository.id)).where(
                    Repository.owner_username == owner_username
                )
            )
        ).scalar_one()
    )
    monthly_prs_used = int(
        (
            await db.execute(
                select(func.count(PullRequestScan.id))
                .join(Repository, PullRequestScan.repository_id == Repository.id)
                .where(
                    Repository.owner_username == owner_username,
                    PullRequestScan.created_at >= _month_start_utc(),
                )
            )
        ).scalar_one()
    )

    max_repos = limits["max_repos"]
    max_prs = limits["max_monthly_prs"]
    repo_limit_reached = repos_used >= max_repos
    pr_limit_reached = monthly_prs_used >= max_prs
    quota_exceeded = repo_limit_reached or pr_limit_reached
    near_limit = (repos_used >= max(1, int(max_repos * 0.8))) or (
        monthly_prs_used >= max(1, int(max_prs * 0.8))
    )

    return {
        "username": owner_username,
        "plan": plan,
        "repos_used": repos_used,
        "max_repos": max_repos,
        "monthly_prs_used": monthly_prs_used,
        "max_monthly_prs": max_prs,
        "repo_limit_reached": repo_limit_reached,
        "pr_limit_reached": pr_limit_reached,
        "quota_exceeded": quota_exceeded,
        "warning_banner": plan == "free" and (near_limit or quota_exceeded),
        "upgrade_cta": (
            f"Free plan limit reached ({repos_used}/{max_repos} repos, "
            f"{monthly_prs_used}/{max_prs} PRs/month). Upgrade to Pro to unlock higher quotas."
            if quota_exceeded and plan == "free"
            else ""
        ),
    }


async def enforce_scan_quota(
    db: AsyncSession,
    owner_username: str,
    *,
    repo_exists: bool,
) -> dict:
    """Enforce Free/Pro SaaS limits before creating a new repository or PR scan."""
    quota = await get_tenant_quota_status(db, owner_username)
    if not repo_exists and quota["repo_limit_reached"]:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"{quota['plan'].title()} plan repository limit reached "
                f"({quota['repos_used']}/{quota['max_repos']} repositories). "
                "Upgrade to Pro to add more repositories."
            ),
        )
    if quota["pr_limit_reached"]:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"{quota['plan'].title()} plan monthly PR quota reached "
                f"({quota['monthly_prs_used']}/{quota['max_monthly_prs']} scans this month). "
                "Upgrade to Pro for unlimited PR scans."
            ),
        )
    return quota
