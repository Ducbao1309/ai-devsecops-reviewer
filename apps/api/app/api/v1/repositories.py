"""Repository rules, multi-tenant listing, and Slack/Discord/Telegram alert endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthenticatedUser, get_optional_user
from app.db.models import AlertDeliveryLog, PullRequestScan, Repository, SecurityFinding
from app.db.session import get_db
from app.services.alerts.notifier import dispatch_repo_alerts

router = APIRouter(prefix="/api/v1", tags=["Repositories & Alert Rules"])


class UpdateRepoSettingsInput(BaseModel):
    """Per-repository scanner and alert policy configuration."""

    enabled_scanners: list[str] | None = None
    min_score_alert: float | None = Field(default=None, ge=0.0, le=100.0)
    alert_on_severities: list[str] | None = None
    slack_webhook_url: str | None = None
    discord_webhook_url: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None
    is_active: bool | None = None


def _mask_secret(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 10:
        return "***"
    return f"{value[:6]}...{value[-4:]}"


async def _serialize_repository(db: AsyncSession, repo: Repository) -> dict:
    latest_scan = (
        await db.execute(
            select(PullRequestScan)
            .where(PullRequestScan.repository_id == repo.id)
            .order_by(PullRequestScan.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    scans_count = (
        await db.execute(
            select(func.count(PullRequestScan.id)).where(
                PullRequestScan.repository_id == repo.id
            )
        )
    ).scalar_one()

    return {
        "id": repo.id,
        "full_name": repo.full_name,
        "owner_username": repo.owner_username,
        "default_branch": repo.default_branch,
        "enabled_scanners": repo.enabled_scanners,
        "is_active": repo.is_active,
        "min_score_alert": repo.min_score_alert,
        "alert_on_severities": repo.alert_on_severities,
        "slack_configured": bool(repo.slack_webhook_url),
        "discord_configured": bool(repo.discord_webhook_url),
        "telegram_configured": bool(repo.telegram_bot_token and repo.telegram_chat_id),
        "slack_webhook_preview": _mask_secret(repo.slack_webhook_url),
        "discord_webhook_preview": _mask_secret(repo.discord_webhook_url),
        "telegram_chat_id": repo.telegram_chat_id,
        "latest_security_score": latest_scan.security_score if latest_scan else None,
        "latest_scan_status": latest_scan.status if latest_scan else None,
        "scans_count": int(scans_count),
        "created_at": repo.created_at.isoformat(),
    }


def _check_repo_access(repo: Repository, user: AuthenticatedUser | None) -> None:
    if user is not None and repo.owner_username != user.username:
        raise HTTPException(status_code=403, detail="Repository belongs to another tenant")


@router.get("/repositories")
async def list_repositories(
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    """List tracked repositories with security scores (tenant-scoped when logged in)."""
    stmt = select(Repository).order_by(Repository.created_at.desc())
    if user is not None:
        stmt = stmt.where(Repository.owner_username == user.username)
    repos = (await db.execute(stmt)).scalars().all()
    return [await _serialize_repository(db, r) for r in repos]


@router.put("/repositories/{repo_id}/settings")
async def update_repository_settings(
    repo_id: str,
    body: UpdateRepoSettingsInput,
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Update enabled scanners, alert thresholds, and Slack/Discord/Telegram channels."""
    repo = (
        await db.execute(select(Repository).where(Repository.id == repo_id))
    ).scalar_one_or_none()
    if repo is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    _check_repo_access(repo, user)

    updates = body.model_dump(exclude_none=True)
    for field_name, value in updates.items():
        if field_name == "enabled_scanners":
            allowed = {"semgrep", "trivy", "hadolint"}
            value = [s for s in value if s in allowed] or ["semgrep"]
        elif field_name == "alert_on_severities":
            value = [s.upper() for s in value]
        setattr(repo, field_name, value)

    await db.commit()
    await db.refresh(repo)
    return await _serialize_repository(db, repo)


@router.post("/repositories/{repo_id}/alerts/test")
async def send_test_alert(
    repo_id: str,
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Dispatch a test alert across configured Slack, Discord, and Telegram channels."""
    repo = (
        await db.execute(select(Repository).where(Repository.id == repo_id))
    ).scalar_one_or_none()
    if repo is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    _check_repo_access(repo, user)

    latest_scan = (
        await db.execute(
            select(PullRequestScan)
            .where(PullRequestScan.repository_id == repo.id)
            .order_by(PullRequestScan.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    findings: list[SecurityFinding] = []
    if latest_scan:
        findings = list(
            (
                await db.execute(
                    select(SecurityFinding).where(SecurityFinding.scan_id == latest_scan.id)
                )
            )
            .scalars()
            .all()
        )

    deliveries = await dispatch_repo_alerts(db, repo, latest_scan, findings, force_test=True)
    return {"repository": repo.full_name, "deliveries": deliveries}


@router.get("/alerts/logs")
async def list_alert_logs(
    limit: int = Query(default=30, ge=1, le=100),
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    """List recent Slack/Discord/Telegram alert delivery attempts."""
    stmt = (
        select(AlertDeliveryLog, Repository.full_name)
        .join(Repository, AlertDeliveryLog.repository_id == Repository.id)
        .order_by(AlertDeliveryLog.created_at.desc())
        .limit(limit)
    )
    if user is not None:
        stmt = stmt.where(Repository.owner_username == user.username)
    rows = (await db.execute(stmt)).all()
    return [
        {
            "id": log.id,
            "repository": repo_name,
            "scan_id": log.scan_id,
            "channel": log.channel,
            "status": log.status,
            "message": log.message,
            "error_message": log.error_message,
            "created_at": log.created_at.isoformat(),
        }
        for log, repo_name in rows
    ]
