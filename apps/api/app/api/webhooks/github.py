"""GitHub webhook receiver for Pull Requests and failed CI workflow_run events."""

import json
import logging

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.logging import bind_log_context, reset_log_context
from app.core.metrics import WEBHOOK_EVENTS_TOTAL
from app.core.quota import enforce_scan_quota
from app.core.security import verify_github_signature
from app.db.models import PullRequestScan, Repository
from app.db.session import get_db
from app.services.ai.ci_log_analyzer import analyze_ci_failure
from app.services.queue.enqueue import enqueue_scan_job
from app.services.queue.idempotency import (
    find_existing_pr_scan_by_sha,
    is_duplicate_delivery,
    record_webhook_delivery,
)

logger = logging.getLogger("app.webhooks.github")

router = APIRouter(prefix="/webhooks", tags=["GitHub Webhooks"])

_SUPPORTED_PR_ACTIONS = {"opened", "synchronize", "reopened"}


@router.post("/github")
async def receive_github_webhook(
    request: Request,
    x_github_event: str = Header(default="unknown"),
    x_hub_signature_256: str | None = Header(default=None),
    x_github_delivery: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Verify HMAC signature, deduplicate webhook deliveries, enforce quota, and dispatch jobs."""
    settings = get_settings()
    raw_body = await request.body()

    if not verify_github_signature(raw_body, x_hub_signature_256, settings.github_webhook_secret):
        WEBHOOK_EVENTS_TOTAL.labels(event=x_github_event, status="unauthorized").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Hub-Signature-256",
        )

    if x_github_event == "ping":
        WEBHOOK_EVENTS_TOTAL.labels(event="ping", status="pong").inc()
        return {"status": "pong"}

    trace_token = bind_log_context(delivery_id=x_github_delivery or "no-delivery-id")
    try:
        if await is_duplicate_delivery(db, x_github_delivery):
            WEBHOOK_EVENTS_TOTAL.labels(event=x_github_event, status="duplicate_ignored").inc()
            logger.info("Duplicate webhook delivery ignored event=%s", x_github_event)
            return {
                "status": "duplicate_ignored",
                "reason": "delivery_id_already_processed",
                "delivery_id": x_github_delivery,
            }

        payload = json.loads(raw_body.decode("utf-8"))

        if x_github_event == "workflow_run":
            action = payload.get("action", "")
            wf = payload.get("workflow_run", {})
            repo_name = payload.get("repository", {}).get("full_name")
            if action != "completed" or wf.get("conclusion") != "failure" or not repo_name:
                WEBHOOK_EVENTS_TOTAL.labels(event="workflow_run", status="ignored").inc()
                return {"status": "ignored", "reason": "Not a failed workflow_run"}

            commit_sha = str(wf.get("head_sha", "HEAD"))[:64]
            bind_log_context(repository=repo_name, pr_id=f"{repo_name}@ci-{commit_sha[:8]}")
            raw_log = payload.get("raw_log") or (
                f"Workflow '{wf.get('name', 'CI Pipeline')}' failed on branch "
                f"{wf.get('head_branch', 'main')} at commit {wf.get('head_sha', 'HEAD')}.\n"
                f"Run URL: {wf.get('html_url', '')}"
            )
            head_commit = wf.get("head_commit") or {}
            commits = (
                [
                    {
                        "sha": commit_sha[:12],
                        "message": str(head_commit.get("message", "CI trigger commit")),
                        "author": str(head_commit.get("author", {}).get("name", "developer")),
                    }
                ]
                if head_commit
                else None
            )
            analysis = await analyze_ci_failure(
                db,
                repository_name=repo_name,
                raw_log=raw_log,
                branch=str(wf.get("head_branch", "main")),
                commit_sha=commit_sha,
                workflow_name=str(wf.get("name", "CI Pipeline")),
                source="webhook",
                recent_commits=commits,
            )
            await record_webhook_delivery(
                db,
                delivery_id=x_github_delivery,
                event_type="workflow_run",
                repo_full_name=repo_name,
                commit_sha=commit_sha,
                status="analyzed",
            )
            await db.commit()
            WEBHOOK_EVENTS_TOTAL.labels(event="workflow_run", status="analyzed").inc()
            return {
                "status": "analyzed",
                "analysis_id": analysis.id,
                "repository": repo_name,
                "error_summary": analysis.error_summary,
            }

        if x_github_event != "pull_request":
            WEBHOOK_EVENTS_TOTAL.labels(event=x_github_event, status="ignored").inc()
            return {"status": "ignored", "reason": f"Unhandled event: {x_github_event}"}

        action = payload.get("action", "")
        if action not in _SUPPORTED_PR_ACTIONS:
            WEBHOOK_EVENTS_TOTAL.labels(event="pull_request", status="ignored").inc()
            return {"status": "ignored", "reason": f"Unhandled PR action: {action}"}

        repo_data = payload.get("repository", {})
        pr_data = payload.get("pull_request", {})
        full_name = repo_data.get("full_name")
        pr_number = int(pr_data.get("number") or payload.get("number") or 0)
        head_sha = str(pr_data.get("head", {}).get("sha", "HEAD"))[:64]
        if not full_name or not pr_number:
            raise HTTPException(status_code=400, detail="Missing repository or pull_request fields")

        bind_log_context(repository=full_name, pr_id=f"{full_name}#{pr_number}")

        repo = (
            await db.execute(select(Repository).where(Repository.full_name == full_name))
        ).scalar_one_or_none()
        owner_username = (
            repo.owner_username
            if repo is not None
            else (full_name.split("/")[0] if "/" in full_name else "Ducbao1309")
        )

        if repo is not None:
            existing_scan = await find_existing_pr_scan_by_sha(
                db,
                repository_id=repo.id,
                pr_number=pr_number,
                head_sha=head_sha,
            )
            if existing_scan is not None:
                await record_webhook_delivery(
                    db,
                    delivery_id=x_github_delivery,
                    event_type="pull_request",
                    repo_full_name=full_name,
                    pr_number=pr_number,
                    commit_sha=head_sha,
                    status="duplicate_sha_ignored",
                )
                await db.commit()
                WEBHOOK_EVENTS_TOTAL.labels(
                    event="pull_request", status="duplicate_ignored"
                ).inc()
                logger.info("Skipping unchanged PR commit head_sha=%s", head_sha)
                return {
                    "status": "duplicate_ignored",
                    "reason": "commit_sha_already_scanned",
                    "existing_scan_id": existing_scan.id,
                    "repository": full_name,
                    "pr_number": pr_number,
                    "head_sha": head_sha,
                }

        await enforce_scan_quota(db, owner_username, repo_exists=repo is not None)

        if repo is None:
            repo = Repository(
                full_name=full_name,
                owner_username=owner_username,
                default_branch=repo_data.get("default_branch", "main"),
            )
            db.add(repo)
            await db.flush()

        scan = PullRequestScan(
            repository_id=repo.id,
            pr_number=pr_number,
            pr_title=str(pr_data.get("title", f"PR #{pr_number}"))[:300],
            head_sha=head_sha,
            delivery_id=x_github_delivery,
            source="webhook",
            status="queued",
        )
        db.add(scan)
        await record_webhook_delivery(
            db,
            delivery_id=x_github_delivery,
            event_type="pull_request",
            repo_full_name=full_name,
            pr_number=pr_number,
            commit_sha=head_sha,
            status="queued",
        )
        await db.commit()
        await db.refresh(scan)

        queue_mode = await enqueue_scan_job(
            scan.id,
            delivery_id=x_github_delivery or "",
        )
        WEBHOOK_EVENTS_TOTAL.labels(event="pull_request", status="queued").inc()
        return {
            "status": "queued",
            "scan_id": scan.id,
            "repository": full_name,
            "pr_number": pr_number,
            "delivery_id": x_github_delivery,
            "queue_mode": queue_mode,
        }
    finally:
        reset_log_context(trace_token)
