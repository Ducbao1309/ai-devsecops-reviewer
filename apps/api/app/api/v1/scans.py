"""Scan management, AI review trigger, and multi-tenant scan listing endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthenticatedUser, get_optional_user
from app.core.quota import enforce_scan_quota
from app.db.models import PullRequestScan, Repository, SecurityFinding
from app.db.session import get_db
from app.services.queue.enqueue import enqueue_scan_job
from app.services.queue.scan_pipeline import run_ai_review_for_scan

router = APIRouter(prefix="/api/v1", tags=["Security Scans & AI Review"])


class ManualScanInput(BaseModel):
    """Payload to run static scanners and optional AegisGate AI review."""

    repository: str = Field(default="local/sandbox-repo", min_length=2, max_length=200)
    pr_number: int = Field(default=1, ge=0)
    pr_title: str = Field(default="Manual Security Scan", max_length=300)
    head_sha: str = Field(default="HEAD", max_length=64)
    local_path: str | None = None
    files: dict[str, str] | None = None
    diff_text: str = ""
    run_ai_review: bool = True
    wait: bool = True


class AIReviewTriggerInput(BaseModel):
    """Optional unified diff override when running AI review on an existing scan."""

    diff_text: str = ""


def _serialize_scan(scan: PullRequestScan, repo_name: str) -> dict:
    return {
        "id": scan.id,
        "repository": repo_name,
        "pr_number": scan.pr_number,
        "pr_title": scan.pr_title,
        "head_sha": scan.head_sha,
        "source": scan.source,
        "status": scan.status,
        "security_score": scan.security_score,
        "findings_count": scan.findings_count,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "medium_count": scan.medium_count,
        "low_count": scan.low_count,
        "scanner_modes": scan.scanner_modes,
        "ai_review_status": scan.ai_review_status,
        "ai_provider": scan.ai_provider,
        "ai_cost_usd": scan.ai_cost_usd,
        "pr_comment_status": scan.pr_comment_status,
        "duration_ms": scan.duration_ms,
        "error_message": scan.error_message,
        "created_at": scan.created_at.isoformat(),
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
    }


def _serialize_finding(finding: SecurityFinding) -> dict:
    return {
        "id": finding.id,
        "tool": finding.tool,
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "file_path": finding.file_path,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "message": finding.message,
        "cwe": finding.cwe,
        "code_snippet": finding.code_snippet,
        "confidence": round(
            float(finding.confidence if finding.confidence is not None else 0.85), 2
        ),
        "ai_explanation": finding.ai_explanation,
        "ai_patch_suggestion": finding.ai_patch_suggestion,
    }


@router.post("/scans/manual", status_code=status.HTTP_201_CREATED)
async def trigger_manual_scan(
    body: ManualScanInput,
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Trigger Semgrep + Trivy + Hadolint scan and optional AegisGate AI review."""
    if not body.local_path and not body.files:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'local_path' or 'files' to scan.",
        )

    repo = (
        await db.execute(select(Repository).where(Repository.full_name == body.repository))
    ).scalar_one_or_none()
    if repo is not None and user is not None and repo.owner_username != user.username:
        raise HTTPException(status_code=403, detail="Repository belongs to another tenant")

    owner = (
        user.username
        if user
        else (
            repo.owner_username
            if repo is not None
            else (body.repository.split("/")[0] if "/" in body.repository else "Ducbao1309")
        )
    )
    await enforce_scan_quota(db, owner, repo_exists=repo is not None)

    if repo is None:
        repo = Repository(full_name=body.repository, owner_username=owner)
        db.add(repo)
        await db.flush()

    scan = PullRequestScan(
        repository_id=repo.id,
        pr_number=body.pr_number,
        pr_title=body.pr_title,
        head_sha=body.head_sha,
        source="manual",
        status="queued",
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    queue_mode = await enqueue_scan_job(
        scan.id,
        local_path=body.local_path,
        inline_files=body.files,
        diff_text=body.diff_text,
        run_ai_review=body.run_ai_review,
        wait=body.wait,
    )

    if body.wait:
        await db.refresh(scan)
        findings = (
            await db.execute(
                select(SecurityFinding)
                .where(SecurityFinding.scan_id == scan.id)
                .order_by(SecurityFinding.created_at.asc())
            )
        ).scalars().all()
        return {
            "queue_mode": queue_mode,
            "scan": _serialize_scan(scan, repo.full_name),
            "findings": [_serialize_finding(f) for f in findings],
        }

    return {"queue_mode": queue_mode, "scan": _serialize_scan(scan, repo.full_name)}


@router.post("/scans/{scan_id}/review")
async def trigger_ai_review(
    scan_id: str,
    body: AIReviewTriggerInput,
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Run AegisGate AI review on an existing scan and return GitHub inline PR comment payload."""
    stmt = (
        select(PullRequestScan, Repository)
        .join(Repository, PullRequestScan.repository_id == Repository.id)
        .where(PullRequestScan.id == scan_id)
    )
    row = (await db.execute(stmt)).one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan, repo = row
    if user is not None and repo.owner_username != user.username:
        raise HTTPException(status_code=403, detail="Scan belongs to another tenant")

    findings = (
        await db.execute(
            select(SecurityFinding)
            .where(SecurityFinding.scan_id == scan.id)
            .order_by(SecurityFinding.created_at.asc())
        )
    ).scalars().all()

    comment_res = await run_ai_review_for_scan(
        db,
        scan,
        repo,
        list(findings),
        diff_text=body.diff_text,
    )
    await db.commit()
    await db.refresh(scan)

    return {
        "scan": _serialize_scan(scan, repo.full_name),
        "findings": [_serialize_finding(f) for f in findings],
        "pr_review": (
            {
                "status": comment_res.status,
                "inline_comments_count": comment_res.inline_comments_count,
                "summary_only_count": comment_res.summary_only_count,
                "payload": comment_res.payload,
                "error": comment_res.error,
            }
            if comment_res
            else None
        ),
    }


@router.get("/scans")
async def list_scans(
    limit: int = Query(default=25, ge=1, le=100),
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    """List most recent PR security scans (tenant-scoped when logged in)."""
    stmt = (
        select(PullRequestScan, Repository.full_name)
        .join(Repository, PullRequestScan.repository_id == Repository.id)
        .order_by(PullRequestScan.created_at.desc())
        .limit(limit)
    )
    if user is not None:
        stmt = stmt.where(Repository.owner_username == user.username)
    rows = (await db.execute(stmt)).all()
    return [_serialize_scan(scan, repo_name) for scan, repo_name in rows]


@router.get("/scans/{scan_id}")
async def get_scan_detail(
    scan_id: str,
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Return full scan summary and all normalized security findings."""
    stmt = (
        select(PullRequestScan, Repository)
        .join(Repository, PullRequestScan.repository_id == Repository.id)
        .where(PullRequestScan.id == scan_id)
    )
    row = (await db.execute(stmt)).one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan, repo = row
    if user is not None and repo.owner_username != user.username:
        raise HTTPException(status_code=403, detail="Scan belongs to another tenant")

    findings = (
        await db.execute(
            select(SecurityFinding)
            .where(SecurityFinding.scan_id == scan.id)
            .order_by(SecurityFinding.severity.asc())
        )
    ).scalars().all()

    return {
        "scan": _serialize_scan(scan, repo.full_name),
        "findings": [_serialize_finding(f) for f in findings],
    }
