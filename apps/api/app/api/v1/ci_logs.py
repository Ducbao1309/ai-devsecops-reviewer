"""CI Log Analyzer REST endpoints with optional multi-tenant scoping."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthenticatedUser, get_optional_user
from app.db.models import CILogAnalysis, Repository
from app.db.session import get_db
from app.services.ai.ci_log_analyzer import analyze_ci_failure

router = APIRouter(prefix="/api/v1/ci-logs", tags=["CI Log Analyzer"])


class CommitSummaryInput(BaseModel):
    """Recent commit reference correlated against a CI build failure."""

    sha: str
    message: str
    author: str = "developer"


class AnalyzeCILogInput(BaseModel):
    """Payload to analyze a pasted CI error log against recent commits."""

    repository: str = Field(default="local/sandbox-repo", min_length=2, max_length=200)
    workflow_name: str = Field(default="CI Pipeline", max_length=160)
    branch: str = Field(default="main", max_length=120)
    commit_sha: str = Field(default="HEAD", max_length=64)
    raw_log: str = Field(..., min_length=10)
    recent_commits: list[CommitSummaryInput] | None = None
    local_path: str | None = None


def _serialize_ci_analysis(row: CILogAnalysis, repo_name: str) -> dict:
    return {
        "id": row.id,
        "repository": repo_name,
        "workflow_name": row.workflow_name,
        "branch": row.branch,
        "commit_sha": row.commit_sha,
        "source": row.source,
        "error_summary": row.error_summary,
        "root_cause": row.root_cause,
        "suspected_commit_sha": row.suspected_commit_sha,
        "suggested_fix": row.suggested_fix,
        "confidence": row.confidence,
        "ai_mode": row.ai_mode,
        "ai_provider": row.ai_provider,
        "ai_cost_usd": row.ai_cost_usd,
        "recent_commits": row.recent_commits,
        "raw_log_excerpt": row.raw_log_excerpt,
        "created_at": row.created_at.isoformat(),
    }


@router.post("/analyze", status_code=status.HTTP_201_CREATED)
async def analyze_ci_log_endpoint(
    body: AnalyzeCILogInput,
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Trim verbose CI logs, correlate recent commits, and diagnose root cause via AegisGate."""
    commits = [c.model_dump() for c in body.recent_commits] if body.recent_commits else None
    row = await analyze_ci_failure(
        db,
        repository_name=body.repository,
        raw_log=body.raw_log,
        branch=body.branch,
        commit_sha=body.commit_sha,
        workflow_name=body.workflow_name,
        source="manual",
        recent_commits=commits,
        local_path=body.local_path,
        owner_username=user.username if user else None,
    )
    return _serialize_ci_analysis(row, body.repository)


@router.get("")
async def list_ci_analyses(
    limit: int = Query(default=25, ge=1, le=100),
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    """List recent CI failure root-cause analyses."""
    stmt = (
        select(CILogAnalysis, Repository.full_name)
        .join(Repository, CILogAnalysis.repository_id == Repository.id)
        .order_by(CILogAnalysis.created_at.desc())
        .limit(limit)
    )
    if user is not None:
        stmt = stmt.where(Repository.owner_username == user.username)
    rows = (await db.execute(stmt)).all()
    return [_serialize_ci_analysis(row, repo_name) for row, repo_name in rows]


@router.get("/{analysis_id}")
async def get_ci_analysis_detail(
    analysis_id: str,
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Return full details for a single CI log analysis."""
    stmt = (
        select(CILogAnalysis, Repository)
        .join(Repository, CILogAnalysis.repository_id == Repository.id)
        .where(CILogAnalysis.id == analysis_id)
    )
    row = (await db.execute(stmt)).one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="CI log analysis not found")
    analysis, repo = row
    if user is not None and repo.owner_username != user.username:
        raise HTTPException(status_code=403, detail="Analysis belongs to another tenant")
    return _serialize_ci_analysis(analysis, repo.full_name)
