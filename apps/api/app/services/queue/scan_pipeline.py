"""End-to-end PR static scan & AI review orchestration persisted to SQL & Prometheus."""

import logging
import shutil
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.logging import bind_log_context, reset_log_context
from app.core.metrics import (
    AI_COST_USD_TOTAL,
    AI_REVIEWS_TOTAL,
    FINDINGS_TOTAL,
    SCAN_DURATION_SECONDS,
    SCANS_TOTAL,
)
from app.db.models import PullRequestScan, Repository, SecurityFinding
from app.db.session import get_session_factory, init_db
from app.services.ai.pr_reviewer import review_findings_with_ai
from app.services.alerts.notifier import dispatch_repo_alerts
from app.services.github.pr_commenter import (
    PRCommentDispatchResult,
    fetch_pr_diff,
    post_pr_review,
)
from app.services.scanners.base import run_cli_command
from app.services.scanners.runner import run_all_scanners

logger = logging.getLogger("app.scan_pipeline")


async def _fetch_pr_changed_files(
    repo_full_name: str,
    pr_number: int,
    head_sha: str,
    dest_dir: Path,
    github_token: str,
) -> bool:
    """Download changed files of a GitHub PR into dest_dir when token is configured."""
    if not github_token or not pr_number:
        return False

    headers = {
        "Authorization": f"Bearer {github_token}",
        "Accept": "application/vnd.github+json",
    }
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(
            f"https://api.github.com/repos/{repo_full_name}/pulls/{pr_number}/files",
            headers=headers,
        )
        if resp.status_code >= 400:
            return False

        wrote_any = False
        for item in resp.json():
            if item.get("status") == "removed":
                continue
            rel_path = item.get("filename", "")
            raw_url = item.get("raw_url")
            if not rel_path or not raw_url:
                continue
            safe_target = (dest_dir / rel_path).resolve()
            if not str(safe_target).startswith(str(dest_dir.resolve())):
                continue
            file_resp = await client.get(raw_url, headers=headers)
            if file_resp.status_code == 200:
                safe_target.parent.mkdir(parents=True, exist_ok=True)
                safe_target.write_bytes(file_resp.content)
                wrote_any = True
        return wrote_any


async def _shallow_clone_repo(
    repo_full_name: str,
    head_sha: str,
    dest_dir: Path,
    github_token: str,
) -> bool:
    """Attempt shallow clone when git binary is installed."""
    git_bin = shutil.which("git")
    if not git_bin or "/" not in repo_full_name:
        return False

    auth_prefix = f"x-access-token:{github_token}@" if github_token else ""
    clone_url = f"https://{auth_prefix}github.com/{repo_full_name}.git"
    code, _, _ = await run_cli_command(
        [git_bin, "clone", "--depth", "1", clone_url, str(dest_dir)],
        cwd=dest_dir.parent,
        timeout_seconds=60,
    )
    if code != 0:
        return False

    if head_sha and head_sha != "HEAD":
        await run_cli_command(
            [git_bin, "fetch", "--depth", "1", "origin", head_sha],
            cwd=dest_dir,
            timeout_seconds=30,
        )
        await run_cli_command([git_bin, "checkout", head_sha], cwd=dest_dir, timeout_seconds=15)
    return True


async def run_ai_review_for_scan(
    db: AsyncSession,
    scan: PullRequestScan,
    repo: Repository,
    finding_rows: list[SecurityFinding],
    *,
    diff_text: str = "",
    target_dir: Path | None = None,
) -> PRCommentDispatchResult | None:
    """Run AI review on findings via AegisGate and prepare/post PR inline comments."""
    if not finding_rows:
        scan.ai_review_status = "clean_skip"
        scan.pr_comment_status = "none"
        return None

    settings = get_settings()
    effective_diff = diff_text
    if not effective_diff and scan.source == "webhook" and settings.github_token:
        effective_diff = await fetch_pr_diff(repo.full_name, scan.pr_number, settings.github_token)

    ai_summary = await review_findings_with_ai(
        finding_rows,
        diff_text=effective_diff,
        target_dir=target_dir,
    )
    comment_res = await post_pr_review(
        repo_full_name=repo.full_name,
        pr_number=scan.pr_number,
        head_sha=scan.head_sha,
        security_score=scan.security_score,
        findings=finding_rows,
        diff_text=effective_diff,
    )

    provider_label = ",".join(ai_summary.providers_used) or ai_summary.mode
    scan.ai_review_status = f"completed:{ai_summary.mode}"
    scan.ai_provider = provider_label[:40]
    scan.ai_cost_usd = ai_summary.total_cost_usd
    scan.pr_comment_status = comment_res.status

    AI_REVIEWS_TOTAL.labels(mode=ai_summary.mode, provider=provider_label[:40]).inc()
    if ai_summary.total_cost_usd > 0:
        AI_COST_USD_TOTAL.labels(operation="pr_review").inc(ai_summary.total_cost_usd)

    return comment_res


async def execute_scan_job(
    scan_id: str,
    *,
    local_path: str | None = None,
    inline_files: dict[str, str] | None = None,
    diff_text: str = "",
    run_ai_review: bool = True,
    delivery_id: str = "",
) -> None:
    """Execute static scanners and optional AI PR review for a PullRequestScan."""
    settings = get_settings()
    await init_db()
    factory = get_session_factory()
    started = time.perf_counter()

    async with factory() as db:
        scan = (
            await db.execute(select(PullRequestScan).where(PullRequestScan.id == scan_id))
        ).scalar_one_or_none()
        if scan is None:
            return

        repo = (
            await db.execute(select(Repository).where(Repository.id == scan.repository_id))
        ).scalar_one()

        trace_token = bind_log_context(
            scan_id=scan.id,
            pr_id=f"{repo.full_name}#{scan.pr_number}",
            delivery_id=delivery_id or getattr(scan, "delivery_id", None) or "manual",
            repository=repo.full_name,
        )
        scan.status = "running"
        await db.commit()

        try:
            with tempfile.TemporaryDirectory(prefix="devsecops_scan_") as tmp_dir:
                tmp_path = Path(tmp_dir)
                target_dir: Path | None = None

                if inline_files:
                    for rel_name, content in inline_files.items():
                        candidate = (tmp_path / rel_name).resolve()
                        if str(candidate).startswith(str(tmp_path.resolve())):
                            candidate.parent.mkdir(parents=True, exist_ok=True)
                            candidate.write_text(content, encoding="utf-8")
                    target_dir = tmp_path
                elif local_path:
                    resolved = Path(local_path).resolve()
                    if not resolved.exists() or not resolved.is_dir():
                        raise FileNotFoundError(f"Scan directory does not exist: {local_path}")
                    target_dir = resolved
                else:
                    fetched = await _fetch_pr_changed_files(
                        repo.full_name,
                        scan.pr_number,
                        scan.head_sha,
                        tmp_path,
                        settings.github_token,
                    )
                    if not fetched:
                        cloned = await _shallow_clone_repo(
                            repo.full_name,
                            scan.head_sha,
                            tmp_path / "repo",
                            settings.github_token,
                        )
                        target_dir = (tmp_path / "repo") if cloned else tmp_path

                summary = await run_all_scanners(
                    target_dir=target_dir,
                    enabled_scanners=repo.enabled_scanners,
                    timeout_seconds=settings.scan_timeout_seconds,
                )

                finding_rows: list[SecurityFinding] = []
                for f in summary.findings:
                    row = SecurityFinding(
                        scan_id=scan.id,
                        tool=f.tool,
                        rule_id=f.rule_id,
                        severity=f.severity,
                        file_path=f.file_path,
                        line_start=f.line_start,
                        line_end=f.line_end,
                        message=f.message,
                        cwe=f.cwe,
                        code_snippet=f.code_snippet,
                        confidence=f.confidence,
                    )
                    db.add(row)
                    finding_rows.append(row)
                    FINDINGS_TOTAL.labels(tool=f.tool, severity=f.severity).inc()

                scan.security_score = summary.security_score
                scan.findings_count = len(summary.findings)
                scan.critical_count = summary.severity_counts.get("CRITICAL", 0)
                scan.high_count = summary.severity_counts.get("HIGH", 0)
                scan.medium_count = summary.severity_counts.get("MEDIUM", 0)
                scan.low_count = summary.severity_counts.get("LOW", 0)
                scan.scanner_modes = summary.scanner_modes

                if run_ai_review:
                    await run_ai_review_for_scan(
                        db,
                        scan,
                        repo,
                        finding_rows,
                        diff_text=diff_text,
                        target_dir=target_dir,
                    )

                await dispatch_repo_alerts(db, repo, scan, finding_rows)

            duration_s = time.perf_counter() - started
            scan.status = "completed"
            scan.duration_ms = int(duration_s * 1000)
            scan.completed_at = datetime.now(UTC)
            await db.commit()

            logger.info(
                "Completed scan=%s repo=%s score=%.1f findings=%d ai=%s",
                scan.id,
                repo.full_name,
                scan.security_score,
                scan.findings_count,
                scan.ai_review_status,
            )
            SCANS_TOTAL.labels(source=scan.source, status="completed").inc()
            SCAN_DURATION_SECONDS.labels(source=scan.source).observe(duration_s)
        except Exception as exc:
            duration_s = time.perf_counter() - started
            scan.status = "failed"
            scan.error_message = str(exc)[:500]
            scan.duration_ms = int(duration_s * 1000)
            scan.completed_at = datetime.now(UTC)
            await db.commit()
            logger.exception("Scan failed error=%s", str(exc)[:300])
            SCANS_TOTAL.labels(source=scan.source, status="failed").inc()
        finally:
            reset_log_context(trace_token)
