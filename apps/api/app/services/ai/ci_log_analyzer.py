"""CI build log trimmer and AI root-cause analyzer correlated with recent commits."""

import re
import shutil
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.metrics import AI_COST_USD_TOTAL, CI_ANALYSES_TOTAL
from app.db.models import CILogAnalysis, Repository
from app.services.ai.aegis_client import AegisGateClient, extract_json_object
from app.services.github.pr_commenter import fetch_recent_commits
from app.services.scanners.base import run_cli_command

_ERROR_LINE_RE = re.compile(
    r"(?i)(?:\berror\b|\bfailed\b|traceback|exception|assertionerror|syntaxerror|"
    r"modulenotfounderror|importerror|exit code [1-9]|npm err!|fatal:|ruff)"
)

_CI_SYSTEM_PROMPT = (
    "You are a Senior DevOps & CI/CD Engineer analyzing a failed build log alongside recent "
    "Git commits. Return ONLY valid JSON with keys: "
    '"error_summary" (1 sentence), '
    '"root_cause" (specific failing module/command & likely commit link), '
    '"suspected_commit_sha" (short SHA from recent commits or empty string), '
    '"suggested_fix" (concrete fix steps or command), '
    '"confidence" (float 0.0-1.0).'
)


def trim_ci_error_log(raw_log: str, max_chars: int = 3500) -> str:
    """Extract only relevant error regions from verbose CI logs to minimize tokens."""
    lines = raw_log.splitlines()
    if not lines:
        return ""

    matched_indices = [idx for idx, line in enumerate(lines) if _ERROR_LINE_RE.search(line)]
    if not matched_indices:
        return "\n".join(lines[-60:])[:max_chars]

    keep: set[int] = set()
    for idx in matched_indices:
        for offset in range(-3, 6):
            pos = idx + offset
            if 0 <= pos < len(lines):
                keep.add(pos)

    excerpt_lines = [lines[i] for i in sorted(keep)]
    return "\n".join(excerpt_lines)[:max_chars]


async def get_local_recent_commits(local_path: str, limit: int = 5) -> list[dict[str, str]]:
    """Read recent git commits from a local repository directory."""
    git_bin = shutil.which("git")
    path = Path(local_path)
    if not git_bin or not path.exists() or not path.is_dir():
        return []

    code, stdout, _ = await run_cli_command(
        [git_bin, "log", "-n", str(limit), "--pretty=format:%h|%s|%an"],
        cwd=path,
        timeout_seconds=10,
    )
    if code != 0 or not stdout.strip():
        return []

    commits: list[dict[str, str]] = []
    for line in stdout.splitlines():
        parts = line.split("|", 2)
        if len(parts) == 3:
            commits.append({"sha": parts[0], "message": parts[1], "author": parts[2]})
    return commits


def _heuristic_ci_analysis(
    excerpt: str,
    commits: list[dict[str, str]],
) -> dict:
    """Deterministic fallback CI failure analysis when AegisGate is offline."""
    lines = [ln.strip() for ln in excerpt.splitlines() if ln.strip()]
    error_lines = [ln for ln in lines if _ERROR_LINE_RE.search(ln)]
    headline = error_lines[-1] if error_lines else (lines[-1] if lines else "CI build failed")
    top_commit = commits[0]["sha"] if commits else ""

    if "modulenotfounderror" in excerpt.lower() or "no module named" in excerpt.lower():
        fix = "Add the missing dependency to pyproject.toml / requirements.txt and rebuild."
    elif "ruff" in excerpt.lower() or "lint" in excerpt.lower():
        fix = "Run `ruff check --fix` locally and commit formatting/import cleanups."
    elif "npm" in excerpt.lower() or "typescript" in excerpt.lower():
        fix = "Run `npm run build` locally to fix TypeScript or Next.js compile errors."
    else:
        fix = "Reproduce the failing CI step locally and inspect the flagged commit diff."

    return {
        "error_summary": headline[:240],
        "root_cause": f"Detected failure line: {headline[:220]}",
        "suspected_commit_sha": top_commit,
        "suggested_fix": fix,
        "confidence": 0.6,
    }


async def analyze_ci_failure(
    db: AsyncSession,
    *,
    repository_name: str,
    raw_log: str,
    branch: str = "main",
    commit_sha: str = "HEAD",
    workflow_name: str = "CI Pipeline",
    source: str = "manual",
    recent_commits: list[dict[str, str]] | None = None,
    local_path: str | None = None,
    owner_username: str | None = None,
    client: AegisGateClient | None = None,
) -> CILogAnalysis:
    """Analyze CI build log errors against recent commits via Chặng 1 AegisGate."""
    settings = get_settings()
    repo = (
        await db.execute(select(Repository).where(Repository.full_name == repository_name))
    ).scalar_one_or_none()
    if repo is None:
        owner = owner_username or (
            repository_name.split("/")[0] if "/" in repository_name else "Ducbao1309"
        )
        repo = Repository(full_name=repository_name, owner_username=owner, default_branch=branch)
        db.add(repo)
        await db.flush()

    commits = list(recent_commits or [])
    if not commits and local_path:
        commits = await get_local_recent_commits(local_path)
    if not commits and "/" in repository_name and settings.github_token:
        commits = await fetch_recent_commits(
            repository_name, branch=branch, token=settings.github_token
        )

    excerpt = trim_ci_error_log(raw_log)
    ai_client = client or AegisGateClient()
    ai_mode = "aegisgate" if ai_client.is_configured else "heuristic_fallback"
    ai_provider: str | None = None
    ai_cost_usd = 0.0
    analysis_data: dict = {}

    if ai_client.is_configured:
        commits_text = "\n".join(
            f"- {c.get('sha', '?')}: {c.get('message', '')} ({c.get('author', '')})"
            for c in commits[:5]
        ) or "(no commit history supplied)"
        user_prompt = (
            f"Repository: {repository_name} | Workflow: {workflow_name} | "
            f"Branch: {branch} | Failing Commit: {commit_sha}\n\n"
            f"Recent Commits:\n{commits_text}\n\n"
            f"Trimmed CI Error Log:\n```text\n{excerpt}\n```"
        )
        try:
            res = await ai_client.chat(
                [
                    {"role": "system", "content": _CI_SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.1,
                max_tokens=500,
            )
            analysis_data = extract_json_object(res.content)
            ai_provider = res.provider
            ai_cost_usd = res.cost_usd
            AI_COST_USD_TOTAL.labels(operation="ci_log_analysis").inc(res.cost_usd)
        except Exception:
            ai_mode = "heuristic_fallback"

    if not analysis_data:
        analysis_data = _heuristic_ci_analysis(excerpt, commits)

    row = CILogAnalysis(
        repository_id=repo.id,
        workflow_name=workflow_name,
        branch=branch,
        commit_sha=commit_sha,
        source=source,
        raw_log_excerpt=excerpt,
        recent_commits=commits[:5],
        error_summary=str(analysis_data.get("error_summary") or "CI build failed"),
        root_cause=str(analysis_data.get("root_cause") or "See trimmed CI error log"),
        suspected_commit_sha=str(analysis_data.get("suspected_commit_sha") or "") or None,
        suggested_fix=str(analysis_data.get("suggested_fix") or "Fix failing CI step"),
        confidence=float(analysis_data.get("confidence", 0.7)),
        ai_mode=ai_mode,
        ai_provider=ai_provider,
        ai_cost_usd=ai_cost_usd,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)

    CI_ANALYSES_TOTAL.labels(mode=ai_mode).inc()
    return row
