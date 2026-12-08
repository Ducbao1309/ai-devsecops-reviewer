"""GitHub Pull Request inline review commenter and PR diff/commit fetcher."""

from dataclasses import dataclass

import httpx

from app.core.config import get_settings
from app.db.models import SecurityFinding
from app.services.ai.diff_slicer import parse_unified_diff


@dataclass
class PRCommentDispatchResult:
    """Outcome of posting or dry-running a GitHub PR inline review."""

    status: str  # posted | dry_run | error
    inline_comments_count: int
    summary_only_count: int
    payload: dict
    error: str | None = None


def _github_headers(token: str, accept: str = "application/vnd.github+json") -> dict[str, str]:
    headers = {"Accept": accept, "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def fetch_pr_diff(repo_full_name: str, pr_number: int, token: str = "") -> str:
    """Fetch unified diff text for a GitHub Pull Request."""
    if not token or "/" not in repo_full_name or pr_number <= 0:
        return ""
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(
            f"https://api.github.com/repos/{repo_full_name}/pulls/{pr_number}",
            headers=_github_headers(token, accept="application/vnd.github.v3.diff"),
        )
        return resp.text if resp.status_code == 200 else ""


async def fetch_recent_commits(
    repo_full_name: str,
    branch: str = "main",
    limit: int = 5,
    token: str = "",
) -> list[dict[str, str]]:
    """Fetch recent commit SHAs and messages from GitHub REST API."""
    if "/" not in repo_full_name:
        return []
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(
            f"https://api.github.com/repos/{repo_full_name}/commits",
            params={"sha": branch, "per_page": limit},
            headers=_github_headers(token),
        )
        if resp.status_code != 200:
            return []
        return [
            {
                "sha": str(item.get("sha", ""))[:12],
                "message": str(item.get("commit", {}).get("message", "")).splitlines()[0],
                "author": str(item.get("commit", {}).get("author", {}).get("name", "unknown")),
            }
            for item in resp.json()
        ]


def build_pr_review_payload(
    *,
    head_sha: str,
    security_score: float,
    findings: list[SecurityFinding],
    diff_text: str = "",
    min_inline_confidence: float = 0.75,
) -> tuple[dict, int, int]:
    """Build PR review payload: inline high-confidence CRITICAL/HIGH, summary table for others."""
    patches = parse_unified_diff(diff_text)
    inline_comments: list[dict] = []
    summary_only: list[SecurityFinding] = []

    for f in findings:
        confidence = float(f.confidence if f.confidence is not None else 0.85)
        explanation = f.ai_explanation or f.message
        patch_block = (
            f"\n\n**Suggested Fix:**\n```text\n{f.ai_patch_suggestion}\n```"
            if f.ai_patch_suggestion
            else ""
        )
        comment_body = (
            f"**[{f.severity}] `{f.tool}` — `{f.rule_id}`** (confidence `{confidence:.2f}`)\n\n"
            f"{explanation}{patch_block}"
        )

        patch = patches.get(f.file_path)
        target_line: int | None = None
        if patch and patch.changed_lines:
            if f.line_end in patch.changed_lines:
                target_line = f.line_end
            elif f.line_start in patch.changed_lines:
                target_line = f.line_start

        qualifies_inline = (
            f.severity in {"CRITICAL", "HIGH"}
            and confidence >= min_inline_confidence
            and target_line is not None
        )
        if qualifies_inline:
            inline_comments.append(
                {
                    "path": f.file_path,
                    "line": target_line,
                    "side": "RIGHT",
                    "body": comment_body,
                }
            )
        else:
            summary_only.append(f)

    has_critical = any(f.severity == "CRITICAL" for f in findings)
    event = "REQUEST_CHANGES" if has_critical else "COMMENT"

    lines = [
        f"### AegisDevSecOps Security & AI Review (Score: **{security_score}/100**)",
        "",
        f"- Total Findings: **{len(findings)}** "
        f"(Inline `CRITICAL/HIGH >= {min_inline_confidence:.2f}`: `{len(inline_comments)}`, "
        f"Summary Table: `{len(summary_only)}`)",
    ]
    if summary_only:
        lines.extend(
            [
                "",
                "#### PR Summary Table (Low / Info / Out-of-Diff Findings)",
                "| Severity | Tool | Location | Rule | Confidence | Summary |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in summary_only[:15]:
            confidence = float(f.confidence if f.confidence is not None else 0.85)
            short_msg = (f.ai_explanation or f.message).replace("|", "/").replace("\n", " ")[:140]
            lines.append(
                f"| **{f.severity}** | `{f.tool}` | `{f.file_path}:{f.line_start}` | "
                f"`{f.rule_id}` | `{confidence:.2f}` | {short_msg} |"
            )

    payload = {
        "commit_id": head_sha,
        "body": "\n".join(lines),
        "event": event,
        "comments": inline_comments,
    }
    return payload, len(inline_comments), len(summary_only)


async def post_pr_review(
    *,
    repo_full_name: str,
    pr_number: int,
    head_sha: str,
    security_score: float,
    findings: list[SecurityFinding],
    diff_text: str = "",
) -> PRCommentDispatchResult:
    """Post inline PR review to GitHub when token is configured, else return dry_run."""
    settings = get_settings()
    payload, inline_cnt, summary_cnt = build_pr_review_payload(
        head_sha=head_sha,
        security_score=security_score,
        findings=findings,
        diff_text=diff_text,
    )

    if not settings.github_token or pr_number <= 0 or "/" not in repo_full_name:
        return PRCommentDispatchResult(
            status="dry_run",
            inline_comments_count=inline_cnt,
            summary_only_count=summary_cnt,
            payload=payload,
        )

    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            f"https://api.github.com/repos/{repo_full_name}/pulls/{pr_number}/reviews",
            headers=_github_headers(settings.github_token),
            json=payload,
        )
        if resp.status_code >= 400:
            return PRCommentDispatchResult(
                status="error",
                inline_comments_count=inline_cnt,
                summary_only_count=summary_cnt,
                payload=payload,
                error=f"GitHub API HTTP {resp.status_code}: {resp.text[:300]}",
            )

    return PRCommentDispatchResult(
        status="posted",
        inline_comments_count=inline_cnt,
        summary_only_count=summary_cnt,
        payload=payload,
    )
