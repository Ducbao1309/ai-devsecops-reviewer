"""Slack, Discord, and Telegram security alert dispatcher with delivery logging."""

import logging

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AlertDeliveryLog, PullRequestScan, Repository, SecurityFinding

logger = logging.getLogger("app.alerts")


def should_trigger_alert(
    repo: Repository,
    scan: PullRequestScan,
    findings: list[SecurityFinding],
) -> bool:
    """Check whether scan score or finding severities breach repo alert rules."""
    if scan.security_score < repo.min_score_alert:
        return True
    alert_levels = {s.upper() for s in (repo.alert_on_severities or [])}
    return any(f.severity.upper() in alert_levels for f in findings)


def format_alert_message(
    repo: Repository,
    scan: PullRequestScan | None,
    findings: list[SecurityFinding],
    *,
    is_test: bool = False,
) -> str:
    """Build concise alert text suitable for Slack, Discord, and Telegram."""
    if is_test or scan is None:
        return (
            f"[AegisDevSecOps Test Alert] Repository `{repo.full_name}` alert rule active "
            f"(min_score={repo.min_score_alert}, severities={repo.alert_on_severities})."
        )

    lines = [
        f"[AegisDevSecOps Alert] `{repo.full_name}` PR #{scan.pr_number}",
        f"Score: {scan.security_score}/100 | Findings: {scan.findings_count} "
        f"(CRITICAL={scan.critical_count}, HIGH={scan.high_count}, MEDIUM={scan.medium_count})",
    ]
    if findings:
        top = findings[0]
        lines.append(
            f"Top Issue: [{top.severity}] {top.file_path}:{top.line_start} ({top.rule_id})"
        )
        if top.ai_patch_suggestion:
            lines.append(f"AI Fix: {top.ai_patch_suggestion[:160]}")
    return "\n".join(lines)


async def _send_http_alert(channel: str, url: str, payload: dict) -> tuple[str, str | None]:
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code >= 400:
                return "error", f"{channel} HTTP {resp.status_code}: {resp.text[:200]}"
            return "sent", None
    except Exception as exc:
        return "error", str(exc)[:240]


async def dispatch_repo_alerts(
    db: AsyncSession,
    repo: Repository,
    scan: PullRequestScan | None,
    findings: list[SecurityFinding],
    *,
    force_test: bool = False,
) -> list[dict]:
    """Dispatch configured Slack, Discord, and Telegram alerts and persist audit logs."""
    if not force_test and scan is not None and not should_trigger_alert(repo, scan, findings):
        return []

    message = format_alert_message(repo, scan, findings, is_test=force_test)
    results: list[dict] = []

    channels: list[tuple[str, str, dict]] = []
    if repo.slack_webhook_url:
        channels.append(("slack", repo.slack_webhook_url, {"text": message}))
    if repo.discord_webhook_url:
        channels.append(("discord", repo.discord_webhook_url, {"content": message}))
    if repo.telegram_bot_token and repo.telegram_chat_id:
        tg_url = f"https://api.telegram.org/bot{repo.telegram_bot_token}/sendMessage"
        channels.append(
            ("telegram", tg_url, {"chat_id": repo.telegram_chat_id, "text": message})
        )

    if not channels and force_test:
        log = AlertDeliveryLog(
            repository_id=repo.id,
            scan_id=scan.id if scan else None,
            channel="dry_run",
            status="dry_run",
            message=message,
        )
        db.add(log)
        await db.commit()
        return [{"channel": "dry_run", "status": "dry_run", "message": message, "error": None}]

    for ch_name, url, payload in channels:
        status, err = await _send_http_alert(ch_name, url, payload)
        logger.info("Alert dispatch repo=%s channel=%s status=%s", repo.full_name, ch_name, status)
        db.add(
            AlertDeliveryLog(
                repository_id=repo.id,
                scan_id=scan.id if scan else None,
                channel=ch_name,
                status=status,
                message=message,
                error_message=err,
            )
        )
        results.append({"channel": ch_name, "status": status, "message": message, "error": err})

    if results:
        await db.commit()
    return results
