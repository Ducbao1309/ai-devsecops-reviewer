"""SQLAlchemy async ORM models for AI DevSecOps & PR Reviewer."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


class TenantUser(Base):
    """Multi-tenant authenticated user via GitHub OAuth or Dev Demo Session."""

    __tablename__ = "tenant_users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    github_id: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)
    avatar_url: Mapped[str] = mapped_column(String(400), default="", nullable=False)
    email: Mapped[str | None] = mapped_column(String(200), nullable=True)
    auth_mode: Mapped[str] = mapped_column(String(24), default="demo", nullable=False)
    plan: Mapped[str] = mapped_column(String(24), default="free", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Repository(Base):
    """Tracked GitHub or local repository with per-repo scanner & alert rules."""

    __tablename__ = "repositories"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    full_name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False, index=True)
    owner_username: Mapped[str] = mapped_column(
        String(120), default="Ducbao1309", nullable=False, index=True
    )
    default_branch: Mapped[str] = mapped_column(String(80), default="main", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    enabled_scanners: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["semgrep", "trivy", "hadolint"], nullable=False
    )
    min_score_alert: Mapped[float] = mapped_column(Float, default=75.0, nullable=False)
    alert_on_severities: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["CRITICAL", "HIGH"], nullable=False
    )
    slack_webhook_url: Mapped[str] = mapped_column(String(400), default="", nullable=False)
    discord_webhook_url: Mapped[str] = mapped_column(String(400), default="", nullable=False)
    telegram_bot_token: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    telegram_chat_id: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    scans: Mapped[list["PullRequestScan"]] = relationship(
        back_populates="repository", cascade="all, delete-orphan"
    )


class PullRequestScan(Base):
    """Single scan execution triggered by a GitHub PR webhook or manual API call."""

    __tablename__ = "pull_request_scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    repository_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    pr_number: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pr_title: Mapped[str] = mapped_column(String(300), default="Manual Security Scan")
    head_sha: Mapped[str] = mapped_column(String(64), default="HEAD", nullable=False)
    delivery_id: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    source: Mapped[str] = mapped_column(String(32), default="webhook", nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), default="queued", nullable=False, index=True
    )  # queued | running | completed | failed
    security_score: Mapped[float] = mapped_column(Float, default=100.0, nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    high_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    medium_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    low_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    scanner_modes: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    ai_review_status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    ai_provider: Mapped[str | None] = mapped_column(String(40), nullable=True)
    ai_cost_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    pr_comment_status: Mapped[str] = mapped_column(String(24), default="none", nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    repository: Mapped[Repository] = relationship(back_populates="scans")
    findings: Mapped[list["SecurityFinding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )

    __table_args__ = (Index("ix_pr_scans_repo_pr", "repository_id", "pr_number"),)


class SecurityFinding(Base):
    """Normalized vulnerability or policy finding emitted by Semgrep, Trivy, or Hadolint."""

    __tablename__ = "security_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("pull_request_scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tool: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(160), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(400), nullable=False)
    line_start: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    line_end: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    cwe: Mapped[str | None] = mapped_column(String(40), nullable=True)
    code_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.85, nullable=False)
    ai_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_patch_suggestion: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    scan: Mapped[PullRequestScan] = relationship(back_populates="findings")


class CILogAnalysis(Base):
    """AI root-cause analysis of failed CI build/test logs correlated with commits."""

    __tablename__ = "ci_log_analyses"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    repository_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    workflow_name: Mapped[str] = mapped_column(String(160), default="CI Pipeline", nullable=False)
    branch: Mapped[str] = mapped_column(String(120), default="main", nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(64), default="HEAD", nullable=False)
    source: Mapped[str] = mapped_column(String(32), default="manual", nullable=False)
    raw_log_excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    recent_commits: Mapped[list[dict]] = mapped_column(JSON, default=list, nullable=False)
    error_summary: Mapped[str] = mapped_column(Text, nullable=False)
    root_cause: Mapped[str] = mapped_column(Text, nullable=False)
    suspected_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    suggested_fix: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    ai_mode: Mapped[str] = mapped_column(String(32), default="aegisgate", nullable=False)
    ai_provider: Mapped[str | None] = mapped_column(String(40), nullable=True)
    ai_cost_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )


class AlertDeliveryLog(Base):
    """Audit record of Slack, Discord, and Telegram security alerts dispatched."""

    __tablename__ = "alert_delivery_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    repository_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    channel: Mapped[str] = mapped_column(String(24), nullable=False)  # slack|discord|telegram
    status: Mapped[str] = mapped_column(String(24), nullable=False)  # sent|dry_run|error
    message: Mapped[str] = mapped_column(Text, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )


class WebhookDelivery(Base):
    """Idempotency ledger storing processed GitHub X-GitHub-Delivery IDs."""

    __tablename__ = "webhook_deliveries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    delivery_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    repo_full_name: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    pr_number: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="processed", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )
