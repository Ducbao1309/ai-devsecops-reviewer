"""Orchestrates Semgrep, Trivy, and Hadolint and computes repository security score."""

import asyncio
import logging
from dataclasses import dataclass, field
from pathlib import Path

from app.services.scanners.base import (
    NormalizedFinding,
    ScannerResult,
    canonical_finding_category,
    is_noise_path_for_secrets,
)
from app.services.scanners.hadolint import run_hadolint
from app.services.scanners.semgrep import run_semgrep
from app.services.scanners.trivy import run_trivy

logger = logging.getLogger("app.scanners")

_SEVERITY_PENALTY = {
    "CRITICAL": 25.0,
    "HIGH": 15.0,
    "MEDIUM": 7.0,
    "LOW": 2.0,
    "INFO": 0.0,
}

_SEVERITY_PRIORITY = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

_SCANNERS = {
    "semgrep": run_semgrep,
    "trivy": run_trivy,
    "hadolint": run_hadolint,
}


@dataclass
class ScanExecutionSummary:
    """Aggregated findings, score, and per-tool execution modes."""

    findings: list[NormalizedFinding] = field(default_factory=list)
    security_score: float = 100.0
    severity_counts: dict[str, int] = field(default_factory=dict)
    scanner_modes: dict[str, str] = field(default_factory=dict)


def deduplicate_findings(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Filter test/fixture/doc secret noise and deduplicate overlapping cross-tool findings."""
    kept: list[NormalizedFinding] = []
    for item in findings:
        category = canonical_finding_category(item.rule_id, item.message)
        if category == "secret" and is_noise_path_for_secrets(item.file_path):
            continue

        merged = False
        for existing in kept:
            ex_cat = canonical_finding_category(existing.rule_id, existing.message)
            if existing.file_path != item.file_path:
                continue
            same_rule = existing.tool == item.tool and existing.rule_id == item.rule_id
            cross_tool_dup = existing.tool != item.tool and ex_cat == category
            if not (same_rule or cross_tool_dup):
                continue
            close_lines = (
                item.line_start <= existing.line_end + 2
                and item.line_end >= existing.line_start - 2
            )
            if not close_lines:
                continue

            if _SEVERITY_PRIORITY.get(item.severity, 0) > _SEVERITY_PRIORITY.get(
                existing.severity, 0
            ):
                existing.severity = item.severity
                existing.rule_id = item.rule_id
            if existing.tool != item.tool:
                existing.confidence = round(max(existing.confidence, item.confidence, 0.96), 2)
                tag = f" [corroborated by {item.tool}]"
                if tag not in existing.message:
                    existing.message = f"{existing.message}{tag}"
            else:
                existing.confidence = round(max(existing.confidence, item.confidence), 2)
            existing.cwe = existing.cwe or item.cwe
            existing.code_snippet = existing.code_snippet or item.code_snippet
            merged = True
            break

        if not merged:
            kept.append(item)
    return kept


def compute_security_score(findings: list[NormalizedFinding]) -> float:
    """Compute 0-100 security score weighted by finding severities."""
    deduction = sum(_SEVERITY_PENALTY.get(f.severity, 5.0) for f in findings)
    return round(max(0.0, 100.0 - deduction), 1)


async def run_all_scanners(
    target_dir: Path,
    enabled_scanners: list[str] | None = None,
    timeout_seconds: int = 90,
) -> ScanExecutionSummary:
    """Run all configured static scanners concurrently against target_dir."""
    active = enabled_scanners or ["semgrep", "trivy", "hadolint"]
    tasks = [
        _SCANNERS[name](target_dir, timeout_seconds)
        for name in active
        if name in _SCANNERS
    ]
    results: list[ScannerResult] = await asyncio.gather(*tasks)

    raw_findings: list[NormalizedFinding] = []
    modes: dict[str, str] = {}

    for res in results:
        modes[res.tool] = res.mode
        if res.error:
            logger.warning("Scanner %s reported warning/fallback error=%s", res.tool, res.error)
        raw_findings.extend(res.findings)

    all_findings = deduplicate_findings(raw_findings)
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in all_findings:
        if finding.severity in counts:
            counts[finding.severity] += 1

    return ScanExecutionSummary(
        findings=all_findings,
        security_score=compute_security_score(all_findings),
        severity_counts=counts,
        scanner_modes=modes,
    )
