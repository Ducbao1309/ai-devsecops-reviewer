"""Prometheus metrics definitions for Chặng 2 DevSecOps Reviewer."""

from prometheus_client import Counter, Histogram

WEBHOOK_EVENTS_TOTAL = Counter(
    "devsecops_webhook_events_total",
    "Total GitHub webhook events received by event type and disposition",
    ["event", "status"],
)

SCANS_TOTAL = Counter(
    "devsecops_scans_total",
    "Total security scans completed by trigger source and final status",
    ["source", "status"],
)

FINDINGS_TOTAL = Counter(
    "devsecops_findings_total",
    "Total security findings detected across static scanners",
    ["tool", "severity"],
)

SCAN_DURATION_SECONDS = Histogram(
    "devsecops_scan_duration_seconds",
    "End-to-end static scan job duration in seconds",
    ["source"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0),
)

AI_REVIEWS_TOTAL = Counter(
    "devsecops_ai_reviews_total",
    "Total AI PR reviews executed via AegisGate or fallback",
    ["mode", "provider"],
)

AI_COST_USD_TOTAL = Counter(
    "devsecops_ai_cost_usd_total",
    "Total LLM spend reported by AegisGate for Chặng 2 reviews & CI analyses",
    ["operation"],
)

CI_ANALYSES_TOTAL = Counter(
    "devsecops_ci_analyses_total",
    "Total CI build failure analyses executed",
    ["mode"],
)
