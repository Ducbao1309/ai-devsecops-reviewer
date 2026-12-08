"""AI PR Review Agent calling Chặng 1 AegisGate on sliced git diffs & static findings."""

from dataclasses import dataclass, field
from pathlib import Path

from app.core.config import get_settings
from app.db.models import SecurityFinding
from app.services.ai.aegis_client import AegisGateClient, extract_json_object
from app.services.ai.diff_slicer import parse_unified_diff, slice_diff_for_finding

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_SYSTEM_PROMPT = (
    "You are an AppSec Senior Engineer reviewing a Pull Request diff and a static analyzer "
    "finding. Do not invent duplicate findings; only enrich this specific finding. "
    "Return ONLY valid JSON with keys: "
    '"explanation" (concise root-cause risk in 1-2 sentences), '
    '"patch_suggestion" (short concrete fix snippet or diff), and '
    '"confidence" (float 0.0-1.0 rating true-positive likelihood).'
)


@dataclass
class AIReviewSummary:
    """Aggregated telemetry from reviewing findings via AegisGate."""

    reviewed_count: int = 0
    mode: str = "aegisgate"  # aegisgate | heuristic_fallback | skipped
    providers_used: list[str] = field(default_factory=list)
    cache_hits: int = 0
    total_cost_usd: float = 0.0
    total_saved_usd: float = 0.0
    total_latency_ms: float = 0.0


def _heuristic_review(finding: SecurityFinding) -> tuple[str, str]:
    """Deterministic fallback review when AegisGate is unconfigured or offline."""
    cwe_part = f" ({finding.cwe})" if finding.cwe else ""
    explanation = (
        f"[{finding.tool.upper()} {finding.severity}{cwe_part}] {finding.message} "
        f"at {finding.file_path}:{finding.line_start}."
    )
    snippet = finding.code_snippet or ""
    if "shell=True" in snippet:
        patch = (
            "Pass command as list of args with shell=False "
            "(e.g., subprocess.run([...], check=True))."
        )
    elif "eval(" in snippet or "exec(" in snippet:
        patch = "Replace eval()/exec() with ast.literal_eval() or an explicit safe dispatch map."
    elif "CWE-89" == finding.cwe or "execute(" in snippet:
        patch = "Use parameterized SQL queries instead of f-string or % interpolation."
    elif "CWE-798" == finding.cwe or "secret" in finding.rule_id.lower():
        patch = "Remove hardcoded credential, rotate the exposed secret, and load it from env vars."
    elif finding.tool == "hadolint":
        patch = "Pin base image digest/version tag, use COPY, and run container with non-root USER."
    elif "timeout" in finding.rule_id.lower():
        patch = "Pass explicit timeout=(3.0, 10.0) or timeout=10.0 on HTTP client requests."
    elif "missing-auth" in finding.rule_id.lower() or finding.cwe == "CWE-862":
        patch = (
            "Add `current_user: AuthenticatedUser = Depends(require_authenticated_user)` "
            "and enforce role checks."
        )
    elif "infra" in finding.rule_id.lower() or finding.cwe in {"CWE-284", "CWE-287", "CWE-319"}:
        patch = (
            "Bind DB port to 127.0.0.1, require scram-sha-256 auth, "
            "and enforce sslmode=require."
        )
    else:
        patch = (
            f"Remediate rule {finding.rule_id} by validating untrusted inputs "
            "and pinning versions."
        )
    return explanation, patch


async def review_findings_with_ai(
    findings: list[SecurityFinding],
    *,
    diff_text: str = "",
    target_dir: Path | None = None,
    client: AegisGateClient | None = None,
    max_findings: int | None = None,
) -> AIReviewSummary:
    """Enrich top security findings with LLM explanations and patch suggestions via AegisGate."""
    if not findings:
        return AIReviewSummary(reviewed_count=0, mode="skipped")

    settings = get_settings()
    limit = max_findings or settings.ai_max_findings_per_pr
    ai_client = client or AegisGateClient()
    patches = parse_unified_diff(diff_text)

    ordered = sorted(
        findings,
        key=lambda f: (_SEVERITY_RANK.get(f.severity, 9), f.file_path, f.line_start),
    )[:limit]

    summary = AIReviewSummary(
        mode="aegisgate" if ai_client.is_configured else "heuristic_fallback"
    )

    for finding in ordered:
        sliced_code = slice_diff_for_finding(
            patches,
            finding.file_path,
            finding.line_start,
            finding.line_end,
            target_dir=target_dir,
            code_snippet=finding.code_snippet,
        )

        if not ai_client.is_configured:
            expl, patch = _heuristic_review(finding)
            finding.ai_explanation = expl
            finding.ai_patch_suggestion = patch
            summary.reviewed_count += 1
            continue

        user_prompt = (
            f"Tool: {finding.tool}\n"
            f"Rule: {finding.rule_id} | Severity: {finding.severity} "
            f"| CWE: {finding.cwe or 'N/A'}\n"
            f"File: {finding.file_path}:{finding.line_start}-{finding.line_end}\n"
            f"Finding Message: {finding.message}\n\n"
            f"Sliced Diff / Code Context:\n```text\n{sliced_code}\n```"
        )
        try:
            res = await ai_client.chat(
                [
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.1,
                max_tokens=450,
            )
            parsed = extract_json_object(res.content)
            expl = str(parsed.get("explanation") or res.content.strip()[:500])
            patch = str(parsed.get("patch_suggestion") or "Apply secure coding fix above.")
            finding.ai_explanation = expl
            finding.ai_patch_suggestion = patch
            if "confidence" in parsed and parsed["confidence"] is not None:
                try:
                    finding.confidence = round(
                        min(1.0, max(0.0, float(parsed["confidence"]))), 2
                    )
                except (TypeError, ValueError):
                    pass

            if res.provider not in summary.providers_used:
                summary.providers_used.append(res.provider)
            if res.cache_status != "MISS":
                summary.cache_hits += 1
            summary.total_cost_usd = round(summary.total_cost_usd + res.cost_usd, 8)
            summary.total_saved_usd = round(summary.total_saved_usd + res.saved_usd, 8)
            summary.total_latency_ms = round(summary.total_latency_ms + res.latency_ms, 2)
        except Exception:
            expl, patch = _heuristic_review(finding)
            finding.ai_explanation = expl
            finding.ai_patch_suggestion = patch
            summary.mode = "heuristic_fallback"

        summary.reviewed_count += 1

    return summary
