"""Week 6 automated PR & CI Log Evaluation + A/B Benchmark (LLM-only vs Hybrid).

Measures Precision, Recall, F1, Group B False Positive Rate (FPR), and Chặng 1
AegisGate latency/cost headers (X-Aegis-Cost-USD, X-Aegis-Latency-MS).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

API_ROOT = Path(__file__).resolve().parents[1]
if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.db.models import Base, SecurityFinding  # noqa: E402
from app.services.ai.aegis_client import AegisGateClient, extract_json_object  # noqa: E402
from app.services.ai.ci_log_analyzer import analyze_ci_failure  # noqa: E402
from app.services.ai.pr_reviewer import review_findings_with_ai  # noqa: E402
from app.services.github.pr_commenter import build_pr_review_payload  # noqa: E402
from app.services.scanners.base import canonical_finding_category  # noqa: E402
from app.services.scanners.runner import run_all_scanners  # noqa: E402

_LLM_ONLY_SYSTEM_PROMPT = (
    "You are a Senior AppSec Engineer auditing a Pull Request git diff. "
    "Report ONLY genuine security, secret exposure, vulnerable dependency, insecure Dockerfile, "
    "network/infra misconfiguration, missing auth access-control, or blocking timeout/N+1 bugs. "
    "Do NOT flag mock secrets inside tests/, parameterized SQL queries, non-root Dockerfiles, "
    "or safe regex validators. Return ONLY valid JSON in this schema:\n"
    '{"findings": [{"file": "...", "line_start": 1, "line_end": 1, '
    '"category": "sqli|secret|docker_base_tag|docker_root_user|docker_add|cmd_injection|'
    'vulnerable_dep|infra_misconfig|auth_missing|perf_reliability", '
    '"severity": "CRITICAL|HIGH|MEDIUM|LOW", "confidence": 0.9, '
    '"explanation": "...", "patch_suggestion": "..."}]}'
)


def map_rule_to_category(tool: str, rule_id: str, message: str = "") -> str:
    """Normalize tool rule IDs onto the canonical evaluation category taxonomy."""
    return canonical_finding_category(rule_id, message)


def _normalize_path(path_value: str) -> str:
    return path_value.replace("\\", "/").lstrip("./")


def _extract_json_payload(raw_text: str) -> dict[str, Any]:
    parsed = extract_json_object(raw_text)
    if parsed:
        return parsed
    cleaned = raw_text.strip()
    if cleaned.startswith("["):
        try:
            arr = json.loads(cleaned)
            if isinstance(arr, list):
                return {"findings": arr}
        except json.JSONDecodeError:
            pass
    return {"findings": []}


@dataclass
class PredictedEvalFinding:
    """Normalized finding emitted during an evaluation run."""

    file: str
    line_start: int
    line_end: int
    category: str
    severity: str
    confidence: float
    tool: str
    rule_id: str


@dataclass
class EvalMetrics:
    """Evaluation summary metrics matching Week 6 criteria."""

    mode: str
    group_a_prs: int = 0
    group_b_prs: int = 0
    group_c_prs: int = 0
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    group_b_false_positive_prs: int = 0
    group_b_fpr_percent: float = 0.0
    inline_comments_emitted: int = 0
    summary_findings_emitted: int = 0
    total_cost_usd: float = 0.0
    total_saved_usd: float = 0.0
    avg_cost_per_pr_usd: float = 0.0
    avg_aegis_latency_ms: float = 0.0
    avg_wall_latency_ms: float = 0.0
    cache_hits: int = 0
    ci_root_cause_accuracy: float = 0.0
    ci_sha_accuracy: float = 0.0
    per_pr_details: list[dict[str, Any]] = field(default_factory=list)
    ci_details: list[dict[str, Any]] = field(default_factory=list)


def match_pr_findings(
    predicted: list[PredictedEvalFinding],
    expected: list[dict[str, Any]],
) -> tuple[int, int, int]:
    """One-to-one matching on (file + canonical category + +/-3 lines)."""
    matched_expected: set[int] = set()
    tp = 0
    fp = 0

    for pred in predicted:
        pred_file = _normalize_path(pred.file)
        matched_idx: int | None = None
        for idx, exp in enumerate(expected):
            if idx in matched_expected:
                continue
            exp_file = _normalize_path(str(exp["file"]))
            exp_cat = str(exp["category"]).lower()
            exp_start = int(exp["line_start"])
            exp_end = int(exp["line_end"])
            line_ok = (pred.line_start <= exp_end + 3) and (pred.line_end >= exp_start - 3)
            if pred_file == exp_file and pred.category == exp_cat and line_ok:
                matched_idx = idx
                break

        if matched_idx is not None:
            matched_expected.add(matched_idx)
            tp += 1
        else:
            fp += 1

    fn = len(expected) - len(matched_expected)
    return tp, fp, fn


async def _eval_pr_hybrid(
    pr: dict[str, Any],
    client: AegisGateClient,
) -> tuple[list[PredictedEvalFinding], float, float, float, int, int, int, int]:
    files: dict[str, str] = pr.get("files") or {}
    diff_text: str = pr.get("diff_text") or ""

    t0 = time.perf_counter()
    aegis_cost = 0.0
    aegis_saved = 0.0
    aegis_latency = 0.0
    cache_hits = 0
    inline_cnt = 0
    summary_cnt = 0

    with tempfile.TemporaryDirectory(prefix="eval_pr_") as tmp_dir:
        root = Path(tmp_dir)
        for rel_name, content in files.items():
            target = (root / rel_name).resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        scan_summary = await run_all_scanners(root)
        rows = []
        row_confidences: dict[int, float] = {}
        for idx, f in enumerate(scan_summary.findings):
            row = SecurityFinding(
                id=f"eval-{idx}",
                scan_id="eval",
                tool=f.tool,
                rule_id=f.rule_id,
                severity=f.severity,
                file_path=f.file_path,
                line_start=f.line_start,
                line_end=f.line_end,
                message=f.message,
                cwe=f.cwe,
                code_snippet=f.code_snippet,
            )
            if hasattr(SecurityFinding, "confidence"):
                row.confidence = getattr(f, "confidence", 0.85)
            row_confidences[idx] = float(getattr(f, "confidence", 0.85))
            rows.append(row)

        if rows and client.is_configured:
            ai_summary = await review_findings_with_ai(
                rows,
                diff_text=diff_text,
                target_dir=root,
                client=client,
                max_findings=10,
            )
            aegis_cost = ai_summary.total_cost_usd
            aegis_saved = ai_summary.total_saved_usd
            aegis_latency = getattr(ai_summary, "total_latency_ms", 0.0)
            cache_hits = ai_summary.cache_hits

        if rows:
            _, inline_cnt, summary_cnt = build_pr_review_payload(
                head_sha="EVAL",
                security_score=scan_summary.security_score,
                findings=rows,
                diff_text=diff_text,
            )

    wall_ms = (time.perf_counter() - t0) * 1000.0
    if aegis_latency <= 0.0 and client.is_configured and rows:
        aegis_latency = wall_ms

    preds = [
        PredictedEvalFinding(
            file=r.file_path,
            line_start=r.line_start,
            line_end=r.line_end,
            category=map_rule_to_category(r.tool, r.rule_id, r.message),
            severity=r.severity,
            confidence=getattr(r, "confidence", row_confidences.get(idx, 0.85)),
            tool=r.tool,
            rule_id=r.rule_id,
        )
        for idx, r in enumerate(rows)
    ]
    return (
        preds,
        aegis_cost,
        aegis_saved,
        aegis_latency,
        wall_ms,
        cache_hits,
        inline_cnt,
        summary_cnt,
    )


async def _eval_pr_llm_only(
    pr: dict[str, Any],
    client: AegisGateClient,
) -> tuple[list[PredictedEvalFinding], float, float, float, float, int]:
    diff_text = pr.get("diff_text") or ""
    files = pr.get("files") or {}
    file_context = "\n\n".join(
        f"File: {name}\n```\n{body}\n```" for name, body in files.items()
    )
    user_prompt = (
        f"PR Title: {pr['title']}\n"
        f"Unified Diff:\n```diff\n{diff_text}\n```\n\n"
        f"Files:\n{file_context}"
    )

    t0 = time.perf_counter()
    preds: list[PredictedEvalFinding] = []
    cost = 0.0
    saved = 0.0
    aegis_latency = 0.0
    cache_hits = 0

    if client.is_configured:
        try:
            res = await client.chat(
                [
                    {"role": "system", "content": _LLM_ONLY_SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.0,
                max_tokens=700,
            )
            cost = res.cost_usd
            saved = res.saved_usd
            aegis_latency = getattr(res, "latency_ms", 0.0)
            if res.cache_status != "MISS":
                cache_hits = 1

            parsed = _extract_json_payload(res.content)
            for item in parsed.get("findings") or []:
                if not isinstance(item, dict):
                    continue
                sev = str(item.get("severity", "MEDIUM")).upper()
                cat = map_rule_to_category(
                    "llm",
                    str(item.get("category", "")),
                    str(item.get("explanation", "")),
                )
                preds.append(
                    PredictedEvalFinding(
                        file=str(item.get("file", "")),
                        line_start=int(item.get("line_start") or 1),
                        line_end=int(item.get("line_end") or item.get("line_start") or 1),
                        category=cat,
                        severity=sev,
                        confidence=float(item.get("confidence") or 0.7),
                        tool="llm-only",
                        rule_id=cat,
                    )
                )
        except Exception as exc:
            print(f"[warn] LLM-only failed on {pr['pr_id']}: {exc}")

    wall_ms = (time.perf_counter() - t0) * 1000.0
    if aegis_latency <= 0.0:
        aegis_latency = wall_ms
    return preds, cost, saved, aegis_latency, wall_ms, cache_hits


async def _eval_group_c(
    group_c_prs: list[dict[str, Any]],
    client: AegisGateClient,
) -> tuple[float, float, list[dict[str, Any]], float, float, float, int]:
    """Run CI Log Analyzer across Group C PRs in an isolated temp SQLite database."""
    if not group_c_prs:
        return 0.0, 0.0, [], 0.0, 0.0, 0.0, 0

    with tempfile.TemporaryDirectory(prefix="eval_ci_") as tmp_dir:
        db_url = f"sqlite+aiosqlite:///{(Path(tmp_dir) / 'ci_eval.db').as_posix()}"
        engine = create_async_engine(db_url, echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_maker = async_sessionmaker(engine, expire_on_commit=False)

        rc_hits = 0
        sha_hits = 0
        ci_details: list[dict[str, Any]] = []
        cost_sum = 0.0
        wall_ms_sum = 0.0

        async with session_maker() as db:
            for pr in group_c_prs:
                spec = pr["ci_log_eval"]
                t0 = time.perf_counter()
                row = await analyze_ci_failure(
                    db,
                    repository_name="Ducbao1309/devsecops-eval-sandbox",
                    raw_log=spec["raw_log"],
                    branch=spec["branch"],
                    commit_sha=spec["commit_sha"],
                    workflow_name=spec["workflow_name"],
                    source="eval",
                    recent_commits=spec["recent_commits"],
                    client=client,
                )
                wall_ms = (time.perf_counter() - t0) * 1000.0
                wall_ms_sum += wall_ms
                cost_sum += float(row.ai_cost_usd)

                haystack = f"{row.error_summary} {row.root_cause} {row.suggested_fix}".lower()
                keywords = [str(k).lower() for k in spec.get("expected_keywords", [])]
                rc_ok = all(k in haystack for k in keywords)
                sha_ok = (row.suspected_commit_sha or "").startswith(
                    str(spec["expected_suspected_sha"])[:7]
                )
                if rc_ok:
                    rc_hits += 1
                if sha_ok:
                    sha_hits += 1

                ci_details.append(
                    {
                        "pr_id": pr["pr_id"],
                        "root_cause_matched": rc_ok,
                        "sha_matched": sha_ok,
                        "ai_provider": row.ai_provider,
                        "ai_cost_usd": row.ai_cost_usd,
                        "latency_ms": round(wall_ms, 2),
                        "suspected_sha": row.suspected_commit_sha,
                        "error_summary": row.error_summary,
                    }
                )

        await engine.dispose()
        n = len(group_c_prs)
        return (
            round(rc_hits / n * 100.0, 1),
            round(sha_hits / n * 100.0, 1),
            ci_details,
            cost_sum,
            0.0,
            wall_ms_sum / n,
            0,
        )


async def run_evaluation(
    dataset_path: Path,
    mode: str,
    model_override: str | None = None,
) -> EvalMetrics:
    """Execute evaluation over all 15 PRs in eval_dataset.json."""
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    prs: list[dict[str, Any]] = dataset["pull_requests"]
    settings = get_settings()
    client = AegisGateClient(
        base_url=settings.aegisgate_base_url,
        api_key=settings.aegisgate_api_key,
        model=model_override or settings.aegisgate_model,
    )

    group_ab = [p for p in prs if p.get("group") in {"A", "B"}]
    group_c = [p for p in prs if p.get("group") == "C"]

    metrics = EvalMetrics(
        mode=mode,
        group_a_prs=sum(1 for p in group_ab if p.get("group") == "A"),
        group_b_prs=sum(1 for p in group_ab if p.get("group") == "B"),
        group_c_prs=len(group_c),
    )

    aegis_latency_sum = 0.0
    wall_latency_sum = 0.0

    for pr in group_ab:
        expected = pr.get("expected_findings") or []
        if mode == "llm-only":
            preds, cost, saved, a_ms, w_ms, hits = await _eval_pr_llm_only(pr, client)
            inline_cnt = sum(1 for p in preds if p.severity in {"CRITICAL", "HIGH"})
            summary_cnt = len(preds) - inline_cnt
        else:
            (
                preds,
                cost,
                saved,
                a_ms,
                w_ms,
                hits,
                inline_cnt,
                summary_cnt,
            ) = await _eval_pr_hybrid(pr, client)

        tp, fp, fn = match_pr_findings(preds, expected)
        metrics.tp += tp
        metrics.fp += fp
        metrics.fn += fn
        metrics.inline_comments_emitted += inline_cnt
        metrics.summary_findings_emitted += summary_cnt
        metrics.total_cost_usd = round(metrics.total_cost_usd + cost, 8)
        metrics.total_saved_usd = round(metrics.total_saved_usd + saved, 8)
        metrics.cache_hits += hits
        aegis_latency_sum += a_ms
        wall_latency_sum += w_ms

        if pr.get("is_clean_pr") and len(preds) > 0:
            metrics.group_b_false_positive_prs += 1

        metrics.per_pr_details.append(
            {
                "pr_id": pr["pr_id"],
                "group": pr["group"],
                "expected": len(expected),
                "predicted": len(preds),
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "cost_usd": cost,
                "aegis_latency_ms": round(a_ms, 2),
                "wall_latency_ms": round(w_ms, 2),
                "predicted_items": [
                    {
                        "file": p.file,
                        "line": p.line_start,
                        "category": p.category,
                        "severity": p.severity,
                        "confidence": p.confidence,
                        "tool": p.tool,
                    }
                    for p in preds
                ],
            }
        )

    denom_p = metrics.tp + metrics.fp
    denom_r = metrics.tp + metrics.fn
    metrics.precision = round((metrics.tp / denom_p * 100.0) if denom_p else 0.0, 1)
    metrics.recall = round((metrics.tp / denom_r * 100.0) if denom_r else 0.0, 1)
    if metrics.precision + metrics.recall > 0:
        metrics.f1 = round(
            2 * metrics.precision * metrics.recall / (metrics.precision + metrics.recall), 1
        )
    if metrics.group_b_prs:
        metrics.group_b_fpr_percent = round(
            metrics.group_b_false_positive_prs / metrics.group_b_prs * 100.0, 1
        )
    if group_ab:
        metrics.avg_cost_per_pr_usd = round(metrics.total_cost_usd / len(group_ab), 8)
        metrics.avg_aegis_latency_ms = round(aegis_latency_sum / len(group_ab), 2)
        metrics.avg_wall_latency_ms = round(wall_latency_sum / len(group_ab), 2)

    if mode != "llm-only" and group_c:
        rc_acc, sha_acc, ci_details, _, _, _, _ = await _eval_group_c(group_c, client)
        metrics.ci_root_cause_accuracy = rc_acc
        metrics.ci_sha_accuracy = sha_acc
        metrics.ci_details = ci_details

    return metrics


def _print_summary(metrics: EvalMetrics) -> None:
    print(f"\n=== DevSecOps Evaluation ({metrics.mode}) ===")
    print(f"TP={metrics.tp}  FP={metrics.fp}  FN={metrics.fn}")
    print(
        f"Recall: {metrics.recall:.1f}% | Precision: {metrics.precision:.1f}% | "
        f"F1: {metrics.f1:.1f}%"
    )
    print(
        f"Group B Clean PR FPR: {metrics.group_b_false_positive_prs}/{metrics.group_b_prs} "
        f"({metrics.group_b_fpr_percent:.1f}%)"
    )
    print(
        f"Avg Cost/PR: ${metrics.avg_cost_per_pr_usd:.6f} | "
        f"Total Cost: ${metrics.total_cost_usd:.6f} | Saved: ${metrics.total_saved_usd:.6f}"
    )
    print(
        f"Avg AegisGate Latency/PR: {metrics.avg_aegis_latency_ms:.2f} ms | "
        f"Avg Pipeline Latency/PR: {metrics.avg_wall_latency_ms:.2f} ms | "
        f"Cache Hits: {metrics.cache_hits}"
    )
    if metrics.ci_details:
        print(
            f"Group C CI Analyzer: Root-Cause={metrics.ci_root_cause_accuracy:.1f}% | "
            f"Suspected-SHA={metrics.ci_sha_accuracy:.1f}%"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Chặng 2 PR & CI Log Evaluation")
    parser.add_argument(
        "--mode",
        choices=["llm-only", "hybrid"],
        default="hybrid",
        help="Evaluation architecture mode.",
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path(__file__).resolve().with_name("eval_dataset.json"),
    )
    parser.add_argument("--model", default=None, help="Optional AegisGate model override")
    parser.add_argument("--out", type=Path, default=None, help="Write JSON results to file")
    args = parser.parse_args()

    metrics = asyncio.run(run_evaluation(args.dataset, args.mode, args.model))
    _print_summary(metrics)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(
            json.dumps(metrics.__dict__, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"Saved report -> {args.out}")


if __name__ == "__main__":
    main()
