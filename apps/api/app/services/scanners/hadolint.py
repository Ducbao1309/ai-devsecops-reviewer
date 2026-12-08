"""Hadolint Dockerfile security & best-practice scanner with JSON parser and fallback."""

import json
import re
import shutil
from pathlib import Path

from app.services.scanners.base import (
    NormalizedFinding,
    ScannerResult,
    iter_target_files,
    normalize_severity,
    run_cli_command,
    to_relative_posix,
)

_ENV_SECRET_RE = re.compile(
    r"(?i)^ENV\s+\S*(?:PASSWORD|SECRET|TOKEN|API_KEY)\S*\s*=?\s*['\"]?[A-Za-z0-9_\-]{6,}"
)


def parse_hadolint_json(raw_json: str, file_path: str) -> list[NormalizedFinding]:
    """Parse hadolint -f json output into normalized findings."""
    if not raw_json.strip():
        return []
    items = json.loads(raw_json)
    findings: list[NormalizedFinding] = []
    for item in items:
        line_no = int(item.get("line", 1))
        findings.append(
            NormalizedFinding(
                tool="hadolint",
                rule_id=str(item.get("code", "DL3000")),
                severity=normalize_severity(str(item.get("level", "warning"))),
                file_path=file_path,
                line_start=line_no,
                line_end=line_no,
                message=str(item.get("message", "Dockerfile best-practice issue")),
            )
        )
    return findings


def _scan_dockerfile_builtin(df_path: Path, target_dir: Path) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    rel = to_relative_posix(df_path, target_dir)
    lines = df_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    has_non_root_user = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        upper = stripped.upper()
        if not stripped or stripped.startswith("#"):
            continue

        if upper.startswith("FROM ") and (":LATEST" in upper or ":" not in upper.split()[1]):
            findings.append(
                NormalizedFinding(
                    tool="hadolint",
                    rule_id="DL3007",
                    severity="MEDIUM",
                    file_path=rel,
                    line_start=idx,
                    line_end=idx,
                    message="Pin explicit base image version tag instead of latest or untagged.",
                    code_snippet=stripped,
                    confidence=0.95,
                )
            )
        if upper.startswith("ADD ") and not ("HTTP://" in upper or "HTTPS://" in upper):
            findings.append(
                NormalizedFinding(
                    tool="hadolint",
                    rule_id="DL3020",
                    severity="LOW",
                    file_path=rel,
                    line_start=idx,
                    line_end=idx,
                    message="Use COPY instead of ADD for local files and folders.",
                    code_snippet=stripped,
                    confidence=0.90,
                )
            )
        if "APT-GET INSTALL" in upper and "--NO-INSTALL-RECOMMENDS" not in upper:
            findings.append(
                NormalizedFinding(
                    tool="hadolint",
                    rule_id="DL3015",
                    severity="LOW",
                    file_path=rel,
                    line_start=idx,
                    line_end=idx,
                    message="Avoid additional packages by specifying --no-install-recommends.",
                    code_snippet=stripped,
                    confidence=0.85,
                )
            )
        if _ENV_SECRET_RE.search(stripped):
            findings.append(
                NormalizedFinding(
                    tool="hadolint",
                    rule_id="DL3059-SECRET",
                    severity="HIGH",
                    file_path=rel,
                    line_start=idx,
                    line_end=idx,
                    message="Avoid hardcoding credentials in Dockerfile ENV instructions.",
                    cwe="CWE-798",
                    code_snippet=stripped,
                    confidence=0.95,
                )
            )
        if upper.startswith("USER ") and upper.split()[1] not in {"ROOT", "0"}:
            has_non_root_user = True

    if lines and not has_non_root_user:
        findings.append(
            NormalizedFinding(
                tool="hadolint",
                rule_id="CKV_DOCKER_3",
                severity="MEDIUM",
                file_path=rel,
                line_start=len(lines),
                line_end=len(lines),
                message="Container runs as root; add a non-root USER instruction.",
                cwe="CWE-250",
                confidence=0.90,
            )
        )
    return findings


async def run_hadolint(target_dir: Path, timeout_seconds: int = 90) -> ScannerResult:
    """Run Hadolint on all Dockerfiles in target_dir, with built-in fallback."""
    dockerfiles = iter_target_files(target_dir, filenames=("Dockerfile",))
    if not dockerfiles:
        return ScannerResult(tool="hadolint", mode="builtin_fallback", findings=[])

    binary = shutil.which("hadolint")
    all_findings: list[NormalizedFinding] = []
    used_cli = False
    last_error: str | None = None

    for df in dockerfiles:
        rel = to_relative_posix(df, target_dir)
        if binary:
            code, stdout, stderr = await run_cli_command(
                [binary, "-f", "json", str(df)],
                cwd=target_dir,
                timeout_seconds=timeout_seconds,
            )
            if code in {0, 1} and stdout.strip():
                used_cli = True
                all_findings.extend(parse_hadolint_json(stdout, rel))
                continue
            if stderr.strip():
                last_error = stderr.strip()[:300]
        all_findings.extend(_scan_dockerfile_builtin(df, target_dir))

    return ScannerResult(
        tool="hadolint",
        mode="cli" if used_cli else "builtin_fallback",
        findings=all_findings,
        error=last_error,
    )
