"""Trivy dependency CVE and secret scanner with JSON parser and local fallback."""

import json
import re
import shutil
from pathlib import Path

from app.services.scanners.base import (
    NormalizedFinding,
    ScannerResult,
    is_noise_path_for_secrets,
    iter_target_files,
    normalize_severity,
    run_cli_command,
    to_relative_posix,
)

_RISKY_DEP_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "CVE-2023-32681",
        "MEDIUM",
        "requests<2.31.0 has Proxy-Authorization header leak across redirects.",
        re.compile(r"(?i)^requests\s*==\s*2\.(?:2[0-9]|30)\."),
    ),
    (
        "CVE-2020-14343",
        "CRITICAL",
        "PyYAML<5.4 allows arbitrary code execution via full_load.",
        re.compile(r"(?i)^pyyaml\s*==\s*(?:[1-4]\.|5\.[0-3]\.)"),
    ),
    (
        "CVE-2024-24762",
        "HIGH",
        "python-multipart<0.0.7 is vulnerable to ReDoS via Content-Type header.",
        re.compile(r"(?i)^python-multipart\s*==\s*0\.0\.[0-6]\b"),
    ),
]

_SECRET_LINE_RE = re.compile(
    r"(?:AIza[0-9A-Za-z\-_]{30,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"sk-[A-Za-z0-9\-_]{18,}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
)


def parse_trivy_json(raw_json: str) -> list[NormalizedFinding]:
    """Parse Trivy fs --format json output into normalized findings."""
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    findings: list[NormalizedFinding] = []

    for result in data.get("Results", []):
        target = str(result.get("Target", "unknown"))
        for vuln in result.get("Vulnerabilities") or []:
            findings.append(
                NormalizedFinding(
                    tool="trivy",
                    rule_id=str(vuln.get("VulnerabilityID", "TRIVY-CVE")),
                    severity=normalize_severity(str(vuln.get("Severity", "MEDIUM"))),
                    file_path=target,
                    line_start=1,
                    line_end=1,
                    message=(
                        f"{vuln.get('PkgName', 'package')}=={vuln.get('InstalledVersion', '?')}: "
                        f"{vuln.get('Title') or vuln.get('Description', 'Vulnerable dependency')}"
                    ),
                    cwe=(vuln.get("CweIDs") or [None])[0],
                    code_snippet=(
                        f"Fixed in: {vuln.get('FixedVersion')}"
                        if vuln.get("FixedVersion")
                        else None
                    ),
                )
            )
        for secret in result.get("Secrets") or []:
            findings.append(
                NormalizedFinding(
                    tool="trivy",
                    rule_id=str(secret.get("RuleID", "trivy-secret")),
                    severity=normalize_severity(str(secret.get("Severity", "CRITICAL"))),
                    file_path=target,
                    line_start=int(secret.get("StartLine", 1)),
                    line_end=int(secret.get("EndLine", 1)),
                    message=str(secret.get("Title", "Secret exposed in repository")),
                    cwe="CWE-798",
                    code_snippet=str(secret.get("Match", ""))[:120] or None,
                    confidence=0.92,
                )
            )
    return [
        f
        for f in findings
        if not (f.cwe == "CWE-798" and is_noise_path_for_secrets(f.file_path))
    ]


def _run_builtin_trivy(target_dir: Path) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    dep_files = iter_target_files(
        target_dir,
        filenames=("requirements.txt", "requirements-dev.txt", "pyproject.toml", "package.json"),
    )
    for dep_file in dep_files:
        rel = to_relative_posix(dep_file, target_dir)
        lines = dep_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            for cve_id, severity, msg, pattern in _RISKY_DEP_PATTERNS:
                if pattern.search(stripped):
                    findings.append(
                        NormalizedFinding(
                            tool="trivy",
                            rule_id=cve_id,
                            severity=severity,
                            file_path=rel,
                            line_start=idx,
                            line_end=idx,
                            message=msg,
                            code_snippet=stripped,
                            confidence=0.95,
                        )
                    )

    secret_files = iter_target_files(
        target_dir, suffixes=(".py", ".ts", ".js", ".yml", ".yaml", ".json", ".env")
    )
    for sf in secret_files:
        rel = to_relative_posix(sf, target_dir)
        if is_noise_path_for_secrets(rel):
            continue
        lines = sf.read_text(encoding="utf-8", errors="ignore").splitlines()
        for idx, line in enumerate(lines, start=1):
            if _SECRET_LINE_RE.search(line):
                findings.append(
                    NormalizedFinding(
                        tool="trivy",
                        rule_id="secret-exposure",
                        severity="CRITICAL",
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        message="Exposed secret or private key material detected.",
                        cwe="CWE-798",
                        code_snippet=line.strip()[:100],
                        confidence=0.94,
                    )
                )
    return findings


async def run_trivy(target_dir: Path, timeout_seconds: int = 90) -> ScannerResult:
    """Run Trivy filesystem scanner when installed, otherwise use local fallback."""
    binary = shutil.which("trivy")
    if binary:
        code, stdout, stderr = await run_cli_command(
            [binary, "fs", "--scanners", "vuln,secret", "--format", "json", "--quiet", "."],
            cwd=target_dir,
            timeout_seconds=timeout_seconds,
        )
        if code == 0 and stdout.strip():
            return ScannerResult(
                tool="trivy",
                mode="cli",
                findings=parse_trivy_json(stdout),
            )
        return ScannerResult(
            tool="trivy",
            mode="builtin_fallback",
            findings=_run_builtin_trivy(target_dir),
            error=stderr.strip()[:300] or None,
        )

    return ScannerResult(
        tool="trivy",
        mode="builtin_fallback",
        findings=_run_builtin_trivy(target_dir),
    )
