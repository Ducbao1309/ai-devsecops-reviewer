"""Semgrep SAST runner with JSON parser and deterministic Python/JS fallback rules."""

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

_SAST_RULES: list[tuple[str, str, str, float, str, re.Pattern[str]]] = [
    (
        "python.lang.security.audit.subprocess-shell-true",
        "HIGH",
        "CWE-78",
        0.92,
        "Avoid subprocess calls with shell=True; pass an argument list instead.",
        re.compile(r"\bsubprocess\.\w+\([^)]*shell\s*=\s*True"),
    ),
    (
        "python.lang.security.audit.exec-or-eval",
        "HIGH",
        "CWE-95",
        0.90,
        "Dynamic eval()/exec() execution on untrusted data risks remote code execution.",
        re.compile(r"(?<![.\w])(?:eval|exec)\s*\("),
    ),
    (
        "python.lang.security.audit.formatted-sql-query",
        "CRITICAL",
        "CWE-89",
        0.95,
        "Possible SQL injection from f-string or %-formatted SQL inside execute().",
        re.compile(r"\.execute\(\s*(?:f[\"']|[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*%)"),
    ),
    (
        "python.lang.security.deserialization.pickle",
        "HIGH",
        "CWE-502",
        0.88,
        "Untrusted pickle deserialization can execute arbitrary code.",
        re.compile(r"\bpickle\.(?:loads|load)\s*\("),
    ),
    (
        "python.lang.security.audit.insecure-tls-verify-false",
        "MEDIUM",
        "CWE-295",
        0.90,
        "TLS certificate verification disabled via verify=False.",
        re.compile(r"\bverify\s*=\s*False\b"),
    ),
    (
        "generic.secrets.security.hardcoded-api-key",
        "CRITICAL",
        "CWE-798",
        0.94,
        "Hardcoded API credential or cloud access key detected in source code.",
        re.compile(r"(?:sk-[A-Za-z0-9\-_]{18,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})"),
    ),
    (
        "infra.db.sslmode-disable",
        "MEDIUM",
        "CWE-319",
        0.86,
        "Database connection disables TLS transport verification (sslmode=disable).",
        re.compile(r"sslmode=disable"),
    ),
    (
        "python.reliability.http-missing-timeout",
        "MEDIUM",
        "CWE-400",
        0.88,
        (
            "Synchronous HTTP call via requests/httpx without explicit timeout "
            "risks hanging workers."
        ),
        re.compile(
            r"\b(?:requests|httpx)\.(?:get|post|put|delete|patch|request)\((?!.*timeout\s*=)"
        ),
    ),
]

_INFRA_YAML_RULES: list[tuple[str, str, str, float, str, re.Pattern[str]]] = [
    (
        "infra.compose.postgres-trust-auth",
        "HIGH",
        "CWE-287",
        0.92,
        (
            "PostgreSQL container uses POSTGRES_HOST_AUTH_METHOD=trust allowing "
            "unauthenticated logins."
        ),
        re.compile(r"(?i)POSTGRES_HOST_AUTH_METHOD\s*:\s*['\"]?trust\b"),
    ),
    (
        "infra.compose.public-db-port",
        "HIGH",
        "CWE-284",
        0.90,
        (
            "Database service port bound publicly to 0.0.0.0; restrict to 127.0.0.1 "
            "or internal network."
        ),
        re.compile(r"0\.0\.0\.0:(?:5432|3306|6379|27017)\b"),
    ),
]

_SENSITIVE_ROUTE_RE = re.compile(
    r"@\w+\.(?:post|put|patch|delete)\(\s*[\"'][^\"']*"
    r"(?:admin|users|roles|billing|keys|tokens)[^\"']*[\"']",
    re.IGNORECASE,
)
_ROUTER_ADMIN_PREFIX_RE = re.compile(
    r"APIRouter\([^)]*prefix\s*=\s*[\"'][^\"']*admin", re.IGNORECASE
)
_ANY_MUTATING_ROUTE_RE = re.compile(r"@\w+\.(?:post|put|patch|delete)\(", re.IGNORECASE)
_AUTH_GUARD_HINT_RE = re.compile(
    r"(?:Depends\(|require_authenticated_user|get_current_user|get_optional_user|"
    r"HTTPBearer|verify_.*signature|Authorization)",
    re.IGNORECASE,
)


def parse_semgrep_json(raw_json: str, target_dir: Path) -> list[NormalizedFinding]:
    """Parse Semgrep --json output into normalized findings."""
    if not raw_json.strip():
        return []
    data = json.loads(raw_json)
    findings: list[NormalizedFinding] = []
    for item in data.get("results", []):
        extra = item.get("extra", {})
        metadata = extra.get("metadata", {})
        cwe_val = metadata.get("cwe")
        cwe = cwe_val[0] if isinstance(cwe_val, list) and cwe_val else (
            str(cwe_val) if cwe_val else None
        )
        raw_path = Path(item.get("path", "unknown"))
        rel = to_relative_posix(raw_path, target_dir)
        rule_id = str(item.get("check_id", "semgrep-rule"))
        if is_noise_path_for_secrets(rel) and ("secret" in rule_id.lower() or cwe == "CWE-798"):
            continue
        findings.append(
            NormalizedFinding(
                tool="semgrep",
                rule_id=rule_id,
                severity=normalize_severity(str(extra.get("severity", "WARNING"))),
                file_path=rel,
                line_start=int(item.get("start", {}).get("line", 1)),
                line_end=int(item.get("end", {}).get("line", 1)),
                message=str(extra.get("message", "Semgrep security finding")),
                cwe=cwe,
                code_snippet=str(extra.get("lines", "")).strip() or None,
                confidence=0.90,
            )
        )
    return findings


def _detect_missing_auth_routes(rel: str, lines: list[str]) -> list[NormalizedFinding]:
    """Detect FastAPI mutating/admin routes missing Depends()/auth dependency guards."""
    if is_noise_path_for_secrets(rel):
        return []
    full_text = "\n".join(lines)
    has_admin_prefix = bool(_ROUTER_ADMIN_PREFIX_RE.search(full_text))
    findings: list[NormalizedFinding] = []

    for idx, line in enumerate(lines, start=1):
        is_sensitive_route = bool(_SENSITIVE_ROUTE_RE.search(line))
        is_admin_mutation = has_admin_prefix and bool(_ANY_MUTATING_ROUTE_RE.search(line))
        if not (is_sensitive_route or is_admin_mutation):
            continue
        window = "\n".join(lines[idx - 1 : min(len(lines), idx + 7)])
        if not _AUTH_GUARD_HINT_RE.search(window):
            findings.append(
                NormalizedFinding(
                    tool="semgrep",
                    rule_id="python.fastapi.security.missing-auth-dependency",
                    severity="HIGH",
                    file_path=rel,
                    line_start=idx,
                    line_end=min(len(lines), idx + 1),
                    message=(
                        "Sensitive mutating/admin API endpoint lacks authentication "
                        "or permission guard."
                    ),
                    cwe="CWE-862",
                    code_snippet=line.strip()[:240],
                    confidence=0.84,
                )
            )
    return findings


def _run_builtin_sast(target_dir: Path) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    files = iter_target_files(target_dir, suffixes=(".py", ".js", ".ts", ".tsx"))
    for file_path in files:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        rel = to_relative_posix(file_path, target_dir)
        skip_secret = is_noise_path_for_secrets(rel)

        for line_no, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            for rule_id, severity, cwe, confidence, msg, pattern in _SAST_RULES:
                if skip_secret and (
                    cwe == "CWE-798" or "secret" in rule_id or "timeout" in rule_id
                ):
                    continue
                if pattern.search(line):
                    findings.append(
                        NormalizedFinding(
                            tool="semgrep",
                            rule_id=rule_id,
                            severity=severity,
                            file_path=rel,
                            line_start=line_no,
                            line_end=line_no,
                            message=msg,
                            cwe=cwe,
                            code_snippet=stripped[:240],
                            confidence=confidence,
                        )
                    )
        if file_path.suffix == ".py":
            findings.extend(_detect_missing_auth_routes(rel, lines))

    yaml_files = iter_target_files(target_dir, suffixes=(".yml", ".yaml"))
    for ypath in yaml_files:
        rel = to_relative_posix(ypath, target_dir)
        try:
            lines = ypath.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line_no, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for rule_id, severity, cwe, confidence, msg, pattern in _INFRA_YAML_RULES:
                if pattern.search(line):
                    findings.append(
                        NormalizedFinding(
                            tool="semgrep",
                            rule_id=rule_id,
                            severity=severity,
                            file_path=rel,
                            line_start=line_no,
                            line_end=line_no,
                            message=msg,
                            cwe=cwe,
                            code_snippet=stripped[:240],
                            confidence=confidence,
                        )
                    )
    return findings


async def run_semgrep(target_dir: Path, timeout_seconds: int = 90) -> ScannerResult:
    """Run Semgrep CLI when available, otherwise use built-in SAST fallback."""
    binary = shutil.which("semgrep")
    if binary:
        code, stdout, stderr = await run_cli_command(
            [binary, "--config", "auto", "--json", "--quiet", "."],
            cwd=target_dir,
            timeout_seconds=timeout_seconds,
        )
        if code in {0, 1} and stdout.strip():
            return ScannerResult(
                tool="semgrep",
                mode="cli",
                findings=parse_semgrep_json(stdout, target_dir),
            )
        return ScannerResult(
            tool="semgrep",
            mode="builtin_fallback",
            findings=_run_builtin_sast(target_dir),
            error=stderr.strip()[:300] or None,
        )

    return ScannerResult(
        tool="semgrep",
        mode="builtin_fallback",
        findings=_run_builtin_sast(target_dir),
    )
