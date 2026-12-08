"""Shared scanner abstractions, severity normalization, and safe CLI helpers."""

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    ".next",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "tmp_scans",
    "dist",
    "build",
}

_SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": "CRITICAL",
    "ERROR": "HIGH",
    "HIGH": "HIGH",
    "WARNING": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "INFO": "INFO",
    "LOW": "LOW",
    "STYLE": "LOW",
}

_NOISE_PATH_SEGMENTS = {
    "test",
    "tests",
    "__tests__",
    "fixture",
    "fixtures",
    "mock",
    "mocks",
    "doc",
    "docs",
}
_NOISE_FILE_SUFFIXES = (".lock", ".md", ".rst", ".example", ".sample", ".template")
_NOISE_FILENAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "pipfile.lock",
}


@dataclass
class NormalizedFinding:
    """Unified finding schema across Semgrep, Trivy, and Hadolint."""

    tool: str
    rule_id: str
    severity: str
    file_path: str
    line_start: int
    line_end: int
    message: str
    cwe: str | None = None
    code_snippet: str | None = None
    confidence: float = 0.85


@dataclass
class ScannerResult:
    """Outcome from running a single static security scanner."""

    tool: str
    mode: str  # cli | builtin_fallback
    findings: list[NormalizedFinding] = field(default_factory=list)
    error: str | None = None


def normalize_severity(raw: str) -> str:
    """Map tool-specific severity labels onto CRITICAL|HIGH|MEDIUM|LOW|INFO."""
    return _SEVERITY_MAP.get(raw.strip().upper(), "MEDIUM")


def is_noise_path_for_secrets(rel_path: str) -> bool:
    """Return True for test, fixture, mock, lockfile, and documentation paths."""
    normalized = rel_path.replace("\\", "/").lstrip("./").lower()
    parts = [p for p in normalized.split("/") if p]
    if any(part in _NOISE_PATH_SEGMENTS for part in parts[:-1]):
        return True
    filename = parts[-1] if parts else normalized
    if filename in _NOISE_FILENAMES:
        return True
    return filename.endswith(_NOISE_FILE_SUFFIXES)


def canonical_finding_category(rule_id: str, message: str = "") -> str:
    """Normalize rule IDs onto a canonical vulnerability category taxonomy."""
    rid = rule_id.lower()
    msg = message.lower()

    if "sql" in rid or "sqli" in rid or "formatted-sql" in rid:
        return "sqli"
    if "secret" in rid or "api-key" in rid or "dl3059" in rid:
        return "secret"
    if "dl3007" in rid or "docker_base_tag" in rid:
        return "docker_base_tag"
    if "dl3020" in rid or "docker_add" in rid:
        return "docker_add"
    if "ckv_docker_3" in rid or "docker_root" in rid or "non-root" in msg:
        return "docker_root_user"
    if "subprocess" in rid or "eval" in rid or "cmd" in rid or "pickle" in rid:
        return "cmd_injection"
    if "cve-" in rid or "vulnerable_dep" in rid or "vuln" in rid:
        return "vulnerable_dep"
    if "infra" in rid or "compose" in rid or "trust" in rid or "0.0.0.0" in msg or "tls" in rid:
        return "infra_misconfig"
    if "auth" in rid or "access" in rid:
        return "auth_missing"
    if "timeout" in rid or "perf" in rid or "n+1" in rid or "reliability" in rid:
        return "perf_reliability"
    return rid


def iter_target_files(
    target_dir: Path,
    suffixes: Iterable[str] | None = None,
    filenames: Iterable[str] | None = None,
) -> list[Path]:
    """Walk target_dir safely while skipping vendor, cache, and virtualenv dirs."""
    suffix_set = {s.lower() for s in suffixes} if suffixes else None
    name_set = {n.lower() for n in filenames} if filenames else None
    matched: list[Path] = []

    for path in target_dir.rglob("*"):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if suffix_set and path.suffix.lower() in suffix_set:
            matched.append(path)
        elif name_set and (
            path.name.lower() in name_set or path.name.lower().startswith("dockerfile")
        ):
            matched.append(path)
    return sorted(matched)


def to_relative_posix(path: Path, root: Path) -> str:
    """Format file path relative to root using POSIX separators."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


async def run_cli_command(
    cmd: list[str],
    cwd: Path,
    timeout_seconds: int = 90,
) -> tuple[int, str, str]:
    """Execute a scanner subprocess safely without a shell."""
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout_seconds,
        )
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, "", f"Scanner timed out after {timeout_seconds}s"

    return (
        proc.returncode or 0,
        stdout_b.decode("utf-8", errors="replace"),
        stderr_b.decode("utf-8", errors="replace"),
    )
