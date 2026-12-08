"""Unit tests for Semgrep, Trivy, Hadolint parsers, fallbacks, and score calculation."""

import json
from pathlib import Path

import pytest

from app.services.scanners.hadolint import parse_hadolint_json
from app.services.scanners.runner import compute_security_score, run_all_scanners
from app.services.scanners.semgrep import parse_semgrep_json
from app.services.scanners.trivy import parse_trivy_json


def test_parsers_normalize_cli_json_outputs(tmp_path: Path):
    semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.security.sql-injection",
                    "path": str(tmp_path / "app.py"),
                    "start": {"line": 12},
                    "end": {"line": 12},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Unsanitized SQL query",
                        "lines": 'cur.execute(f"SELECT * FROM u WHERE id={uid}")',
                        "metadata": {"cwe": ["CWE-89"]},
                    },
                }
            ]
        }
    )
    sg = parse_semgrep_json(semgrep_json, tmp_path)
    assert len(sg) == 1
    assert sg[0].severity == "HIGH"
    assert sg[0].cwe == "CWE-89"
    assert sg[0].file_path == "app.py"

    trivy_json = json.dumps(
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-9999",
                            "PkgName": "pyyaml",
                            "InstalledVersion": "5.3",
                            "FixedVersion": "6.0.1",
                            "Severity": "CRITICAL",
                            "Title": "Arbitrary code execution",
                        }
                    ],
                }
            ]
        }
    )
    tv = parse_trivy_json(trivy_json)
    assert len(tv) == 1
    assert tv[0].rule_id == "CVE-2024-9999"
    assert tv[0].severity == "CRITICAL"

    hl_json = json.dumps(
        [{"line": 1, "code": "DL3007", "level": "warning", "message": "Avoid latest tag"}]
    )
    hl = parse_hadolint_json(hl_json, "Dockerfile")
    assert len(hl) == 1
    assert hl[0].rule_id == "DL3007"
    assert hl[0].severity == "MEDIUM"


@pytest.mark.asyncio
async def test_builtin_scanners_detect_code_dep_and_dockerfile_issues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr("shutil.which", lambda _: None)

    (tmp_path / "app.py").write_text(
        'import subprocess\nsubprocess.run("ls", shell=True)\n'
        'cur.execute(f"SELECT * FROM users WHERE name={name}")\n',
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3.1\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text(
        "FROM python:latest\nADD . /app\n",
        encoding="utf-8",
    )

    summary = await run_all_scanners(tmp_path)
    tools_found = {f.tool for f in summary.findings}
    assert {"semgrep", "trivy", "hadolint"} <= tools_found
    assert summary.security_score < 100.0
    assert summary.security_score == compute_security_score(summary.findings)
