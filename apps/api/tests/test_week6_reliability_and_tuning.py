"""Week 6 tests: noise reduction, dedup, confidence gating, idempotency, quota, & Loki trace."""

import hashlib
import hmac
import json
import logging
from io import StringIO
from pathlib import Path

import pytest

from app.core.logging import JsonLogFormatter, bind_log_context, reset_log_context
from app.db.models import SecurityFinding
from app.services.github.pr_commenter import build_pr_review_payload
from app.services.scanners.runner import run_all_scanners


def _sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


@pytest.mark.asyncio
async def test_path_filtering_dedup_and_new_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr("shutil.which", lambda _: None)

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_billing.py").write_text(
        'MOCK_KEY = "sk-test-mock-1234567890abcdef"\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        'LIVE_KEY = "sk-demo-prod-1234567890abcdef"\n',
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "pyyaml==5.3.1\nrequests==2.28.1\n",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  db:\n    environment:\n      POSTGRES_HOST_AUTH_METHOD: trust\n"
        '    ports:\n      - "0.0.0.0:5432:5432"\n',
        encoding="utf-8",
    )

    summary = await run_all_scanners(tmp_path)
    secret_hits = [f for f in summary.findings if f.file_path == "app.py"]
    test_hits = [f for f in summary.findings if f.file_path.startswith("tests/")]
    dep_hits = [f for f in summary.findings if f.file_path == "requirements.txt"]
    infra_hits = [f for f in summary.findings if f.file_path == "docker-compose.yml"]

    assert len(test_hits) == 0
    assert len(secret_hits) == 1
    assert "corroborated by" in secret_hits[0].message
    assert len(dep_hits) == 2
    assert len(infra_hits) == 2


def test_confidence_gating_and_summary_table():
    diff_text = (
        "--- a/app/api.py\n"
        "+++ b/app/api.py\n"
        "@@ -1,3 +1,4 @@\n"
        "+db.execute(f'SELECT * FROM x WHERE id={y}')\n"
        "+debug_val = eval(raw)\n"
        "+add_helper = True\n"
    )
    findings = [
        SecurityFinding(
            scan_id="s1",
            tool="semgrep",
            rule_id="sqli",
            severity="CRITICAL",
            file_path="app/api.py",
            line_start=1,
            line_end=1,
            message="SQLi",
            confidence=0.95,
        ),
        SecurityFinding(
            scan_id="s1",
            tool="semgrep",
            rule_id="eval-low-conf",
            severity="HIGH",
            file_path="app/api.py",
            line_start=2,
            line_end=2,
            message="Low confidence eval hint",
            confidence=0.60,
        ),
        SecurityFinding(
            scan_id="s1",
            tool="hadolint",
            rule_id="DL3020",
            severity="LOW",
            file_path="app/api.py",
            line_start=3,
            line_end=3,
            message="Use COPY",
            confidence=0.90,
        ),
    ]

    payload, inline_cnt, summary_cnt = build_pr_review_payload(
        head_sha="abc",
        security_score=50.0,
        findings=findings,
        diff_text=diff_text,
    )
    assert inline_cnt == 1
    assert summary_cnt == 2
    assert "PR Summary Table" in payload["body"]
    assert payload["comments"][0]["line"] == 1


@pytest.mark.asyncio
async def test_webhook_idempotency_and_free_quota_guard(client, monkeypatch):
    async def _noop_enqueue(scan_id: str, **kwargs):
        return "mock_queue"

    monkeypatch.setattr("app.api.webhooks.github.enqueue_scan_job", _noop_enqueue)

    payload = json.dumps(
        {
            "action": "opened",
            "number": 9,
            "repository": {"full_name": "freeuser/repo-one", "default_branch": "main"},
            "pull_request": {
                "number": 9,
                "title": "feat: invoice API",
                "head": {"sha": "deadbeef1234"},
            },
        }
    ).encode("utf-8")

    first = await client.post(
        "/webhooks/github",
        content=payload,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": _sign(payload, "test_webhook_secret"),
            "X-GitHub-Delivery": "deliv-1001",
        },
    )
    assert first.status_code == 200
    assert first.json()["status"] == "queued"

    dup_delivery = await client.post(
        "/webhooks/github",
        content=payload,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": _sign(payload, "test_webhook_secret"),
            "X-GitHub-Delivery": "deliv-1001",
        },
    )
    assert dup_delivery.status_code == 200
    assert dup_delivery.json()["status"] == "duplicate_ignored"

    dup_sha = await client.post(
        "/webhooks/github",
        content=payload,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": _sign(payload, "test_webhook_secret"),
            "X-GitHub-Delivery": "deliv-1002",
        },
    )
    assert dup_sha.status_code == 200
    assert dup_sha.json()["reason"] == "commit_sha_already_scanned"

    login = await client.post("/api/v1/auth/demo", json={"username": "freeuser"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    second_repo = await client.post(
        "/api/v1/scans/manual",
        headers=headers,
        json={"repository": "freeuser/repo-two", "files": {"ok.py": "x = 1\n"}, "wait": True},
    )
    assert second_repo.status_code == 201

    third_repo = await client.post(
        "/api/v1/scans/manual",
        headers=headers,
        json={"repository": "freeuser/repo-three", "files": {"ok.py": "x = 1\n"}, "wait": True},
    )
    assert third_repo.status_code == 429

    quota = await client.get("/api/v1/auth/quota", headers=headers)
    assert quota.status_code == 200
    assert quota.json()["quota_exceeded"] is True
    assert quota.json()["warning_banner"] is True


def test_loki_json_formatter_includes_pr_and_delivery_trace():
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonLogFormatter())
    test_logger = logging.getLogger("app.test_loki_trace")
    test_logger.handlers = [handler]
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False

    token = bind_log_context(
        pr_id="Ducbao1309/03-ai-docflow-sme#15",
        delivery_id="gh-deliv-999",
        scan_id="scan-xyz",
    )
    try:
        test_logger.warning("Scanner trivy timed out after 90s")
    finally:
        reset_log_context(token)

    record = json.loads(stream.getvalue().strip())
    assert record["pr_id"] == "Ducbao1309/03-ai-docflow-sme#15"
    assert record["delivery_id"] == "gh-deliv-999"
    assert record["scan_id"] == "scan-xyz"
    assert "timed out" in record["message"]
