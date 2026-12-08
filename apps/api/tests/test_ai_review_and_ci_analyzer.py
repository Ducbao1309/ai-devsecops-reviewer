"""Tests for diff slicing, AegisGate AI PR Review, GitHub inline comments, and CI Log Analyzer."""

import hashlib
import hmac
import json

import pytest

from app.db.models import SecurityFinding
from app.services.ai.aegis_client import AegisCompletionResult
from app.services.ai.ci_log_analyzer import trim_ci_error_log
from app.services.ai.diff_slicer import parse_unified_diff, slice_diff_for_finding
from app.services.ai.pr_reviewer import review_findings_with_ai
from app.services.github.pr_commenter import build_pr_review_payload


def _sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


SAMPLE_DIFF = """diff --git a/app/auth.py b/app/auth.py
index 1111111..2222222 100644
--- a/app/auth.py
+++ b/app/auth.py
@@ -10,2 +10,5 @@ def get_user(db, username):
     query = "SELECT id FROM users"
+    return db.execute(f"SELECT * FROM users WHERE name = '{username}'")
+
+def run_shell(cmd):
+    return subprocess.run(cmd, shell=True)
"""


def test_diff_slicer_extracts_changed_lines_and_hunk():
    patches = parse_unified_diff(SAMPLE_DIFF)
    assert "app/auth.py" in patches
    assert 11 in patches["app/auth.py"].changed_lines
    assert 14 in patches["app/auth.py"].changed_lines

    sliced = slice_diff_for_finding(patches, "app/auth.py", 11, 11)
    assert "db.execute" in sliced
    assert "@@ -10,2 +10,5 @@" in sliced


@pytest.mark.asyncio
async def test_ai_pr_reviewer_and_inline_comment_builder():
    class FakeAegisClient:
        is_configured = True

        async def chat(self, messages, *, temperature=0.1, max_tokens=700):
            return AegisCompletionResult(
                content=json.dumps(
                    {
                        "explanation": "String interpolation in SQL execute allows SQL injection.",
                        "patch_suggestion": (
                            'db.execute("SELECT * FROM users WHERE name = ?", (username,))'
                        ),
                    }
                ),
                provider="gemini",
                model="gemini-3.5-flash-lite",
                cache_status="MISS",
                cost_usd=0.00012,
                saved_usd=0.0,
                pii_redacted="none",
                used_gateway=True,
            )

    findings = [
        SecurityFinding(
            scan_id="scan-1",
            tool="semgrep",
            rule_id="python.security.sql-injection",
            severity="CRITICAL",
            file_path="app/auth.py",
            line_start=11,
            line_end=11,
            message="SQL injection risk",
            cwe="CWE-89",
        ),
        SecurityFinding(
            scan_id="scan-1",
            tool="hadolint",
            rule_id="DL3007",
            severity="MEDIUM",
            file_path="Dockerfile",
            line_start=1,
            line_end=1,
            message="Avoid latest tag",
        ),
    ]

    summary = await review_findings_with_ai(
        findings, diff_text=SAMPLE_DIFF, client=FakeAegisClient()
    )
    assert summary.mode == "aegisgate"
    assert summary.reviewed_count == 2
    assert summary.providers_used == ["gemini"]
    assert "SQL injection" in (findings[0].ai_explanation or "")

    payload, inline_cnt, summary_cnt = build_pr_review_payload(
        head_sha="deadbeef",
        security_score=68.0,
        findings=findings,
        diff_text=SAMPLE_DIFF,
    )
    assert payload["event"] == "REQUEST_CHANGES"
    assert inline_cnt == 1
    assert summary_cnt == 1
    assert payload["comments"][0]["path"] == "app/auth.py"
    assert payload["comments"][0]["line"] == 11


def test_ci_log_trimmer_extracts_error_context_only():
    noise = "\n".join(f"INFO step {i}: installing ok" for i in range(100))
    raw_log = (
        f"{noise}\nFAILED tests/test_auth.py::test_login - "
        "AssertionError: 401 != 200\nexit code 1"
    )
    excerpt = trim_ci_error_log(raw_log)
    assert "AssertionError: 401 != 200" in excerpt
    assert "INFO step 0" not in excerpt


@pytest.mark.asyncio
async def test_manual_review_and_ci_log_endpoints(client, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("shutil.which", lambda _: None)

    scan_resp = await client.post(
        "/api/v1/scans/manual",
        json={
            "repository": "Ducbao1309/03-ai-docflow-sme",
            "pr_number": 3,
            "files": {"app/auth.py": 'eval(input("cmd"))\n'},
            "diff_text": (
                "diff --git a/app/auth.py b/app/auth.py\n"
                "--- a/app/auth.py\n+++ b/app/auth.py\n@@ -1,0 +1,1 @@\n"
                '+eval(input("cmd"))\n'
            ),
            "wait": True,
        },
    )
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    scan_id = scan_data["scan"]["id"]
    assert scan_data["scan"]["ai_review_status"].startswith("completed:")
    assert scan_data["findings"][0]["ai_explanation"]
    assert scan_data["findings"][0]["ai_patch_suggestion"]

    review_resp = await client.post(
        f"/api/v1/scans/{scan_id}/review",
        json={
            "diff_text": (
                "diff --git a/app/auth.py b/app/auth.py\n"
                "--- a/app/auth.py\n+++ b/app/auth.py\n@@ -1,0 +1,1 @@\n"
                '+eval(input("cmd"))\n'
            )
        },
    )
    assert review_resp.status_code == 200
    assert review_resp.json()["pr_review"]["inline_comments_count"] == 1

    ci_resp = await client.post(
        "/api/v1/ci-logs/analyze",
        json={
            "repository": "Ducbao1309/03-ai-docflow-sme",
            "branch": "main",
            "commit_sha": "abc1234",
            "raw_log": (
                "Step 1 OK\nModuleNotFoundError: No module named 'pymupdf'\n"
                "Error: Process completed with exit code 1."
            ),
            "recent_commits": [
                {"sha": "abc1234", "message": "feat: add PDF splitter", "author": "Ducbao1309"}
            ],
        },
    )
    assert ci_resp.status_code == 201
    ci_data = ci_resp.json()
    assert ci_data["suspected_commit_sha"] == "abc1234"
    assert "pyproject.toml" in ci_data["suggested_fix"]

    wf_payload = json.dumps(
        {
            "action": "completed",
            "repository": {"full_name": "Ducbao1309/03-ai-docflow-sme"},
            "workflow_run": {
                "name": "CI Pipeline",
                "conclusion": "failure",
                "head_branch": "main",
                "head_sha": "def5678",
                "html_url": "https://github.com/Ducbao1309/03-ai-docflow-sme/actions/runs/1",
                "head_commit": {
                    "message": "fix: update ruff config",
                    "author": {"name": "Ducbao1309"},
                },
            },
        }
    ).encode("utf-8")
    wh_resp = await client.post(
        "/webhooks/github",
        content=wf_payload,
        headers={
            "X-GitHub-Event": "workflow_run",
            "X-Hub-Signature-256": _sign(wf_payload, "test_webhook_secret"),
        },
    )
    assert wh_resp.status_code == 200
    assert wh_resp.json()["status"] == "analyzed"
