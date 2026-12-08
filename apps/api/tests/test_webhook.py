"""Tests for GitHub Webhook HMAC verification and PR scan queuing."""

import hashlib
import hmac
import json

import pytest


def _sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


@pytest.mark.asyncio
async def test_webhook_rejects_invalid_signature_and_accepts_pr(client, monkeypatch):
    async def _noop_enqueue(scan_id: str, **kwargs):
        return "mock_queue"

    monkeypatch.setattr("app.api.webhooks.github.enqueue_scan_job", _noop_enqueue)

    payload = json.dumps(
        {
            "action": "opened",
            "number": 7,
            "repository": {"full_name": "Ducbao1309/ai-docflow-sme", "default_branch": "main"},
            "pull_request": {
                "number": 7,
                "title": "feat: add invoice OCR endpoint",
                "head": {"sha": "abc1234"},
            },
        }
    ).encode("utf-8")

    bad = await client.post(
        "/webhooks/github",
        content=payload,
        headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=bad"},
    )
    assert bad.status_code == 401

    ping = await client.post(
        "/webhooks/github",
        content=b"{}",
        headers={
            "X-GitHub-Event": "ping",
            "X-Hub-Signature-256": _sign(b"{}", "test_webhook_secret"),
        },
    )
    assert ping.status_code == 200
    assert ping.json()["status"] == "pong"

    ok = await client.post(
        "/webhooks/github",
        content=payload,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": _sign(payload, "test_webhook_secret"),
        },
    )
    assert ok.status_code == 200
    data = ok.json()
    assert data["status"] == "queued"
    assert data["repository"] == "Ducbao1309/ai-docflow-sme"
    assert data["pr_number"] == 7
