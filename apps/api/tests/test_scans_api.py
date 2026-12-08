"""End-to-end API tests for manual scan workflow and metrics."""

import pytest


@pytest.mark.asyncio
async def test_manual_scan_and_detail_endpoints(client, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("shutil.which", lambda _: None)

    health = await client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    resp = await client.post(
        "/api/v1/scans/manual",
        json={
            "repository": "Ducbao1309/demo-vulnerable-app",
            "pr_number": 12,
            "pr_title": "Test vulnerable PR",
            "files": {
                "vulnerable.py": 'eval(user_input)\nAPI_KEY = "sk-proj1234567890abcdef123456"\n',
                "Dockerfile": "FROM python:latest\nRUN apt-get install -y curl\n",
            },
            "wait": True,
        },
    )
    assert resp.status_code == 201
    payload = resp.json()
    scan = payload["scan"]
    assert scan["status"] == "completed"
    assert scan["findings_count"] >= 3
    assert scan["security_score"] < 100.0

    scan_id = scan["id"]
    detail = await client.get(f"/api/v1/scans/{scan_id}")
    assert detail.status_code == 200
    assert len(detail.json()["findings"]) == scan["findings_count"]

    listing = await client.get("/api/v1/scans")
    assert listing.status_code == 200
    assert any(item["id"] == scan_id for item in listing.json())

    metrics = await client.get("/metrics")
    assert metrics.status_code == 200
    assert "devsecops_scans_total" in metrics.text
