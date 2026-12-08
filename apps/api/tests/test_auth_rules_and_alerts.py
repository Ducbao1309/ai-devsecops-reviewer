"""Tests for multi-tenant auth, repo rules, tenant isolation, and alert dispatch."""

import pytest


@pytest.mark.asyncio
async def test_demo_auth_tenant_isolation_and_alert_rules(client):
    login_a = await client.post("/api/v1/auth/demo", json={"username": "alice"})
    assert login_a.status_code == 200
    token_a = login_a.json()["access_token"]
    headers_a = {"Authorization": f"Bearer {token_a}"}

    me = await client.get("/api/v1/auth/me", headers=headers_a)
    assert me.status_code == 200
    assert me.json()["username"] == "alice"

    login_b = await client.post("/api/v1/auth/demo", json={"username": "bob"})
    token_b = login_b.json()["access_token"]
    headers_b = {"Authorization": f"Bearer {token_b}"}

    scan_a = await client.post(
        "/api/v1/scans/manual",
        headers=headers_a,
        json={
            "repository": "alice/payment-api",
            "files": {"app.py": 'eval("1+1")\n'},
            "wait": True,
        },
    )
    assert scan_a.status_code == 201
    scan_id = scan_a.json()["scan"]["id"]

    repos_a = await client.get("/api/v1/repositories", headers=headers_a)
    assert len(repos_a.json()) == 1
    repo_id = repos_a.json()[0]["id"]

    repos_b = await client.get("/api/v1/repositories", headers=headers_b)
    assert repos_b.json() == []

    forbidden_scan = await client.get(f"/api/v1/scans/{scan_id}", headers=headers_b)
    assert forbidden_scan.status_code == 403

    updated = await client.put(
        f"/api/v1/repositories/{repo_id}/settings",
        headers=headers_a,
        json={
            "enabled_scanners": ["semgrep", "hadolint"],
            "min_score_alert": 85.0,
            "alert_on_severities": ["CRITICAL", "HIGH", "MEDIUM"],
            "telegram_chat_id": "123456",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["min_score_alert"] == 85.0
    assert updated.json()["enabled_scanners"] == ["semgrep", "hadolint"]

    test_alert = await client.post(
        f"/api/v1/repositories/{repo_id}/alerts/test",
        headers=headers_a,
    )
    assert test_alert.status_code == 200
    assert test_alert.json()["deliveries"][0]["status"] == "dry_run"

    logs = await client.get("/api/v1/alerts/logs", headers=headers_a)
    assert logs.status_code == 200
    assert len(logs.json()) >= 1
