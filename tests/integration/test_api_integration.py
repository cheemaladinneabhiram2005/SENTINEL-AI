"""Integration tests for REST API endpoints, cross-domain seeding, and owner visibility."""


def test_health_and_seeded_dashboard(client):
    assert client.get("/health").json()["status"] == "healthy"

    login = client.post(
        "/api/v1/auth/client/login",
        json={"email": "client@acmecorp.io", "password": "Client@2026"},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    overview = client.get("/api/v1/dashboard/overview", headers=headers)
    assert overview.status_code == 200
    data = overview.json()
    assert data["metrics"]["total_assets"] >= 5
    assert data["metrics"]["total_findings"] >= 8
    assert data["metrics"]["connected_integrations"] == 10

    expected_domains = {
        "soc",
        "vapt",
        "web_security",
        "cloud_security",
        "endpoint",
        "malware",
        "forensics",
        "threat_intelligence",
    }
    assert expected_domains.issubset(set(data["domain_breakdown"].keys()))
    assert len(client.get("/api/v1/reports", headers=headers).json()) >= 1


def test_owner_sees_populated_platform_data_across_modules(client):
    owner_login = client.post(
        "/api/v1/auth/owner/login",
        json={"email": "owner@sentinelai.io", "password": "Owner@2026"},
    )
    assert owner_login.status_code == 200
    headers = {"Authorization": f"Bearer {owner_login.json()['access_token']}"}

    overview = client.get("/api/v1/dashboard/overview", headers=headers).json()
    assert overview["metrics"]["total_findings"] >= 8
    assert overview["metrics"]["open_incidents"] >= 2
    assert overview["metrics"]["pending_approvals"] >= 2
    assert len(client.get("/api/v1/reports", headers=headers).json()) >= 1
    assert len(client.get("/api/v1/audit", headers=headers).json()) >= 2
