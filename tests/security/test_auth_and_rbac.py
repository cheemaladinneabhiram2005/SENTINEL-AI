"""Security tests for separate Owner/Client portals, registration, JWT integrity, and RBAC."""


def test_unauthenticated_access_rejected(client):
    res = client.get("/api/v1/dashboard/overview")
    assert res.status_code == 401


def test_rbac_blocks_auditor_from_running_scans_and_approvals(client):
    login = client.post(
        "/api/v1/auth/client/login",
        json={"email": "auditor@acmecorp.io", "password": "Auditor@2026"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    read_res = client.get("/api/v1/findings", headers=headers)
    assert read_res.status_code == 200

    scan_res = client.post("/api/v1/security/soc/scan", json={"target": "10.0.0.1"}, headers=headers)
    assert scan_res.status_code == 403


def test_owner_and_client_portals_are_strictly_separated(client):
    # Owner cannot log in through the client portal
    bad_client = client.post(
        "/api/v1/auth/client/login",
        json={"email": "owner@sentinelai.io", "password": "Owner@2026"},
    )
    assert bad_client.status_code == 403

    # Client cannot log in through the owner portal
    bad_owner = client.post(
        "/api/v1/auth/owner/login",
        json={"email": "client@acmecorp.io", "password": "Client@2026"},
    )
    assert bad_owner.status_code == 403


def test_client_self_registration_and_tenant_isolation(client):
    reg = client.post(
        "/api/v1/auth/client/register",
        json={
            "full_name": "Dana Sterling",
            "organization_name": "Nova Cyber FinTech",
            "email": "dana@novacyber.io",
            "password": "NovaPassword@2026",
        },
    )
    assert reg.status_code == 201
    body = reg.json()
    assert body["account_type"] == "client"
    assert body["role"] == "client_admin"
    assert body["organization_name"] == "Nova Cyber FinTech"

    headers = {"Authorization": f"Bearer {body['access_token']}"}
    orgs = client.get("/api/v1/organizations", headers=headers).json()
    assert len(orgs) == 1
    assert orgs[0]["name"] == "Nova Cyber FinTech"

    overview = client.get("/api/v1/dashboard/overview", headers=headers).json()
    assert overview["metrics"]["connected_integrations"] == 10
    assert overview["metrics"]["total_findings"] == 0


def test_owner_registration_requires_valid_key_and_sees_all_orgs(client):
    bad_reg = client.post(
        "/api/v1/auth/owner/register",
        json={
            "full_name": "Unauthorized User",
            "email": "intruder@example.com",
            "password": "Password123",
            "owner_key": "WRONG-KEY",
        },
    )
    assert bad_reg.status_code == 403

    ok_reg = client.post(
        "/api/v1/auth/owner/register",
        json={
            "full_name": "Elena Vance",
            "email": "elena.owner@sentinelai.io",
            "password": "OwnerSecret@2026",
            "owner_key": "SENTINEL-OWNER-2026",
        },
    )
    assert ok_reg.status_code == 201
    data = ok_reg.json()
    assert data["account_type"] == "owner"

    headers = {"Authorization": f"Bearer {data['access_token']}"}
    orgs = client.get("/api/v1/organizations", headers=headers).json()
    assert len(orgs) >= 2
