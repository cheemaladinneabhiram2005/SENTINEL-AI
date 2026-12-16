"""End-to-end test: scan -> AI workflow -> human approval decision -> report generation -> audit trail."""


def test_end_to_end_security_lifecycle(client):
    login = client.post(
        "/api/v1/auth/client/login",
        json={"email": "client@acmecorp.io", "password": "Client@2026"},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    scan = client.post("/api/v1/security/vapt/scan", json={"target": "10.24.1.15"}, headers=headers)
    assert scan.status_code == 200
    assert len(scan.json()) >= 1

    ai_run = client.post(
        "/api/v1/ai/workflows/run",
        json={"workflow": "incident_triage", "target": "10.24.1.15"},
        headers=headers,
    )
    assert ai_run.status_code == 200
    assert "Workflow 'incident_triage'" in ai_run.json()["summary"]

    approvals = client.get("/api/v1/approvals", headers=headers).json()
    pending = next(a for a in approvals if a["status"] == "pending")
    decision = client.post(
        f"/api/v1/approvals/{pending['id']}/decide",
        json={"decision": "approved", "note": "Verified in E2E test"},
        headers=headers,
    )
    assert decision.status_code == 200
    assert decision.json()["status"] == "approved"

    report = client.post(
        "/api/v1/reports",
        json={"title": "E2E Verification Report", "report_type": "e2e", "format": "markdown"},
        headers=headers,
    )
    assert report.status_code == 200
    assert report.json()["file_path"].endswith(".md")

    audit = client.get("/api/v1/audit", headers=headers)
    assert audit.status_code == 200
    assert any(entry["action"] == "report.generated" for entry in audit.json())
