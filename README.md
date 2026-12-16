# SENTINELAI

Modular AI-driven Security Operations, VAPT, Threat Intelligence, Incident Response, and Governance Platform.

## Project Structure

- `frontend/` — Web UI organized by security domain (`soc/`, `vapt/`, `web_security/`, `cloud_security/`, `endpoint_security/`, `malware_analysis/`, `forensics/`, `threat_intelligence/`, `incident_response/`, `vulnerability_management/`, `reports/`, `integrations/`, `administration/`, `audit/`).
- `backend/` — FastAPI application, API routers, auth/RBAC, asset & incident management, response engine, and reporting.
- `ai_engine/` — Multi-agent orchestration, workflows, prompts, evidence validation, risk assessment, and human-in-the-loop approvals.
- `security_tools/` — Domain wrappers and execution modules for SOC, network, VAPT, web, cloud, endpoint, malware, threat intel, and forensics.
- `integrations/` — Connectors for Wazuh, Splunk, QRadar, Microsoft Defender, CrowdStrike, FortiGate, Nmap, OWASP ZAP, Prowler, and VirusTotal.
- `database/` — SQLAlchemy models, Pydantic schemas, database session setup, and migrations.
- `reports/` — Generated assessment and incident reports.
- `tests/` — Unit, integration, AI workflow, security, and end-to-end tests.
- `docker/`, `docs/`, `scripts/` — Container configs, documentation, and operational scripts.

## Quickstart

### Backend

```bash
python -m venv .venv
# Activate the virtual environment, then:
pip install -r requirements.txt
cp .env.example .env
uvicorn backend.main:app --reload
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

### Docker Compose

```bash
docker compose up --build
```
