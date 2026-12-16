# SENTINELAI Architecture

## Overview

SENTINELAI combines a React Security Command Center (`frontend/`), a FastAPI modular monolith (`backend/`), an AI multi-agent orchestration layer (`ai_engine/`), domain security tools (`security_tools/`), external SIEM/EDR/scanner connectors (`integrations/`), and a relational persistence layer (`database/`).

## Request & Triage Flow

1. User authenticates via `/api/v1/auth/login` and receives an HMAC-SHA256 JWT token scoped by organization and RBAC role (`admin`, `analyst`, `auditor`, `viewer`).
2. Domain scans (`/api/v1/security/{domain}/scan`) invoke `security_tools.registry.get_tool(domain)` and pass findings through `ai_engine.evidence_validation.validator.EvidenceValidator` and `ai_engine.risk_assessment.scorer.RiskAssessor`.
3. Incident triage and AI workflows (`/api/v1/ai/workflows/run`) coordinate specialist agents (`SOCAnalystAgent`, `VAPTAgent`, `ThreatIntelAgent`, `ForensicsAgent`) and gate high-impact containment actions behind `ai_engine.human_approval.gate.HumanApprovalGate`.
4. Analysts approve or reject pending containment actions via `/api/v1/approvals/{id}/decide`. All mutations are recorded in `audit_logs`.
