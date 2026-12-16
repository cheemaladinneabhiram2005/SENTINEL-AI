"""Pydantic v2 request and response schemas for SENTINELAI."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ORMModel(BaseModel):
    """Base schema configured to serialize SQLAlchemy ORM models."""

    model_config = ConfigDict(from_attributes=True)


class HealthStatus(BaseModel):
    """Service health response."""

    status: str
    service: str = "SENTINELAI"
    version: str = "0.1.0"


class LoginRequest(BaseModel):
    """User login credentials."""

    email: str
    password: str


class ClientRegisterRequest(BaseModel):
    """Self-service client organization and user registration."""

    full_name: str = Field(..., min_length=2, max_length=120)
    organization_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)


class OwnerRegisterRequest(BaseModel):
    """Platform owner registration gated by an owner registration key."""

    full_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)
    owner_key: str = Field(..., min_length=4, max_length=128)


class TokenResponse(BaseModel):
    """JWT authentication token response."""

    access_token: str
    token_type: str = "bearer"
    user_email: str
    account_type: str
    role: str
    full_name: str
    org_id: int
    organization_name: str = ""


class OrganizationCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    slug: str = Field(..., min_length=2, max_length=120)
    tier: str = "enterprise"


class OrganizationRead(ORMModel):
    id: int
    name: str
    slug: str
    tier: str
    created_at: datetime


class UserCreate(BaseModel):
    email: str
    full_name: str
    account_type: str = "client"
    role: str = "analyst"
    password: str = Field(..., min_length=6)
    org_id: int = 1


class UserRead(ORMModel):
    id: int
    org_id: int
    email: str
    full_name: str
    account_type: str
    role: str
    is_active: bool
    created_at: datetime


class AssetCreate(BaseModel):
    hostname: str
    ip_address: str
    asset_type: str = "server"
    environment: str = "production"
    criticality: str = "high"


class AssetRead(ORMModel):
    id: int
    org_id: int
    hostname: str
    ip_address: str
    asset_type: str
    environment: str
    criticality: str
    status: str
    created_at: datetime


class FindingRead(ORMModel):
    id: int
    org_id: int
    asset_id: int | None
    domain: str
    title: str
    severity: str
    status: str
    source_tool: str
    description: str
    evidence_json: str
    cvss_score: float
    risk_score: float
    confidence: float
    cve_id: str | None
    created_at: datetime


class FindingStatusUpdate(BaseModel):
    status: str


class ScanRequest(BaseModel):
    """Request to run a domain-specific security tool scan."""

    target: str = Field(..., min_length=1)
    asset_id: int | None = None
    options: dict[str, Any] = Field(default_factory=dict)


class IncidentCreate(BaseModel):
    title: str
    severity: str = "high"
    category: str = "soc_alert"
    summary: str = ""
    assigned_to: str = "soc-triage"


class IncidentUpdate(BaseModel):
    status: str | None = None
    severity: str | None = None
    assigned_to: str | None = None


class IncidentRead(ORMModel):
    id: int
    org_id: int
    title: str
    severity: str
    status: str
    category: str
    summary: str
    ai_analysis: str
    assigned_to: str
    created_at: datetime
    updated_at: datetime


class AIWorkflowRequest(BaseModel):
    """Trigger an AI workflow against a target, incident, or finding payload."""

    workflow: str = "incident_triage"
    target: str = "prod-web-01"
    context: dict[str, Any] = Field(default_factory=dict)
    incident_id: int | None = None


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(approved|rejected)$")
    note: str = ""


class ApprovalRead(ORMModel):
    id: int
    org_id: int
    incident_id: int | None
    action_type: str
    target: str
    risk_level: str
    rationale: str
    status: str
    decided_by: str | None
    created_at: datetime
    decided_at: datetime | None


class IntegrationRead(ORMModel):
    id: int
    org_id: int
    provider: str
    name: str
    endpoint_url: str
    status: str
    config_json: str
    last_sync_at: datetime | None


class AuditLogRead(ORMModel):
    id: int
    org_id: int
    actor_email: str
    action: str
    resource_type: str
    resource_id: str
    details: str
    created_at: datetime


class ReportCreate(BaseModel):
    title: str = "Executive Security Posture Report"
    report_type: str = "executive_summary"
    format: str = "markdown"


class ReportRead(ORMModel):
    id: int
    org_id: int
    title: str
    report_type: str
    format: str
    file_path: str
    created_by: str
    created_at: datetime
