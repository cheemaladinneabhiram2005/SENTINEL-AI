"""Unified REST API router for all SENTINELAI platform domains."""

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ai_engine.orchestrator.engine import AIOrchestrator
from backend.assets.service import create_asset, list_assets
from backend.audit.service import list_audit_logs, record_audit_event
from backend.authentication.service import (
    authenticate_user,
    create_access_token,
    get_current_user,
    register_client_account,
    register_owner_account,
)
from backend.incident_manager.service import IncidentManagerService
from backend.integrations.service import IntegrationService
from backend.organizations.service import create_organization, list_organizations
from backend.permissions.rbac import require_account_type, require_permission
from backend.reports.service import generate_report, list_reports
from backend.response_engine.service import decide_approval, list_approvals
from backend.security_engine.service import SecurityEngineService
from backend.users.service import create_user, list_users
from backend.vulnerability_manager.service import list_findings, update_finding_status
from database.database import get_db
from database.models import ApprovalRequest, Asset, Incident, IntegrationConfig, Organization, SecurityFinding, User
from database.schemas import (
    AIWorkflowRequest,
    ApprovalDecisionRequest,
    ApprovalRead,
    AssetCreate,
    AssetRead,
    AuditLogRead,
    ClientRegisterRequest,
    FindingRead,
    FindingStatusUpdate,
    IncidentCreate,
    IncidentRead,
    IncidentUpdate,
    IntegrationRead,
    LoginRequest,
    OrganizationCreate,
    OrganizationRead,
    OwnerRegisterRequest,
    ReportCreate,
    ReportRead,
    ScanRequest,
    TokenResponse,
    UserCreate,
    UserRead,
)
from integrations.registry import CONNECTOR_REGISTRY
from security_tools.registry import TOOL_REGISTRY

router = APIRouter(prefix="/api/v1")

security_engine = SecurityEngineService()
incident_manager = IncidentManagerService()
integration_service = IntegrationService()
ai_orchestrator = AIOrchestrator()


# --- Auth (Separate Owner & Client Portals) ---
def _issue_token_response(db: Session, user: User, org: Organization | None = None) -> TokenResponse:
    resolved_org = org or db.query(Organization).filter(Organization.id == user.org_id).first()
    token = create_access_token(
        subject=user.email,
        role=user.role,
        org_id=user.org_id,
        account_type=user.account_type,
    )
    return TokenResponse(
        access_token=token,
        user_email=user.email,
        account_type=user.account_type,
        role=user.role,
        full_name=user.full_name,
        org_id=user.org_id,
        organization_name=resolved_org.name if resolved_org else "",
    )


def _portal_login(db: Session, payload: LoginRequest, expected_account_type: str | None) -> TokenResponse:
    user = authenticate_user(db, payload.email, payload.password, expected_account_type=expected_account_type)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    record_audit_event(
        db,
        user.org_id,
        user.email,
        f"auth.{user.account_type}.login",
        "user",
        str(user.id),
        f"{user.account_type} signed in",
    )
    return _issue_token_response(db, user)


@router.post("/auth/login", response_model=TokenResponse, tags=["auth"])
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    return _portal_login(db, payload, expected_account_type=None)


@router.post("/auth/client/login", response_model=TokenResponse, tags=["auth"])
def client_login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    return _portal_login(db, payload, expected_account_type="client")


@router.post("/auth/owner/login", response_model=TokenResponse, tags=["auth"])
def owner_login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    return _portal_login(db, payload, expected_account_type="owner")


@router.post("/auth/client/register", response_model=TokenResponse, status_code=201, tags=["auth"])
def client_register(payload: ClientRegisterRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user, org = register_client_account(
        db=db,
        full_name=payload.full_name,
        organization_name=payload.organization_name,
        email=payload.email,
        password=payload.password,
    )
    record_audit_event(db, org.id, user.email, "auth.client.registered", "organization", str(org.id), org.name)
    return _issue_token_response(db, user, org=org)


@router.post("/auth/owner/register", response_model=TokenResponse, status_code=201, tags=["auth"])
def owner_register(payload: OwnerRegisterRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user, org = register_owner_account(
        db=db,
        full_name=payload.full_name,
        email=payload.email,
        password=payload.password,
        owner_key=payload.owner_key,
    )
    record_audit_event(db, org.id, user.email, "auth.owner.registered", "user", str(user.id), user.email)
    return _issue_token_response(db, user, org=org)


@router.get("/auth/me", response_model=UserRead, tags=["auth"])
def get_me(current_user: User = Depends(get_current_user)) -> User:
    return current_user


def _scope_org(current_user: User) -> int | None:
    """Owners view cross-tenant telemetry (None); clients are scoped to their own org_id."""
    return None if current_user.account_type == "owner" else current_user.org_id


def _scoped_query(db: Session, model, org_id: int | None):
    query = db.query(model)
    return query.filter(model.org_id == org_id) if org_id is not None else query


# --- Dashboard Overview ---
@router.get("/dashboard/overview", tags=["dashboard"])
def dashboard_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("read")),
) -> dict:
    scoped_org = _scope_org(current_user)
    findings = _scoped_query(db, SecurityFinding, scoped_org).all()
    incidents = _scoped_query(db, Incident, scoped_org).all()
    assets = _scoped_query(db, Asset, scoped_org).all()
    approvals = _scoped_query(db, ApprovalRequest, scoped_org).all()
    integrations = db.query(IntegrationConfig).filter(IntegrationConfig.org_id == current_user.org_id).all()

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    domain_counts: dict[str, int] = {}
    for f in findings:
        sev = f.severity.lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
        domain_counts[f.domain] = domain_counts.get(f.domain, 0) + 1

    avg_risk = round(sum(f.risk_score for f in findings) / len(findings), 1) if findings else 0.0
    return {
        "metrics": {
            "total_assets": len(assets),
            "total_findings": len(findings),
            "critical_findings": severity_counts["critical"],
            "open_incidents": sum(1 for i in incidents if i.status != "resolved"),
            "pending_approvals": sum(1 for a in approvals if a.status == "pending"),
            "connected_integrations": sum(1 for c in integrations if c.status == "connected"),
            "mean_risk_score": avg_risk,
        },
        "severity_breakdown": severity_counts,
        "domain_breakdown": domain_counts,
    }


# --- Organizations, Users, Assets ---
@router.get("/organizations", response_model=list[OrganizationRead], tags=["administration"])
def api_list_orgs(db: Session = Depends(get_db), current_user: User = Depends(require_permission("read"))) -> list:
    if current_user.account_type == "owner":
        return list_organizations(db)
    return db.query(Organization).filter(Organization.id == current_user.org_id).all()


@router.post("/organizations", response_model=OrganizationRead, tags=["administration"])
def api_create_org(
    payload: OrganizationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_account_type("owner")),
):
    org = create_organization(db, payload)
    record_audit_event(db, current_user.org_id, current_user.email, "org.created", "organization", str(org.id), org.name)
    return org


@router.get("/users", response_model=list[UserRead], tags=["administration"])
def api_list_users(db: Session = Depends(get_db), current_user: User = Depends(require_permission("read"))) -> list:
    if current_user.account_type == "owner":
        return db.query(User).order_by(User.id.asc()).all()
    return list_users(db, current_user.org_id)


@router.post("/users", response_model=UserRead, tags=["administration"])
def api_create_user(
    payload: UserCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.account_type != "owner":
        if current_user.role != "client_admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions to create users")
        payload = UserCreate(
            email=payload.email,
            full_name=payload.full_name,
            account_type="client",
            role=payload.role if payload.role in {"client_admin", "analyst", "auditor", "viewer"} else "analyst",
            password=payload.password,
            org_id=current_user.org_id,
        )
    user = create_user(db, payload)
    record_audit_event(db, current_user.org_id, current_user.email, "user.created", "user", str(user.id), user.email)
    return user


@router.get("/assets", response_model=list[AssetRead], tags=["assets"])
def api_list_assets(db: Session = Depends(get_db), current_user: User = Depends(require_permission("read"))) -> list:
    return list_assets(db, _scope_org(current_user))


@router.post("/assets", response_model=AssetRead, tags=["assets"])
def api_create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("scan")),
):
    asset = create_asset(db, current_user.org_id, payload)
    record_audit_event(db, current_user.org_id, current_user.email, "asset.created", "asset", str(asset.id), asset.hostname)
    return asset


# --- Domain Security Scans & Findings ---
@router.get("/security/domains", tags=["security"])
def api_list_domains(_: User = Depends(require_permission("read"))) -> list[str]:
    return sorted(TOOL_REGISTRY.keys())


@router.post("/security/{domain}/scan", response_model=list[FindingRead], tags=["security"])
def api_run_domain_scan(
    domain: str,
    payload: ScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("scan")),
):
    if domain.lower() not in TOOL_REGISTRY:
        raise HTTPException(status_code=404, detail=f"Unknown security domain: {domain}")
    findings = security_engine.run_domain_scan(
        db=db,
        org_id=current_user.org_id,
        domain=domain.lower(),
        target=payload.target,
        asset_id=payload.asset_id,
        options=payload.options,
    )
    record_audit_event(
        db,
        current_user.org_id,
        current_user.email,
        "security.scan",
        domain,
        payload.target,
        f"Generated {len(findings)} finding(s)",
    )
    return findings


@router.get("/findings", response_model=list[FindingRead], tags=["vulnerabilities"])
def api_list_findings(
    domain: str | None = None,
    severity: str | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("read")),
) -> list:
    return list_findings(db, _scope_org(current_user), domain=domain, severity=severity)


@router.patch("/findings/{finding_id}", response_model=FindingRead, tags=["vulnerabilities"])
def api_update_finding(
    finding_id: int,
    payload: FindingStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incident:write")),
):
    updated = update_finding_status(db, _scope_org(current_user), finding_id, payload.status)
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")
    record_audit_event(db, current_user.org_id, current_user.email, "finding.updated", "finding", str(finding_id), payload.status)
    return updated


# --- Incidents ---
@router.get("/incidents", response_model=list[IncidentRead], tags=["incidents"])
def api_list_incidents(db: Session = Depends(get_db), current_user: User = Depends(require_permission("read"))) -> list:
    return incident_manager.list_incidents(db, _scope_org(current_user))


@router.post("/incidents", response_model=IncidentRead, tags=["incidents"])
def api_create_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incident:write")),
):
    incident = incident_manager.create_incident(db, current_user.org_id, payload)
    record_audit_event(db, current_user.org_id, current_user.email, "incident.created", "incident", str(incident.id), incident.title)
    return incident


@router.patch("/incidents/{incident_id}", response_model=IncidentRead, tags=["incidents"])
def api_update_incident(
    incident_id: int,
    payload: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incident:write")),
):
    incident = incident_manager.update_incident(db, _scope_org(current_user), incident_id, payload)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    record_audit_event(db, current_user.org_id, current_user.email, "incident.updated", "incident", str(incident_id), str(payload.model_dump(exclude_none=True)))
    return incident


# --- AI Engine & Human Approvals ---
@router.post("/ai/workflows/run", tags=["ai_engine"])
def api_run_ai_workflow(
    payload: AIWorkflowRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:run")),
) -> dict:
    trace = ai_orchestrator.run_workflow(workflow=payload.workflow, target=payload.target, context=payload.context)
    for action in trace.gated_actions:
        if action["requires_approval"]:
            db.add(
                ApprovalRequest(
                    org_id=current_user.org_id,
                    incident_id=payload.incident_id,
                    action_type=action["action_type"],
                    target=action["target"],
                    risk_level=action["risk_level"],
                    rationale=action["reason"],
                    status="pending",
                )
            )
    db.commit()
    record_audit_event(db, current_user.org_id, current_user.email, "ai.workflow.run", payload.workflow, payload.target, trace.summary)
    return trace.to_dict()


@router.get("/approvals", response_model=list[ApprovalRead], tags=["response"])
def api_list_approvals(db: Session = Depends(get_db), current_user: User = Depends(require_permission("read"))) -> list:
    return list_approvals(db, _scope_org(current_user))


@router.post("/approvals/{approval_id}/decide", response_model=ApprovalRead, tags=["response"])
def api_decide_approval(
    approval_id: int,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("approval:decide")),
):
    req = decide_approval(db, _scope_org(current_user), approval_id, payload.decision, current_user.email)
    if not req:
        raise HTTPException(status_code=404, detail="Approval request not found")
    record_audit_event(
        db,
        current_user.org_id,
        current_user.email,
        f"approval.{payload.decision}",
        "approval",
        str(approval_id),
        f"{req.action_type} on {req.target} ({payload.note})",
    )
    return req


# --- Integrations ---
@router.get("/integrations", response_model=list[IntegrationRead], tags=["integrations"])
def api_list_integrations(db: Session = Depends(get_db), current_user: User = Depends(require_permission("read"))) -> list:
    return integration_service.list_integrations(db, current_user.org_id)


@router.post("/integrations/{provider}/sync", tags=["integrations"])
def api_sync_integration(
    provider: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("integration:sync")),
) -> dict:
    if provider.lower() not in CONNECTOR_REGISTRY:
        raise HTTPException(status_code=404, detail=f"Unknown integration provider: {provider}")
    result = integration_service.sync_provider(db, current_user.org_id, provider.lower())
    record_audit_event(
        db,
        current_user.org_id,
        current_user.email,
        "integration.sync",
        "integration",
        provider,
        f"Ingested {result['events_ingested']} event(s)",
    )
    return result


# --- Reports & Audit ---
@router.get("/reports", response_model=list[ReportRead], tags=["reports"])
def api_list_reports(db: Session = Depends(get_db), current_user: User = Depends(require_permission("read"))) -> list:
    return list_reports(db, _scope_org(current_user))


@router.post("/reports", response_model=ReportRead, tags=["reports"])
def api_generate_report(
    payload: ReportCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("report:write")),
):
    record = generate_report(
        db=db,
        org_id=current_user.org_id,
        title=payload.title,
        report_type=payload.report_type,
        fmt=payload.format,
        created_by=current_user.email,
    )
    record_audit_event(db, current_user.org_id, current_user.email, "report.generated", "report", str(record.id), record.file_path)
    return record


@router.get("/reports/{report_id}/download", tags=["reports"])
def api_download_report(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("read")),
):
    reports = {r.id: r for r in list_reports(db, _scope_org(current_user))}
    record = reports.get(report_id)
    if not record or not Path(record.file_path).exists():
        raise HTTPException(status_code=404, detail="Report file not found")
    return FileResponse(path=record.file_path, filename=Path(record.file_path).name)


@router.get("/audit", response_model=list[AuditLogRead], tags=["audit"])
def api_list_audit(db: Session = Depends(get_db), current_user: User = Depends(require_permission("read"))) -> list:
    return list_audit_logs(db, _scope_org(current_user))
