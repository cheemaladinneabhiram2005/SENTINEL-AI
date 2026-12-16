"""Baseline dataset seeding across all security domains, Owner, and Client portals."""

import json
import os
from pathlib import Path

from sqlalchemy.orm import Session

from backend.authentication.service import hash_password
from database.models import (
    ApprovalRequest,
    Asset,
    AuditLog,
    Incident,
    IntegrationConfig,
    Organization,
    ReportRecord,
    SecurityFinding,
    User,
)
from integrations.registry import CONNECTOR_REGISTRY


def seed_demo_data(db: Session) -> None:
    """Populate platform owner org, client org, users, assets, findings across all domains, incidents, and reports."""
    if db.query(Organization).first() is not None:
        return

    platform_org = Organization(name="SENTINELAI Platform", slug="sentinelai-platform", tier="owner")
    client_org = Organization(name="Acme Global Corp", slug="acme-global", tier="client")
    db.add_all([platform_org, client_org])
    db.flush()

    users = [
        User(
            org_id=platform_org.id,
            email="owner@sentinelai.io",
            full_name="Avery Mercer (Platform Owner)",
            account_type="owner",
            role="admin",
            hashed_password=hash_password("Owner@2026"),
        ),
        User(
            org_id=client_org.id,
            email="client@acmecorp.io",
            full_name="Jordan Vance (Client Admin)",
            account_type="client",
            role="client_admin",
            hashed_password=hash_password("Client@2026"),
        ),
        User(
            org_id=client_org.id,
            email="auditor@acmecorp.io",
            full_name="Morgan Reyes (Compliance Auditor)",
            account_type="client",
            role="auditor",
            hashed_password=hash_password("Auditor@2026"),
        ),
    ]
    db.add_all(users)

    assets = [
        Asset(org_id=client_org.id, hostname="prod-api-gw-01", ip_address="10.24.1.15", asset_type="api_gateway", environment="production", criticality="critical"),
        Asset(org_id=client_org.id, hostname="fin-db-primary", ip_address="10.24.4.80", asset_type="database", environment="production", criticality="critical"),
        Asset(org_id=client_org.id, hostname="aws-prod-iam", ip_address="cloud://aws-us-east-1", asset_type="cloud_account", environment="production", criticality="high"),
        Asset(org_id=client_org.id, hostname="wkst-eng-042", ip_address="10.30.12.42", asset_type="endpoint", environment="corporate", criticality="medium"),
        Asset(org_id=client_org.id, hostname="app.acmecorp.io", ip_address="203.0.113.24", asset_type="web_app", environment="production", criticality="high"),
    ]
    db.add_all(assets)
    db.flush()

    findings = [
        SecurityFinding(
            org_id=client_org.id,
            asset_id=assets[0].id,
            domain="soc",
            title="SSH brute-force & periodic outbound TLS C2 beacon on prod-api-gw-01",
            severity="high",
            status="investigating",
            source_tool="wazuh",
            description="Wazuh correlated 42 failed SSH logins followed by 60s periodic TLS beacons to 185.220.101.45.",
            evidence_json=json.dumps({"log_excerpt": "rule.id=5710 srcip=185.220.101.45", "ioc": "185.220.101.45"}),
            cvss_score=7.8,
            risk_score=81.4,
            confidence=0.90,
        ),
        SecurityFinding(
            org_id=client_org.id,
            asset_id=assets[0].id,
            domain="vapt",
            title="Exploitable XZ/OpenSSH dependency exposure on edge gateway",
            severity="critical",
            status="open",
            source_tool="sentinel-vapt-prober",
            description="Edge gateway responds with vulnerable library version and weak TLS cipher suite.",
            evidence_json=json.dumps({"cve": "CVE-2024-3094", "port_banner": "10.24.1.15:443"}),
            cvss_score=9.1,
            risk_score=92.4,
            confidence=0.90,
            cve_id="CVE-2024-3094",
        ),
        SecurityFinding(
            org_id=client_org.id,
            asset_id=assets[4].id,
            domain="web_security",
            title="Missing Content-Security-Policy & reflected XSS vector in /search",
            severity="high",
            status="open",
            source_tool="zap",
            description="OWASP ZAP detected unescaped query reflection and missing CSP security headers.",
            evidence_json=json.dumps({"http_trace": "GET /search?q=<svg/onload=1> -> 200 OK"}),
            cvss_score=7.4,
            risk_score=74.2,
            confidence=0.84,
        ),
        SecurityFinding(
            org_id=client_org.id,
            asset_id=assets[2].id,
            domain="cloud_security",
            title="Over-privileged IAM role & public S3 policy in aws-prod-iam",
            severity="critical",
            status="open",
            source_tool="prowler",
            description="Wildcard AdministratorAccess attached to automation role and public bucket ACL detected.",
            evidence_json=json.dumps({"log_excerpt": "iam=AdministratorAccess bucket_acl=public-read"}),
            cvss_score=9.0,
            risk_score=86.5,
            confidence=0.85,
        ),
        SecurityFinding(
            org_id=client_org.id,
            asset_id=assets[3].id,
            domain="endpoint",
            title="Encoded PowerShell execution spawned by winword.exe",
            severity="high",
            status="investigating",
            source_tool="defender",
            description="Behavioral EDR telemetry detected base64-encoded PowerShell payload on wkst-eng-042.",
            evidence_json=json.dumps({"process_hash": "e3b0c44298fc1c149afbf4c8996fb924", "ioc": "185.220.101.45"}),
            cvss_score=8.2,
            risk_score=78.0,
            confidence=0.88,
        ),
        SecurityFinding(
            org_id=client_org.id,
            asset_id=assets[3].id,
            domain="malware",
            title="High-entropy packed loader (Trojan.Dropper) quarantined in Temp",
            severity="critical",
            status="open",
            source_tool="virustotal",
            description="Binary exhibits packed entropy (>7.5) and matched 42/72 AV engines on VirusTotal.",
            evidence_json=json.dumps({"process_hash": "44d88612fea8a8f36de82e1278abb02f", "ioc": "44d88612fea8a8f36de82e1278abb02f"}),
            cvss_score=9.3,
            risk_score=91.0,
            confidence=0.92,
        ),
        SecurityFinding(
            org_id=client_org.id,
            asset_id=assets[3].id,
            domain="forensics",
            title="Unauthorized ScheduledTask persistence artifact (UpdaterSync)",
            severity="high",
            status="open",
            source_tool="sentinel-forensics-collector",
            description="Host artifact timeline indicates persistence task registered under AppData\\Roaming.",
            evidence_json=json.dumps({"log_excerpt": "host=wkst-eng-042 artifact=ScheduledTask\\\\UpdaterSync", "packet_capture": "pcap_ref_01"}),
            cvss_score=8.0,
            risk_score=79.5,
            confidence=0.86,
        ),
        SecurityFinding(
            org_id=client_org.id,
            asset_id=assets[0].id,
            domain="threat_intelligence",
            title="Active C2 IP reputation hit (185.220.101.45) in egress flow",
            severity="high",
            status="open",
            source_tool="sentinel-ti-enricher",
            description="External IP 185.220.101.45 matched high-confidence botnet C2 feed.",
            evidence_json=json.dumps({"ioc": "185.220.101.45", "log_excerpt": "feed=abuse-ch confidence=94"}),
            cvss_score=7.9,
            risk_score=80.2,
            confidence=0.89,
        ),
    ]
    db.add_all(findings)

    incidents = [
        Incident(
            org_id=client_org.id,
            title="Suspected C2 Beacon & Encoded PowerShell on wkst-eng-042",
            severity="critical",
            status="investigating",
            category="endpoint_threat",
            summary="EDR + SIEM correlated encoded PowerShell execution with outbound HTTPS beacons to 185.220.101.45.",
            ai_analysis="AI Orchestrator scored risk=88.5/100 (critical); containment actions gated behind human approval.",
            assigned_to="client@acmecorp.io",
        ),
        Incident(
            org_id=client_org.id,
            title="Public S3 Bucket & Over-Privileged IAM Role in aws-prod-iam",
            severity="high",
            status="open",
            category="cloud_posture",
            summary="Prowler flagged wildcard AdministratorAccess role paired with public-read bucket policy.",
            ai_analysis="AI Risk Assessor prioritized immediate IAM key review and bucket ACL lockdown.",
            assigned_to="client@acmecorp.io",
        ),
    ]
    db.add_all(incidents)
    db.flush()

    approvals = [
        ApprovalRequest(
            org_id=client_org.id,
            incident_id=incidents[0].id,
            action_type="isolate_host",
            target="wkst-eng-042",
            risk_level="critical",
            rationale="Active C2 beacon correlated with suspicious PowerShell execution; host isolation recommended.",
            status="pending",
        ),
        ApprovalRequest(
            org_id=client_org.id,
            incident_id=incidents[0].id,
            action_type="block_ip",
            target="185.220.101.45",
            risk_level="high",
            rationale="Block external C2 IP at FortiGate perimeter firewall.",
            status="pending",
        ),
    ]
    db.add_all(approvals)

    for org in (platform_org, client_org):
        for provider, connector in CONNECTOR_REGISTRY.items():
            db.add(
                IntegrationConfig(
                    org_id=org.id,
                    provider=provider,
                    name=connector.display_name,
                    endpoint_url=connector.default_endpoint,
                    status="connected",
                    config_json=json.dumps({"category": connector.category, "mode": "simulated"}),
                )
            )

    reports_dir = Path(os.getenv("REPORTS_DIR", "reports"))
    reports_dir.mkdir(parents=True, exist_ok=True)
    baseline_report = reports_dir / "baseline_posture_report.md"
    baseline_report.write_text(
        "# Acme Global Corp — Baseline Security Posture Report\n\n"
        "- **Total Seeded Findings:** 8 across SOC, VAPT, Web, Cloud, Endpoint, Malware, Forensics, Threat Intel\n"
        "- **Active Incidents:** 2\n"
        "- **Pending Human Approvals:** 2\n",
        encoding="utf-8",
    )
    db.add(
        ReportRecord(
            org_id=client_org.id,
            title="Baseline Security Posture Report",
            report_type="executive_summary",
            format="markdown",
            file_path=str(baseline_report).replace("\\", "/"),
            created_by="system@sentinelai.io",
        )
    )

    db.add_all(
        [
            AuditLog(
                org_id=platform_org.id,
                actor_email="system@sentinelai.io",
                action="platform.seeded",
                resource_type="organization",
                resource_id=str(platform_org.id),
                details="Initialized SENTINELAI Platform Owner enclave and Acme Global Corp client tenant.",
            ),
            AuditLog(
                org_id=client_org.id,
                actor_email="system@sentinelai.io",
                action="tenant.provisioned",
                resource_type="organization",
                resource_id=str(client_org.id),
                details="Provisioned 5 assets, 8 cross-domain findings, 2 incidents, 10 connectors, and baseline report.",
            ),
        ]
    )
    db.commit()
