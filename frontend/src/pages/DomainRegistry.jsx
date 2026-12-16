import { AdminView } from "../administration/AdminView";
import { AuditView } from "../audit/AuditView";
import { CloudSecurityView } from "../cloud_security/CloudSecurityView";
import { DashboardView } from "../dashboard/DashboardView";
import { EndpointSecurityView } from "../endpoint_security/EndpointSecurityView";
import { ForensicsView } from "../forensics/ForensicsView";
import { IncidentResponseView } from "../incident_response/IncidentResponseView";
import { IntegrationsView } from "../integrations/IntegrationsView";
import { MalwareAnalysisView } from "../malware_analysis/MalwareAnalysisView";
import { ReportsView } from "../reports/ReportsView";
import { SocView } from "../soc/SocView";
import { ThreatIntelView } from "../threat_intelligence/ThreatIntelView";
import { VaptView } from "../vapt/VaptView";
import { VulnerabilityView } from "../vulnerability_management/VulnerabilityView";
import { WebSecurityView } from "../web_security/WebSecurityView";

export const NAV_ITEMS = [
  { id: "dashboard", section: "Command", label: "Executive Dashboard", Component: DashboardView },
  { id: "incidents", section: "Command", label: "Incidents & AI Approvals", Component: IncidentResponseView },
  { id: "vulnerabilities", section: "Command", label: "Vulnerability Mgmt", Component: VulnerabilityView },
  { id: "soc", section: "Security Domains", label: "SOC Operations", Component: SocView },
  { id: "vapt", section: "Security Domains", label: "VAPT & Pen-Testing", Component: VaptView },
  { id: "web_security", section: "Security Domains", label: "Web Security", Component: WebSecurityView },
  { id: "cloud_security", section: "Security Domains", label: "Cloud Security", Component: CloudSecurityView },
  { id: "endpoint", section: "Security Domains", label: "Endpoint (EDR)", Component: EndpointSecurityView },
  { id: "malware", section: "Security Domains", label: "Malware Analysis", Component: MalwareAnalysisView },
  { id: "forensics", section: "Security Domains", label: "Digital Forensics", Component: ForensicsView },
  { id: "threat_intel", section: "Security Domains", label: "Threat Intelligence", Component: ThreatIntelView },
  { id: "integrations", section: "Governance", label: "Integrations", Component: IntegrationsView },
  { id: "reports", section: "Governance", label: "Reports", Component: ReportsView },
  { id: "admin", section: "Governance", label: "Administration", Component: AdminView },
  { id: "audit", section: "Governance", label: "Audit Trail", Component: AuditView },
];
