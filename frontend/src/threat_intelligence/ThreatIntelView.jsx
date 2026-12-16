import { DomainWorkbench } from "../components/UI";

export function ThreatIntelView() {
  return (
    <DomainWorkbench
      domain="threat_intelligence"
      title="Threat Intelligence & IOC Enrichment"
      description="Enrich IP addresses, domains, and SHA256 hashes against external threat feeds."
      defaultTarget="185.220.101.45"
    />
  );
}
