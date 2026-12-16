import { DomainWorkbench } from "../components/UI";

export function VaptView() {
  return (
    <DomainWorkbench
      domain="vapt"
      title="Vulnerability Assessment & Penetration Testing (VAPT)"
      description="Probe external and internal targets for exploitable CVEs, weak TLS configurations, and service banners."
      defaultTarget="10.24.1.15"
    />
  );
}
