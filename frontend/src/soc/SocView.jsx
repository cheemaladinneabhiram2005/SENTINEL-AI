import { DomainWorkbench } from "../components/UI";

export function SocView() {
  return (
    <DomainWorkbench
      domain="soc"
      title="SOC Operations & Alert Correlation"
      description="Correlate authentication, DNS, and network telemetry across monitored endpoints and gateways."
      defaultTarget="prod-api-gw-01"
    />
  );
}
