import { DomainWorkbench } from "../components/UI";

export function EndpointSecurityView() {
  return (
    <DomainWorkbench
      domain="endpoint"
      title="Endpoint Detection & Response (EDR)"
      description="Inspect endpoint process trees, credential access alerts, and host isolation posture."
      defaultTarget="wkst-eng-042"
    />
  );
}
