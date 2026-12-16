import { DomainWorkbench } from "../components/UI";

export function CloudSecurityView() {
  return (
    <DomainWorkbench
      domain="cloud_security"
      title="Cloud Security Posture Management (CSPM)"
      description="Audit IAM permissions, MFA enforcement, and public storage exposure across cloud tenants."
      defaultTarget="aws-prod-iam"
    />
  );
}
