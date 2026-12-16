import { DomainWorkbench } from "../components/UI";

export function WebSecurityView() {
  return (
    <DomainWorkbench
      domain="web_security"
      title="Web Application Security (OWASP)"
      description="Inspect HTTP security headers, CORS policies, and dynamic XSS/injection surfaces."
      defaultTarget="app.sentinelai.local"
    />
  );
}
