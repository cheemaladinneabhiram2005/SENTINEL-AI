"""Cloud security posture management (CSPM) check module."""

from typing import Any

from security_tools.base import BaseSecurityTool, ToolFinding


class CloudSecurityTool(BaseSecurityTool):
    tool_name = "sentinel-cspm-auditor"
    domain = "cloud_security"

    def _execute(self, target: str, options: dict[str, Any]) -> list[ToolFinding]:
        return [
            ToolFinding(
                domain=self.domain,
                title=f"Over-privileged IAM role & public storage policy in {target}",
                severity="critical",
                description="IAM policy grants wildcard '*' actions and bucket ACL allows unauthenticated read.",
                cvss_score=9.0,
                evidence={"log_excerpt": f"resource={target} iam=AdministratorAccess bucket_acl=public-read"},
            )
        ]
