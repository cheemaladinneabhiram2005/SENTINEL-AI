"""Prowler multi-cloud security posture connector."""

from typing import Any

from integrations.base import BaseConnector


class ProwlerConnector(BaseConnector):
    provider = "prowler"
    display_name = "Prowler CSPM"
    category = "cloud_security"
    default_endpoint = "local://prowler"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "cloud_security",
                "title": "Prowler CIS-1.4: Root account MFA disabled on cloud tenant",
                "severity": "critical",
                "source_tool": self.provider,
                "description": "CIS benchmark check failed for root account hardware MFA enforcement.",
                "cvss_score": 9.0,
                "evidence": {"log_excerpt": "check=iam_root_mfa_enabled status=FAIL"},
            }
        ]
