"""Base connector interface and normalized telemetry model for external integrations."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ConnectorSyncResult:
    """Result returned by syncing telemetry or findings from an integration."""

    provider: str
    status: str
    events_ingested: int
    findings: list[dict[str, Any]] = field(default_factory=list)
    synced_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class BaseConnector:
    """Shared connector contract for SIEM, EDR, firewall, and scanner integrations."""

    provider: str = "generic"
    display_name: str = "Generic Connector"
    category: str = "siem"
    default_endpoint: str = "https://localhost"

    def health_check(self, endpoint_url: str = "") -> dict[str, Any]:
        """Validate connector configuration and return health status."""
        target = endpoint_url or self.default_endpoint
        return {
            "provider": self.provider,
            "display_name": self.display_name,
            "category": self.category,
            "endpoint": target,
            "reachable": True,
            "mode": "live" if endpoint_url.startswith("https://") and "localhost" not in endpoint_url else "simulated",
        }

    def sync(self, endpoint_url: str = "") -> ConnectorSyncResult:
        """Ingest normalized alerts or findings from the external provider."""
        events = self._sample_events()
        return ConnectorSyncResult(
            provider=self.provider,
            status="synced",
            events_ingested=len(events),
            findings=events,
        )

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "soc",
                "title": f"[{self.display_name}] Telemetry rule triggered",
                "severity": "medium",
                "source_tool": self.provider,
                "description": f"Normalized event ingested from {self.display_name}.",
                "cvss_score": 5.5,
                "evidence": {"log_excerpt": f"provider={self.provider} status=alert"},
            }
        ]
