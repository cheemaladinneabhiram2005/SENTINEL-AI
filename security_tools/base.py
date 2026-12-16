"""Shared base classes and result contracts for SENTINELAI security tools."""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolFinding:
    """Normalized finding emitted by any security tool module."""

    domain: str
    title: str
    severity: str
    description: str
    cvss_score: float = 5.0
    cve_id: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolResult:
    """Execution summary returned by a domain security tool."""

    tool_name: str
    domain: str
    target: str
    findings: list[ToolFinding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class BaseSecurityTool:
    """Base contract for all SENTINELAI domain security modules."""

    tool_name: str = "base_tool"
    domain: str = "general"

    def run(self, target: str, options: dict[str, Any] | None = None) -> ToolResult:
        """Execute analysis against a target and return normalized findings."""
        opts = options or {}
        findings = self._execute(target=target, options=opts)
        return ToolResult(
            tool_name=self.tool_name,
            domain=self.domain,
            target=target,
            findings=findings,
            metadata={"options": opts, "finding_count": len(findings)},
        )

    def _execute(self, target: str, options: dict[str, Any]) -> list[ToolFinding]:
        raise NotImplementedError
