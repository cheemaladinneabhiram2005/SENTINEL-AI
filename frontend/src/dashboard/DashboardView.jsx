import { useEffect, useState } from "react";
import { apiRequest } from "../api";
import { DataTable, SeverityBadge, StatCard } from "../components/UI";

export function DashboardView() {
  const [overview, setOverview] = useState(null);
  const [findings, setFindings] = useState([]);
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([apiRequest("/api/v1/dashboard/overview"), apiRequest("/api/v1/findings")])
      .then(([ov, f]) => {
        setOverview(ov);
        setFindings(f.slice(0, 8));
      })
      .catch((err) => setError(err.message));
  }, []);

  if (error) return <div className="content"><div className="error-banner">{error}</div></div>;
  if (!overview) return <div className="content"><div className="muted">Loading posture metrics...</div></div>;

  const m = overview.metrics;
  const sev = overview.severity_breakdown || {};
  const domains = Object.entries(overview.domain_breakdown || {});

  return (
    <div className="content">
      <div className="grid">
        <StatCard label="Managed Assets" value={m.total_assets} hint="Production & Corporate" />
        <StatCard label="Total Findings" value={m.total_findings} hint={`${m.critical_findings} Critical`} />
        <StatCard label="Open Incidents" value={m.open_incidents} hint="AI Triaged" />
        <StatCard label="Pending Approvals" value={m.pending_approvals} hint="Human-in-the-loop Gate" />
        <StatCard label="Integrations" value={m.connected_integrations} hint="Active Connectors" />
        <StatCard label="Mean Risk Score" value={m.mean_risk_score} hint="0–100 Composite" />
      </div>

      <div className="grid">
        <div className="card">
          <h3 style={{ margin: "0 0 10px" }}>Severity Breakdown</h3>
          <div className="row">
            {["critical", "high", "medium", "low"].map((level) => (
              <div key={level} style={{ minWidth: 90 }}>
                <SeverityBadge severity={level} />
                <div style={{ fontSize: "1.25rem", fontWeight: 700, marginTop: 4 }}>{sev[level] || 0}</div>
              </div>
            ))}
          </div>
        </div>
        <div className="card">
          <h3 style={{ margin: "0 0 10px" }}>Domain Coverage</h3>
          <div className="row">
            {domains.map(([domain, count]) => (
              <div key={domain} style={{ background: "#162038", padding: "6px 10px", borderRadius: 8, fontSize: "0.82rem" }}>
                <span className="muted">{domain}:</span> <strong>{count}</strong>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 12px" }}>Highest-Risk Findings</h3>
        <DataTable
          rows={findings}
          columns={[
            { key: "severity", label: "Severity", render: (r) => <SeverityBadge severity={r.severity} /> },
            { key: "domain", label: "Domain" },
            { key: "title", label: "Title" },
            { key: "risk_score", label: "Risk" },
            { key: "status", label: "Status" },
          ]}
        />
      </div>
    </div>
  );
}
