import { useEffect, useState } from "react";
import { apiRequest } from "../api";

export function StatCard({ label, value, hint }) {
  return (
    <div className="card">
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {hint ? <div className="muted" style={{ marginTop: 4 }}>{hint}</div> : null}
    </div>
  );
}

export function SeverityBadge({ severity }) {
  const norm = (severity || "info").toLowerCase();
  const cls = ["critical", "high", "medium", "low"].includes(norm) ? `badge-${norm}` : "badge-info";
  return <span className={`badge ${cls}`}>{norm}</span>;
}

export function DataTable({ columns, rows, emptyText = "No records found." }) {
  if (!rows.length) {
    return <div className="muted">{emptyText}</div>;
  }
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {columns.map((col) => (
              <th key={col.key}>{col.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, idx) => (
            <tr key={row.id ?? idx}>
              {columns.map((col) => (
                <td key={col.key}>{col.render ? col.render(row) : row[col.key]}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function DomainWorkbench({ domain, title, description, defaultTarget }) {
  const [target, setTarget] = useState(defaultTarget);
  const [findings, setFindings] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function loadFindings() {
    try {
      const data = await apiRequest(`/api/v1/findings?domain=${encodeURIComponent(domain)}`);
      setFindings(data);
    } catch (err) {
      setError(err.message);
    }
  }

  useEffect(() => {
    loadFindings();
  }, [domain]);

  async function runScan(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await apiRequest(`/api/v1/security/${encodeURIComponent(domain)}/scan`, {
        method: "POST",
        body: JSON.stringify({ target }),
      });
      await loadFindings();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="content">
      <div className="card">
        <h2 style={{ margin: "0 0 6px" }}>{title}</h2>
        <p className="muted" style={{ margin: "0 0 14px" }}>{description}</p>
        <form className="row" onSubmit={runScan}>
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Target host, URL, CIDR, or artifact..."
            style={{ minWidth: 280 }}
          />
          <button className="primary" type="submit" disabled={busy}>
            {busy ? "Running Analysis..." : "Run Domain Scan"}
          </button>
          <button className="secondary" type="button" onClick={loadFindings}>
            Refresh
          </button>
        </form>
        {error ? <div className="error-banner" style={{ marginTop: 12 }}>{error}</div> : null}
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 12px" }}>Domain Findings ({findings.length})</h3>
        <DataTable
          rows={findings}
          columns={[
            { key: "severity", label: "Severity", render: (r) => <SeverityBadge severity={r.severity} /> },
            { key: "title", label: "Finding" },
            { key: "source_tool", label: "Source" },
            { key: "risk_score", label: "AI Risk" },
            { key: "confidence", label: "Confidence", render: (r) => `${Math.round((r.confidence || 0) * 100)}%` },
            { key: "status", label: "Status" },
          ]}
        />
      </div>
    </div>
  );
}
