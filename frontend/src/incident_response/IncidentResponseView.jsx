import { useEffect, useState } from "react";
import { apiRequest } from "../api";
import { DataTable, SeverityBadge } from "../components/UI";

export function IncidentResponseView() {
  const [incidents, setIncidents] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("high");
  const [workflowTarget, setWorkflowTarget] = useState("wkst-eng-042");
  const [trace, setTrace] = useState(null);
  const [error, setError] = useState("");

  async function refresh() {
    try {
      const [inc, app] = await Promise.all([apiRequest("/api/v1/incidents"), apiRequest("/api/v1/approvals")]);
      setIncidents(inc);
      setApprovals(app);
    } catch (err) {
      setError(err.message);
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  async function createIncident(e) {
    e.preventDefault();
    if (!title.trim()) return;
    await apiRequest("/api/v1/incidents", {
      method: "POST",
      body: JSON.stringify({ title, severity, summary: "Submitted via SOC command center." }),
    });
    setTitle("");
    await refresh();
  }

  async function runAIWorkflow() {
    const res = await apiRequest("/api/v1/ai/workflows/run", {
      method: "POST",
      body: JSON.stringify({ workflow: "incident_triage", target: workflowTarget }),
    });
    setTrace(res);
    await refresh();
  }

  async function decide(id, decision) {
    await apiRequest(`/api/v1/approvals/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, note: "Reviewed by operator" }),
    });
    await refresh();
  }

  return (
    <div className="content">
      {error ? <div className="error-banner">{error}</div> : null}

      <div className="card">
        <h2 style={{ margin: "0 0 10px" }}>AI Orchestrator & Incident Triage</h2>
        <div className="row">
          <input value={workflowTarget} onChange={(e) => setWorkflowTarget(e.target.value)} placeholder="Target host or IOC" />
          <button className="primary" onClick={runAIWorkflow}>Run Multi-Agent AI Triage</button>
        </div>
        {trace ? (
          <div style={{ marginTop: 12, padding: 12, background: "#162038", borderRadius: 8 }}>
            <strong>{trace.summary}</strong>
            <div className="muted" style={{ marginTop: 6 }}>
              Agents executed: {trace.agent_outputs.map((a) => a.agent_name).join(" -> ")}
            </div>
          </div>
        ) : null}
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 10px" }}>Human-in-the-Loop Response Approvals ({approvals.length})</h3>
        <DataTable
          rows={approvals}
          columns={[
            { key: "risk_level", label: "Risk", render: (r) => <SeverityBadge severity={r.risk_level} /> },
            { key: "action_type", label: "Action" },
            { key: "target", label: "Target" },
            { key: "rationale", label: "Rationale" },
            { key: "status", label: "Status" },
            {
              key: "actions",
              label: "Decision",
              render: (r) =>
                r.status === "pending" ? (
                  <div className="row">
                    <button className="primary" onClick={() => decide(r.id, "approved")}>Approve</button>
                    <button className="danger" onClick={() => decide(r.id, "rejected")}>Reject</button>
                  </div>
                ) : (
                  <span className="muted">Decided by {r.decided_by || "system"}</span>
                ),
            },
          ]}
        />
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 10px" }}>Active Incidents ({incidents.length})</h3>
        <form className="row" onSubmit={createIncident} style={{ marginBottom: 12 }}>
          <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="New incident title..." style={{ minWidth: 260 }} />
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </select>
          <button className="primary" type="submit">Create Incident</button>
        </form>
        <DataTable
          rows={incidents}
          columns={[
            { key: "severity", label: "Severity", render: (r) => <SeverityBadge severity={r.severity} /> },
            { key: "title", label: "Incident" },
            { key: "status", label: "Status" },
            { key: "assigned_to", label: "Assignee" },
            { key: "ai_analysis", label: "AI Summary" },
          ]}
        />
      </div>
    </div>
  );
}
