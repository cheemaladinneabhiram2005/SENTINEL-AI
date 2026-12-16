import { useEffect, useState } from "react";
import { apiRequest } from "../api";
import { DataTable } from "../components/UI";

export function IntegrationsView() {
  const [connectors, setConnectors] = useState([]);
  const [message, setMessage] = useState("");

  async function load() {
    setConnectors(await apiRequest("/api/v1/integrations"));
  }

  useEffect(() => {
    load();
  }, []);

  async function sync(provider) {
    const res = await apiRequest(`/api/v1/integrations/${provider}/sync`, { method: "POST" });
    setMessage(`Synced ${res.provider}: ingested ${res.events_ingested} normalized event(s).`);
    await load();
  }

  return (
    <div className="content">
      <div className="card">
        <h2 style={{ margin: "0 0 6px" }}>Security Integrations</h2>
        <p className="muted" style={{ margin: 0 }}>SIEM, EDR, NGFW, CSPM, DAST, and Threat Intel connectors.</p>
        {message ? <div style={{ marginTop: 10, color: "#86efac" }}>{message}</div> : null}
      </div>

      <div className="card">
        <DataTable
          rows={connectors}
          columns={[
            { key: "name", label: "Integration" },
            { key: "provider", label: "Provider Key" },
            { key: "endpoint_url", label: "Endpoint" },
            { key: "status", label: "Status" },
            { key: "last_sync_at", label: "Last Sync", render: (r) => r.last_sync_at || "Never" },
            {
              key: "sync",
              label: "Action",
              render: (r) => <button className="primary" onClick={() => sync(r.provider)}>Sync Telemetry</button>,
            },
          ]}
        />
      </div>
    </div>
  );
}
