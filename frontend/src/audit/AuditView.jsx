import { useEffect, useState } from "react";
import { apiRequest } from "../api";
import { DataTable } from "../components/UI";

export function AuditView() {
  const [logs, setLogs] = useState([]);

  useEffect(() => {
    apiRequest("/api/v1/audit").then(setLogs);
  }, []);

  return (
    <div className="content">
      <div className="card">
        <h2 style={{ margin: "0 0 12px" }}>Immutable Audit Trail</h2>
        <DataTable
          rows={logs}
          columns={[
            { key: "created_at", label: "Timestamp" },
            { key: "actor_email", label: "Actor" },
            { key: "action", label: "Action" },
            { key: "resource_type", label: "Resource" },
            { key: "resource_id", label: "Target" },
            { key: "details", label: "Details" },
          ]}
        />
      </div>
    </div>
  );
}
