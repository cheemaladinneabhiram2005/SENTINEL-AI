import { useEffect, useState } from "react";
import { apiRequest } from "../api";
import { DataTable } from "../components/UI";

export function AdminView() {
  const [orgs, setOrgs] = useState([]);
  const [users, setUsers] = useState([]);
  const [assets, setAssets] = useState([]);
  const [hostname, setHostname] = useState("");
  const [ipAddress, setIpAddress] = useState("");

  async function load() {
    const [o, u, a] = await Promise.all([
      apiRequest("/api/v1/organizations"),
      apiRequest("/api/v1/users"),
      apiRequest("/api/v1/assets"),
    ]);
    setOrgs(o);
    setUsers(u);
    setAssets(a);
  }

  useEffect(() => {
    load();
  }, []);

  async function addAsset(e) {
    e.preventDefault();
    if (!hostname.trim() || !ipAddress.trim()) return;
    await apiRequest("/api/v1/assets", {
      method: "POST",
      body: JSON.stringify({ hostname, ip_address: ipAddress }),
    });
    setHostname("");
    setIpAddress("");
    await load();
  }

  return (
    <div className="content">
      <div className="card">
        <h3 style={{ margin: "0 0 10px" }}>Organizations ({orgs.length})</h3>
        <DataTable
          rows={orgs}
          columns={[
            { key: "name", label: "Organization" },
            { key: "slug", label: "Slug" },
            { key: "tier", label: "Tier" },
          ]}
        />
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 10px" }}>Users & RBAC ({users.length})</h3>
        <DataTable
          rows={users}
          columns={[
            { key: "full_name", label: "Name" },
            { key: "email", label: "Email" },
            { key: "account_type", label: "Portal" },
            { key: "role", label: "Role" },
            { key: "is_active", label: "Active", render: (r) => (r.is_active ? "Yes" : "No") },
          ]}
        />
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 10px" }}>Managed Assets ({assets.length})</h3>
        <form className="row" onSubmit={addAsset} style={{ marginBottom: 12 }}>
          <input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="Hostname (e.g. app-02)" />
          <input value={ipAddress} onChange={(e) => setIpAddress(e.target.value)} placeholder="IP / URI (e.g. 10.24.2.10)" />
          <button className="primary" type="submit">Register Asset</button>
        </form>
        <DataTable
          rows={assets}
          columns={[
            { key: "hostname", label: "Hostname" },
            { key: "ip_address", label: "Address" },
            { key: "asset_type", label: "Type" },
            { key: "criticality", label: "Criticality" },
            { key: "status", label: "Status" },
          ]}
        />
      </div>
    </div>
  );
}
