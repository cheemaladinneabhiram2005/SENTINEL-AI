import { useState } from "react";
import { AuthProvider, useAuth } from "./auth/AuthContext";
import { LoginView } from "./auth/LoginView";
import { NAV_ITEMS } from "./pages/DomainRegistry";

function WorkspaceShell() {
  const { user, loading, logout } = useAuth();
  const [activeId, setActiveId] = useState("dashboard");

  if (loading) return <div className="login-shell muted">Restoring session...</div>;
  if (!user) return <LoginView />;

  const current = NAV_ITEMS.find((n) => n.id === activeId) || NAV_ITEMS[0];
  const ActiveComponent = current.Component;
  const sections = [...new Set(NAV_ITEMS.map((i) => i.section))];

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">SENTINELAI</div>
        {sections.map((section) => (
          <div key={section}>
            <div className="nav-section">{section}</div>
            {NAV_ITEMS.filter((i) => i.section === section).map((item) => (
              <button
                key={item.id}
                className={`nav-btn ${activeId === item.id ? "active" : ""}`}
                onClick={() => setActiveId(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
        ))}
      </aside>

      <div className="main">
        <header className="topbar">
          <div>
            <strong>{current.label}</strong>
            <span className={`portal-pill ${user.account_type === "owner" ? "portal-owner" : "portal-client"}`}>
              {user.account_type || "client"}
            </span>
            <span className="muted" style={{ marginLeft: 12 }}>{user.full_name} ({user.role})</span>
          </div>
          <button className="secondary" onClick={logout}>Sign Out</button>
        </header>
        <ActiveComponent />
      </div>
    </div>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <WorkspaceShell />
    </AuthProvider>
  );
}
