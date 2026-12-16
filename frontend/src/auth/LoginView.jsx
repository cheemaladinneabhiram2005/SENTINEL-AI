import { useState } from "react";
import { useAuth } from "./AuthContext";
import { CyberBackdrop } from "./CyberBackdrop";

export function LoginView() {
  const { loginClient, registerClient, loginOwner, registerOwner } = useAuth();
  const [portal, setPortal] = useState("client"); // "client" | "owner"
  const [mode, setMode] = useState("login"); // "login" | "register"
  const [fullName, setFullName] = useState("");
  const [organizationName, setOrganizationName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [ownerKey, setOwnerKey] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  function switchPortal(nextPortal) {
    setPortal(nextPortal);
    setError("");
  }

  function switchMode(nextMode) {
    setMode(nextMode);
    setError("");
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      if (portal === "client") {
        if (mode === "login") {
          await loginClient(email, password);
        } else {
          await registerClient(fullName, organizationName, email, password);
        }
      } else if (mode === "login") {
        await loginOwner(email, password);
      } else {
        await registerOwner(fullName, email, password, ownerKey);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const isOwner = portal === "owner";
  const isRegister = mode === "register";

  return (
    <div className="login-shell">
      <CyberBackdrop portal={portal} />
      <form className="login-card" onSubmit={handleSubmit}>
        <div>
          <div style={{ color: isOwner ? "#f59e0b" : "#38bdf8", fontWeight: 800, letterSpacing: "0.08em" }}>
            SENTINELAI
          </div>
          <h2 style={{ margin: "6px 0 4px" }}>
            {isOwner ? "Platform Owner Portal" : "Client Security Portal"}
          </h2>
          <div className="muted">
            {isOwner
              ? "Manage client organizations, platform governance, and cross-tenant oversight."
              : "Access your organization's isolated SOC, VAPT, AI Triage, and Incident Response workspace."}
          </div>
        </div>

        <div className="segmented">
          <button
            type="button"
            className={`seg-btn ${!isOwner ? "active-client" : ""}`}
            onClick={() => switchPortal("client")}
          >
            Client Portal
          </button>
          <button
            type="button"
            className={`seg-btn ${isOwner ? "active-owner" : ""}`}
            onClick={() => switchPortal("owner")}
          >
            Owner Portal
          </button>
        </div>

        <div className="segmented">
          <button
            type="button"
            className={`seg-btn ${!isRegister ? "active-mode" : ""}`}
            onClick={() => switchMode("login")}
          >
            Sign In
          </button>
          <button
            type="button"
            className={`seg-btn ${isRegister ? "active-mode" : ""}`}
            onClick={() => switchMode("register")}
          >
            {isOwner ? "Owner Registration" : "Client Registration"}
          </button>
        </div>

        {error ? <div className="error-banner">{error}</div> : null}

        {isRegister ? (
          <input
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
            placeholder="Full Name"
            required
          />
        ) : null}

        {isRegister && !isOwner ? (
          <input
            value={organizationName}
            onChange={(e) => setOrganizationName(e.target.value)}
            placeholder="Organization / Company Name"
            required
          />
        ) : null}

        <input
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder={isOwner ? "Owner Email (e.g. owner@sentinelai.io)" : "Work Email (e.g. secops@company.com)"}
          required
        />

        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Password (min 6 characters)"
          required
        />

        {isRegister && isOwner ? (
          <input
            type="password"
            value={ownerKey}
            onChange={(e) => setOwnerKey(e.target.value)}
            placeholder="Owner Access Key"
            required
          />
        ) : null}

        <button className={isOwner ? "owner-primary" : "primary"} type="submit" disabled={busy}>
          {busy
            ? "Authenticating..."
            : isRegister
              ? isOwner
                ? "Register Platform Owner"
                : "Create Client Workspace"
              : isOwner
                ? "Sign In as Owner"
                : "Sign In as Client"}
        </button>

        <div className="muted" style={{ fontSize: "0.78rem", lineHeight: 1.5 }}>
          {isOwner
            ? "Owner access is strictly separated from client workspaces. Owner registration requires an Owner Access Key."
            : "New client organizations are provisioned with isolated assets, findings, incidents, and all 10 security connectors."}
        </div>
      </form>
    </div>
  );
}
