import { createContext, useContext, useEffect, useState } from "react";
import { apiRequest, getToken, setToken } from "../api";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(Boolean(getToken()));

  useEffect(() => {
    if (!getToken()) return;
    apiRequest("/api/v1/auth/me")
      .then((u) => setUser(u))
      .catch(() => setToken(""))
      .finally(() => setLoading(false));
  }, []);

  async function completeAuth(endpoint, payload) {
    const res = await apiRequest(endpoint, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    setToken(res.access_token);
    const me = await apiRequest("/api/v1/auth/me");
    setUser(me);
  }

  const loginClient = (email, password) =>
    completeAuth("/api/v1/auth/client/login", { email, password });

  const registerClient = (fullName, organizationName, email, password) =>
    completeAuth("/api/v1/auth/client/register", {
      full_name: fullName,
      organization_name: organizationName,
      email,
      password,
    });

  const loginOwner = (email, password) =>
    completeAuth("/api/v1/auth/owner/login", { email, password });

  const registerOwner = (fullName, email, password, ownerKey) =>
    completeAuth("/api/v1/auth/owner/register", {
      full_name: fullName,
      email,
      password,
      owner_key: ownerKey,
    });

  function logout() {
    setToken("");
    setUser(null);
  }

  return (
    <AuthContext.Provider
      value={{ user, loading, loginClient, registerClient, loginOwner, registerOwner, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
