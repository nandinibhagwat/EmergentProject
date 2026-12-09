import { useEffect, useState } from "react";
import { api, type User } from "./api";
import AuthPage from "./pages/AuthPage";
import Dashboard from "./pages/Dashboard";

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .me()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="center muted">Loading…</div>;
  if (!user) return <AuthPage onSignedIn={setUser} />;
  return (
    <Dashboard
      user={user}
      onSignOut={async () => {
        await api.logout().catch(() => undefined);
        setUser(null);
      }}
    />
  );
}
