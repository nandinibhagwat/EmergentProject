import { useEffect, useState } from "react";
import { api, type User } from "./api";
import { navigate, useRoute } from "./router";
import AuthPage from "./pages/AuthPage";
import Dashboard from "./pages/Dashboard";
import Landing from "./pages/Landing";

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const route = useRoute();

  useEffect(() => {
    api
      .me()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (user && (route.name === "login" || route.name === "signup")) navigate("/");
  }, [user, route.name]);

  if (loading) return <div className="center"><div className="spinner" aria-label="Loading" /></div>;
  if (route.name === "about") return <Landing signedIn={!!user} />;
  if (!user) {
    if (route.name === "login" || route.name === "signup")
      return <AuthPage key={route.name} initialMode={route.name} onSignedIn={(u) => { setUser(u); navigate("/"); }} />;
    return <Landing signedIn={false} />;
  }
  return (
    <Dashboard
      user={user}
      onSignOut={async () => {
        await api.logout().catch(() => undefined);
        setUser(null);
        navigate("/");
      }}
    />
  );
}
