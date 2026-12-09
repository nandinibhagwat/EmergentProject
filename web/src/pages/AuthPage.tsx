import { useState, type FormEvent } from "react";
import { api, type User } from "../api";
import { Link, navigate } from "../router";
import { Logo } from "./Landing";

export default function AuthPage({ onSignedIn, initialMode = "login" }: { onSignedIn: (u: User) => void; initialMode?: "login" | "signup" }) {
  const [mode, setMode] = useState<"login" | "signup">(initialMode);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const user = mode === "login" ? await api.login(email, password) : await api.signup(email, password);
      onSignedIn(user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="auth">
      <div className="orbs" aria-hidden>
        <span className="orb o1" /><span className="orb o2" /><span className="orb o3" />
      </div>
      <Link to="/about" className="auth-back">← About Shipgate</Link>
      <div className="card auth-card">
        <div className="brand">
          <Logo />
          <span>Shipgate</span>
        </div>
        <h1 className="auth-title">{mode === "login" ? "Welcome back" : "Create your account"}</h1>
        <p className="muted">Grade AI-built apps on security, quality and deployment readiness before they ship.</p>
        <form onSubmit={submit}>
          <label>
            Email
            <input type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
          </label>
          <label>
            Password
            <input
              type="password"
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              required
              minLength={12}
              maxLength={128}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          {mode === "signup" && <p className="hint">At least 12 characters. A short phrase works well.</p>}
          {error && <p className="error" role="alert">{error}</p>}
          <button className="primary" disabled={busy}>
            {busy ? "Please wait…" : mode === "login" ? "Sign in" : "Create account"}
          </button>
        </form>
        <button className="link" onClick={() => { const m = mode === "login" ? "signup" : "login"; setMode(m); setError(""); navigate(`/${m}`); }}>
          {mode === "login" ? "New here? Create an account" : "Already have an account? Sign in"}
        </button>
      </div>
    </main>
  );
}
