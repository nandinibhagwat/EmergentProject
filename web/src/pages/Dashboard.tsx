import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type Member, type Project, type Team, type User } from "../api";
import { Link, navigate, useRoute } from "../router";
import { ago, Grade, Verdict } from "../ui";
import ProjectPage from "./ProjectPage";
import ScanPage from "./ScanPage";

export default function Dashboard({ user, onSignOut }: { user: User; onSignOut: () => void }) {
  const [teams, setTeams] = useState<Team[]>([]);
  const [teamId, setTeamId] = useState<string>("");
  const [error, setError] = useState("");
  const route = useRoute();

  const loadTeams = useCallback(async () => {
    const list = await api.teams();
    setTeams(list);
    setTeamId((current) => current || list[0]?.id || "");
  }, []);

  useEffect(() => {
    loadTeams().catch((e) => setError(e.message));
  }, [loadTeams]);

  const team = teams.find((t) => t.id === teamId);

  return (
    <div className="layout">
      <header className="topbar">
        <Link to="/" className="brand">
          <img src="/favicon.svg" alt="" width={26} height={26} />
          <span>Shipgate</span>
        </Link>
        <div className="row">
          <Link to="/about" className="muted small">About</Link>
          <span className="muted">{user.email}</span>
          <button onClick={onSignOut}>Sign out</button>
        </div>
      </header>
      <aside className="sidebar">
        <h3>Teams</h3>
        <ul className="team-list">
          {teams.map((t) => (
            <li key={t.id}>
              <button className={t.id === teamId ? "team active" : "team"} onClick={() => {
                  setTeamId(t.id);
                  navigate("/");
                }}>
                {t.name} <span className="badge">{t.role}</span>
              </button>
            </li>
          ))}
        </ul>
        <NewTeamForm
          onCreated={async (t) => {
            await loadTeams();
            setTeamId(t.id);
          }}
        />
      </aside>
      <main className="content">
        {error && <p className="error">{error}</p>}
        {route.name === "project" && <ProjectPage key={route.id} id={route.id} teams={teams} />}
        {route.name === "scan" && <ScanPage key={route.id} id={route.id} />}
        {route.name === "home" && team && <TeamView key={team.id} team={team} />}
      </main>
    </div>
  );
}

function NewTeamForm({ onCreated }: { onCreated: (t: Team) => void }) {
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const t = await api.createTeam(name);
      setName("");
      onCreated(t);
    } catch (err) {
      setError((err as Error).message);
    }
  }
  return (
    <form onSubmit={submit} className="stack">
      <input placeholder="New team name" required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
      <button>Create team</button>
      {error && <p className="error">{error}</p>}
    </form>
  );
}

function TeamView({ team }: { team: Team }) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [members, setMembers] = useState<Member[]>([]);
  const [error, setError] = useState("");
  const canAdmin = team.role === "owner" || team.role === "admin";

  const reload = useCallback(async () => {
    const [p, m] = await Promise.all([api.projects(team.id), api.members(team.id)]);
    setProjects(p);
    setMembers(m);
  }, [team.id]);

  useEffect(() => {
    reload().catch((e) => setError(e.message));
  }, [reload]);

  async function remove(p: Project) {
    if (!window.confirm(`Delete project "${p.name}"?`)) return;
    try {
      await api.deleteProject(p.id);
      await reload();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <>
      <h1>{team.name}</h1>
      {error && <p className="error">{error}</p>}
      <section className="card">
        <h2>Projects</h2>
        {projects.length === 0 ? (
          <p className="muted">No projects yet. Add a public GitHub repository (or one Shipgate's token can read) to grade it.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Repository</th>
                <th>Preview URL</th>
                <th>Grade</th>
                <th>Gate</th>
                <th>Last scan</th>
                {canAdmin && <th />}
              </tr>
            </thead>
            <tbody>
              {projects.map((p) => (
                <tr key={p.id}>
                  <td><Link to={`/projects/${p.id}`}><b>{p.name}</b></Link></td>
                  <td><a href={p.repo_url} target="_blank" rel="noopener noreferrer">{p.repo_url.replace("https://github.com/", "")}</a></td>
                  <td>{p.preview_url ?? <span className="muted">none</span>}</td>
                  <td>{p.latest_scan?.grade ? <Grade grade={p.latest_scan.grade} size="sm" /> : <span className="badge">{p.latest_scan ? p.latest_scan.status : "not scanned"}</span>}</td>
                  <td><Verdict v={p.latest_scan?.verdict} /></td>
                  <td>{p.latest_scan ? <Link to={`/scans/${p.latest_scan.id}`}>{ago(p.latest_scan.finished_at) || p.latest_scan.status}</Link> : <span className="muted">–</span>}</td>
                  {canAdmin && (
                    <td><button className="danger" onClick={() => remove(p)}>Delete</button></td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <NewProjectForm teamId={team.id} onCreated={reload} />
      </section>
      <section className="card">
        <h2>Members</h2>
        <ul className="members">
          {members.map((m) => (
            <li key={m.user_id}>{m.email} <span className="badge">{m.role}</span></li>
          ))}
        </ul>
        {canAdmin && <AddMemberForm teamId={team.id} onAdded={reload} />}
      </section>
    </>
  );
}

function NewProjectForm({ teamId, onCreated }: { teamId: string; onCreated: () => void }) {
  const [name, setName] = useState("");
  const [repo, setRepo] = useState("");
  const [preview, setPreview] = useState("");
  const [error, setError] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const p = await api.createProject(teamId, { name, repo_url: repo, preview_url: preview || undefined });
      navigate(`/projects/${p.id}`);
      setName("");
      setRepo("");
      setPreview("");
      onCreated();
    } catch (err) {
      setError((err as Error).message);
    }
  }
  return (
    <form onSubmit={submit} className="grid-form">
      <input placeholder="Project name" required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
      <input placeholder="https://github.com/owner/repo" required value={repo} onChange={(e) => setRepo(e.target.value)} />
      <input placeholder="https://preview.example.com (optional)" value={preview} onChange={(e) => setPreview(e.target.value)} />
      <button className="primary">Add project</button>
      {error && <p className="error full">{error}</p>}
    </form>
  );
}

function AddMemberForm({ teamId, onAdded }: { teamId: string; onAdded: () => void }) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"member" | "admin">("member");
  const [error, setError] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      await api.addMember(teamId, email, role);
      setEmail("");
      onAdded();
    } catch (err) {
      setError((err as Error).message);
    }
  }
  return (
    <form onSubmit={submit} className="row">
      <input type="email" placeholder="teammate@example.com" required value={email} onChange={(e) => setEmail(e.target.value)} />
      <select value={role} onChange={(e) => setRole(e.target.value as "member" | "admin")}>
        <option value="member">Member</option>
        <option value="admin">Admin</option>
      </select>
      <button>Add member</button>
      {error && <p className="error">{error}</p>}
    </form>
  );
}
