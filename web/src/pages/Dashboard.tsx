import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, type Member, type Project, type Team, type User } from "../api";
import { Link, navigate, useRoute } from "../router";
import { ago, Grade, Verdict } from "../ui";
import ProjectPage from "./ProjectPage";
import ScanPage from "./ScanPage";

const ACTIVE = new Set(["queued", "running"]);

/* ---------- small line icons (stroke = currentColor) ---------- */
function Icon({ d, size = 16 }: { d: ReactNode; size?: number }) {
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {d}
    </svg>
  );
}
const I = {
  plus: <path d="M12 5v14M5 12h14" />,
  home: <><path d="M3 11l9-7 9 7" /><path d="M5 10v10h14V10" /></>,
  info: <><circle cx="12" cy="12" r="9" /><path d="M12 11v5M12 8h.01" /></>,
  out: <><path d="M15 4h4v16h-4" /><path d="M10 8l-4 4 4 4M6 12h10" /></>,
  arrow: <path d="M12 19V5M5 12l7-7 7 7" />,
  sliders: <><path d="M4 7h10M18 7h2M4 17h4M12 17h8" /><circle cx="16" cy="7" r="2" /><circle cx="10" cy="17" r="2" /></>,
  repo: <><path d="M6 3h12v18l-6-4-6 4z" /></>,
  team: <><circle cx="9" cy="8" r="3" /><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6" /><path d="M16 4a3 3 0 010 6M21 20c0-2.6-1.6-4.8-4-5.6" /></>,
};

function scanDot(p: Project) {
  const s = p.latest_scan;
  if (!s) return "dot";
  if (ACTIVE.has(s.status)) return "dot dot-run";
  if (s.verdict === "pass") return "dot dot-pass";
  if (s.verdict === "block") return "dot dot-block";
  return "dot";
}

export default function Dashboard({ user, onSignOut }: { user: User; onSignOut: () => void }) {
  const [teams, setTeams] = useState<Team[]>([]);
  const [teamId, setTeamId] = useState<string>("");
  const [projects, setProjects] = useState<Project[]>([]);
  const [error, setError] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);
  const [newTeam, setNewTeam] = useState(false);
  const route = useRoute();

  const loadTeams = useCallback(async () => {
    const list = await api.teams();
    setTeams(list);
    setTeamId((current) => current || list[0]?.id || "");
  }, []);

  const loadProjects = useCallback(async () => {
    if (!teamId) return;
    setProjects(await api.projects(teamId));
  }, [teamId]);

  useEffect(() => {
    loadTeams().catch((e) => setError(e.message));
  }, [loadTeams]);

  // Close the mobile menu whenever the page changes.
  const path = route.name === "project" || route.name === "scan" ? `${route.name}/${route.id}` : route.name;
  useEffect(() => setMenuOpen(false), [path]);
  // Load the team's projects, and refresh them when moving between pages (a scan may have finished).
  useEffect(() => {
    loadProjects().catch((e) => setError(e.message));
  }, [path, loadProjects]);

  const team = teams.find((t) => t.id === teamId);
  const currentProject = route.name === "project" ? route.id : null;

  return (
    <div className="layout">
      <aside className={menuOpen ? "sidebar open" : "sidebar"}>
        <div className="side-top">
          <Link to="/" className="brand">
            <img src="/favicon.svg" alt="" width={24} height={24} />
            <span>Shipgate</span>
          </Link>
          <button className="side-toggle ghost" aria-expanded={menuOpen} onClick={() => setMenuOpen((o) => !o)}>
            {menuOpen ? "Close" : "Menu"}
          </button>
        </div>

        <Link to="/" className="side-new">
          <Icon d={I.plus} /> New project
        </Link>

        <nav className="side-nav">
          <Link to="/" className={route.name === "home" ? "side-link active" : "side-link"}>
            <Icon d={I.home} /> Home
          </Link>
          <Link to="/about" className="side-link">
            <Icon d={I.info} /> About Shipgate
          </Link>
        </nav>

        <div className="side-label">
          <span>Teams</span>
          <button aria-label="Create a team" title="Create a team" aria-expanded={newTeam} onClick={() => setNewTeam((v) => !v)}>
            {newTeam ? "−" : "+"}
          </button>
        </div>
        {newTeam && (
          <NewTeamForm
            onCreated={async (t) => {
              await loadTeams();
              setTeamId(t.id);
              setNewTeam(false);
              navigate("/");
            }}
          />
        )}
        <ul className="team-list">
          {teams.map((t) => (
            <li key={t.id}>
              <button
                className={t.id === teamId ? "side-link active" : "side-link"}
                onClick={() => {
                  setTeamId(t.id);
                  navigate("/");
                }}
              >
                <Icon d={I.team} />
                <span className="ell">{t.name}</span>
                <span className="badge side-meta">{t.role}</span>
              </button>
            </li>
          ))}
        </ul>

        <div className="side-label">
          <span>Recent projects</span>
        </div>
        {projects.length === 0 ? (
          <p className="side-empty">Nothing scanned yet.</p>
        ) : (
          <ul className="team-list">
            {projects.slice(0, 12).map((p) => (
              <li key={p.id}>
                <Link to={`/projects/${p.id}`} className={p.id === currentProject ? "side-link active" : "side-link"}>
                  <span className={scanDot(p)} />
                  <span className="ell">{p.name}</span>
                  {p.latest_scan?.grade && <span className="side-meta"><Grade grade={p.latest_scan.grade} size="sm" /></span>}
                </Link>
              </li>
            ))}
          </ul>
        )}

        <div className="side-foot">
          <div className="side-user" title={user.email}>
            <span className="avatar">{user.email.slice(0, 1)}</span>
            <span className="ell">{user.email}</span>
          </div>
          <button className="side-link" onClick={onSignOut}>
            <Icon d={I.out} /> Sign out
          </button>
        </div>
      </aside>

      <div className="main">
        <main className="content">
          {error && <p className="error">{error}</p>}
          {route.name === "project" && <ProjectPage key={route.id} id={route.id} teams={teams} />}
          {route.name === "scan" && <ScanPage key={route.id} id={route.id} />}
          {route.name === "home" && team && <TeamView key={team.id} team={team} projects={projects} reload={loadProjects} />}
        </main>
      </div>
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
    <form onSubmit={submit} className="side-form">
      <input placeholder="New team name" required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} autoFocus />
      <button>Create team</button>
      {error && <p className="error">{error}</p>}
    </form>
  );
}

const EXAMPLES: [string, string][] = [
  ["Leaky shop (example)", "https://github.com/nandinibhagwat/EmergentProject/tree/main/examples/leaky-shop"],
  ["Tidy notes (example)", "https://github.com/nandinibhagwat/EmergentProject/tree/main/examples/tidy-notes"],
];

function TeamView({ team, projects, reload }: { team: Team; projects: Project[]; reload: () => Promise<void> }) {
  const [members, setMembers] = useState<Member[]>([]);
  const [tab, setTab] = useState<"projects" | "members">("projects");
  const [filter, setFilter] = useState("");
  const [error, setError] = useState("");
  const canAdmin = team.role === "owner" || team.role === "admin";

  const loadMembers = useCallback(async () => setMembers(await api.members(team.id)), [team.id]);
  useEffect(() => {
    loadMembers().catch((e) => setError(e.message));
  }, [loadMembers]);

  // Keep grades fresh while a scan is running.
  const running = projects.some((p) => p.latest_scan && ACTIVE.has(p.latest_scan.status));
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => reload().catch(() => undefined), 3000);
    return () => clearInterval(t);
  }, [running, reload]);

  async function remove(p: Project) {
    if (!window.confirm(`Delete project "${p.name}"?`)) return;
    try {
      await api.deleteProject(p.id);
      await reload();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const q = filter.trim().toLowerCase();
  const shown = q ? projects.filter((p) => p.name.toLowerCase().includes(q) || p.repo_url.toLowerCase().includes(q)) : projects;

  return (
    <div className="home">
      <div className="home-hero">
        <div className="home-eyebrow">
          <b>{team.name}</b> · {team.role}
        </div>
        <h1 className="home-title">
          What are you <span>shipping</span> today?
        </h1>
        <p className="home-sub">Paste a GitHub repository. Shipgate grades its security, code quality and deploy readiness, then tells you what to fix first.</p>
      </div>

      <NewProjectPrompt teamId={team.id} onCreated={reload} />

      <div className="home-tabs">
        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={tab === "projects"} className={tab === "projects" ? "tab active" : "tab"} onClick={() => setTab("projects")}>
            Projects ({projects.length})
          </button>
          <button role="tab" aria-selected={tab === "members"} className={tab === "members" ? "tab active" : "tab"} onClick={() => setTab("members")}>
            Members ({members.length})
          </button>
        </div>
        {tab === "projects" && projects.length > 3 && (
          <input type="search" placeholder="Search projects" aria-label="Search projects" value={filter} onChange={(e) => setFilter(e.target.value)} />
        )}
      </div>
      {error && <p className="error">{error}</p>}

      {tab === "projects" &&
        (projects.length === 0 ? (
          <div className="pempty">
            No projects yet. Add a public GitHub repository (or one Shipgate's token can read) above to grade it.
          </div>
        ) : shown.length === 0 ? (
          <div className="pempty">No project matches “{filter}”.</div>
        ) : (
          <div className="pgrid">
            {shown.map((p) => (
              <ProjectCard key={p.id} p={p} onDelete={canAdmin ? () => remove(p) : undefined} />
            ))}
          </div>
        ))}

      {tab === "members" && (
        <>
          <ul className="member-list">
            {members.map((m) => (
              <li key={m.user_id}>
                <span className="avatar">{(m.email ?? "?").slice(0, 1)}</span>
                {m.email}
                <span className="badge">{m.role}</span>
              </li>
            ))}
          </ul>
          {canAdmin && <AddMemberForm teamId={team.id} onAdded={loadMembers} />}
        </>
      )}
    </div>
  );
}

function ProjectCard({ p, onDelete }: { p: Project; onDelete?: () => void }) {
  const s = p.latest_scan;
  return (
    <div className="pcard-wrap">
    <Link to={`/projects/${p.id}`} className="pcard">
      <div className="pcard-head">
        {s?.grade ? <Grade grade={s.grade} size="md" /> : <span className="grade grade-md">–</span>}
        <div className="pcard-text">
          <div className="pcard-name">{p.name}</div>
          <div className="pcard-repo">{p.repo_url.replace("https://github.com/", "")}</div>
        </div>
      </div>
      <div className="pcard-foot">
        {s ? (ACTIVE.has(s.status) ? <span className="pulse">Scanning…</span> : s.verdict ? <Verdict v={s.verdict} /> : <span className="badge">{s.status}</span>) : <span className="badge">not scanned</span>}
        <span>{s ? ago(s.finished_at) || s.status : p.preview_url ? "preview set" : ""}</span>
      </div>
    </Link>
      {onDelete && (
        <button
          className="danger"
          onClick={onDelete}
        >
          Delete
        </button>
      )}
    </div>
  );
}

function nameFromRepo(url: string) {
  const parts = url.trim().replace(/\/+$/, "").replace(/\.git$/, "").split("/").filter(Boolean);
  return (parts[parts.length - 1] || "project").slice(0, 80);
}

function NewProjectPrompt({ teamId, onCreated }: { teamId: string; onCreated: () => Promise<void> }) {
  const [repo, setRepo] = useState("");
  const [name, setName] = useState("");
  const [preview, setPreview] = useState("");
  const [options, setOptions] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const box = useRef<HTMLTextAreaElement>(null);

  useEffect(() => box.current?.focus(), []);

  async function submit(e?: FormEvent) {
    e?.preventDefault();
    const url = repo.trim();
    if (!url || busy) return;
    setError("");
    setBusy(true);
    try {
      const p = await api.createProject(teamId, { name: name.trim() || nameFromRepo(url), repo_url: url, preview_url: preview.trim() || undefined });
      // Start grading straight away; if that fails the project page still offers "Run scan".
      const scan = await api.startScan(p.id).catch(() => null);
      await onCreated().catch(() => undefined);
      navigate(scan ? `/scans/${scan.id}` : `/projects/${p.id}`);
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <form className="prompt" onSubmit={submit}>
      <div className="prompt-inner">
        <textarea
          ref={box}
          rows={2}
          aria-label="GitHub repository URL"
          placeholder="Paste a GitHub repository, like https://github.com/owner/repo"
          value={repo}
          onChange={(e) => setRepo(e.target.value.replace(/\n/g, ""))}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              submit();
            }
          }}
          maxLength={300}
          required
        />
        {options && (
          <div className="prompt-extra">
            <input aria-label="Project name" placeholder={repo ? `Name (default: ${nameFromRepo(repo)})` : "Project name (optional)"} maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
            <input aria-label="Preview URL" placeholder="https://preview.example.com (optional)" value={preview} onChange={(e) => setPreview(e.target.value)} />
          </div>
        )}
        <div className="prompt-bar">
          <button type="button" className={options ? "chip on" : "chip"} aria-expanded={options} onClick={() => setOptions((o) => !o)}>
            <Icon d={I.sliders} size={14} /> Name and preview URL
          </button>
          <span className="spacer" />
          <span className="muted small">{busy ? "Starting scan…" : "Enter to scan"}</span>
          <button type="submit" className="send" disabled={!repo.trim() || busy} aria-label="Add project and scan">
            <Icon d={I.arrow} size={17} />
          </button>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
      </div>
      <div className="suggest">
        {EXAMPLES.map(([label, url]) => (
          <button
            key={url}
            type="button"
            className="chip"
            onClick={() => {
              setRepo(url);
              box.current?.focus();
            }}
          >
            <Icon d={I.repo} size={14} /> {label}
          </button>
        ))}
      </div>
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
