import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type GatePolicy, type Project, type Scan, type Team, type Token } from "../api";
import { Link, navigate } from "../router";
import { TrendChart } from "../charts";
import { ago, CopyButton, Grade, Tabs, Verdict } from "../ui";

const ACTIVE = new Set(["queued", "running"]);

export default function ProjectPage({ id, teams }: { id: string; teams: Team[] }) {
  const [project, setProject] = useState<Project | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<"scans" | "preview" | "gate" | "ci">("scans");
  const team = teams.find((t) => t.id === project?.team_id);
  const canAdmin = team?.role === "owner" || team?.role === "admin";

  const load = useCallback(async () => {
    const [p, s] = await Promise.all([api.project(id), api.scans(id)]);
    setProject(p);
    setScans(s);
  }, [id]);

  useEffect(() => {
    load().catch((e) => setError(e.message));
  }, [load]);

  const running = scans.some((s) => ACTIVE.has(s.status));
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => api.scans(id).then(setScans).catch(() => undefined), 2500);
    return () => clearInterval(t);
  }, [running, id]);

  if (error) return <p className="error">{error}</p>;
  if (!project) return <p className="muted">Loading…</p>;

  return (
    <>
      <div className="crumbs">
        <Link to="/">{team?.name ?? "Projects"}</Link> / {project.name}
      </div>
      <div className="page-head">
        <div>
          <h1>{project.name}</h1>
          <a className="muted" href={project.repo_url} target="_blank" rel="noopener noreferrer">
            {project.repo_url.replace("https://github.com/", "github.com/")}
          </a>
          {project.preview_url && (
            <span className="muted">
              {" · "}
              {project.preview_url} {project.preview_verified_at ? <span className="badge">verified</span> : <span className="badge warn">not verified</span>}
            </span>
          )}
        </div>
        <ScanButton
          projectId={id}
          active={scans.find((s) => ACTIVE.has(s.status)) ?? null}
          onStarted={(s) => setScans((cur) => [s, ...cur])}
          onStopped={(s) => setScans((cur) => cur.map((x) => (x.id === s.id ? s : x)))}
        />
      </div>

      <Tabs
        tabs={[
          ["scans", "Scans"],
          ["preview", "Live checks"],
          ["gate", "Deploy gate"],
          ["ci", "CI integration"],
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === "scans" && <ScanHistory scans={scans} />}
      {tab === "preview" && <PreviewSettings project={project} onChange={setProject} />}
      {tab === "gate" && <GateSettings project={project} canAdmin={canAdmin} onChange={setProject} />}
      {tab === "ci" && <CISettings project={project} canAdmin={canAdmin} />}
    </>
  );
}

function ScanButton({ projectId, active, onStarted, onStopped }: { projectId: string; active: Scan | null; onStarted: (s: Scan) => void; onStopped: (s: Scan) => void }) {
  const [ref, setRef] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const disabled = active !== null;
  async function stop() {
    if (!active) return;
    setBusy(true);
    setError("");
    try {
      onStopped(await api.cancelScan(active.id));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function start(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      onStarted(await api.startScan(projectId, ref.trim() || undefined));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="scan-form" onSubmit={start}>
      <input placeholder="branch or commit (default branch)" value={ref} onChange={(e) => setRef(e.target.value)} pattern="[A-Za-z0-9._/\-]+" maxLength={200} />
      {disabled ? (
        <button type="button" className="danger stop-scan" onClick={stop} disabled={busy}>{busy ? "Stopping…" : "Stop scan"}</button>
      ) : (
        <button className="primary" disabled={busy}>Run scan</button>
      )}
      {error && <p className="error full">{error}</p>}
    </form>
  );
}

function ScanHistory({ scans }: { scans: Scan[] }) {
  if (scans.length === 0)
    return (
      <section className="card empty">
        <h2>No scans yet</h2>
        <p className="muted">Run a scan to grade this repository on security, code quality and deployment readiness, map its features and see what would break together.</p>
      </section>
    );
  const done = scans.filter((s) => s.status === "done" && s.overall != null).slice(0, 30).reverse();
  return (
    <>
    {done.length >= 2 && (
      <section className="card">
        <h2>Scores over time</h2>
        <p className="muted small">Each point is one finished scan, oldest on the left. Hover to see the numbers.</p>
        <TrendChart
          series={["Overall", "Security", "Quality", "Deploy"]}
          points={done.map((s) => ({
            label: new Date(s.finished_at ?? s.created_at).toLocaleDateString(undefined, { month: "short", day: "numeric" }),
            date: `${new Date(s.finished_at ?? s.created_at).toLocaleString()}${s.commit_sha ? ` · ${s.commit_sha.slice(0, 7)}` : ""}`,
            values: { Overall: s.overall, Security: s.security, Quality: s.quality, Deploy: s.deploy },
          }))}
        />
      </section>
    )}
    <section className="card">
      <table className="clickable">
        <thead>
          <tr>
            <th>When</th>
            <th>Commit</th>
            <th>Trigger</th>
            <th>Status</th>
            <th>Grade</th>
            <th>Security</th>
            <th>Quality</th>
            <th>Deploy</th>
            <th>Gate</th>
          </tr>
        </thead>
        <tbody>
          {scans.map((s) => (
            <tr key={s.id} onClick={() => navigate(`/scans/${s.id}`)}>
              <td>{ago(s.created_at)}</td>
              <td className="mono">{s.commit_sha ? s.commit_sha.slice(0, 7) : s.git_ref ?? "–"}</td>
              <td>{s.trigger}</td>
              <td>
                {s.status === "failed" ? (
                  <span className="error" title={s.error ?? ""}>failed</span>
                ) : s.status === "done" ? (
                  "done"
                ) : s.status === "cancelled" ? (
                  <span className="muted" title={s.error ?? ""}>stopped</span>
                ) : (
                  <span className="pulse">{s.stage ?? s.status}…</span>
                )}
              </td>
              <td><Grade grade={s.grade} size="sm" /></td>
              <td>{s.security ?? "–"}</td>
              <td>{s.quality ?? "–"}</td>
              <td>{s.deploy ?? "–"}</td>
              <td><Verdict v={s.verdict} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
    </>
  );
}

function PreviewSettings({ project, onChange }: { project: Project; onChange: (p: Project) => void }) {
  const [url, setUrl] = useState(project.preview_url ?? "");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const verifyUrl = `${(project.preview_url ?? "https://your-preview.example.com").replace(/\/$/, "")}/.well-known/shipgate-verify.txt`;

  async function save(e: FormEvent) {
    e.preventDefault();
    setError("");
    setMsg("");
    try {
      onChange(await api.updateProject(project.id, { preview_url: url.trim() || null }));
      setMsg("Saved.");
    } catch (err) {
      setError((err as Error).message);
    }
  }
  async function verify() {
    setBusy(true);
    setError("");
    setMsg("");
    try {
      onChange(await api.verifyPreview(project.id));
      setMsg("Verified. The next scan will include live checks.");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="card">
      <h2>Live checks on a preview deployment</h2>
      <p className="muted">
        With a verified preview URL, each scan also loads the deployed app: it crawls pages per feature, checks security headers and cookies,
        requests sensitive API routes without logging in, looks for secrets in the JavaScript sent to browsers and probes Supabase tables with the public key.
        Only read-only GET requests are made.
      </p>
      <form className="row" onSubmit={save}>
        <input className="grow" type="url" placeholder="https://preview.example.com" value={url} onChange={(e) => setUrl(e.target.value)} />
        <button>Save URL</button>
      </form>
      {project.preview_url && (
        <div className="steps">
          <h3>Prove you own it</h3>
          <ol>
            <li>
              Serve this exact text at <code>{verifyUrl}</code>
              <div className="code-row">
                <code className="token">{project.verify_token}</code>
                <CopyButton text={project.verify_token} />
              </div>
              <p className="muted small">In Vite, Next.js or CRA put it in <code>public/.well-known/shipgate-verify.txt</code> and redeploy.</p>
            </li>
            <li>
              <button className="primary" disabled={busy} onClick={verify}>{busy ? "Checking…" : project.preview_verified_at ? "Verify again" : "Verify"}</button>
              {project.preview_verified_at && <span className="muted"> Verified {ago(project.preview_verified_at)}</span>}
            </li>
          </ol>
        </div>
      )}
      {msg && <p className="ok">{msg}</p>}
      {error && <p className="error">{error}</p>}
    </section>
  );
}

const DEFAULT_POLICY: GatePolicy = { block_on_critical: true, block_on_secret: true, min_security: 60, block_on_new_high: true, block_on_regression: true };

function GateSettings({ project, canAdmin, onChange }: { project: Project; canAdmin: boolean; onChange: (p: Project) => void }) {
  const [policy, setPolicy] = useState<GatePolicy>({ ...DEFAULT_POLICY, ...project.gate_policy });
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  async function save(e: FormEvent) {
    e.preventDefault();
    setMsg("");
    setError("");
    try {
      onChange(await api.setGatePolicy(project.id, policy));
      setMsg("Saved. It applies from the next scan.");
    } catch (err) {
      setError((err as Error).message);
    }
  }
  const box = (key: keyof GatePolicy, label: string) => (
    <label className="check">
      <input type="checkbox" disabled={!canAdmin} checked={policy[key] as boolean} onChange={(e) => setPolicy({ ...policy, [key]: e.target.checked })} />
      {label}
    </label>
  );
  return (
    <section className="card">
      <h2>Deploy gate</h2>
      <p className="muted">Each scan ends with a verdict: <b>ready to ship</b> or <b>blocked</b>. Your CI can fail the build on a block.</p>
      <form onSubmit={save} className="gate-form">
        {box("block_on_critical", "Block when any critical issue is found")}
        {box("block_on_secret", "Block when a hard-coded secret of high severity or above is found")}
        {box("block_on_new_high", "Block when a new high or critical issue appears since the last scan")}
        {box("block_on_regression", "Block when a feature that worked before is now broken or at risk")}
        <label className="inline">
          Block when the security score is below
          <input type="number" min={0} max={100} disabled={!canAdmin} value={policy.min_security} onChange={(e) => setPolicy({ ...policy, min_security: Number(e.target.value) })} />
        </label>
        {canAdmin ? <button className="primary">Save policy</button> : <p className="muted">Only team owners and admins can change the gate.</p>}
      </form>
      {msg && <p className="ok">{msg}</p>}
      {error && <p className="error">{error}</p>}
    </section>
  );
}

function CISettings({ project, canAdmin }: { project: Project; canAdmin: boolean }) {
  const [tokens, setTokens] = useState<Token[]>([]);
  const [name, setName] = useState("GitHub Actions");
  const [fresh, setFresh] = useState("");
  const [error, setError] = useState("");
  const load = useCallback(() => api.tokens(project.id).then(setTokens), [project.id]);
  useEffect(() => {
    if (canAdmin) load().catch((e) => setError(e.message));
  }, [canAdmin, load]);

  async function create(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const t = await api.createToken(project.id, name);
      setFresh(t.token);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }
  async function revoke(t: Token) {
    if (!window.confirm(`Revoke "${t.name}"? CI jobs using it will stop working.`)) return;
    await api.deleteToken(project.id, t.id).catch((e) => setError(e.message));
    await load();
  }

  const origin = window.location.origin;
  const workflow = `# .github/workflows/shipgate.yml
name: Shipgate
on: [pull_request, push]
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - name: Scan with Shipgate and enforce the deploy gate
        env:
          SHIPGATE_TOKEN: \${{ secrets.SHIPGATE_TOKEN }}
          REF: \${{ github.head_ref || github.ref_name }}
        run: |
          set -euo pipefail
          api=${origin}/api/ci/scans
          id=$(curl -fsS -X POST "$api" -H "Authorization: Bearer $SHIPGATE_TOKEN" \\
               -H "Content-Type: application/json" -d "{\\"git_ref\\":\\"$REF\\"}" | jq -r .id)
          for i in $(seq 1 60); do
            r=$(curl -fsS "$api/$id" -H "Authorization: Bearer $SHIPGATE_TOKEN")
            s=$(echo "$r" | jq -r .status)
            [ "$s" = done ] || [ "$s" = failed ] || [ "$s" = cancelled ] && break
            sleep 10
          done
          echo "$r" | jq '{status, grade, overall, security, quality, deploy, verdict, reasons, url}'
          [ "$(echo "$r" | jq -r .verdict)" = pass ]`;

  if (!canAdmin)
    return (
      <section className="card">
        <h2>CI integration</h2>
        <p className="muted">Ask a team owner or admin to create a CI token for this project.</p>
      </section>
    );
  return (
    <section className="card">
      <h2>CI integration</h2>
      <p className="muted">A project token lets your pipeline start a scan and read its verdict. It can do nothing else, and only for this project.</p>
      <form className="row" onSubmit={create}>
        <input value={name} maxLength={80} required onChange={(e) => setName(e.target.value)} />
        <button className="primary">Create token</button>
      </form>
      {fresh && (
        <div className="callout">
          <b>Copy this token now. It will not be shown again.</b>
          <div className="code-row">
            <code className="token">{fresh}</code>
            <CopyButton text={fresh} />
          </div>
          <p className="muted small">Add it to your repository as the secret <code>SHIPGATE_TOKEN</code>.</p>
        </div>
      )}
      {tokens.length > 0 && (
        <table>
          <thead><tr><th>Name</th><th>Token</th><th>Created</th><th>Last used</th><th /></tr></thead>
          <tbody>
            {tokens.map((t) => (
              <tr key={t.id}>
                <td>{t.name}</td>
                <td className="mono">{t.prefix}…</td>
                <td>{ago(t.created_at)}</td>
                <td>{t.last_used_at ? ago(t.last_used_at) : <span className="muted">never</span>}</td>
                <td><button className="danger small-btn" onClick={() => revoke(t)}>Revoke</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>GitHub Actions</h3>
      <div className="code-block">
        <CopyButton text={workflow} />
        <pre>{workflow}</pre>
      </div>
      {error && <p className="error">{error}</p>}
    </section>
  );
}
