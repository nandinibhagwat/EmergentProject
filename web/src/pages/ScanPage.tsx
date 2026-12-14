import { useCallback, useEffect, useMemo, useState } from "react";
import { api, type AgentDecision, type AgentFix, type Feature, type Finding, type FixJob, type LabelPair, type Report, type ScanDetail, type Severity } from "../api";
import { Link } from "../router";
import { ago, Grade, ScoreCard, Sev, Status, Tabs } from "../ui";
import FeatureGraph from "./FeatureGraph";
import { EffortBadge, FindingItem } from "./FindingItem";
import { FixIt, RiskBadge, TradeoffList } from "./FixIt";
import { FixQueueProvider, QueueStatus, useFixJobs } from "./FixQueue";
import Overview from "./Overview";

type TabKey = "overview" | "plan" | "features" | "findings" | "deploy" | "live" | "changes" | "teach" | "review";
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export default function ScanPage({ id }: { id: string }) {
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<TabKey>("overview");
  // A background fix finished: load the report again so it shows up.
  const reload = useCallback(() => {
    api.scan(id).then(setScan, () => {});
  }, [id]);

  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const s = await api.scan(id);
        if (stop) return;
        setScan(s);
        if (s.status === "queued" || s.status === "running") timer = setTimeout(tick, 2000);
      } catch (e) {
        setError((e as Error).message);
      }
    };
    tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [id]);

  if (error) return <p className="error">{error}</p>;
  if (!scan) return <p className="muted">Loading…</p>;
  const back = <Link to={`/projects/${scan.project_id}`}>← Project</Link>;

  if (scan.status === "queued" || scan.status === "running")
    return (
      <>
        <div className="crumbs">{back}</div>
        <section className="card progress-card">
          <div className="spinner" aria-hidden />
          <h2>Scanning{scan.git_ref ? ` ${scan.git_ref}` : ""}</h2>
          <ol className="stages">
            {["queued", "starting", "downloading", "analysing", "live checks", "AI agent checking findings", "AI agent mapping features", "AI agent writing fixes", "comparing"].map((st) => (
              <li key={st} className={(scan.stage ?? scan.status) === st ? "current" : ""}>{st}</li>
            ))}
          </ol>
          <StopButton scanId={scan.id} onStopped={setScan} />
        </section>
      </>
    );
  if (scan.status === "cancelled")
    return (
      <>
        <div className="crumbs">{back}</div>
        <section className="card">
          <h2>Scan stopped</h2>
          <p className="muted">{scan.error ?? "This scan was stopped before it finished."} It has no grade and does not change the project's results. Run a new scan from the project page when you are ready.</p>
        </section>
      </>
    );
  if (scan.status === "failed" || !scan.report)
    return (
      <>
        <div className="crumbs">{back}</div>
        <section className="card">
          <h2>Scan failed</h2>
          <p className="error">{scan.error ?? "Unknown error"}</p>
        </section>
      </>
    );

  return <ScanReport scan={scan} report={scan.report} tab={tab} setTab={setTab} back={back} onFixed={reload} />;
}

function ScanReport({ scan, report: r, tab, setTab, back, onFixed }: { scan: ScanDetail; report: Report; tab: TabKey; setTab: (t: TabKey) => void; back: React.ReactNode; onFixed: () => void }) {
  const { queue, jobs } = useFixJobs(scan.id, r, onFixed);
  const diff = scan.diff && !scan.diff.baseline ? scan.diff : null;
  const tabs: [TabKey, string][] = [
    ["overview", "Overview"],
    ["plan", "Fix plan"],
    ["features", `Features (${r.features.length})`],
    ["findings", `All findings (${r.findings.length})`],
    ["deploy", "Deploy checklist"],
  ];
  if (r.live) tabs.push(["live", "Live checks"]);
  if (diff) tabs.push(["changes", "Changes"]);
  if (r.features.length >= 2) tabs.push(["teach", "Teach Shipgate"]);
  if (r.agent?.ran) tabs.push(["review", `Review the AI agent (${r.agent.decisions_logged ?? 0})`]);

  return (
    <>
      <div className="crumbs">{back}</div>
      <div className="page-head">
        <div>
          <h1>Scan report</h1>
          <span className="muted">
            {scan.commit_sha && <span className="mono">{scan.commit_sha.slice(0, 7)}</span>} {scan.git_ref && `on ${scan.git_ref}`} · {ago(scan.finished_at)} · {scan.trigger}
          </span>
        </div>
        <div className="row screen-only">
          <a className="button" href={`/api/scans/${scan.id}/report.md`} download={`shipgate-report-${scan.id.slice(0, 8)}.md`}>
            Report (.md)
          </a>
          <button type="button" onClick={() => window.print()}>Print / PDF</button>
          <a className="button" href={`/api/scans/${scan.id}/tests.spec.ts`} download={`shipgate-${scan.id.slice(0, 8)}.spec.ts`}>
            Smoke tests
          </a>
        </div>
      </div>

      {r.verdict && (
        <div className={`banner banner-${r.verdict.verdict}`}>
          <b>{r.verdict.verdict === "pass" ? "Ready to ship" : "Blocked by the deploy gate"}</b>
          {r.verdict.reasons.length > 0 && (
            <ul>
              {r.verdict.reasons.map((x) => <li key={x}>{x}</li>)}
            </ul>
          )}
        </div>
      )}

      <div className="scores">
        <div className="score-card overall">
          <span className="muted small">Overall</span>
          <Grade grade={r.scores.grade} size="lg" />
          <div className="score-num">{Math.round(r.scores.overall)}</div>
          {diff && <span className={diff.score_change >= 0 ? "ok small" : "error small"}>{diff.score_change >= 0 ? "▲" : "▼"} {Math.abs(diff.score_change)} since last scan</span>}
        </div>
        <ScoreCard label="Security" score={r.scores.security} grade={r.scores.security_grade} />
        <ScoreCard label="Code quality" score={r.scores.quality} grade={r.scores.quality_grade} />
        <ScoreCard label="Deploy readiness" score={r.scores.deploy} grade={r.scores.deploy_grade} />
      </div>
      <div className="counts">
        {SEVERITIES.map((s) => (
          <span key={s} className="count"><Sev s={s} /> {r.scores.counts[s] ?? 0}</span>
        ))}
      </div>

      <FixQueueProvider value={queue}>
      <div className="screen-only">
      {tab !== "plan" && <FixesCallout report={r} jobs={jobs} onOpen={() => setTab("plan")} />}
      <Tabs tabs={tabs} value={tab} onChange={setTab} />
      {tab === "overview" && <Overview report={r} />}
      {tab === "plan" && <FixPlan report={r} scanId={scan.id} projectId={scan.project_id} jobs={jobs} />}
      {tab === "features" && <Features report={r} />}
      {tab === "findings" && <AllFindings findings={r.findings} />}
      {tab === "deploy" && <DeployChecklist report={r} />}
      {tab === "live" && r.live && <Live report={r} />}
      {tab === "changes" && diff && <Changes diff={diff} />}
      {tab === "teach" && <Teach scanId={scan.id} />}
      {tab === "review" && <ReviewAgent scanId={scan.id} />}
      </div>
      <div className="print-only">
        <Overview report={r} />
        <section className="card">
          <h2>Every issue, most severe first</h2>
          <ul className="findings">
            {[...r.findings]
              .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))
              .map((f) => <FindingItem key={f.fingerprint} f={f} startOpen />)}
          </ul>
        </section>
      </div>
      </FixQueueProvider>
    </>
  );
}

const BUCKETS = [
  ["fix_now", "Fix now", "Severe issues in features that matter. Do these before you ship."],
  ["fix_soon", "Fix soon", "Real problems that can wait for the next sprint."],
  ["safe_to_skip", "Safe to skip for now", "Minor issues in low-importance features. Fixing them costs more than it saves today."],
] as const;

function AgentFixes({ fixes, rejected, scanId, projectId, status }: { fixes: AgentFix[]; rejected: { title: string; why: string; history?: string[] }[]; scanId: string; projectId: string; status?: React.ReactNode }) {
  const [repo, setRepo] = useState<string | null>(null);
  useEffect(() => {
    api.project(projectId).then((p) => setRepo(p.repo_url), () => setRepo(null));
  }, [projectId]);
  return (
    <section className="card agent-fixes">
      <h2>Fixes written by the AI agent</h2>
      <p className="muted small">Each change was checked (syntax, undefined names, unused functions, leftover notes, and that every existing call still gets the same values), applied to a copy of your code, and the scanner ran again. The code was checked, not run. Nothing changes in your repository until you press Fix it and approve the tradeoffs.</p>
      {status}
      {rejected.length > 0 && (
        <ul className="small plain">
          {rejected.map((r) => (
            <li key={r.title} className="muted">
              Fix for <b>{r.title}</b> thrown away: {r.why}
              {r.history && r.history.length > 0 && (
                <ol>{r.history.map((h, i) => <li key={i}>{h}</li>)}</ol>
              )}
            </li>
          ))}
        </ul>
      )}
      {fixes.map((x) => (
        <details key={x.fingerprint} className="agent-fix" open={fixes.length === 1}>
          <summary>
            <Sev s={x.severity} /> <b>{x.title}</b>{" "}
            <span className={`tag ${x.verified ? "verified" : x.verified === false ? "unverified" : ""}`}>
              {x.verified ? "Proven by re-scan" : x.verified === false ? "Re-scan still flags it" : "Applied cleanly"}
            </span>
            {x.tradeoffs && <RiskBadge t={x.tradeoffs} />}
            {x.applied && <span className="tag verified">PR #{x.applied.number}</span>}
            {x.covers && x.covers.length > 1 && <span className="tag">One patch, {x.covers.length} places</span>}
            {x.cached_from && <span className="tag faint" title={`Written for this same commit on ${x.cached_from}`}>Reused</span>}
          </summary>
          <p>{x.summary}</p>
          {x.tradeoffs && (
            <>
              <h3>Tradeoffs</h3>
              <TradeoffList t={x.tradeoffs} />
            </>
          )}
          {x.follow_up && !x.tradeoffs && <p className="callout small"><b>Also do this:</b> {x.follow_up}</p>}
          {x.history && x.history.length > 1 ? (
            <ol className="muted small">
              {x.history.map((h, i) => <li key={i}>{h}</li>)}
            </ol>
          ) : (
            <p className="muted small">{x.check}</p>
          )}
          <pre className="diff">
            {x.diff.split("\n").map((ln, i) => (
              <span key={i} className={ln.startsWith("+") && !ln.startsWith("+++") ? "add" : ln.startsWith("-") && !ln.startsWith("---") ? "del" : ln.startsWith("@@") ? "hunk" : ""}>
                {ln || " "}
              </span>
            ))}
          </pre>
          <FixIt scanId={scanId} repo={repo} fix={x} />
        </details>
      ))}
    </section>
  );
}

/** Points at the fixes from every tab, so "fix it on approval" is never hidden. */
function FixesCallout({ report, jobs, onOpen }: { report: Report; jobs: FixJob[]; onOpen: () => void }) {
  const ready = (report.fixes ?? []).filter((f) => f.verified === true).length;
  const writing = jobs.filter((j) => j.status === "queued" || j.status === "running").length;
  const fixable = report.findings.filter((f) => f.severity !== "info").length;
  if (!ready && !writing && !fixable) return null;
  return (
    <div className="banner banner-fixes">
      <span>
        {ready > 0 ? (
          <><b>{ready} fix{ready === 1 ? "" : "es"} ready to approve.</b> Each was proven by a re-scan. Read the change and its tradeoffs, then press Fix it to open a pull request.</>
        ) : writing > 0 ? (
          <><b>The AI agent is writing {writing} fix{writing === 1 ? "" : "es"}.</b> They appear in the Fix plan when a re-scan has checked them.</>
        ) : (
          <><b>Want a fix?</b> Open the Fix plan, expand any issue and press Generate fix. Nothing changes in your repository until you approve it.</>
        )}
      </span>
      <button type="button" className="primary" onClick={onOpen}>{ready > 0 ? "Review fixes" : "Open Fix plan"}</button>
    </div>
  );
}

function FixPlan({ report, scanId, projectId, jobs }: { report: Report; scanId: string; projectId: string; jobs: FixJob[] }) {
  const featName = useMemo(() => Object.fromEntries(report.features.map((f) => [f.key, f.name])), [report]);
  const anyFixes = (report.fixes?.length ?? 0) > 0 || (report.agent?.fixes_rejected?.length ?? 0) > 0 || jobs.length > 0;
  return (
    <>
      {anyFixes ? (
        <AgentFixes fixes={report.fixes ?? []} rejected={report.agent?.fixes_rejected ?? []} scanId={scanId} projectId={projectId} status={<QueueStatus jobs={jobs} report={report} />} />
      ) : (
        <section className="card">
          <h2>Fixes written by the AI agent</h2>
          <p className="muted">
            {report.findings.some((f) => f.severity !== "info")
              ? "None yet. Expand any issue below and press Generate fix: the AI agent writes the change, Shipgate re-scans it, and it shows up here with its tradeoffs and a Fix it button."
              : "Nothing to fix: this scan found no issues that need a change."}
          </p>
        </section>
      )}
      {BUCKETS.map(([key, title, hint]) => {
        const rows = report.priorities.filter((p) => p.bucket === key);
        return (
          <section key={key} className={`card bucket bucket-${key}`}>
            <h2>
              {title} <span className="badge">{rows.length}</span>
            </h2>
            <p className="muted small">{hint}</p>
            {rows.length === 0 ? (
              <p className="muted">Nothing here.</p>
            ) : (
              <ul className="findings">
                {rows.map((p) => {
                  const f = report.findings[p.finding];
                  return (
                    <FindingItem
                      key={p.finding}
                      f={f}
                      extra={
                        <>
                        <EffortBadge e={f.effort} />
                        <span className="muted small nowrap">
                          {f.feature && featName[f.feature] ? `${featName[f.feature]} · ` : ""}importance {Math.round(p.importance)}
                        </span>
                        </>
                      }
                    />
                  );
                })}
              </ul>
            )}
          </section>
        );
      })}
    </>
  );
}

function Features({ report }: { report: Report }) {
  const [selected, setSelected] = useState<string | null>(report.features.find((f) => f.status !== "ok")?.key ?? null);
  const byKey = useMemo(() => Object.fromEntries(report.features.map((f) => [f.key, f])), [report]);
  if (report.features.length === 0)
    return <section className="card"><p className="muted">No routes or pages were found, so there are no features to map.</p></section>;
  return (
    <>
      <section className="card">
        <h2>How your features depend on each other</h2>
        <p className="muted small">Click a feature to see what else is likely to break with it. Arrows point from a feature to the ones that depend on it; thicker means more likely to fail together.</p>
        <FeatureGraph features={report.features} edges={report.graph.edges} selected={selected} onSelect={setSelected} />
      </section>
      <div className="feature-grid">
        {report.features.map((f) => (
          <FeatureCard key={f.key} f={f} byKey={byKey} findings={report.findings} active={f.key === selected} onSelect={() => setSelected(f.key)} />
        ))}
      </div>
    </>
  );
}

function FeatureCard({ f, byKey, findings, active, onSelect }: { f: Feature; byKey: Record<string, Feature>; findings: Finding[]; active: boolean; onSelect: () => void }) {
  const own = findings.filter((x) => x.feature === f.key && x.severity !== "info");
  const impacts = f.impact.filter((i) => i.probability >= 0.15);
  return (
    <article className={`card feature status-border-${f.status} ${active ? "active" : ""}`} onClick={onSelect}>
      <div className="feature-head">
        <h2>{f.name}</h2>
        <Status s={f.status} />
      </div>
      <div className="feature-stats">
        <div>
          <span className="muted small">Importance</span>
          <div className="meter"><div className="meter-fill imp" style={{ width: `${f.importance}%` }} /></div>
          <span className="small">{Math.round(f.importance)} / 100{f.importance_by === "agent" && <span className="tag owasp agent-by">AI agent</span>}{f.importance_by === "agent" && f.importance_model != null && <span className="muted"> · model {Math.round(f.importance_model)}</span>}</span>
        </div>
        <div><span className="muted small">Security</span><Grade grade={f.security_grade} size="sm" /></div>
        <div><span className="muted small">Quality</span><Grade grade={f.quality_grade} size="sm" /></div>
      </div>
      {f.importance_reasons.length > 0 && <p className="muted small">{f.importance_reasons.join(" · ")}</p>}
      <details>
        <summary className="small">{f.routes.length} route{f.routes.length === 1 ? "" : "s"}{f.tables.length ? `, tables: ${f.tables.join(", ")}` : ""}</summary>
        <ul className="mono small plain">{f.routes.map((r) => <li key={r}>{r}</li>)}</ul>
      </details>
      {f.smoke && (
        <p className="small">
          Live: {f.smoke.checked - f.smoke.failed}/{f.smoke.checked} requests OK
          {f.smoke.failures.length > 0 && <span className="error"> ({f.smoke.failures[0]})</span>}
        </p>
      )}
      {impacts.length > 0 && (
        <div className="impact">
          <h3>{f.status === "ok" ? "If this breaks, these may break too" : "Also likely to break"}</h3>
          <ul className="plain">
            {impacts.map((i) => (
              <li key={i.feature}>
                <span className="impact-pct">{Math.round(i.probability * 100)}%</span> <b>{byKey[i.feature]?.name ?? i.feature}</b>
                {i.by === "agent" && <span className="tag owasp agent-by">AI agent</span>}
                <span className="muted small"> {i.reasons[0]}{i.path.length > 2 ? ` (via ${i.path.slice(1, -1).map((k) => byKey[k]?.name ?? k).join(" → ")})` : ""}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {own.length > 0 && (
        <ul className="findings compact">
          {own.slice(0, 6).map((x) => <FindingItem key={x.fingerprint} f={x} />)}
          {own.length > 6 && <li className="muted small">+{own.length - 6} more in All findings</li>}
        </ul>
      )}
    </article>
  );
}

function AllFindings({ findings }: { findings: Finding[] }) {
  const [sev, setSev] = useState<Severity | "all">("all");
  const [cat, setCat] = useState<string>("all");
  const [q, setQ] = useState("");
  const shown = findings
    .filter((f) => (sev === "all" || f.severity === sev) && (cat === "all" || f.category === cat))
    .filter((f) => !q || `${f.title} ${f.file} ${f.rule_id}`.toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  return (
    <section className="card">
      <div className="row filters">
        <select value={sev} onChange={(e) => setSev(e.target.value as Severity | "all")}>
          <option value="all">All severities</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select value={cat} onChange={(e) => setCat(e.target.value)}>
          <option value="all">All categories</option>
          <option value="security">Security</option>
          <option value="quality">Quality</option>
          <option value="deploy">Deploy</option>
        </select>
        <input className="grow" placeholder="Search title, file or rule" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      {shown.length === 0 ? <p className="muted">No findings match.</p> : (
        <ul className="findings">{shown.map((f) => <FindingItem key={f.fingerprint} f={f} />)}</ul>
      )}
    </section>
  );
}

function DeployChecklist({ report }: { report: Report }) {
  const parts = report.scores.quality_parts;
  return (
    <>
      <section className="card">
        <h2>Deployment readiness</h2>
        <ul className="checklist">
          {report.checks.map((c) => (
            <li key={c.key} className={c.passed ? "pass" : "fail"}>
              <span className="mark">{c.passed ? "✓" : "✗"}</span>
              <div>
                <b>{c.label}</b> {c.gate && <span className="badge warn">required</span>}
                <div className="muted small">{c.detail}</div>
              </div>
              <span className="muted small">{c.weight} pts</span>
            </li>
          ))}
        </ul>
      </section>
      <section className="card">
        <h2>Code quality breakdown</h2>
        <div className="parts">
          {Object.entries(parts).map(([k, v]) => (
            <div key={k}>
              <span className="small">{k.replace(/_/g, " ")}</span>
              <div className="meter"><div className="meter-fill imp" style={{ width: `${v}%` }} /></div>
              <span className="muted small">{Math.round(v)}</span>
            </div>
          ))}
        </div>
        <p className="muted small">
          {Object.entries(report.metrics)
            .filter(([, v]) => v !== null && typeof v !== "object")
            .map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`)
            .join(" · ")}
        </p>
      </section>
    </>
  );
}

function Live({ report }: { report: Report }) {
  const live = report.live!;
  return (
    <section className="card">
      <h2>Live checks</h2>
      {!live.reachable ? <p className="error">The preview URL did not respond.</p> : (
        <>
          <p>{live.pass_rate === null ? "No pages checked." : `${Math.round(live.pass_rate * 100)}% of live requests succeeded.`}</p>
          <table>
            <thead><tr><th>Page</th><th>Status</th><th>Time</th><th>Title</th></tr></thead>
            <tbody>
              {live.pages.map((p) => (
                <tr key={p.url}>
                  <td className="mono small">{new URL(p.url).pathname}</td>
                  <td className={p.status && p.status >= 500 ? "error" : ""}>{p.status ?? "error"}</td>
                  <td>{p.ms != null ? `${p.ms} ms` : "–"}</td>
                  <td>{p.title ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </section>
  );
}

function Changes({ diff }: { diff: Extract<NonNullable<ScanDetail["diff"]>, { baseline: false }> }) {
  return (
    <>
      {(diff.feature_regressions.length > 0 || diff.feature_improvements.length > 0) && (
        <section className="card">
          <h2>Feature changes</h2>
          <ul className="plain">
            {diff.feature_regressions.map((r) => <li key={r.feature} className="error">▼ {r.name}: {r.from} → {r.to.replace("_", " ")}</li>)}
            {diff.feature_improvements.map((r) => <li key={r.feature} className="ok">▲ {r.name}: {r.from.replace("_", " ")} → {r.to}</li>)}
          </ul>
        </section>
      )}
      <section className="card">
        <h2>New issues <span className="badge">{diff.new.length}</span></h2>
        {diff.new.length === 0 ? <p className="muted">No new issues since the last scan.</p> : <ul className="findings">{diff.new.map((f) => <FindingItem key={f.fingerprint} f={f} />)}</ul>}
      </section>
      <section className="card">
        <h2>Fixed <span className="badge">{diff.fixed_count}</span></h2>
        {diff.fixed.length === 0 ? <p className="muted">Nothing fixed since the last scan.</p> : <ul className="findings">{diff.fixed.map((f) => <FindingItem key={f.fingerprint} f={f} />)}</ul>}
      </section>
    </>
  );
}

function Teach({ scanId }: { scanId: string }) {
  const [pair, setPair] = useState<LabelPair | null>(null);
  const [skipped, setSkipped] = useState<string[]>([]);
  const [error, setError] = useState("");
  const load = (skip: string[]) => api.labelPair(scanId, skip).then(setPair).catch((e) => setError(e.message));
  useEffect(() => {
    load([]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId]);
  async function pick(winner: string) {
    if (!pair || pair.done) return;
    try {
      await api.addLabel(scanId, pair.a.key, pair.b.key, winner);
      load(skipped);
    } catch (e) {
      setError((e as Error).message);
    }
  }
  function skip() {
    if (!pair || pair.done) return;
    const next = [...skipped, `${pair.a.key}|${pair.b.key}`];
    setSkipped(next);
    load(next);
  }
  return (
    <section className="card">
      <h2>Which feature matters more to your business?</h2>
      <p className="muted">
        Your answers train the importance model for your team, so fix priorities match what you actually care about.
        {pair && ` ${pair.answered} of ${pair.total} pairs answered.`}
      </p>
      {pair && (
        <div className="meter"><div className="meter-fill imp" style={{ width: `${(100 * pair.answered) / Math.max(pair.total, 1)}%` }} /></div>
      )}
      {error && <p className="error">{error}</p>}
      {pair && !pair.done && (
        <>
          <div className="pair">
            {[pair.a, pair.b].map((f) => (
              <button key={f.key} className="pair-option" onClick={() => pick(f.key)}>
                <b>{f.name}</b>
                <span className="muted small">{f.routes.slice(0, 3).join(", ")}</span>
                {f.tables.length > 0 && <span className="muted small">tables: {f.tables.join(", ")}</span>}
                <span className="small">current estimate: {Math.round(f.importance)}</span>
              </button>
            ))}
          </div>
          <button className="link" onClick={skip}>Skip this pair</button>
        </>
      )}
      {pair && pair.done && (
        <div className="callout">
          {pair.answered === pair.total ? (
            <b>All pairs answered. Thank you, your team's priorities will use these answers.</b>
          ) : (
            <>
              <b>You have seen every pair.</b> {pair.total - pair.answered} skipped pair{pair.total - pair.answered === 1 ? "" : "s"} left.{" "}
              <button className="link" onClick={() => { setSkipped([]); load([]); }}>Answer the skipped ones</button>
            </>
          )}
        </div>
      )}
    </section>
  );
}

const STAGE_NAMES: Record<AgentDecision["stage"], string> = {
  triage: "Checking findings",
  importance: "Feature importance",
  link: "What breaks together",
  fix: "Fixes",
};

function ReviewAgent({ scanId }: { scanId: string }) {
  const [rows, setRows] = useState<AgentDecision[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api.decisions(scanId).then(setRows).catch((e) => setError(e.message));
  }, [scanId]);
  async function judge(d: AgentDecision, verdict: "accept" | "reject") {
    const next = d.user_verdict === verdict ? null : verdict;
    let note: string | undefined;
    if (next === "reject") note = window.prompt("What is wrong with it? (optional)") ?? undefined;
    try {
      const saved = await api.judgeDecision(scanId, d.id, next, note);
      setRows((rs) => rs && rs.map((r) => (r.id === d.id ? saved : r)));
    } catch (e) {
      setError((e as Error).message);
    }
  }
  if (error) return <section className="card"><p className="error">{error}</p></section>;
  if (!rows) return <section className="card"><p className="muted">Loading…</p></section>;
  if (rows.length === 0)
    return <section className="card"><p className="muted">No AI agent decisions were saved for this scan. Scans run before decision logging was added have none; run a new scan.</p></section>;
  const judged = rows.filter((r) => r.user_verdict).length;
  return (
    <section className="card">
      <h2>Was the AI agent right?</h2>
      <p className="muted small">
        Every decision the agent made in this scan is kept with the code it was shown (secrets masked). Mark each one
        right or wrong: these answers become the training set for fine-tuning the agent. {judged} of {rows.length} judged.
      </p>
      {(Object.keys(STAGE_NAMES) as AgentDecision["stage"][]).map((stage) => {
        const own = rows.filter((r) => r.stage === stage);
        if (own.length === 0) return null;
        return (
          <div key={stage}>
            <h3>{STAGE_NAMES[stage]}</h3>
            <ul className="plain decisions">
              {own.map((d) => (
                <li key={d.id} className="decision">
                  <div>
                    <b>{d.title}</b>
                    <p className="muted small">{d.summary}</p>
                    {d.user_note && <p className="small">Your note: {d.user_note}</p>}
                  </div>
                  <div className="nowrap">
                    <button className={d.user_verdict === "accept" ? "primary" : ""} aria-pressed={d.user_verdict === "accept"} onClick={() => judge(d, "accept")}>Right</button>{" "}
                    <button className={d.user_verdict === "reject" ? "primary wrong" : ""} aria-pressed={d.user_verdict === "reject"} onClick={() => judge(d, "reject")}>Wrong</button>
                  </div>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </section>
  );
}

function StopButton({ scanId, onStopped }: { scanId: string; onStopped: (s: ScanDetail) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function stop() {
    setBusy(true);
    setError("");
    try {
      onStopped(await api.cancelScan(scanId));
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  }
  return (
    <>
      <button type="button" className="danger stop-scan" onClick={stop} disabled={busy}>{busy ? "Stopping…" : "Stop scan"}</button>
      {error && <p className="error">{error}</p>}
    </>
  );
}
