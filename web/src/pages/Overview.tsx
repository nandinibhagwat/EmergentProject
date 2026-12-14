// The report's first page: a plain-language answer to "can I ship this?", then the
// charts that explain it.
import type { AgentRun, Finding, Report, Severity } from "../api";
import { Heatmap, MeterList, RankedBars, SeverityBar } from "../charts";
import { Grade, Sev, Status } from "../ui";
import { EFFORT_TEXT, EffortBadge } from "./FindingItem";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

function firstSentence(text: string | undefined) {
  if (!text) return "";
  const m = text.match(/^.*?[.!?](\s|$)/);
  return (m ? m[0] : text).trim();
}

export function shipAnswer(r: Report): { tone: "pass" | "warn" | "block"; headline: string; body: string } {
  const c = r.scores.counts;
  const crit = c.critical ?? 0;
  const high = c.high ?? 0;
  const gateBlocked = r.verdict?.verdict === "block";
  if (crit > 0 || gateBlocked)
    return {
      tone: "block",
      headline: "Not yet.",
      body:
        crit > 0
          ? `There ${crit === 1 ? "is 1 critical issue" : `are ${crit} critical issues`}${high ? ` and ${high} high` : ""}. Critical means someone outside your team could misuse it today, without special access.`
          : "Your deploy gate blocks this build. The reasons are listed above.",
    };
  if (high > 0)
    return {
      tone: "warn",
      headline: "Risky.",
      body: `Nothing critical, but ${high} high-severity issue${high === 1 ? "" : "s"} could expose data or break under real traffic. Fix them before real users arrive.`,
    };
  return {
    tone: "pass",
    headline: "Yes.",
    body: "No critical or high issues were found. The remaining items are worth tidying but do not block a launch.",
  };
}

export function topFixes(r: Report) {
  return r.priorities.filter((p) => p.bucket !== "safe_to_skip").slice(0, 3).map((p) => ({ p, f: r.findings[p.finding] }));
}

function packageRows(findings: Finding[]) {
  return findings
    .filter((f) => f.rule_id === "deps-vulnerable")
    .map((f) => {
      const m = (f.evidence ?? "").match(/^([^:]+):(.+)@([^@]+)$/);
      const fixed = f.fix.match(/to (\S+) or later/);
      const advisories = (f.detail.match(/Advisories: (.*?)\.?$/)?.[1] ?? "").split(", ").filter(Boolean);
      return {
        f,
        ecosystem: m?.[1] ?? "",
        name: m?.[2] ?? f.title.split(" ")[0],
        version: m?.[3] ?? "",
        fixed: fixed?.[1] ?? null,
        advisories,
      };
    })
    .sort((a, b) => SEVERITIES.indexOf(a.f.severity) - SEVERITIES.indexOf(b.f.severity));
}

const ENGINE_TEXT = { agent: "AI agent", model: "trained AI model", rules: "fallback rules" } as const;

function AgentSummary({ a }: { a: AgentRun }) {
  const dismissed = a.dismissed ?? [];
  if (!a.ran) {
    return (
      <section className="card agent-card">
        <h2>AI agent review</h2>
        <p className="muted small">{a.error ?? `The agent stopped before checking the findings (${a.stopped ?? "no verdicts"}).`} The findings below come from the static checks only.</p>
      </section>
    );
  }
  return (
    <section className="card agent-card">
      <h2>AI agent review</h2>
      <p>
        The agent read the code behind {a.checked} serious finding{a.checked === 1 ? "" : "s"}: <b>{a.confirmed} confirmed</b>, <b>{a.downgraded} downgraded</b> and <b>{dismissed.length} dismissed</b> as false alarms
        {a.unchecked ? `, ${a.unchecked} not reached` : ""}.
        {a.found ? <> It also found <b>{a.found} issue{a.found === 1 ? "" : "s"}</b> the rules missed.</> : null}
      </p>
      {(a.features_judged || a.fixes_written) ? (
        <p>
          {a.features_judged ? <>It judged the importance of <b>{a.features_judged} feature{a.features_judged === 1 ? "" : "s"}</b> and {a.links_judged ?? 0} link{a.links_judged === 1 ? "" : "s"} between them from the code. </> : null}
          {a.fixes_written ? <>It wrote <b>{a.fixes_written} fix{a.fixes_written === 1 ? "" : "es"}</b>, {a.fixes_verified ?? 0} proven by a re-scan (see Fix plan).</> : null}
        </p>
      ) : null}
      {a.fixes_error && <p className="callout small">The AI agent could not write fixes. Reason: {a.fixes_error}</p>}
      {a.reused && (
        <p className="callout small">
          Same commit as the scan of {a.reused.when}: the AI agent's verdicts from then are kept, so identical code gets the same grade
          {a.reused.judged_now ? <>; it checked {a.reused.judged_now} finding{a.reused.judged_now === 1 ? "" : "s"} it had not judged before.</> : "."}
        </p>
      )}
      {(a.second_look_rejected?.length ?? 0) > 0 && (
        <details>
          <summary>A second AI check rejected {a.second_look_rejected!.length === 1 ? "one issue" : `${a.second_look_rejected!.length} issues`} the agent first reported</summary>
          <ul className="dismissed">
            {a.second_look_rejected!.map((d, i) => (
              <li key={i}>
                <b>{d.title}</b> <span className="muted small">{d.file}{d.line ? `:${d.line}` : ""}</span>
                <p className="small">{d.why}</p>
              </li>
            ))}
          </ul>
        </details>
      )}
      {(() => {
        const kept = ([["checking findings", a.carried], ["feature importance and links", a.features_carried], ["fixes", a.fixes_carried]] as const).filter(([, v]) => v);
        if (kept.length === 0) return null;
        const first = kept[0][1]!;
        return (
          <p className="callout small">
            The AI agent could not run for this scan ({first.why}). It already checked this same commit on {first.when}, so its results from then are used for {kept.map(([w]) => w).join(", ")}.
          </p>
        );
      })()}
      {dismissed.length > 0 && (
        <details>
          <summary>Why it dismissed {dismissed.length === 1 ? "one finding" : `${dismissed.length} findings`}</summary>
          <ul className="dismissed">
            {dismissed.map((d, i) => (
              <li key={i}>
                <Sev s={d.severity} /> <b>{d.title}</b> <span className="muted small">{d.file}{d.line ? `:${d.line}` : ""}</span>
                <p className="small">{d.reason}</p>
                {d.evidence.length > 0 && <p className="small muted">Checked in {d.evidence.map((e) => `${e.file}:${e.line}`).join(", ")}</p>}
              </li>
            ))}
          </ul>
        </details>
      )}
      <p className="muted small">{a.turns} steps{a.seconds ? ` · ${Math.round(a.seconds)} s` : ""} · {((a.input_tokens ?? 0) / 1000).toFixed(0)}k tokens read, {((a.output_tokens ?? 0) / 1000).toFixed(1)}k written</p>
    </section>
  );
}

export default function Overview({ report: r }: { report: Report }) {
  const answer = shipAnswer(r);
  const fixes = topFixes(r);
  const parts = r.scores.security_parts ?? {};
  const after = r.scores.security_after_top3;
  const owasp = new Map<string, number>();
  for (const f of r.findings) if (f.owasp) owasp.set(f.owasp, (owasp.get(f.owasp) ?? 0) + 1);
  const owaspRows = [...owasp.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([label, value]) => ({ label, value }));
  const featName = Object.fromEntries(r.features.map((f) => [f.key, f.name]));
  const heatRows = [
    ...r.features.filter((ft) => r.findings.some((f) => f.feature === ft.key)).map((ft) => ({ key: ft.key, label: ft.name })),
    ...(r.findings.some((f) => !f.feature || !featName[f.feature]) ? [{ key: "", label: "Whole project" }] : []),
  ];
  const heatCount = (row: string, sev: string) =>
    r.findings.filter((f) => f.severity === sev && (row ? f.feature === row : !f.feature || !featName[f.feature])).length;
  const pkgs = packageRows(r.findings);
  const m = r.metrics;
  const facts: [string, string | number | null | undefined][] = [
    ["Code files", m.files],
    ["Lines of code", typeof m.lines === "number" ? m.lines.toLocaleString() : m.lines],
    ["Features mapped", r.features.length],
    ["API routes", m.routes],
    ["Routes without a login check", m.routes_without_auth],
    ["Test files", m.test_files],
  ];

  return (
    <>
      {r.engine && (
        <div className="engines small">
          <span className="muted">Decided by:</span>
          <span className={`tag ${r.engine.triage === "agent" ? "owasp" : ""}`}>
            Checking each finding: {r.engine.triage === "agent" ? `AI agent (${r.agent?.model ?? "AI model"})` : "AI agent off"}
          </span>
          {([["secret", "Secret detection"], ["impact", "What breaks together"], ["importance", "Feature importance"]] as const).map(([k, label]) => (
            <span key={k} className={`tag ${r.engine![k] !== "rules" ? "owasp" : ""}`}>
              {label}: {ENGINE_TEXT[r.engine![k]]}
              {agentFailure(r, k) && " (AI agent failed)"}
            </span>
          ))}
          {r.engine.fixes === "agent" && <span className="tag owasp">Fixes: written by the AI agent</span>}
        </div>
      )}
      {(["importance", "impact"] as const).map((k) =>
        agentFailure(r, k) ? (
          <p key={k} className="callout small error">
            The AI agent could not judge {k === "importance" ? "feature importance" : "what breaks together"}, so the trained model's estimate is shown. Reason: {agentFailure(r, k)}
          </p>
        ) : null,
      )}
      {r.agent?.enabled && <AgentSummary a={r.agent} />}
      <section className={`card ship ship-${answer.tone}`}>
        <h2>Can I ship this?</h2>
        <p className="ship-answer">
          <b>{answer.headline}</b> {answer.body}
        </p>
        {fixes.length > 0 && (
          <>
            <h3>Fix these {fixes.length === 1 ? "first" : `${fixes.length} first`}</h3>
            <ol className="top-fixes">
              {fixes.map(({ p, f }) => (
                <li key={p.finding}>
                  <div className="row">
                    <Sev s={f.severity} />
                    <b>{f.title}</b>
                    <EffortBadge e={f.effort} />
                  </div>
                  <p className="small">
                    {firstSentence(f.why)} <span className="muted">{f.feature && featName[f.feature] ? `In ${featName[f.feature]}. ` : ""}{f.file ? `${f.file}${f.line ? `:${f.line}` : ""}` : ""}</span>
                  </p>
                  <p className="small"><b>Fix:</b> {f.fix}</p>
                </li>
              ))}
            </ol>
            {after != null && after > r.scores.security && fixes.some(({ f }) => f.category === "security") && (
              <p className="callout small">
                Fixing {(() => {
                  const n = fixes.filter(({ f }) => f.category === "security").length;
                  return n === fixes.length ? (n === 1 ? "this" : `these ${n}`) : n === 1 ? "the security issue above" : `the ${n} security issues above`;
                })()} raises the security score from <b>{Math.round(r.scores.security)}</b> to about <b>{Math.round(after)}</b>
                {fixes.every(({ f }) => f.effort) && ` (effort: ${fixes.map(({ f }) => EFFORT_TEXT[f.effort!]).join(", ")})`}.
              </p>
            )}
          </>
        )}
      </section>


      <div className="viz-grid">
        <section className="card">
          <h2>Issues by severity</h2>
          <p className="muted small">{r.findings.length} issue{r.findings.length === 1 ? "" : "s"} in total. Critical and high are the ones attackers use.</p>
          <SeverityBar counts={r.scores.counts} />
        </section>
        <section className="card">
          <h2>Security by area</h2>
          <p className="muted small">{r.scores.security_note ?? "Each area is scored out of 100 on its own. A low bar shows where the risk sits."}</p>
          <MeterList
            rows={Object.entries(parts).map(([label, v]) => ({
              label,
              value: v.score,
              note: v.count ? `${v.count} issue${v.count === 1 ? "" : "s"}` : "clean",
            }))}
          />
        </section>
      </div>

      <div className="viz-grid">
        <section className="card">
          <h2>Deploy readiness</h2>
          <p className="muted small">Checks a production deploy needs. Failed ones cost points.</p>
          <div className="row" style={{ alignItems: "baseline", gap: "0.4rem", margin: "0.4rem 0 0.8rem" }}>
            <span className="fact-num">{r.checks.filter((c) => c.passed).length}</span>
            <span className="muted">of {r.checks.length} checks pass</span>
          </div>
          <ul className="plain small">
            {r.checks.map((c) => (
              <li key={c.key} style={{ display: "flex", gap: "0.5rem", padding: "0.22rem 0" }}>
                <b className={c.passed ? "ok" : "error"} aria-label={c.passed ? "passed" : "failed"}>{c.passed ? "✓" : "✗"}</b>
                <span>{c.label}</span>
              </li>
            ))}
          </ul>
        </section>
        <section className="card">
          <h2>Code quality</h2>
          <p className="muted small">What makes the code safe to change: tests, size, complexity, typing, error handling.</p>
          <MeterList rows={Object.entries(r.scores.quality_parts).map(([k, v]) => ({ label: k.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()), value: v }))} />
        </section>
      </div>

      {r.features.length > 0 && (
        <section className="card">
          <h2>Feature health</h2>
          <p className="muted small">Each feature your users see, how much it matters to the business, and its own grades.</p>
          <table>
            <thead><tr><th>Feature</th><th>Status</th><th style={{ width: "30%" }}>Importance</th><th>Security</th><th>Quality</th><th>Issues</th></tr></thead>
            <tbody>
              {r.features.map((f) => (
                <tr key={f.key}>
                  <td><b>{f.name}</b></td>
                  <td><Status s={f.status} /></td>
                  <td>
                    <div className="row" style={{ flexWrap: "nowrap" }}>
                      <div className="ml-track" style={{ flex: 1 }}><span className="ml-fill" style={{ width: `${f.importance}%`, background: "var(--ink)" }} /></div>
                      <span className="small" style={{ width: "2rem", textAlign: "right" }}>{Math.round(f.importance)}</span>
                    </div>
                  </td>
                  <td><Grade grade={f.security_grade} size="sm" /></td>
                  <td><Grade grade={f.quality_grade} size="sm" /></td>
                  <td>{f.findings}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {owaspRows.length > 0 && (
        <section className="card">
          <h2>OWASP Top 10 categories hit</h2>
          <p className="muted small">The OWASP Top 10 is the industry list of the most common web app risks. These are the ones this project has, by number of issues.</p>
          <RankedBars rows={owaspRows} />
        </section>
      )}

      {heatRows.length > 0 && (
        <section className="card">
          <h2>Where the problems are</h2>
          <p className="muted small">Issues per feature and severity. Darker cells hold more issues.</p>
          <Heatmap rows={heatRows} cols={SEVERITIES} value={heatCount} />
        </section>
      )}

      {pkgs.length > 0 && (
        <section className="card">
          <h2>Vulnerable packages <span className="badge">{pkgs.length}</span></h2>
          <p className="muted small">Dependencies with published security advisories (from the OSV database).</p>
          <table>
            <thead>
              <tr><th>Package</th><th>Installed</th><th>Severity</th><th>Upgrade to</th><th>Advisories</th></tr>
            </thead>
            <tbody>
              {pkgs.map((p) => (
                <tr key={p.f.fingerprint}>
                  <td className="mono">{p.name} <span className="muted small">{p.ecosystem}</span></td>
                  <td className="mono">{p.version}</td>
                  <td><Sev s={p.f.severity} /></td>
                  <td className="mono">{p.fixed ?? "patched version"}</td>
                  <td className="small">
                    {p.advisories.map((a) => (
                      <a key={a} href={`https://osv.dev/vulnerability/${encodeURIComponent(a.replace("…", ""))}`} target="_blank" rel="noreferrer">{a} </a>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <section className="card">
        <h2>What Shipgate looked at</h2>
        <div className="facts">
          {facts.map(([k, v]) => (
            <div key={k} className="fact">
              <div className="fact-num">{v ?? "–"}</div>
              <div className="muted small">{k}</div>
            </div>
          ))}
        </div>
      </section>
    </>
  );
}

function agentFailure(r: Report, k: "importance" | "impact" | "secret"): string | null {
  if (k === "importance") return r.agent?.features_error ?? null;
  if (k === "impact") return r.agent?.links_error ?? null;
  return null;
}
