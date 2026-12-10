import { useState } from "react";
import type { AgentVerdict, Finding } from "../api";
import { CodeSnippet } from "../charts";
import { Sev } from "../ui";
import { GenerateFix } from "./FixQueue";

export const EFFORT_TEXT = { S: "under an hour", M: "a few hours", L: "a day or more" } as const;

export function EffortBadge({ e }: { e: Finding["effort"] }) {
  if (!e) return null;
  return <span className={`effort effort-${e}`} title={`Effort to fix: ${EFFORT_TEXT[e]}`}>Effort {e} · {EFFORT_TEXT[e]}</span>;
}

const VERDICT_TEXT = { confirm: "Confirmed by the AI agent", downgrade: "Downgraded by the AI agent", dismiss: "Dismissed by the AI agent", found: "Found by the AI agent" } as const;
const VERDICT_TAG = { confirm: "AI confirmed", downgrade: "AI downgraded", dismiss: "AI dismissed", found: "Found by AI" } as const;

export function AgentNote({ a }: { a: AgentVerdict }) {
  return (
    <div className={`agent-note agent-${a.verdict}`}>
      <b>{VERDICT_TEXT[a.verdict]}</b>
      {a.from_severity && <span className="muted"> (was {a.from_severity})</span>}
      <p>{a.reason}</p>
      {a.evidence.length > 0 && (
        <p className="small muted">
          Checked in {a.evidence.map((e) => `${e.file}:${e.line}`).join(", ")}
        </p>
      )}
    </div>
  );
}

export function FindingDetail({ f }: { f: Finding }) {
  return (
    <div className="finding-body">
      {f.agent && <AgentNote a={f.agent} />}
      <div className="tags">
        {f.group && <span className="tag">{f.group}</span>}
        {f.owasp && <span className="tag owasp" title="OWASP Top 10 (2021)">OWASP {f.owasp}</span>}
        {f.cwe && <span className="tag">{f.cwe}</span>}
        <EffortBadge e={f.effort} />
        <span className="tag muted">confidence {Math.round(f.confidence * 100)}%</span>
      </div>
      <dl className="explain">
        <dt>What we found</dt>
        <dd>{f.detail}</dd>
        {f.why && (
          <>
            <dt>Why it matters</dt>
            <dd>{f.why}</dd>
          </>
        )}
        {f.attack && (
          <>
            <dt>How an attacker uses it</dt>
            <dd>{f.attack}</dd>
          </>
        )}
      </dl>
      {f.snippet && f.snippet.length > 0 ? (
        <CodeSnippet file={f.file && f.line ? `${f.file}:${f.line}` : f.file} lines={f.snippet} />
      ) : (
        f.evidence && <pre className="evidence">{f.evidence}</pre>
      )}
      <div className="fix">
        <b>How to fix</b>
        <p>{f.fix}</p>
        <GenerateFix f={f} />
      </div>
      <p className="muted small">
        rule {f.rule_id}
        {f.feature && ` · feature: ${f.feature}`}
      </p>
    </div>
  );
}

export function FindingItem({ f, extra, startOpen = false }: { f: Finding; extra?: React.ReactNode; startOpen?: boolean }) {
  const [open, setOpen] = useState(startOpen);
  return (
    <li className="finding">
      <button className="finding-head" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span className="chev" aria-hidden>{open ? "▾" : "▸"}</span>
        <Sev s={f.severity} />
        <span className="finding-title">{f.title}</span>
        {f.agent && <span className={`tag agent-tag agent-${f.agent.verdict}`} title={f.agent.reason}>{VERDICT_TAG[f.agent.verdict]}</span>}
        {extra}
        <span className="muted small">{f.file ? `${f.file}${f.line ? `:${f.line}` : ""}` : f.category}</span>
      </button>
      {open && <FindingDetail f={f} />}
    </li>
  );
}
