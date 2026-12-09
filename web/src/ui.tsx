// Small shared display pieces.
import type { Severity } from "./api";
import { scoreColor } from "./charts";

export function gradeClass(grade: string | null | undefined) {
  return `grade grade-${(grade ?? "none").toLowerCase()}`;
}

export function Grade({ grade, size = "md" }: { grade: string | null | undefined; size?: "sm" | "md" | "lg" }) {
  return <span className={`${gradeClass(grade)} grade-${size}`}>{grade ?? "–"}</span>;
}

export function ScoreCard({ label, score, grade, hint }: { label: string; score: number; grade: string; hint?: string }) {
  const pct = Math.max(0, Math.min(100, score));
  return (
    <div className="score-card">
      <div className="score-top">
        <span className="muted small">{label}</span>
        <Grade grade={grade} size="sm" />
      </div>
      <div className="score-num">{Math.round(score)}</div>
      <div className="meter">
        <div className="meter-fill" style={{ width: `${pct}%`, background: scoreColor(score) }} />
      </div>
      {hint && <div className="muted small">{hint}</div>}
    </div>
  );
}

export function Sev({ s }: { s: Severity }) {
  return <span className={`sev sev-${s}`}>{s}</span>;
}

const STATUS_LABEL = { ok: "Working", at_risk: "At risk", broken: "Broken" } as const;
export function Status({ s }: { s: "ok" | "at_risk" | "broken" }) {
  return <span className={`status status-${s}`}>{STATUS_LABEL[s]}</span>;
}

export function Verdict({ v }: { v: "pass" | "block" | null | undefined }) {
  if (!v) return <span className="muted">–</span>;
  return <span className={`verdict verdict-${v}`}>{v === "pass" ? "Ready to ship" : "Blocked"}</span>;
}

export function ago(iso: string | null | undefined) {
  if (!iso) return "";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString();
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: [T, string][]; value: T; onChange: (t: T) => void }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map(([key, label]) => (
        <button key={key} role="tab" aria-selected={value === key} className={value === key ? "tab active" : "tab"} onClick={() => onChange(key)}>
          {label}
        </button>
      ))}
    </div>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  return (
    <button
      type="button"
      className="small-btn"
      onClick={(e) => {
        navigator.clipboard?.writeText(text);
        const b = e.currentTarget;
        b.textContent = "Copied";
        setTimeout(() => (b.textContent = label), 1200);
      }}
    >
      {label}
    </button>
  );
}
