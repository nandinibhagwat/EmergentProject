// Small SVG charts with no libraries (the CSP allows no third-party scripts).
// Every chart carries its numbers as text too, so colour never carries meaning alone.
import { useState } from "react";
import type { Severity } from "./api";

export const SEV_COLOR: Record<Severity, string> = {
  critical: "#dc3c3d",
  high: "#f18a59",
  medium: "#fbb315",
  low: "#8fa3c0",
  info: "#5b5b63",
};
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function scoreColor(v: number) {
  if (v >= 90) return "#2fb170";
  if (v >= 80) return "#7cb82f";
  if (v >= 70) return "#d59a10";
  if (v >= 60) return "#ea6c1f";
  return "#e5484d";
}

/** One whole split by severity: a tall segmented bar with a legend that carries the counts. */
export function SeverityBar({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const parts = SEVERITIES.map((s) => ({ s, n: counts[s] ?? 0 })).filter((p) => p.n > 0);
  const total = parts.reduce((a, p) => a + p.n, 0);
  if (total === 0) return <p className="muted">No issues found.</p>;
  const W = 600;
  const gap = 2;
  let x = 0;
  const usable = W - gap * (parts.length - 1);
  return (
    <div className="viz">
      <svg viewBox={`0 0 ${W} 28`} className="viz-svg" role="img" aria-label={parts.map((p) => `${p.n} ${p.s}`).join(", ")}>
        {parts.map((p) => {
          const w = Math.max(3, (usable * p.n) / total);
          const el = (
            <rect key={p.s} x={x} y={0} width={w} height={28} rx={4} fill={SEV_COLOR[p.s]}>
              <title>{`${p.s}: ${p.n} (${Math.round((100 * p.n) / total)}%)`}</title>
            </rect>
          );
          x += w + gap;
          return el;
        })}
      </svg>
      <ul className="legend">
        {parts.map((p) => (
          <li key={p.s}>
            <i style={{ background: SEV_COLOR[p.s] }} />
            <span className="cap">{p.s}</span> <b>{p.n}</b>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** A name, a bar against 100, and the figure, one row per area. */
export function MeterList({ rows }: { rows: { label: string; value: number; note?: string }[] }) {
  return (
    <ul className="meter-list">
      {rows.map((r) => (
        <li key={r.label} title={`${r.label}: ${Math.round(r.value)} / 100${r.note ? ` (${r.note})` : ""}`}>
          <span className="ml-label">{r.label}</span>
          <span className="ml-track">
            <span className="ml-fill" style={{ width: `${Math.max(2, Math.min(100, r.value))}%`, background: scoreColor(r.value) }} />
          </span>
          <span className="ml-value">{Math.round(r.value)}</span>
          {r.note && <span className="ml-note muted small">{r.note}</span>}
        </li>
      ))}
    </ul>
  );
}

/** Ranked horizontal bars for counts. */
export function RankedBars({ rows, unit = "" }: { rows: { label: string; value: number; hint?: string }[]; unit?: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="ranked">
      {rows.map((r) => (
        <li key={r.label} title={r.hint ?? `${r.label}: ${r.value}${unit}`}>
          <span className="rk-label">{r.label}</span>
          <span className="rk-track">
            <span className="rk-fill" style={{ width: `${(100 * r.value) / max}%` }} />
          </span>
          <span className="rk-value">{r.value}{unit}</span>
        </li>
      ))}
    </ul>
  );
}

const HEAT = ["#1e1e22", "#3b2022", "#5e2729", "#8c2f2e", "#c23b37", "#ef5350"];
function heatStep(v: number, max: number) {
  if (v <= 0) return 0;
  return Math.min(HEAT.length - 1, 1 + Math.floor(((HEAT.length - 2) * (v - 1)) / Math.max(1, max - 1) + 0.0001));
}

/** Rows × columns of counts, one hue from light to dark, the count printed in each cell. */
export function Heatmap({ rows, cols, value }: { rows: { key: string; label: string }[]; cols: string[]; value: (row: string, col: string) => number }) {
  let max = 0;
  for (const r of rows) for (const c of cols) max = Math.max(max, value(r.key, c));
  return (
    <div className="heat-wrap">
      <table className="heat">
        <thead>
          <tr>
            <th />
            {cols.map((c) => <th key={c} className="cap">{c}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key}>
              <th scope="row">{r.label}</th>
              {cols.map((c) => {
                const v = value(r.key, c);
                const step = heatStep(v, max);
                return (
                  <td key={c} style={{ background: HEAT[step], color: step >= 4 ? "#fff" : "var(--ink)" }} title={`${r.label}, ${c}: ${v}`}>
                    {v || ""}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export type TrendPoint = { label: string; date: string; values: Record<string, number | null> };

const SERIES_COLOR = ["#3ee0b4", "#f59e5b", "#7dd3fc", "#a78bfa"];

/** Score history: one line per series on a shared 0–100 axis, with a hover crosshair. */
export function TrendChart({ points, series }: { points: TrendPoint[]; series: string[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 640;
  const H = 220;
  const L = 34;
  const R = 90;
  const T = 12;
  const B = 26;
  const n = points.length;
  const xAt = (i: number) => L + (n === 1 ? (W - L - R) / 2 : ((W - L - R) * i) / (n - 1));
  const yAt = (v: number) => T + ((H - T - B) * (100 - v)) / 100;
  const ticks = [0, 25, 50, 75, 100];
  const last = n - 1;
  // End labels, nudged apart when two lines finish close together.
  const ends = series
    .map((s, k) => ({ s, k, v: points[last]?.values[s] }))
    .filter((e): e is { s: string; k: number; v: number } => e.v != null)
    .map((e) => ({ ...e, y: yAt(e.v) }))
    .sort((a, b) => a.y - b.y);
  for (let i = 1; i < ends.length; i++) if (ends[i].y - ends[i - 1].y < 14) ends[i].y = ends[i - 1].y + 14;
  return (
    <div className="viz trend">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="viz-svg"
        role="img"
        aria-label={`Scores over the last ${n} scans`}
        onMouseLeave={() => setHover(null)}
        onMouseMove={(e) => {
          const box = e.currentTarget.getBoundingClientRect();
          const x = ((e.clientX - box.left) / box.width) * W;
          let best = 0;
          for (let i = 1; i < n; i++) if (Math.abs(xAt(i) - x) < Math.abs(xAt(best) - x)) best = i;
          setHover(best);
        }}
      >
        {ticks.map((t) => (
          <g key={t}>
            <line x1={L} x2={W - R} y1={yAt(t)} y2={yAt(t)} stroke={t === 0 ? "rgba(255,255,255,0.28)" : "rgba(255,255,255,0.08)"} />
            <text x={L - 6} y={yAt(t) + 4} textAnchor="end" className="axis">{t}</text>
          </g>
        ))}
        {points.map((p, i) =>
          n <= 12 || i % Math.ceil(n / 12) === 0 || i === last ? (
            <text key={i} x={xAt(i)} y={H - 6} textAnchor="middle" className="axis">{p.label}</text>
          ) : null,
        )}
        {hover !== null && <line x1={xAt(hover)} x2={xAt(hover)} y1={T} y2={H - B} stroke="rgba(255,255,255,0.28)" />}
        {series.map((s, k) => {
          const pts = points.map((p, i) => (p.values[s] == null ? null : [xAt(i), yAt(p.values[s] as number)] as const));
          const d = pts.reduce((acc, pt, i) => (pt ? `${acc}${acc && pts[i - 1] ? "L" : "M"}${pt[0].toFixed(1)},${pt[1].toFixed(1)}` : acc), "");
          return (
            <g key={s}>
              <path d={d} fill="none" stroke={SERIES_COLOR[k]} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
              {pts.map((pt, i) => pt && (i === hover || n === 1 || i === last) ? (
                <circle key={i} cx={pt[0]} cy={pt[1]} r={4} fill={SERIES_COLOR[k]} stroke="#17171a" strokeWidth={2} />
              ) : null)}
            </g>
          );
        })}
        {ends.map((e) => (
          <text key={e.s} x={W - R + 8} y={e.y + 4} className="end-label">
            <tspan fill={SERIES_COLOR[e.k]}>●</tspan> {e.s} {Math.round(e.v)}
          </text>
        ))}
      </svg>
      {hover !== null && (
        <div className="tip" style={{ left: `${(100 * xAt(hover)) / W}%`, transform: xAt(hover) > W * 0.55 ? "translateX(calc(-100% - 12px))" : "translateX(12px)" }}>
          <b>{points[hover].date}</b>
          {series.map((s, k) => (
            <div key={s}>
              <i style={{ background: SERIES_COLOR[k] }} /> {s}: {points[hover].values[s] == null ? "–" : Math.round(points[hover].values[s] as number)}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** Code around a finding, line numbers in the gutter, the problem line marked. */
export function CodeSnippet({ file, lines }: { file: string | null; lines: { n: number; text: string; hit: boolean }[] }) {
  return (
    <figure className="snippet">
      {file && <figcaption className="mono small">{file}</figcaption>}
      <pre>
        {lines.map((l) => (
          <div key={l.n} className={l.hit ? "hit" : ""}>
            <span className="ln">{l.n}</span>
            <span className="code">{l.text || " "}</span>
            {l.hit && <span className="marker" aria-label="problem line">◀ here</span>}
          </div>
        ))}
      </pre>
    </figure>
  );
}
