// A dependency map of the app's features: a circle layout is enough for 3-20 nodes.
import type { Feature } from "../api";

type Edge = { source: string; target: string; weight: number; reasons: string[] };
const COLORS = { ok: "#1f7a4d", at_risk: "#b7791f", broken: "#b42318" } as const;

export default function FeatureGraph({ features, edges, selected, onSelect }: { features: Feature[]; edges: Edge[]; selected: string | null; onSelect: (k: string) => void }) {
  const W = 640;
  const H = Math.max(300, Math.min(480, 120 + features.length * 22));
  const cx = W / 2;
  const cy = H / 2;
  const R = Math.min(cx, cy) - 60;
  const pos = new Map(
    features.map((f, i) => {
      const a = (2 * Math.PI * i) / features.length - Math.PI / 2;
      return [f.key, { x: cx + R * Math.cos(a), y: cy + R * Math.sin(a) }];
    }),
  );
  const sel = features.find((f) => f.key === selected);
  const impacted = new Map(sel ? sel.impact.map((i) => [i.feature, i.probability]) : []);
  const shown = edges.filter((e) => e.weight >= 0.15 && pos.has(e.source) && pos.has(e.target));

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="graph" role="img" aria-label="Feature dependency graph">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="#8a958f" />
        </marker>
      </defs>
      {shown.map((e) => {
        const a = pos.get(e.source)!;
        const b = pos.get(e.target)!;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const len = Math.hypot(dx, dy) || 1;
        const r = 20;
        const hot = selected && (e.source === selected || impacted.has(e.source)) && impacted.has(e.target);
        return (
          <line
            key={`${e.source}-${e.target}`}
            x1={a.x + (dx / len) * r}
            y1={a.y + (dy / len) * r}
            x2={b.x - (dx / len) * (r + 4)}
            y2={b.y - (dy / len) * (r + 4)}
            stroke={hot ? "#b42318" : "#b8c2bc"}
            strokeWidth={1 + e.weight * 4}
            strokeOpacity={selected && !hot ? 0.35 : 0.9}
            markerEnd="url(#arrow)"
          >
            <title>{`${e.source} → ${e.target}: ${e.reasons.join("; ")}`}</title>
          </line>
        );
      })}
      {features.map((f) => {
        const p = pos.get(f.key)!;
        const prob = impacted.get(f.key);
        const r = 12 + (f.importance / 100) * 12;
        return (
          <g key={f.key} className="node" transform={`translate(${p.x},${p.y})`} onClick={() => onSelect(f.key)} style={{ cursor: "pointer" }}>
            {prob !== undefined && <circle r={r + 6} fill="none" stroke="#b42318" strokeDasharray="3 3" strokeOpacity={0.4 + prob * 0.6} />}
            <circle r={r} fill={COLORS[f.status]} stroke={f.key === selected ? "#17211b" : "#fff"} strokeWidth={f.key === selected ? 3 : 2} />
            <text y={r + 15} textAnchor="middle" fontSize="12" fill="#17211b">{f.name}</text>
            {prob !== undefined && (
              <text y={-r - 6} textAnchor="middle" fontSize="11" fontWeight="600" fill="#b42318">{Math.round(prob * 100)}%</text>
            )}
            <title>{`${f.name}: ${f.status.replace("_", " ")}, importance ${Math.round(f.importance)}`}</title>
          </g>
        );
      })}
    </svg>
  );
}
