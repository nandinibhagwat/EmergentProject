// Public landing page. Light, product-page style: big statements, tiles, real visuals.
import { useEffect, useRef, useState } from "react";
import { CodeSnippet, scoreColor } from "../charts";
import { navigate } from "../router";

const reducedMotion = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

function useReveal() {
  useEffect(() => {
    const els = document.querySelectorAll<HTMLElement>(".reveal");
    if (!("IntersectionObserver" in window) || reducedMotion()) {
      els.forEach((e) => e.classList.add("in"));
      return;
    }
    const io = new IntersectionObserver(
      (entries) =>
        entries.forEach((e) => {
          if (e.isIntersecting) {
            e.target.classList.add("in");
            io.unobserve(e.target);
          }
        }),
      { threshold: 0.15 },
    );
    els.forEach((e) => io.observe(e));
    return () => io.disconnect();
  }, []);
}

export function Logo({ size = 22 }: { size?: number }) {
  return <img src="/favicon.svg" alt="" width={size} height={size} />;
}

/* ---------- line icons (stroke = currentColor) ---------- */
const ICONS: Record<string, React.ReactNode> = {
  grades: <><path d="M4 20V10M10 20V4M16 20v-7M22 20H2" /></>,
  key: <><circle cx="8" cy="15" r="4" /><path d="M11 12l9-9M17 6l3 3M15 8l2 2" /></>,
  shield: <><path d="M12 3l8 3v6c0 5-3.5 8.5-8 9.9C7.5 20.5 4 17 4 12V6z" /><path d="M9 12l2 2 4-4" /></>,
  box: <><path d="M3 7l9-4 9 4v10l-9 4-9-4z" /><path d="M3 7l9 4 9-4M12 11v10" /></>,
  graph: <><circle cx="5" cy="6" r="2.5" /><circle cx="19" cy="6" r="2.5" /><circle cx="12" cy="18" r="2.5" /><path d="M7 7.5l3.8 8.3M17 7.5l-3.8 8.3M7.5 6h9" /></>,
  target: <><circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="5" /><circle cx="12" cy="12" r="1.5" /></>,
  list: <><path d="M9 6h12M9 12h12M9 18h12" /><path d="M3 6l1.5 1.5L7 5M3 12l1.5 1.5L7 11M3 18l1.5 1.5L7 17" /></>,
  globe: <><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3c2.8 3 2.8 15 0 18M12 3c-2.8 3-2.8 15 0 18" /></>,
  gate: <><rect x="7" y="2.5" width="10" height="19" rx="3" /><circle cx="12" cy="7.5" r="1.6" /><circle cx="12" cy="12" r="1.6" /><circle cx="12" cy="16.5" r="1.6" /></>,
  doc: <><path d="M6 2.5h8l4 4v15H6z" /><path d="M14 2.5v4h4M9 12h6M9 16h6" /></>,
  people: <><circle cx="9" cy="8" r="3.2" /><path d="M3 20c.6-3.4 3-5 6-5s5.4 1.6 6 5" /><circle cx="17" cy="9" r="2.5" /><path d="M16 15c2.6.2 4.4 1.7 5 4.5" /></>,
  chip: <><rect x="6" y="6" width="12" height="12" rx="2" /><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" /><rect x="9.5" y="9.5" width="5" height="5" rx="1" /></>,
};
function Icon({ name }: { name: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      {ICONS[name]}
    </svg>
  );
}

const CHICLETS: [string, string, string][] = [
  ["grades", "Grades", "bento"],
  ["key", "Secrets", "bento"],
  ["shield", "Vulnerabilities", "findings"],
  ["box", "Packages", "bento"],
  ["graph", "Blast radius", "map"],
  ["target", "Fix plan", "walk"],
  ["list", "Deploy checks", "bento"],
  ["globe", "Live checks", "compare"],
  ["gate", "CI gate", "compare"],
  ["doc", "Reports", "product"],
  ["people", "Teams", "about"],
  ["chip", "AI models", "models"],
];

/* ---------- small visuals ---------- */
function Gauge({ value, label }: { value: number; label: string }) {
  const r = 52;
  const len = Math.PI * r;
  return (
    <figure style={{ margin: 0, textAlign: "center" }}>
      <svg viewBox="0 0 130 78" className="gauge" role="img" aria-label={`${label} ${value} out of 100`}>
        <path d={`M 13 70 A ${r} ${r} 0 0 1 117 70`} stroke="#2a2a30" />
        <path d={`M 13 70 A ${r} ${r} 0 0 1 117 70`} stroke={scoreColor(value)} strokeDasharray={`${(len * value) / 100} ${len}`} />
        <text x="65" y="66" textAnchor="middle" style={{ fontSize: 26, fontWeight: 600, fill: "currentColor" }}>{value}</text>
      </svg>
      <figcaption className="small muted">{label}</figcaption>
    </figure>
  );
}

function MiniGraph() {
  const n = [[20, 30], [90, 18], [160, 34], [55, 88], [130, 92], [190, 80]];
  const e = [[0, 3], [1, 3], [1, 4], [3, 4], [4, 5], [2, 5], [2, 4]];
  const hot = new Set([3, 4, 5]);
  return (
    <svg viewBox="0 0 210 110" className="mini-graph" aria-hidden>
      {e.map(([a, b]) => (
        <line key={`${a}${b}`} x1={n[a][0]} y1={n[a][1]} x2={n[b][0]} y2={n[b][1]} stroke={hot.has(a) && hot.has(b) ? "#e5484d" : "#3a3a42"} strokeWidth={2} strokeDasharray={hot.has(a) && hot.has(b) ? "5 4" : undefined} />
      ))}
      {n.map(([x, y], i) => (
        <circle key={i} cx={x} cy={y} r={i === 3 ? 10 : 8} fill={i === 3 ? "#3ee0b4" : hot.has(i) ? "#3b2022" : "#1e1e22"} stroke={i === 3 ? "#3ee0b4" : hot.has(i) ? "#e5484d" : "#4a4a52"} strokeWidth={2} />
      ))}
    </svg>
  );
}

/* ---------- interactive feature map ---------- */
type MapNode = { key: string; name: string; x: number; y: number };
const NODES: MapNode[] = [
  { key: "auth", name: "Login", x: 110, y: 70 },
  { key: "products", name: "Products", x: 300, y: 50 },
  { key: "home", name: "Home", x: 480, y: 80 },
  { key: "cart", name: "Cart", x: 210, y: 190 },
  { key: "checkout", name: "Checkout", x: 390, y: 200 },
  { key: "orders", name: "Orders", x: 560, y: 210 },
  { key: "webhook", name: "Payments webhook", x: 470, y: 320 },
  { key: "admin", name: "Admin", x: 130, y: 310 },
];
const BREAKS: Record<string, [string, number, string][]> = {
  auth: [["admin", 0.83, "Admin checks the same token"], ["cart", 0.71, "Cart reads the session"], ["checkout", 0.68, "Checkout needs a signed-in user"], ["orders", 0.62, "Orders are per user"]],
  products: [["home", 0.74, "Home lists featured products"], ["cart", 0.66, "Cart stores product ids"], ["checkout", 0.58, "Checkout prices products"]],
  home: [],
  cart: [["checkout", 0.81, "Checkout starts from the cart"]],
  checkout: [["orders", 0.77, "Checkout writes the orders table"], ["webhook", 0.52, "Webhook confirms checkout payments"]],
  orders: [["webhook", 0.64, "Webhook updates order status"], ["admin", 0.41, "Admin lists orders"]],
  webhook: [["orders", 0.59, "Shares the orders table"]],
  admin: [],
};
const EDGES: [string, string][] = [
  ["auth", "cart"], ["auth", "checkout"], ["auth", "admin"], ["auth", "orders"], ["products", "home"], ["products", "cart"],
  ["products", "checkout"], ["cart", "checkout"], ["checkout", "orders"], ["checkout", "webhook"], ["orders", "webhook"], ["orders", "admin"],
];

function MapDemo() {
  const [sel, setSel] = useState("checkout");
  const pos = Object.fromEntries(NODES.map((n) => [n.key, n]));
  const hits = new Map(BREAKS[sel].map(([k, p]) => [k, p]));
  return (
    <div className="map-demo">
      <svg viewBox="0 0 680 380" className="map-svg" role="group" aria-label="Example feature map. Choose a feature to see what else would break.">
        {EDGES.map(([a, b]) => {
          const hot = (a === sel && hits.has(b)) || (b === sel && hits.has(a));
          return <line key={a + b} x1={pos[a].x} y1={pos[a].y} x2={pos[b].x} y2={pos[b].y} className={hot ? "edge hot" : "edge"} />;
        })}
        {NODES.map((n) => {
          const p = hits.get(n.key);
          const active = n.key === sel;
          return (
            <g
              key={n.key}
              className={`mnode ${active ? "active" : ""} ${p !== undefined ? "hit" : ""}`}
              transform={`translate(${n.x},${n.y})`}
              tabIndex={0}
              role="button"
              aria-pressed={active}
              aria-label={`${n.name}${p !== undefined ? `, ${Math.round(p * 100)}% likely to break` : ""}`}
              onClick={() => setSel(n.key)}
              onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && setSel(n.key)}
            >
              {p !== undefined && <circle r={30} className="ring" />}
              <circle r={22} />
              <text y={44} textAnchor="middle" className="mlabel">{n.name}</text>
              {p !== undefined && <text y={-34} textAnchor="middle" className="mpct">{Math.round(p * 100)}%</text>}
            </g>
          );
        })}
      </svg>
      <div className="map-side">
        <h3>If {pos[sel].name} breaks</h3>
        {BREAKS[sel].length === 0 ? (
          <p className="muted">Nothing else depends on it. A failure stays contained.</p>
        ) : (
          <ul className="plain">
            {BREAKS[sel].map(([k, p, why]) => (
              <li key={k}>
                <b className="impact-pct">{Math.round(p * 100)}%</b> <b>{pos[k].name}</b>
                <div className="muted small">{why}</div>
              </li>
            ))}
          </ul>
        )}
        <p className="muted small">Choose any feature on the map.</p>
      </div>
    </div>
  );
}

/* ---------- sticky scroll walkthrough ---------- */
const WALK = [
  { eb: "Step 1", title: "Point it at a repo.", body: "Shipgate downloads the code, finds every route, page and table, and groups them into the features your users see." },
  { eb: "Step 2", title: "See every problem, in plain words.", body: "Each issue says what is wrong, why it matters, how an attacker would use it, and shows the exact line." },
  { eb: "Step 3", title: "Know what else breaks.", body: "Features that share code, data or calls are linked, so one problem shows its whole blast radius." },
  { eb: "Step 4", title: "Fix in the right order.", body: "Severity, business importance and effort become a short list: fix now, fix soon, safe to skip." },
];

function WalkPane({ i }: { i: number }) {
  if (i === 0)
    return (
      <div className="pane-card">
        <div className="small muted mono" style={{ marginBottom: "0.8rem" }}>github.com/acme/leaky-shop</div>
        <ul className="scan-lines">
          {["Downloaded 10 files, 165 lines", "Found 12 API routes and 3 tables", "Mapped 7 features", "Checked every package against OSV"].map((t) => (
            <li key={t}><span className="t">✓</span>{t}</li>
          ))}
        </ul>
      </div>
    );
  if (i === 1)
    return (
      <div className="pane-card">
        {[["critical", "Table orders has no row-level security"], ["critical", "Passwords compared as plain text"], ["high", "Token signing secret hard-coded"], ["high", "GET /api/admin/users has no login check"], ["medium", "Raw HTML inserted into the page"]].map(([s, t]) => (
          <div key={t} className="pane-row"><span className={`sev sev-${s}`}>{s}</span><span className="grow">{t}</span></div>
        ))}
      </div>
    );
  if (i === 2)
    return (
      <div className="pane-card">
        <MiniGraph />
        <div className="pane-row"><b className="impact-pct">81%</b><span className="grow">Checkout breaks with Cart</span></div>
        <div className="pane-row"><b className="impact-pct">77%</b><span className="grow">Orders breaks with Checkout</span></div>
      </div>
    );
  return (
    <div className="pane-card">
      {([["Fix now", 3, "#e5484d"], ["Fix soon", 6, "#e5a00d"], ["Safe to skip", 13, "#66666e"]] as const).map(([l, n, c]) => (
        <div key={l} className="pane-row">
          <span style={{ width: 10, height: 10, borderRadius: "50%", background: c }} />
          <span className="grow">{l}</span>
          <b>{n}</b>
        </div>
      ))}
      <p className="small muted" style={{ margin: "0.8rem 0 0" }}>Each fix shows how long it takes and what it does to the score.</p>
    </div>
  );
}

function Walkthrough() {
  const [on, setOn] = useState(0);
  const refs = useRef<(HTMLDivElement | null)[]>([]);
  useEffect(() => {
    if (!("IntersectionObserver" in window)) return;
    const io = new IntersectionObserver(
      (entries) => entries.forEach((e) => e.isIntersecting && setOn(Number((e.target as HTMLElement).dataset.i))),
      { rootMargin: "-45% 0px -45% 0px" },
    );
    refs.current.forEach((r) => r && io.observe(r));
    return () => io.disconnect();
  }, []);
  return (
    <div className="walk wrap">
      <div>
        {WALK.map((w, i) => (
          <div key={w.title} ref={(el) => { refs.current[i] = el; }} data-i={i} className={`walk-step ${on === i ? "on" : ""}`}>
            <div className="eb">{w.eb}</div>
            <h3>{w.title}</h3>
            <p>{w.body}</p>
            <div className="pane-inline"><WalkPane i={i} /></div>
          </div>
        ))}
      </div>
      <div className="walk-stage" aria-hidden>
        {WALK.map((w, i) => (
          <div key={w.title} className={`walk-pane ${on === i ? "on" : ""}`}><WalkPane i={i} /></div>
        ))}
      </div>
    </div>
  );
}

/* ---------- carousels ---------- */
function Shelf({ children, label }: { children: React.ReactNode; label: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const by = (d: number) => ref.current?.scrollBy({ left: d * Math.min(ref.current.clientWidth * 0.8, 700), behavior: reducedMotion() ? "auto" : "smooth" });
  return (
    <>
      <div className="shelf" ref={ref} role="region" aria-label={label} tabIndex={0}>{children}</div>
      <div className="shelf-nav">
        <button aria-label="Previous" onClick={() => by(-1)}>‹</button>
        <button aria-label="Next" onClick={() => by(1)}>›</button>
      </div>
    </>
  );
}

type Slide = { sev: string; group: string; title: string; why: string; file: string; code: [number, string, boolean][]; fix: string };
const SLIDES: Slide[] = [
  {
    sev: "critical", group: "Access control", title: "Anyone can read every order",
    why: "Row-level security is off on the orders table, and the public key ships in the browser.",
    file: "supabase/migrations/0001_init.sql:3",
    code: [[2, "create table products (id serial primary key, name text);", false], [3, "create table orders (id serial primary key, user_id uuid, total int);", true], [4, "alter table products enable row level security;", false]],
    fix: "Turn on row-level security for orders, then add a policy per user.",
  },
  {
    sev: "critical", group: "Injection", title: "SQL built from user input",
    why: "A crafted email can read or delete the whole users table.",
    file: "server/index.js:11",
    code: [[10, "app.post('/api/login', async (req, res) => {", false], [11, "  db.query(\"SELECT * FROM users WHERE email = '\" + req.body.email + \"'\")", true], [12, "  const user = result.rows[0];", false]],
    fix: "Use a parameterised query: db.query('… WHERE email = $1', [email]).",
  },
  {
    sev: "high", group: "Secrets", title: "Signing secret in the code",
    why: "Anyone who reads the repo can forge a login token for any user.",
    file: "server/auth.js:2",
    code: [[1, "const jwt = require('jsonwebtoken');", false], [2, "const SECRET = \"••••••\";", true], [3, "module.exports.sign = (u) => jwt.sign(u, SECRET);", false]],
    fix: "Load it from an environment variable and rotate the old one.",
  },
  {
    sev: "high", group: "Access control", title: "Admin list with no login check",
    why: "The route returns every user's email to whoever calls it.",
    file: "server/index.js:47",
    code: [[46, "// admin", false], [47, "app.get('/api/admin/users', async (req, res) => {", true], [48, "  res.json(await db.query('SELECT * FROM users'));", false]],
    fix: "Add the auth middleware and check for the admin role.",
  },
];

const FAQ = [
  ["Do I need to install anything?", "No. Shipgate reads the repository from GitHub. The CI gate is one optional step in your pipeline."],
  ["Does Shipgate store my secrets?", "No. Secret values are masked before anything is saved: in findings, code excerpts and downloads."],
  ["Where does the AI come in?", "Three trained models make the decisions: a secret detector taught by a 32-billion-parameter code model and by simulated examples with known answers, a model of which features fail together trained on real bug-fix history, and an importance model that keeps learning from your team's answers. Simple rules only step in if a model file is missing, and every report shows which one decided."],
  ["Will it scan a site I don't own?", "Live checks run only after you prove you own the preview URL with a small file. Code scans need a repository you can read."],
];

export default function Landing({ signedIn }: { signedIn: boolean }) {
  useReveal();
  const [open, setOpen] = useState<number | null>(0);
  const start = () => navigate(signedIn ? "/" : "/signup");
  const go = (id: string) => (e: React.MouseEvent) => {
    e.preventDefault();
    document.getElementById(id)?.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" });
  };
  return (
    <div className="landing">
      <header className="gnav">
        <a href="/" className="brand" onClick={go("top")}><Logo /> Shipgate</a>
        <nav aria-label="Sections">
          <a href="#bento" onClick={go("bento")}>Features</a>
          <a href="#walk" onClick={go("walk")}>How it works</a>
          <a href="#map" onClick={go("map")}>Blast radius</a>
          <a href="#models" onClick={go("models")}>AI models</a>
          <a href="#compare" onClick={go("compare")}>Scan types</a>
          <a href="#about" onClick={go("about")}>About</a>
        </nav>
        <div className="row">
          {signedIn ? (
            <button className="primary" onClick={() => navigate("/")}>Open dashboard</button>
          ) : (
            <>
              <button className="ghost" onClick={() => navigate("/login")}>Sign in</button>
              <button className="primary" onClick={() => navigate("/signup")}>Get started</button>
            </>
          )}
        </div>
      </header>

      <div id="top" className="wrap store-head">
        <h1 className="reveal">Shipgate. <span>The quickest way to know if your app is ready to ship.</span></h1>
        <div className="store-aside reveal d1">
          <div><span className="q">New to Shipgate?</span><br /><a className="more" href="#walk" onClick={go("walk")}>See how a scan works</a></div>
          <div><span className="q">Have a repo ready?</span><br /><a className="more" href="/signup" onClick={(e) => { e.preventDefault(); start(); }}>Scan it now</a></div>
        </div>
      </div>
      <nav className="chiclets" aria-label="Features">
        {CHICLETS.map(([ic, label, target]) => (
          <a key={label} className="chiclet" href={`#${target}`} onClick={go(target)}>
            <span className="ic"><Icon name={ic} /></span>
            {label}
          </a>
        ))}
      </nav>

      <div className="wrap"><h2 className="sec-title reveal">The essentials. <span>What one scan tells you.</span></h2></div>
      <Shelf label="Feature highlights">
        <article className="scard dark">
          <div className="eb">Verdict</div>
          <h3>Can I ship this? A straight answer.</h3>
          <p>Not yet, risky, or yes, with the reason in one sentence and the three fixes that matter most.</p>
          <div className="vis grade-row"><span className="grade grade-f">F</span><span className="grade grade-d">D</span><span className="grade grade-c">C</span><span className="grade grade-b">B</span><span className="grade grade-a">A</span></div>
        </article>
        <article className="scard">
          <div className="eb">Scores</div>
          <h3>Three grades, out of 100.</h3>
          <p>Security, code quality and deployment readiness, each with its own grade.</p>
          <div className="vis" style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 6 }}><Gauge value={12} label="Security" /><Gauge value={78} label="Quality" /><Gauge value={45} label="Deploy" /></div>
        </article>
        <article className="scard">
          <div className="eb">Secrets</div>
          <h3>Leaked keys, caught and hidden.</h3>
          <p>API keys, database passwords and JWT secrets are found, then masked in everything Shipgate stores.</p>
          <div className="vis">
            <div className="mask-line"><span className="k">STRIPE_SECRET_KEY</span>=<span className="m">sk_live_xxxxxxxxxx</span></div>
            <div className="mask-line"><span className="k">DATABASE_URL</span>=postgres://app:<span className="m">xxxxxxxx</span>@db</div>
          </div>
        </article>
        <article className="scard">
          <div className="eb">Blast radius</div>
          <h3>One bug. Every feature it can take down.</h3>
          <p>Shared files, tables and calls link features, with a percentage for each.</p>
          <div className="vis"><MiniGraph /></div>
        </article>
        <article className="scard dark">
          <div className="eb">Fix plan</div>
          <h3>A to-do list, not a wall of warnings.</h3>
          <p>Weighed by severity, how much the feature matters, and effort.</p>
          <div className="vis mini-bars">
            <div>Fix now <span style={{ width: "30%", background: "#f87171" }} /></div>
            <div>Fix soon <span style={{ width: "55%", background: "#fbbf24" }} /></div>
            <div>Safe to skip <span style={{ width: "90%", background: "#636366" }} /></div>
          </div>
        </article>
        <article className="scard">
          <div className="eb">CI gate</div>
          <h3>Stop risky changes before they merge.</h3>
          <p>One pipeline step. Your policy decides pass or block.</p>
          <div className="vis row"><span className="verdict verdict-pass">Ready to ship</span><span className="verdict verdict-block">Blocked</span></div>
        </article>
      </Shelf>

      <section id="product" className="section black" style={{ marginTop: "3rem" }}>
        <div className="center-head">
          <h2 className="display reveal">Ship what you built.<br />Not its holes.</h2>
          <p className="lead reveal d1">A full security, quality and deploy review of an AI-built app, written for people who don't have a security engineer.</p>
          <div className="ctas reveal d2">
            <button className="primary lg" onClick={start}>{signedIn ? "Open dashboard" : "Scan your first repo"}</button>
            <a className="more" href="#walk" onClick={go("walk")}>See how it works</a>
          </div>
        </div>
        <div className="product-shot reveal d2">
          <div className="frame">
            <div className="frame-bar"><i /><i /><i /></div>
            <img src="/shots/report.jpg" width={1600} height={1000} alt="A Shipgate report: an F grade, the top three fixes, issues by severity and security by area." loading="lazy" />
          </div>
        </div>
      </section>

      <section id="bento" className="section tile">
        <div className="center-head">
          <h2 className="h2 reveal">Every part of your app.<br />At a glance.</h2>
          <p className="lead reveal d1">Twelve checks and views, each answering one question you have before launch.</p>
        </div>
        <div className="wrap bento">
          <div className="bt span-4 reveal">
            <div className="eb">Grades</div>
            <h3>Security, quality and deploy, scored on their own.</h3>
            <p>Each score runs from 0 to 100 and gets a letter grade. The overall grade blends all three.</p>
            <div className="vis" style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
              <Gauge value={12} label="Security" /><Gauge value={78} label="Code quality" /><Gauge value={45} label="Deploy readiness" />
            </div>
          </div>
          <div className="bt span-2 dark reveal d1">
            <div className="eb">Security areas</div>
            <div className="big-num">7</div>
            <p>Secrets, access control, injection, authentication, configuration, integrity and dependencies, each scored on its own.</p>
          </div>
          <div className="bt span-2 reveal">
            <div className="eb">Secrets</div>
            <h3>Found. Then masked.</h3>
            <div className="vis">
              <div className="mask-line"><span className="k">JWT_SECRET</span> = <span className="m">xxxxxxxxxxxxxx</span></div>
              <div className="mask-line"><span className="k">.env</span> committed to git</div>
            </div>
          </div>
          <div className="bt span-2 reveal d1">
            <div className="eb">Standards</div>
            <div className="big-num" style={{ whiteSpace: "nowrap", fontSize: "clamp(2.8rem, 4.5vw, 3.8rem)" }}>Top 10</div>
            <p>Every security issue is mapped to its OWASP Top 10 category and CWE.</p>
          </div>
          <div className="bt span-2 reveal d2">
            <div className="eb">Packages</div>
            <h3>Known-vulnerable dependencies.</h3>
            <p>Checked against the public OSV database, with the version to upgrade to.</p>
            <div className="vis pill-list"><span>npm</span><span>PyPI</span><span>lockfiles</span></div>
          </div>
          <div className="bt span-3 reveal">
            <div className="eb">Blast radius</div>
            <h3>What breaks together.</h3>
            <p>A probability for each linked feature, and the path a failure travels.</p>
            <div className="vis"><MiniGraph /></div>
          </div>
          <div className="bt span-3 dark reveal d1">
            <div className="eb">Fix plan</div>
            <h3>Three buckets. One order.</h3>
            <div className="vis mini-bars">
              <div>Fix now <span style={{ width: "22%", background: "#f87171" }} /></div>
              <div>Fix soon <span style={{ width: "40%", background: "#fbbf24" }} /></div>
              <div>Safe to skip <span style={{ width: "88%", background: "#636366" }} /></div>
            </div>
            <p style={{ marginTop: "1rem" }}>Each fix shows its effort: under an hour, a few hours, or a day.</p>
          </div>
          <div className="bt span-2 reveal">
            <div className="eb">Deploy checklist</div>
            <h3>Ready for production?</h3>
            <ul className="plain small vis">
              {([["Health endpoint", false], ["Lockfile present", false], ["Env vars documented", false], ["Build script", true], ["Error handler", false]] as const).map(([t, ok]) => (
                <li key={t} style={{ padding: "0.25rem 0", display: "flex", gap: 8 }}><b style={{ color: ok ? "#2fb170" : "#e5484d" }}>{ok ? "✓" : "✗"}</b>{t}</li>
              ))}
            </ul>
          </div>
          <div className="bt span-2 reveal d1">
            <div className="eb">Live checks</div>
            <h3>Your real preview, called.</h3>
            <div className="vis small mono">
              <div className="pane-row"><span className="grow">/</span><span className="ok">200</span><span className="muted">84 ms</span></div>
              <div className="pane-row"><span className="grow">/api/products</span><span className="ok">200</span><span className="muted">131 ms</span></div>
              <div className="pane-row"><span className="grow">/api/orders</span><span className="error">500</span><span className="muted">212 ms</span></div>
            </div>
          </div>
          <div className="bt span-2 reveal d2">
            <div className="eb">Reports</div>
            <h3>Share it anywhere.</h3>
            <p>Markdown for tickets, PDF for people, Playwright smoke tests for CI, and a score trend across scans.</p>
          </div>
        </div>
      </section>

      <section id="walk" className="section">
        <div className="center-head">
          <h2 className="h2 reveal">From repo to verdict.<br />In about a minute.</h2>
        </div>
        <Walkthrough />
      </section>

      <section id="findings" className="section tile">
        <div className="wrap"><h2 className="sec-title reveal">Real findings. <span>What Shipgate shows you, line by line.</span></h2></div>
        <div className="fcar" role="region" aria-label="Example findings" tabIndex={0}>
          {SLIDES.map((s) => (
            <article key={s.title} className="fslide">
              <div className="row"><span className={`sev sev-${s.sev}`}>{s.sev}</span><span className="tag">{s.group}</span></div>
              <h4>{s.title}</h4>
              <p>{s.why}</p>
              <CodeSnippet file={s.file} lines={s.code.map(([n, text, hit]) => ({ n, text, hit }))} />
              <div className="fixline"><b>Fix.</b> {s.fix}</div>
            </article>
          ))}
        </div>
      </section>

      <section id="map" className="section">
        <div className="center-head">
          <h2 className="h2 reveal">See what else breaks.<br />Before it breaks.</h2>
          <p className="lead reveal d1">Choose a feature. Shipgate shows every feature likely to fail with it, how likely, and why.</p>
        </div>
        <div className="wrap reveal d1"><MapDemo /></div>
      </section>

      <section id="models" className="section black">
        <div className="center-head">
          <h2 className="h2 reveal">Decided by models.<br />Trained on real code.</h2>
          <p className="lead reveal d1">Three trained models make the calls: which strings are real secrets, which features fail together, and which features matter most. Every report says which model decided what.</p>
        </div>
        <div className="wrap stats-row reveal d1">
          <div><b>300</b><span>real web-app repos in the training corpus</span></div>
          <div><b>63k</b><span>feature pairs labelled from bug-fix history</span></div>
          <div><b>24k</b><span>secret examples: real code judged by a 32B model, plus simulated</span></div>
          <div><b>100%</b><span>of planted issues found in our benchmark</span></div>
        </div>
      </section>

      <section id="compare" className="section tile">
        <div className="center-head"><h2 className="h2 reveal">Which check is right for you?</h2></div>
        <div className="wrap compare reveal d1">
          {([
            ["doc", "Code scan", "Any GitHub repo, on demand.", [["Reads", "The source code"], ["Takes", "About a minute"], ["Gives", "Grades, findings, fix plan"], ["Best for", "Before a launch"]]],
            ["globe", "Live check", "Your preview URL, once you prove you own it.", [["Reads", "Real pages and APIs"], ["Takes", "Under a minute"], ["Gives", "Status and speed per page"], ["Best for", "Catching runtime errors"]]],
            ["gate", "CI gate", "Every pull request, automatically.", [["Reads", "The branch being merged"], ["Takes", "One pipeline step"], ["Gives", "Pass or block"], ["Best for", "Keeping it fixed"]]],
          ] as const).map(([ic, name, sub, rows]) => (
            <div key={name}>
              <span className="ic"><Icon name={ic} /></span>
              <h3>{name}</h3>
              <div className="price">{sub}</div>
              <ul>
                {rows.map(([k, v]) => <li key={k}><span className="v">{v}</span>{k}</li>)}
              </ul>
            </div>
          ))}
        </div>
      </section>

      <section id="about" className="section">
        <div className="wrap about">
          <div className="reveal">
            <h2 className="h2">About Shipgate.</h2>
            <p>AI app builders take an idea to a working product in an afternoon. The code works, but it often ships with the same gaps: keys in the repo, routes anyone can call, tables open to the world.</p>
            <p>Shipgate is the checkpoint between "it works" and "it's live". It is written for founders and small teams, so every finding comes with why it matters and the exact fix.</p>
            <p className="muted small">An independent project built for an internship evaluation. Not affiliated with any app-building platform.</p>
          </div>
          <div className="faq reveal d1">
            {FAQ.map(([q, a], i) => (
              <div key={q} className={`faq-item ${open === i ? "open" : ""}`}>
                <button aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}>{q}<span aria-hidden>+</span></button>
                {open === i && <p>{a}</p>}
              </div>
            ))}
          </div>
        </div>
        <div className="center-head" style={{ marginTop: "5rem", marginBottom: 0 }}>
          <h2 className="h2 reveal">Ready when you are.</h2>
          <div className="ctas reveal d1">
            <button className="primary lg" onClick={start}>{signedIn ? "Open dashboard" : "Create a free account"}</button>
            {!signedIn && <a className="more" href="/login" onClick={(e) => { e.preventDefault(); navigate("/login"); }}>Sign in</a>}
          </div>
        </div>
      </section>

      <footer className="lfoot">
        <div className="wrap">
          <p>Shipgate grades AI-built web apps on security, code quality and deployment readiness. Secret values are masked before anything is stored.</p>
          <div className="cols">
            <div><h5>Product</h5><a href="#bento" onClick={go("bento")}>Features</a><a href="#walk" onClick={go("walk")}>How it works</a><a href="#compare" onClick={go("compare")}>Scan types</a></div>
            <div><h5>Understand</h5><a href="#findings" onClick={go("findings")}>Example findings</a><a href="#map" onClick={go("map")}>Blast radius</a><a href="#models" onClick={go("models")}>AI models</a></div>
            <div><h5>Account</h5><a href="/signup" onClick={(e) => { e.preventDefault(); navigate("/signup"); }}>Create account</a><a href="/login" onClick={(e) => { e.preventDefault(); navigate("/login"); }}>Sign in</a></div>
            <div><h5>About</h5><a href="#about" onClick={go("about")}>Why Shipgate</a><a href="https://github.com/nandinibhagwat/EmergentProject" target="_blank" rel="noreferrer">Source on GitHub</a></div>
          </div>
          <p>Shipgate · an independent project</p>
        </div>
      </footer>
    </div>
  );
}
