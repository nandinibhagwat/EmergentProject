// Public landing page: what Shipgate is, every feature, and how it works.
import { useEffect, useRef, useState } from "react";
import { navigate } from "../router";

function useReveal() {
  useEffect(() => {
    const els = document.querySelectorAll<HTMLElement>(".reveal");
    if (!("IntersectionObserver" in window)) {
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
      { threshold: 0.12 },
    );
    els.forEach((e) => io.observe(e));
    return () => io.disconnect();
  }, []);
}

const reducedMotion = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

function Counter({ to, suffix = "", duration = 1400 }: { to: number; suffix?: string; duration?: number }) {
  const ref = useRef<HTMLSpanElement>(null);
  const [v, setV] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (reducedMotion()) {
      setV(to);
      return;
    }
    let raf = 0;
    const io = new IntersectionObserver(([e]) => {
      if (!e.isIntersecting) return;
      io.disconnect();
      const t0 = performance.now();
      const step = (t: number) => {
        const k = Math.min(1, (t - t0) / duration);
        setV(Math.round(to * (1 - Math.pow(1 - k, 3))));
        if (k < 1) raf = requestAnimationFrame(step);
      };
      raf = requestAnimationFrame(step);
    });
    io.observe(el);
    return () => {
      io.disconnect();
      cancelAnimationFrame(raf);
    };
  }, [to, duration]);
  return <span ref={ref}>{v}{suffix}</span>;
}

export function Logo({ size = 28 }: { size?: number }) {
  return <img src="/favicon.svg" alt="" width={size} height={size} />;
}

/* ---------- hero: a scan that plays itself ---------- */

const STAGES = ["Cloning repository", "Mapping routes and features", "Running 7 security families", "Checking dependencies (OSV)", "Grading and planning fixes"];
const DEMO_FINDINGS: [string, string, string][] = [
  ["critical", "Stripe secret key committed in .env", "Secrets"],
  ["critical", "SQL built from user input in /api/products", "Injection"],
  ["high", "/api/admin/users has no login check", "Access control"],
  ["high", "Supabase table orders has row-level security off", "Access control"],
  ["medium", "Payment webhook does not verify signatures", "Integrity"],
];

function HeroDemo() {
  const [t, setT] = useState(reducedMotion() ? 100 : 0);
  useEffect(() => {
    if (reducedMotion()) return;
    const id = setInterval(() => setT((x) => (x >= 120 ? 0 : x + 1)), 110);
    return () => clearInterval(id);
  }, []);
  const stage = Math.min(STAGES.length, Math.floor(t / 8));
  const scanning = stage < STAGES.length;
  const k = Math.max(0, Math.min(1, (t - 40) / 20));
  const shown = scanning ? 0 : Math.min(DEMO_FINDINGS.length, Math.floor((t - 40) / 5) + 1);
  const scores = [
    ["Security", 12],
    ["Quality", 74],
    ["Deploy", 61],
  ] as const;
  return (
    <div className="demo glass" aria-label="Animated example of a Shipgate scan" role="img">
      <div className="demo-bar">
        <span className="dot r" /><span className="dot y" /><span className="dot g" />
        <span className="demo-url mono">shipgate › scan github.com/acme/leaky-shop</span>
      </div>
      <div className="demo-body">
        {scanning ? (
          <ul className="demo-stages">
            {STAGES.map((s, i) => (
              <li key={s} className={i < stage ? "done" : i === stage ? "now" : ""}>
                <span className="tick">{i < stage ? "✓" : i === stage ? "◌" : "·"}</span> {s}
              </li>
            ))}
          </ul>
        ) : (
          <>
            <div className="demo-scores">
              <div className="demo-grade">
                <span className="grade grade-f grade-lg">F</span>
                <div>
                  <div className="muted small">Overall</div>
                  <b className="big">{Math.round(38 * k)}</b>
                </div>
              </div>
              {scores.map(([label, v]) => (
                <div key={label} className="demo-meter">
                  <div className="row small"><span className="muted">{label}</span><b>{Math.round(v * k)}</b></div>
                  <div className="meter"><div className="meter-fill imp" style={{ width: `${v * k}%` }} /></div>
                </div>
              ))}
            </div>
            <ul className="demo-findings">
              {DEMO_FINDINGS.slice(0, shown).map(([sev, title, group]) => (
                <li key={title} className="pop">
                  <span className={`sev sev-${sev}`}>{sev}</span>
                  <span>{title}</span>
                  <span className="tag">{group}</span>
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
    </div>
  );
}

/* ---------- interactive feature map ---------- */

type Node = { key: string; name: string; x: number; y: number };
const NODES: Node[] = [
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
  auth: [["cart", 0.71, "Cart reads the session"], ["checkout", 0.68, "Checkout needs a signed-in user"], ["admin", 0.83, "Admin checks the same token"], ["orders", 0.62, "Orders are per user"]],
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
        <defs>
          <linearGradient id="edge-hot" x1="0" x2="1">
            <stop offset="0" stopColor="#f472b6" />
            <stop offset="1" stopColor="#ef4444" />
          </linearGradient>
        </defs>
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
              <text y={42} textAnchor="middle" className="mlabel">{n.name}</text>
              {p !== undefined && <text y={-32} textAnchor="middle" className="mpct">{Math.round(p * 100)}%</text>}
            </g>
          );
        })}
      </svg>
      <div className="map-side glass">
        <h3>If {pos[sel].name} breaks</h3>
        {BREAKS[sel].length === 0 ? (
          <p className="muted">Nothing else depends on it. A failure stays contained.</p>
        ) : (
          <ul className="plain">
            {[...BREAKS[sel]].sort((a, b) => b[1] - a[1]).map(([k, p, why]) => (
              <li key={k}>
                <b className="impact-pct">{Math.round(p * 100)}%</b> <b>{pos[k].name}</b>
                <div className="muted small">{why}</div>
              </li>
            ))}
          </ul>
        )}
        <p className="muted small">Click any feature on the map.</p>
      </div>
    </div>
  );
}

/* ---------- fix plan demo ---------- */

const PLAN = {
  "Fix now": [["critical", "Rotate the Stripe key and remove .env from git", "S"], ["critical", "Use a parameterised query in /api/products", "S"], ["high", "Add an admin check to /api/admin/users", "M"]],
  "Fix soon": [["high", "Turn on row-level security for orders", "M"], ["medium", "Verify Stripe webhook signatures", "S"]],
  "Safe to skip": [["low", "Long file: web/src/pages/Products.jsx", "L"], ["info", "TODO comments in the about page", "S"]],
} as const;

function PlanDemo() {
  const [tab, setTab] = useState<keyof typeof PLAN>("Fix now");
  return (
    <div className="plan-demo glass">
      <div className="seg" role="tablist">
        {(Object.keys(PLAN) as (keyof typeof PLAN)[]).map((k) => (
          <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
            {k} <span className="badge">{PLAN[k].length}</span>
          </button>
        ))}
      </div>
      <ul className="plain plan-list" key={tab}>
        {PLAN[tab].map(([sev, t, e]) => (
          <li key={t} className="pop">
            <span className={`sev sev-${sev}`}>{sev}</span> <span className="grow">{t}</span> <span className={`effort effort-${e}`}>Effort {e}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/* ---------- content ---------- */

const FEATURES: { icon: string; title: string; body: string; points: string[] }[] = [
  { icon: "🛡️", title: "Three grades, one verdict", body: "Every scan scores security, code quality and deployment readiness from 0 to 100, with an A to F grade for each and for the whole app.", points: ["Security split into 7 areas", "Quality from tests, complexity, strict types", "Deploy from health checks, env config, lockfiles"] },
  { icon: "🔑", title: "Secret detection, safely", body: "Finds API keys, database passwords, JWT secrets and committed .env files. The values are masked everywhere, so a report never leaks what it found.", points: ["Known key formats plus entropy scoring", "Learned scoring model trained on a GPU", "Excerpts masked before they are stored"] },
  { icon: "🧨", title: "Vulnerability rules", body: "Looks for the mistakes AI-built apps make most: injection, routes without a login check, other users' records reachable by id, open CORS, unsafe HTML.", points: ["Mapped to the OWASP Top 10", "Supabase row-level security and Firebase rules", "Unsigned payment webhooks"] },
  { icon: "📦", title: "Vulnerable packages", body: "Reads package manifests and lockfiles and checks every pinned dependency against the public OSV advisory database.", points: ["npm and PyPI", "Worst advisory severity per package", "The version to upgrade to"] },
  { icon: "🕸️", title: "Feature map and blast radius", body: "Groups routes, pages and tables into features and links the ones that share code, data or calls, so you see what else breaks when one feature fails.", points: ["Probability per affected feature", "The path the failure travels", "At-risk and broken features flagged"] },
  { icon: "🎯", title: "Importance and fix order", body: "Scores how much each feature matters (money, logins, personal data, traffic) and turns all findings into a plan: fix now, fix soon, safe to skip.", points: ["Effort estimate on every fix", "Score after the top 3 fixes", "Teach it what matters to your business"] },
  { icon: "📋", title: "Deploy checklist", body: "Checks what a production deploy needs: build scripts, health endpoint, environment examples, lockfiles, error handling and more.", points: ["Required checks marked", "Points per check", "Clear pass or fail reason"] },
  { icon: "🌐", title: "Live checks on your preview", body: "Point Shipgate at a preview URL you own. It verifies ownership, then calls your real pages and APIs and folds the results into the grades.", points: ["Ownership proof file", "Status and response time per page", "Playwright smoke tests to download"] },
  { icon: "🚦", title: "CI gate for pull requests", body: "Add one step to your pipeline. Shipgate scans the branch and passes or blocks the merge according to a policy your team sets.", points: ["Block on critical, new high or regressions", "Minimum security score", "Per-project CI tokens"] },
  { icon: "📈", title: "Reports people can read", body: "A plain answer to \"can I ship this?\", charts by severity, area and feature, code excerpts with the bad line marked, and a trend across scans.", points: ["Download as Markdown", "Print or save as PDF", "What changed since the last scan"] },
  { icon: "👥", title: "Teams with real isolation", body: "Projects belong to teams with owner, admin and member roles. The database itself keeps each team's data apart with row-level security.", points: ["Per-request database role", "CSRF-protected sessions", "Strict content security policy"] },
  { icon: "🧠", title: "Models that learn", body: "Three trained models sit beside the rules: secret scoring, failure spread and feature importance. Each one only goes live when it beats the rule it replaces.", points: ["Distilled from Qwen2.5-Coder on a GPU", "Trained on real bug-fix history", "Your answers in Teach Shipgate"] },
];

const STEPS = [
  ["Connect", "Add a GitHub repository, and a preview URL if you have one."],
  ["Scan", "Shipgate downloads the code, maps features and runs every check in about a minute."],
  ["Read", "Get grades, a ship verdict, charts and a fix plan in plain language."],
  ["Gate", "Add the CI step so the next risky change is blocked before it merges."],
];

const FAQ = [
  ["Do I need to install anything?", "No. Shipgate reads the repository from GitHub. The CI gate is one optional step in your pipeline."],
  ["Does Shipgate store my secrets?", "No. Secret values are masked before anything is saved, in findings, code excerpts and downloads alike."],
  ["How does it answer without the trained models?", "With rules and scoring built from security practice: known key formats and entropy for secrets, shared code, data and calls for the feature map, and signals like payments, logins and personal data for importance. The trained models are tested against these rules and replace them only when they score better."],
  ["Will it scan a site I don't own?", "Live checks run only after you prove ownership of the preview URL with a small file. Code scans need a repository you can read."],
];

export default function Landing({ signedIn }: { signedIn: boolean }) {
  useReveal();
  const [open, setOpen] = useState<number | null>(2);
  const start = () => navigate(signedIn ? "/" : "/signup");
  return (
    <div className="landing">
      <div className="orbs" aria-hidden>
        <span className="orb o1" /><span className="orb o2" /><span className="orb o3" />
      </div>
      <header className="lnav">
        <a href="/" className="brand" onClick={(e) => { e.preventDefault(); window.scrollTo({ top: 0 }); }}>
          <Logo /> <span>Shipgate</span>
        </a>
        <nav className="lnav-links">
          <a href="#features">Features</a>
          <a href="#map">Feature map</a>
          <a href="#how">How it works</a>
          <a href="#about">About</a>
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

      <section className="hero">
        <div className="hero-copy reveal">
          <span className="pill"><span className="pill-dot" /> Security gate for AI-built apps</span>
          <h1 className="display">
            Ship what you built.<br />
            <span className="gradient-text">Not its holes.</span>
          </h1>
          <p className="lead">
            Shipgate reads your app's code and live preview, grades it on security, code quality and deployment readiness,
            shows which features break together, and tells you exactly what to fix first.
          </p>
          <div className="row">
            <button className="primary lg" onClick={start}>{signedIn ? "Open dashboard" : "Scan your first repo"} →</button>
            <a className="button lg" href="#features">See every feature</a>
          </div>
        </div>
        <div className="reveal delay-1">
          <HeroDemo />
        </div>
      </section>

      <section className="stats reveal">
        <div><b><Counter to={3} /></b><span>grades per scan</span></div>
        <div><b><Counter to={7} /></b><span>security areas</span></div>
        <div><b><Counter to={100} suffix="%" /></b><span>of planted bugs found in our benchmark</span></div>
        <div><b><Counter to={93} suffix="%" /></b><span>benchmark precision</span></div>
      </section>

      <section id="features" className="lsec">
        <div className="lsec-head reveal">
          <span className="eyebrow">Everything in one scan</span>
          <h2 className="h2">Twelve things Shipgate does for you</h2>
          <p className="lead">From a leaked key to a broken checkout, each feature answers one question a founder asks before launch.</p>
        </div>
        <div className="fgrid">
          {FEATURES.map((f, i) => (
            <article key={f.title} className={`fcard glass reveal delay-${i % 3}`}>
              <div className="ficon" aria-hidden>{f.icon}</div>
              <h3 className="ftitle">{f.title}</h3>
              <p>{f.body}</p>
              <ul>
                {f.points.map((p) => <li key={p}>{p}</li>)}
              </ul>
            </article>
          ))}
        </div>
      </section>

      <section id="map" className="lsec">
        <div className="reveal map-head">
          <span className="eyebrow">Blast radius</span>
          <h2 className="h2">See what else breaks <span className="gradient-text">before it breaks</span></h2>
          <p className="lead">
            Shipgate links features that share files, database tables and API calls. When one has a critical issue, you see
            every feature likely to fail with it, how likely, and why.
          </p>
        </div>
        <div className="reveal delay-1"><MapDemo /></div>
      </section>

      <section className="lsec split reverse">
        <div className="reveal delay-1"><PlanDemo /></div>
        <div className="reveal">
          <span className="eyebrow">Fix plan</span>
          <h2 className="h2">Not a wall of warnings. <span className="gradient-text">A to-do list.</span></h2>
          <p className="lead">
            Findings are weighed by severity, by how much the feature matters to your business, and by how long the fix takes.
            You get three buckets and the score you will reach after the first three fixes.
          </p>
        </div>
      </section>

      <section id="how" className="lsec">
        <div className="lsec-head reveal">
          <span className="eyebrow">How it works</span>
          <h2 className="h2">From repo to verdict in four steps</h2>
        </div>
        <ol className="steps-line">
          {STEPS.map(([t, d], i) => (
            <li key={t} className={`reveal delay-${i % 3}`}>
              <span className="step-num">{i + 1}</span>
              <h3 className="ftitle">{t}</h3>
              <p className="muted">{d}</p>
            </li>
          ))}
        </ol>
        <div className="ci glass reveal">
          <div>
            <span className="eyebrow">CI gate</span>
            <h3 className="ftitle">One step in your pipeline</h3>
            <p className="muted">The step sends the branch to Shipgate and fails the build when your policy says so.</p>
          </div>
          <pre className="mono">{`- name: Shipgate
  run: |
    curl -fsS -X POST "$SHIPGATE_URL/api/ci/scans" \\
      -H "Authorization: Bearer $SHIPGATE_TOKEN" \\
      -d '{"git_ref": "\${{ github.head_ref }}"}'`}</pre>
        </div>
      </section>

      <section id="about" className="lsec split">
        <div className="reveal">
          <span className="eyebrow">About</span>
          <h2 className="h2">Why Shipgate exists</h2>
          <p className="lead">
            AI app builders make it possible to go from idea to a working product in an afternoon. The code they write works,
            but it often ships with the same gaps: keys in the repo, routes anyone can call, tables open to the world.
          </p>
          <p className="muted">
            Shipgate is the checkpoint between "it works" and "it's live". It is written for founders and small teams
            who move fast and do not have a security engineer, so every finding comes with why it matters, how it is attacked,
            and the exact fix. It is an independent project, built for an internship evaluation, and is not affiliated with
            any app-building platform.
          </p>
        </div>
        <div className="faq reveal delay-1">
          {FAQ.map(([q, a], i) => (
            <div key={q} className={`faq-item glass ${open === i ? "open" : ""}`}>
              <button aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}>
                {q} <span aria-hidden>{open === i ? "−" : "+"}</span>
              </button>
              {open === i && <p className="muted">{a}</p>}
            </div>
          ))}
        </div>
      </section>

      <section className="cta reveal">
        <h2 className="h2">Find out if your app is ready <span className="gradient-text">in a minute</span></h2>
        <button className="primary lg" onClick={start}>{signedIn ? "Open dashboard" : "Create a free account"} →</button>
      </section>

      <footer className="lfoot">
        <span className="brand small"><Logo size={20} /> Shipgate</span>
        <span className="muted small">Grades for security, quality and deployment readiness.</span>
      </footer>
    </div>
  );
}
