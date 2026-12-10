// Tradeoffs shown with every AI fix, and "Fix it": an approval step that lists them
// before a pull request is opened on the scanned repository.
import { useEffect, useRef, useState } from "react";
import { api, type AgentFix, type AppliedFix, type TradeoffKind, type Tradeoffs } from "../api";
import { PrTests } from "./PrTests";

const KIND: Record<TradeoffKind, string> = {
  config: "Needs config",
  breaks: "Might break",
  behaviour: "Behaviour change",
  migration: "One-off step",
  performance: "Performance",
  compat: "Dependencies",
};
const ORDER: TradeoffKind[] = ["config", "breaks", "behaviour", "migration", "compat", "performance"];

export function RiskBadge({ t }: { t: Tradeoffs }) {
  return <span className={`tag risk risk-${t.risk}`}>{t.risk} risk</span>;
}

export function TradeoffList({ t }: { t: Tradeoffs }) {
  const items = [...t.items].sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind));
  return (
    <div className="tradeoffs">
      <div className="tradeoffs-head">
        <RiskBadge t={t} />
        <span className="muted small">{t.size}</span>
        <span className="muted small">Effort: {t.effort}</span>
      </div>
      {items.length === 0 ? (
        <p className="muted small">No config, behaviour change or one-off step found for this change.</p>
      ) : (
        <ul className="tradeoff-items">
          {items.map((x, i) => (
            <li key={i} className={`tradeoff tradeoff-${x.kind}`}>
              <span className="tradeoff-kind">{KIND[x.kind] ?? x.kind}</span>
              <span>{x.text}</span>
              {x.by === "check" && <span className="tag faint" title="Found by reading the change, not by the AI">checked</span>}
            </li>
          ))}
        </ul>
      )}
      {t.risk_by === "check" && t.from_agent && (
        <p className="muted small">Risk raised from the AI's estimate because the change needs config, dependencies or a migration.</p>
      )}
    </div>
  );
}

function whyNot(fix: AgentFix): string | null {
  if (fix.verified !== true) return "Fix it is only offered for fixes a re-scan proved.";
  if (!fix.edits?.length || !fix.approval_key) return "Scan again to apply this fix: it was written before Fix it existed.";
  return null;
}

export function FixIt({ scanId, repo, fix }: { scanId: string; repo: string | null; fix: AgentFix }) {
  const [applied, setApplied] = useState<AppliedFix | null>(fix.applied ?? null);
  const [open, setOpen] = useState(false);
  if (applied)
    return (
      <div className="fixit-done">
        <span className="tag verified">Applied</span> Pull request{" "}
        <a href={applied.url} target="_blank" rel="noreferrer">#{applied.number}</a> opened from <span className="mono">{applied.branch}</span> into{" "}
        <span className="mono">{applied.base}</span>. Review and merge it on GitHub.
        <PrTests scanId={scanId} fingerprint={fix.fingerprint} initial={applied.tests} />
      </div>
    );
  const blocked = whyNot(fix);
  return (
    <div className="fixit-row">
      <button type="button" className="primary" disabled={!!blocked} onClick={() => setOpen(true)}>
        Fix it
      </button>
      <span className="muted small">{blocked ?? "Opens a pull request after you approve the tradeoffs. Nothing is merged for you."}</span>
      {open && <ApproveDialog scanId={scanId} repo={repo} fix={fix} onClose={() => setOpen(false)} onApplied={setApplied} />}
    </div>
  );
}

function ApproveDialog({
  scanId,
  repo,
  fix,
  onClose,
  onApplied,
}: {
  scanId: string;
  repo: string | null;
  fix: AgentFix;
  onClose: () => void;
  onApplied: (a: AppliedFix) => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [agree, setAgree] = useState(false);
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const t = fix.tradeoffs!;
  const slug = repo?.replace(/^https:\/\/github\.com\//, "").replace(/\.git$/, "") ?? "your repository";

  useEffect(() => {
    ref.current?.showModal();
    ref.current?.querySelector<HTMLElement>("#approve-title")?.focus();
    ref.current?.scrollTo(0, 0);
  }, []);

  const approve = async () => {
    setBusy(true);
    setError("");
    try {
      const a = await api.applyFix(scanId, fix.fingerprint, fix.approval_key!, token.trim());
      setToken("");
      onApplied(a);
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog ref={ref} className="approve-dialog" onClose={onClose} aria-labelledby="approve-title">
      <h2 id="approve-title" tabIndex={-1}>Approve this fix?</h2>
      <p className="muted">
        <b className="ink">{fix.title}</b>. {fix.summary}
      </p>
      <h3>Tradeoffs</h3>
      <TradeoffList t={t} />
      <details className="approve-diff">
        <summary>The change ({fix.files.join(", ")})</summary>
        <pre className="diff">
          {fix.diff.split("\n").map((ln, i) => (
            <span key={i} className={ln.startsWith("+") && !ln.startsWith("+++") ? "add" : ln.startsWith("-") && !ln.startsWith("---") ? "del" : ln.startsWith("@@") ? "hunk" : ""}>
              {ln || " "}
            </span>
          ))}
        </pre>
      </details>
      <h3>What happens</h3>
      <ul className="small what-happens">
        <li>A new branch is made in <span className="mono">{slug}</span> from the commit that was scanned, with this one change on it.</li>
        <li>A pull request is opened with the tradeoffs above in its description. Your main branch is not touched and nothing is merged.</li>
        <li>The change is re-applied to the real files first. If they differ from what you see here, nothing is written.</li>
      </ul>
      <label>
        GitHub token
        <input
          type="password"
          autoComplete="off"
          spellCheck={false}
          placeholder="github_pat_… with Contents and Pull requests write access"
          value={token}
          onChange={(e) => setToken(e.target.value)}
        />
        <span className="muted small">
          Used for this one request and never saved.{" "}
          <a href="https://github.com/settings/personal-access-tokens/new" target="_blank" rel="noreferrer">Create a fine-grained token</a> for this repository only.
        </span>
      </label>
      <label className="check approve-check">
        <input type="checkbox" checked={agree} onChange={(e) => setAgree(e.target.checked)} />
        I have read these tradeoffs and approve opening this pull request.
      </label>
      {error && <p className="error">{error}</p>}
      <div className="row approve-actions">
        <button type="button" className="ghost" onClick={() => ref.current?.close()} disabled={busy}>
          Cancel
        </button>
        <button type="button" className="primary" disabled={!agree || token.trim().length < 20 || busy} onClick={approve}>
          {busy ? "Opening pull request…" : "Approve and open pull request"}
        </button>
      </div>
    </dialog>
  );
}
