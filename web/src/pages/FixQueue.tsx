import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { api, type AgentFix, type Finding, type FixJob, type Report } from "../api";

/** The scan's fix queue: which findings have a fix, which are being written, and a way
 * to ask the AI agent for one. Findings shown outside a scan page have no queue. */
type Queue = {
  scanId: string;
  fixFor: (fingerprint: string) => AgentFix | undefined;
  job: (fingerprint: string) => FixJob | undefined;
  request: (fingerprint: string) => Promise<void>;
  error: (fingerprint: string) => string | undefined;
  agentOn: boolean;
};

const Ctx = createContext<Queue | null>(null);
const BUSY = new Set(["queued", "running"]);

export function useFixJobs(scanId: string, report: Report, onFixed: () => void) {
  const [jobs, setJobs] = useState<FixJob[]>([]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const seenDone = useRef<number | null>(null);

  const poll = useCallback(async () => {
    clearTimeout(timer.current);
    try {
      const js = await api.fixJobs(scanId);
      setJobs(js);
      const finished = js.filter((j) => !BUSY.has(j.status)).length;
      if (seenDone.current !== null && finished > seenDone.current) onFixed(); // a fix is ready
      seenDone.current = finished;
      if (js.some((j) => BUSY.has(j.status))) timer.current = setTimeout(poll, 4000);
    } catch {
      timer.current = setTimeout(poll, 10000);
    }
  }, [scanId, onFixed]);

  useEffect(() => {
    seenDone.current = null;
    poll();
    return () => clearTimeout(timer.current);
  }, [poll]);

  const value = useMemo<Queue>(() => {
    const fixes = new Map<string, AgentFix>();
    for (const x of report.fixes ?? []) for (const fp of x.covers ?? [x.fingerprint]) fixes.set(fp, x);
    const byFp = new Map(jobs.map((j) => [j.fingerprint, j]));
    return {
      scanId,
      fixFor: (fp) => fixes.get(fp),
      job: (fp) => byFp.get(fp),
      error: (fp) => errors[fp],
      agentOn: report.agent?.enabled !== false,
      request: async (fp) => {
        setErrors((e) => ({ ...e, [fp]: "" }));
        try {
          const j = await api.generateFix(scanId, fp);
          setJobs((js) => [...js.filter((x) => x.fingerprint !== fp), j]);
          poll();
        } catch (e) {
          setErrors((er) => ({ ...er, [fp]: (e as Error).message }));
        }
      },
    };
  }, [scanId, report, jobs, errors, poll]);

  return { queue: value, jobs };
}

export const FixQueueProvider = Ctx.Provider;

const STATUS_TEXT: Record<FixJob["status"], string> = {
  queued: "Waiting for the AI agent…",
  running: "The AI agent is writing and checking a fix…",
  done: "Fix ready",
  failed: "No fix this time",
  skipped: "Not tried",
};

/** "Generate fix" on one finding, or where its fix stands. */
export function GenerateFix({ f }: { f: Finding }) {
  const q = useContext(Ctx);
  if (!q || !f.file || f.severity === "info") return null;
  const fix = q.fixFor(f.fingerprint);
  if (fix)
    return (
      <p className="small fix-ready">
        <span className="tag verified">Fix ready</span> See <b>Fixes written by the AI agent</b> in the Fix plan tab
        {fix.covers && fix.covers.length > 1 ? `, one patch for ${fix.covers.length} alike issues.` : "."}
      </p>
    );
  const job = q.job(f.fingerprint);
  const busy = job && BUSY.has(job.status);
  const err = q.error(f.fingerprint);
  return (
    <div className="generate-fix row">
      <button type="button" className="primary" disabled={busy || !q.agentOn} onClick={() => q.request(f.fingerprint)}>
        {busy ? "Writing fix…" : job && job.status !== "done" ? "Try again" : "Generate fix"}
      </button>
      <span className="muted small">
        {!q.agentOn
          ? "The AI agent is off for this deployment."
          : job
            ? `${STATUS_TEXT[job.status]}${job.note && !busy ? ` ${job.note}` : ""}`
            : "The AI agent writes a fix, checks it and re-scans it. Nothing changes in your repository."}
      </span>
      {err && <span className="error small">{err}</span>}
    </div>
  );
}

/** One line on the background queue, above the fixes. */
export function QueueStatus({ jobs, report }: { jobs: FixJob[]; report: Report }) {
  const busy = jobs.filter((j) => BUSY.has(j.status)).length;
  const q = report.fix_queue;
  if (!busy && !q) return null;
  return (
    <p className="small queue-status">
      {busy > 0 ? (
        <>
          <span className="spinner sm" aria-hidden /> The AI agent is writing {busy} more fix{busy === 1 ? "" : "es"}, most important first. They appear here as each one passes its checks.
        </>
      ) : (
        <>All queued fixes are done.</>
      )}
      {q && q.beyond_budget > 0 && (
        <> {q.beyond_budget} more issue{q.beyond_budget === 1 ? " is" : "s are"} beyond this scan's budget of {q.budget} automatic fixes: press Generate fix on any finding to get one.</>
      )}
    </p>
  );
}
