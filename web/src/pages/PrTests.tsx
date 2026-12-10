import { useEffect, useState } from "react";
import { api, type PrTests as Result } from "../api";

const TEXT: Record<Result["state"], string> = {
  pending: "Your CI is running your tests on this pull request…",
  passed: "Your CI passed on this pull request.",
  failed: "Your CI failed on this pull request. Don't merge it until you've looked.",
  none: "This repository has no CI checks, so no tests ran on the pull request. Run them yourself before merging.",
  unknown: "Could not read this pull request's checks.",
};

/** The repository's own CI result on the Fix it pull request, polled until it settles. */
export function PrTests({ scanId, fingerprint, initial }: { scanId: string; fingerprint: string; initial?: Result }) {
  const [r, setR] = useState<Result | undefined>(initial);
  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const x = await api.fixTests(scanId, fingerprint);
        if (stop) return;
        setR(x);
        if (x.state === "pending") timer = setTimeout(tick, 20000);
      } catch {
        /* the PR link is still shown */
      }
    };
    tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [scanId, fingerprint]);
  if (!r) return null;
  const failed = r.checks.filter((c) => c.state === "failed");
  return (
    <div className={`pr-tests pr-tests-${r.state}`}>
      <span className={`tag ${r.state === "passed" ? "verified" : r.state === "failed" ? "unverified" : "faint"}`}>
        {r.state === "pending" ? "Tests running" : r.state === "passed" ? "Tests passed" : r.state === "failed" ? "Tests failed" : r.state === "none" ? "No CI" : "Tests unknown"}
      </span>{" "}
      <span className="small">{TEXT[r.state]}</span>
      {r.error && <span className="muted small"> {r.error}</span>}
      {failed.length > 0 && (
        <ul className="small plain">
          {failed.map((c) => (
            <li key={c.name}>{c.url ? <a href={c.url} target="_blank" rel="noreferrer">{c.name}</a> : c.name}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
