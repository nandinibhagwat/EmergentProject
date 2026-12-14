"""Reliability check: scan a fixed set of real repositories, each pinned to a commit,
several times, with the rules alone (no AI, no network lookups other than the download).

Usage (from the repository root):
    python examples/reliability/run.py               # scan, compare with expected ranges
    python examples/reliability/run.py --runs 3      # repeats per repository (default 3)
    python examples/reliability/run.py --json out.json

A repository passes when every run gives the same scores and findings, its overall
score is inside the recorded range in repos.json, and the deploy gate gives the recorded
verdict. The script also reports how often the gate agrees with the hand review
('human' in repos.json), which is the number that says how far the grades can be trusted. Each commit is fetched with git and cached in ~/.cache/shipgate-reliability.
The script exits non-zero if any repository fails.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "api"))
os.environ.setdefault("OSV_ENABLED", "false")

from app.analysis.repo import Repo  # noqa: E402
from app.analysis.report import build_report, gate_verdict  # noqa: E402

CACHE = Path(os.environ.get("SHIPGATE_RELIABILITY_CACHE", "~/.cache/shipgate-reliability"))
POLICY = {"block_on_critical": True, "block_on_secret": True, "min_security": 60}


def archive(owner_repo: str, sha: str) -> bytes:
    """The repository at that commit, as a .tar.gz like GitHub's, fetched with git."""
    path = CACHE.expanduser() / f"{owner_repo.replace('/', '__')}-{sha}.tar.gz"
    if path.exists():
        return path.read_bytes()
    prefix = f"{owner_repo.replace('/', '-')}-{sha[:7]}/"
    with tempfile.TemporaryDirectory() as tmp:
        git = ["git", "-C", tmp]
        subprocess.run(["git", "init", "-q", tmp], check=True)
        url = f"https://github.com/{owner_repo}"
        for attempt in range(4):
            done = subprocess.run([*git, "fetch", "-q", "--depth", "1", url, sha])
            if done.returncode == 0:
                break
            if attempt == 3:
                raise RuntimeError(f"could not fetch {owner_repo}@{sha}")
            time.sleep(2**attempt)
        data = subprocess.run(
            [*git, "archive", "--format=tar.gz", f"--prefix={prefix}", "FETCH_HEAD"],
            check=True,
            capture_output=True,
        ).stdout
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


def fingerprint(report: dict) -> str:
    """Everything that must not change between two scans of the same code."""
    keep = {
        "scores": report["scores"],
        "findings": sorted(
            (f["rule_id"], f.get("file") or "", f.get("line") or 0, f["severity"])
            for f in report["findings"]
        ),
    }
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()[:12]


def check(spec: dict, runs: int) -> dict:
    data = archive(spec["repo"], spec["sha"])
    reports, seconds = [], []
    for _ in range(runs):
        started = time.monotonic()
        reports.append(build_report(Repo.from_tarball(data)))
        seconds.append(round(time.monotonic() - started, 1))
    first = reports[0]
    s = first["scores"]
    verdict = gate_verdict(first, {"baseline": True}, POLICY)["verdict"]
    prints = {fingerprint(r) for r in reports}
    lo, hi = spec["rules"]["overall"]
    problems = []
    if len(prints) > 1:
        problems.append(f"{len(prints)} different results in {runs} runs")
    if not lo <= s["overall"] <= hi:
        problems.append(f"overall {s['overall']} outside {lo}-{hi}")
    if verdict != spec["rules"]["verdict"]:
        problems.append(f"gate says {verdict}, was {spec['rules']['verdict']}")
    serious = [f for f in first["findings"] if f["severity"] in ("critical", "high")]
    return {
        "name": spec["name"],
        "kind": spec["kind"],
        "repo": spec["repo"],
        "sha": spec["sha"][:7],
        "grade": s["grade"],
        "overall": s["overall"],
        "security": s["security"],
        "quality": s["quality"],
        "deploy": s["deploy"],
        "verdict": verdict,
        "human": spec["human"],
        "agrees": verdict == spec["human"],
        "serious": len(serious),
        "same_every_run": len(prints) == 1,
        "seconds": max(seconds),
        "problems": problems,
        "ok": not problems,
    }


def spec_why(specs: list[dict], name: str) -> str:
    return next(s["why"] for s in specs if s["name"] == name)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--json")
    ap.add_argument("--only", help="comma-separated names")
    args = ap.parse_args()
    specs = json.loads((HERE / "repos.json").read_text())["repos"]
    if args.only:
        specs = [s for s in specs if s["name"] in args.only.split(",")]
    results = []
    for spec in specs:
        r = check(spec, args.runs)
        results.append(r)
        mark = "PASS" if r["ok"] else "FAIL"
        print(
            f"{mark}  {r['name']:<18} {r['kind']:<6} {r['grade']} {r['overall']:>5}"
            f"  sec {r['security']:>5}  gate {r['verdict']:<5}"
            f" {'=' if r['agrees'] else '!'}hand {r['human']:<5} serious {r['serious']:>3}"
            f"  {'same' if r['same_every_run'] else 'DIFFERS'} x{args.runs}"
            + (f"  <- {'; '.join(r['problems'])}" if r["problems"] else "")
        )
    passed = sum(r["ok"] for r in results)
    same = sum(r["same_every_run"] for r in results)
    agree = [r for r in results if r["agrees"]]
    unsafe = [r for r in results if r["human"] == "block"]
    print(f"\n{passed}/{len(results)} match the recorded result (the guard)")
    print(f"{same}/{len(results)} gave the same result in all {args.runs} runs")
    print(f"{len(agree)}/{len(results)} gate verdicts agree with the hand review")
    print(f"{sum(r['verdict'] == 'block' for r in unsafe)}/{len(unsafe)} flawed or unsafe blocked")
    for r in results:
        if not r["agrees"]:
            print(f"  differs from hand review: {r['name']} ({spec_why(specs, r['name'])})")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=1))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
