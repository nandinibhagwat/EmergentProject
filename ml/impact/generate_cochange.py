"""Build training rows for the impact model from bug-fix history.

Label: when a bug-fix commit touches feature A's code, does the same fix also
touch feature B's code? Features that have to be fixed together are the ones
that break together (change coupling is a well-studied predictor of
co-failure). Features and edges come from Shipgate's own engine on the current
checkout, so the learned weights apply directly to its edge signals.

    python -m impact.generate_cochange --corpus data/corpus --out data/impact_rows.jsonl
"""

import argparse
import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

from common.engine import build_feature_graph, edge_signals, extract_routes, load_checkout

FIX = re.compile(r"(?i)\b(fix(es|ed)?|bug|broke|broken|crash|error|hotfix|regression|issue)\b")
ZERO = {"calls_api": 0.0, "shared_tables": 0.0, "shared_specific_code": 0.0,
        "shared_common_code": 0.0, "same_file": 0.0}


def fix_commits(repo_dir: Path, limit: int) -> list[set[str]]:
    log = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo_dir), "log", f"-n{limit}", "--no-merges", "--name-only",
         "--format=%x00%s"],
        capture_output=True, text=True, timeout=120, check=False,
    ).stdout
    out = []
    for block in log.split("\x00")[1:]:
        subject, _, names = block.partition("\n")
        files = {n.strip() for n in names.splitlines() if n.strip()}
        if FIX.search(subject) and 0 < len(files) <= 30:
            out.append(files)
    return out


def rows_for_repo(repo_dir: Path, limit: int) -> list[dict]:
    repo = load_checkout(repo_dir)
    routes = extract_routes(repo)
    graph = build_feature_graph(repo, routes)
    if len(graph.features) < 3:
        return []
    # Files that belong to exactly one feature identify it unambiguously.
    own: dict[str, str] = {p: ks[0] for p, ks in graph.file_owner.items() if len(ks) == 1}
    # Shared router files: attribute by route-path mention in the diff is too costly;
    # they are skipped, so a big server.js does not mark every feature as touched.
    edges = {(e.source, e.target): e for e in graph.edges}
    rows = []
    commits = fix_commits(repo_dir, limit)
    touched_counts: dict[str, int] = defaultdict(int)
    for files in commits:
        touched = {own[f] for f in files if f in own}
        for a in touched:
            touched_counts[a] += 1
            for b in graph.features:
                if b == a:
                    continue
                e = edges.get((a, b))
                rows.append({
                    "repo": repo_dir.name,
                    "a": a,
                    "b": b,
                    "signals": edge_signals(e) if e else ZERO,
                    "heuristic": e.weight if e else 0.0,
                    "label": int(b in touched),
                })
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="data/corpus")
    ap.add_argument("--out", default="data/impact_rows.jsonl")
    ap.add_argument("--commits", type=int, default=500)
    args = ap.parse_args()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    with out.open("w") as fh:
        for repo_dir in sorted(Path(args.corpus).iterdir()):
            if not (repo_dir / ".git").is_dir():
                continue
            try:
                rows = rows_for_repo(repo_dir, args.commits)
            except Exception as exc:  # noqa: BLE001 - one bad repo must not stop the run
                print(f"skip {repo_dir.name}: {type(exc).__name__}: {exc}")
                continue
            for r in rows:
                fh.write(json.dumps(r) + "\n")
            total += len(rows)
            print(f"{repo_dir.name}: {len(rows)} rows", flush=True)
    print(f"wrote {total} rows to {out}")


if __name__ == "__main__":
    main()
