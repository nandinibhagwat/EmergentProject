"""Collect name = "value" candidates that look like they might be secrets.

These are the ambiguous cases the regex rules cannot settle (known key formats
are already caught exactly). Values stay on the training machine: the output
is git-ignored and deleted with ~/rmtemp.

    python -m secretmodel.build_candidates --corpus data/corpus --out data/secret_candidates.jsonl
"""

import argparse
import json
import random
from pathlib import Path

from common.engine import GENERIC_ASSIGN, load_checkout


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="data/corpus")
    ap.add_argument("--out", default="data/secret_candidates.jsonl")
    ap.add_argument("--max-per-repo", type=int, default=60)
    args = ap.parse_args()
    rnd = random.Random(7)
    n = 0
    with Path(args.out).open("w") as fh:
        for repo_dir in sorted(Path(args.corpus).iterdir()):
            if not repo_dir.is_dir():
                continue
            repo = load_checkout(repo_dir)
            found = []
            for path, text in repo.files.items():
                for m in GENERIC_ASSIGN.finditer(text):
                    found.append({
                        "repo": repo_dir.name,
                        "path": path,
                        "name": m.group("name"),
                        "value": m.group("s"),
                        "context": text[max(0, m.start() - 160): m.end() + 80],
                    })
            rnd.shuffle(found)
            for row in found[: args.max_per_repo]:
                fh.write(json.dumps(row) + "\n")
                n += 1
    print(f"wrote {n} candidates to {args.out}")


if __name__ == "__main__":
    main()
