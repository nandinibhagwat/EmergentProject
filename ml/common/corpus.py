"""Download a corpus of public web-app repositories to train on.

Repositories come from GitHub search (stack-specific queries) and are cloned
with recent history (git log is the label source for the impact model) into
<out>/<owner>__<repo>/, so later steps can be re-run without the network.
Nothing from these repositories is ever executed. Set GITHUB_TOKEN for a higher rate limit. HTTPS_PROXY is
honoured (the GPU servers reach the internet through a proxy).

    python -m common.corpus --out data/corpus --per-query 40
"""

import argparse
import os
import subprocess
import time
from pathlib import Path

import httpx

QUERIES = [
    "supabase in:readme language:TypeScript stars:10..2000",
    "supabase in:readme language:JavaScript stars:10..2000",
    "express mongoose in:readme language:JavaScript stars:10..2000",
    "nextjs prisma in:readme language:TypeScript stars:10..2000",
    "fastapi sqlalchemy in:readme language:Python stars:10..2000",
    "flask sqlalchemy in:readme language:Python stars:10..2000",
    "firebase react in:readme language:JavaScript stars:10..2000",
    "lovable OR bolt.new OR v0 in:readme stars:1..500",
]


def client() -> httpx.Client:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "shipgate-ml"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    return httpx.Client(headers=headers, timeout=60, follow_redirects=True)


def search(c: httpx.Client, query: str, n: int) -> list[str]:
    names: list[str] = []
    page = 1
    while len(names) < n and page <= 5:
        r = c.get("https://api.github.com/search/repositories",
                  params={"q": query, "sort": "updated", "per_page": 50, "page": page})
        if r.status_code == 403:
            time.sleep(30)
            continue
        r.raise_for_status()
        items = r.json().get("items", [])
        if not items:
            break
        names += [i["full_name"] for i in items if not i.get("fork") and i.get("size", 0) < 30_000]
        page += 1
        time.sleep(2.5)
    return names[:n]


def clone(full_name: str, out: Path, depth: int) -> bool:
    dest = out / full_name.replace("/", "__")
    if (dest / ".git").is_dir():
        return True
    r = subprocess.run(  # noqa: S603 - fixed argv, name comes from the GitHub API
        ["git", "clone", "--quiet", "--depth", str(depth), "--no-tags",
         f"https://github.com/{full_name}.git", str(dest)],
        capture_output=True, timeout=600, check=False,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"},
    )
    return r.returncode == 0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/corpus")
    ap.add_argument("--per-query", type=int, default=40)
    ap.add_argument("--depth", type=int, default=500, help="commits of history to keep")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with client() as c:
        seen: set[str] = set()
        for q in QUERIES:
            for name in search(c, q, args.per_query):
                if name in seen:
                    continue
                seen.add(name)
                ok = clone(name, out, args.depth)
                print(("ok   " if ok else "skip ") + name, flush=True)
    print(f"{sum(1 for p in out.iterdir() if (p / '.git').is_dir())} repositories in {out}")


if __name__ == "__main__":
    main()
