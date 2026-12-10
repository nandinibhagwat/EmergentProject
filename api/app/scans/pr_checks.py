"""Your own tests on a Fix it pull request: read the repository's CI result for it.

Shipgate never runs your code. When Fix it opens a pull request, your repository's own
CI (GitHub Actions or any app that reports checks or statuses) runs your tests on it,
exactly as it would for any change; this reads that result back so the report shows it
next to the fix. Read-only: the server's optional read token, or none for public repos.
"""

import httpx

from app.scans.github import FetchError, parse_repo_url

API = "https://api.github.com"
FINAL = ("passed", "failed", "none")
FAILED = {"failure", "timed_out", "cancelled", "action_required", "startup_failure", "error"}


class ChecksError(Exception):
    pass


def _get(client: httpx.Client, path: str, **params) -> dict:
    try:
        resp = client.get(path, params=params or None)
    except httpx.HTTPError as exc:
        raise ChecksError(f"Could not reach GitHub ({type(exc).__name__}).") from exc
    if resp.status_code in (401, 403, 404):
        raise ChecksError(
            "GitHub did not let Shipgate read this pull request's checks (a private "
            "repository needs the server's GITHUB_TOKEN to have read access)."
        )
    if resp.status_code != 200:
        raise ChecksError(f"GitHub answered {resp.status_code}.")
    return resp.json()


def summarise(runs: list[dict], statuses: list[dict]) -> dict:
    """passed / failed / pending / none, with each check's name, state and link."""
    checks = []
    for r in runs:
        if r.get("status") != "completed":
            state = "pending"
        elif r.get("conclusion") in FAILED:
            state = "failed"
        else:  # success, neutral, skipped
            state = "passed"
        checks.append({"name": r.get("name") or "check", "state": state, "url": r.get("html_url")})
    seen = set()
    for s in statuses:  # newest first: keep the latest per context
        ctx = s.get("context") or "status"
        if ctx in seen:
            continue
        seen.add(ctx)
        state = {"success": "passed", "pending": "pending"}.get(s.get("state"), "failed")
        checks.append({"name": ctx, "state": state, "url": s.get("target_url")})
    if not checks:
        state = "none"
    elif any(c["state"] == "failed" for c in checks):
        state = "failed"
    elif any(c["state"] == "pending" for c in checks):
        state = "pending"
    else:
        state = "passed"
    return {"state": state, "checks": checks[:30]}


def pr_tests(
    repo_url: str,
    number: int,
    token: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict:
    """The CI result of pull request `number`: {state, checks, sha}."""
    try:
        ref = parse_repo_url(repo_url)
    except FetchError as exc:
        raise ChecksError(str(exc)) from exc
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Shipgate",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    base = f"/repos/{ref.owner}/{ref.repo}"
    with httpx.Client(
        base_url=API, headers=headers, timeout=15, transport=transport, follow_redirects=False
    ) as client:
        pr = _get(client, f"{base}/pulls/{number}")
        sha = (pr.get("head") or {}).get("sha")
        if not sha:
            raise ChecksError("GitHub did not say which commit the pull request is at.")
        runs = (
            _get(client, f"{base}/commits/{sha}/check-runs", per_page=100).get("check_runs") or []
        )
        statuses = _get(client, f"{base}/commits/{sha}/statuses", per_page=100)
    result = summarise(runs, statuses if isinstance(statuses, list) else [])
    result["sha"] = sha
    if pr.get("merged_at"):
        result["merged"] = True
    return result
