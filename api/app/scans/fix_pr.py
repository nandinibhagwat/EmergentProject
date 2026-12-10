"""Apply an approved fix: open a pull request on the scanned repository.

Nothing is pushed to an existing branch. The fix's edits are applied again to the
files exactly as they were at the scanned commit, the result must give the very diff
the person reviewed, and only then a new branch is made from that commit with one
commit on it, and a pull request is opened against the scanned branch (or the
default branch). The GitHub token is the person's own, is used for this request
only and is never stored or logged.
"""

import base64
import secrets
from urllib.parse import quote

import httpx

from app.agent.fixes import apply_edits, unified_diff
from app.agent.tradeoffs import LABELS
from app.analysis.repo import Repo
from app.scans.github import FetchError, parse_repo_url

API = "https://api.github.com"


class ApplyError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class _GitHub:
    def __init__(self, token: str, owner: str, repo: str, transport=None):
        self.base = f"/repos/{owner}/{repo}"
        self.client = httpx.Client(
            base_url=API,
            transport=transport,
            timeout=30,
            follow_redirects=False,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "User-Agent": "Shipgate",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )

    def call(self, method: str, path: str, ok=(200, 201), **kw) -> httpx.Response:
        try:
            resp = self.client.request(method, self.base + path, **kw)
        except httpx.HTTPError as exc:
            raise ApplyError(f"Could not reach GitHub ({type(exc).__name__}).", 502) from exc
        if resp.status_code in ok:
            return resp
        if resp.status_code == 401:
            raise ApplyError("GitHub did not accept that token. Check it and try again.", 400)
        if resp.status_code in (403, 404) and path in ("", "/pulls", "/git/refs"):
            raise ApplyError(
                "That token cannot write to this repository. It needs Contents and Pull "
                "requests write access to it.",
                400,
            )
        raise ApplyError(f"GitHub answered {resp.status_code} on {method} {path}.", 502)

    def close(self) -> None:
        self.client.close()


def _read(gh: _GitHub, path: str, sha: str) -> str:
    resp = gh.call("GET", f"/contents/{quote(path)}", params={"ref": sha})
    data = resp.json()
    if not isinstance(data, dict) or data.get("encoding") != "base64":
        raise ApplyError(f"{path} is too large or not a file; it cannot be changed from here.")
    try:
        return base64.b64decode(data["content"]).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApplyError(
            f"{path} is not plain UTF-8 text; it cannot be changed from here."
        ) from exc


def _base_branch(gh: _GitHub, git_ref: str | None, default: str) -> str:
    if git_ref:
        resp = gh.call("GET", f"/branches/{quote(git_ref, safe='')}", ok=(200, 404))
        if resp.status_code == 200:
            return git_ref
    return default


def pr_body(fix: dict, scan_url: str) -> str:
    t = fix.get("tradeoffs") or {}
    lines = [
        f"**Fix for:** {fix['title']} ({fix['severity']})",
        "",
        fix.get("summary") or "",
        "",
        "### Tradeoffs (reviewed and approved in Shipgate)",
        f"- **Risk:** {t.get('risk', 'unknown')}",
        f"- **Size:** {t.get('size', '')}",
        f"- **Effort:** {t.get('effort', '')}",
    ]
    for item in t.get("items") or []:
        lines.append(f"- **{LABELS.get(item['kind'], item['kind'])}:** {item['text']}")
    lines += [
        "",
        "### How it was checked",
        f"- {fix.get('check') or ''}",
        "- The code was checked and re-scanned, not run. Run your tests before merging.",
        "",
        f"[Shipgate scan]({scan_url})",
    ]
    return "\n".join(lines)


def open_fix_pr(
    *,
    repo_url: str,
    commit_sha: str,
    git_ref: str | None,
    fix: dict,
    token: str,
    scan_url: str,
    transport: httpx.BaseTransport | None = None,
) -> dict:
    """Open a pull request with the fix. Returns {url, number, branch, base}."""
    try:
        ref = parse_repo_url(repo_url)
    except FetchError as exc:
        raise ApplyError(str(exc)) from exc
    edits = fix.get("edits") or []
    if not edits:
        raise ApplyError("This fix was written before Fix it existed. Scan again to apply it.")
    prefix = f"{ref.subpath}/" if ref.subpath else ""
    gh = _GitHub(token, ref.owner, ref.repo, transport)
    try:
        info = gh.call("GET", "").json()
        if not (info.get("permissions") or {}).get("push"):
            raise ApplyError(
                "That token cannot write to this repository. It needs Contents and Pull "
                "requests write access to it."
            )
        files = sorted({e["file"] for e in edits})
        original = Repo(files={f: _read(gh, prefix + f, commit_sha) for f in files})
        changed, error = apply_edits(original, edits)
        if error:
            raise ApplyError(f"The fix no longer applies to the scanned code: {error}", 409)
        changed = {p: t for p, t in changed.items() if t != original.files[p]}
        if not changed or unified_diff(original, changed) != fix.get("diff"):
            raise ApplyError(
                "The change would differ from the one you reviewed, so nothing was done. "
                "Scan again for a fresh fix.",
                409,
            )
        base = _base_branch(gh, git_ref, info.get("default_branch") or "main")
        tree = gh.call("GET", f"/git/commits/{commit_sha}").json()["tree"]["sha"]
        new_tree = gh.call(
            "POST",
            "/git/trees",
            json={
                "base_tree": tree,
                "tree": [
                    {"path": prefix + p, "mode": "100644", "type": "blob", "content": text}
                    for p, text in sorted(changed.items())
                ],
            },
        ).json()["sha"]
        title = f"Shipgate fix: {fix['title']}"[:120]
        commit = gh.call(
            "POST",
            "/git/commits",
            json={
                "message": f"{title}\n\n{fix.get('summary') or ''}",
                "tree": new_tree,
                "parents": [commit_sha],
            },
        ).json()["sha"]
        branch = f"shipgate/fix-{fix['fingerprint'][:8]}-{secrets.token_hex(3)}"
        gh.call("POST", "/git/refs", json={"ref": f"refs/heads/{branch}", "sha": commit})
        pr = gh.call(
            "POST",
            "/pulls",
            json={
                "title": title,
                "head": branch,
                "base": base,
                "body": pr_body(fix, scan_url),
            },
        ).json()
        return {"url": pr["html_url"], "number": pr["number"], "branch": branch, "base": base}
    finally:
        gh.close()
