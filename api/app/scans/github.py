"""Download a GitHub repository snapshot (never executed, only read)."""

import re
from dataclasses import dataclass

import httpx

from app.analysis.repo import Repo

MAX_ARCHIVE_BYTES = 60_000_000
ALLOWED_HOSTS = {"api.github.com", "codeload.github.com"}
REPO_URL = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9-]+)/(?P<repo>[A-Za-z0-9._-]+?)(?:\.git)?"
    r"(?:/tree/(?P<rest>[A-Za-z0-9._/-]+))?/?$"
)


class FetchError(Exception):
    pass


@dataclass
class RepoRef:
    owner: str
    repo: str
    ref: str | None
    subpath: str


def parse_repo_url(url: str, ref_override: str | None = None) -> RepoRef:
    m = REPO_URL.match(url)
    if not m:
        raise FetchError("Not a GitHub repository URL")
    ref, subpath = None, ""
    if m.group("rest"):
        # /tree/<branch>/<folder>: branch names may contain '/', but the common case is one segment.
        ref, _, subpath = m.group("rest").partition("/")
    return RepoRef(m.group("owner"), m.group("repo"), ref_override or ref, subpath.strip("/"))


def fetch_repo(
    url: str,
    ref: str | None = None,
    token: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> tuple[Repo, str | None]:
    """Return the repository snapshot and the commit sha it was taken at (when known)."""
    r = parse_repo_url(url, ref)
    api = f"https://api.github.com/repos/{r.owner}/{r.repo}/tarball" + (
        f"/{r.ref}" if r.ref else ""
    )
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Shipgate"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = bytearray()
    try:
        with httpx.Client(transport=transport, timeout=60, follow_redirects=False) as client:
            url_ = api
            for _ in range(3):
                with client.stream("GET", url_, headers=headers) as resp:
                    if resp.is_redirect:
                        url_ = resp.headers.get("location", "")
                        if httpx.URL(url_).host not in ALLOWED_HOSTS:
                            raise FetchError("Unexpected redirect while downloading the repository")
                        if httpx.URL(url_).host != "api.github.com":
                            headers.pop("Authorization", None)  # never send the token elsewhere
                        continue
                    if resp.status_code == 404:
                        raise FetchError(
                            "Repository or branch not found (private repos need a GitHub token)"
                        )
                    if resp.status_code in (401, 403):
                        raise FetchError("GitHub refused access (rate limit or private repository)")
                    if resp.status_code != 200:
                        raise FetchError(f"GitHub returned {resp.status_code}")
                    for chunk in resp.iter_bytes():
                        data.extend(chunk)
                        if len(data) > MAX_ARCHIVE_BYTES:
                            raise FetchError("Repository archive is larger than 60 MB")
                    break
            else:
                raise FetchError("Too many redirects")
    except httpx.HTTPError as exc:
        raise FetchError(f"Could not download the repository: {type(exc).__name__}") from exc
    repo = Repo.from_tarball(bytes(data), subpath=r.subpath)
    if not repo.files:
        raise FetchError("No source files found" + (f" under {r.subpath}" if r.subpath else ""))
    sha = repo.root.rsplit("-", 1)[-1] if repo.root and "-" in repo.root else None
    return repo, sha
