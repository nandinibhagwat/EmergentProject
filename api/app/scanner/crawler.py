"""Live-site crawler, ported from SitePulse and hardened.

Finds the pages of a deployed app and records basic health for each one. Later
phases use the page list to generate and run feature tests.

Changes from SitePulse:
* SSRF guard on every URL (no internal addresses, no odd ports or schemes).
* TLS certificates are verified (SitePulse disabled verification).
* No database inside the crawler: it returns results; callers store them.
* Hard limits on pages, depth, response size and total time.
* Pages behind login (/login, /checkout, ...) are no longer skipped: they matter
  for security and quality grading.
"""

import asyncio
import time
import urllib.robotparser
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from app.scanner.urlsafety import UnsafeURLError, check_public_url

USER_AGENT = "ShipgateBot/0.1 (+https://github.com/nandinibhagwat/EmergentProject)"
SKIP_EXTENSIONS = (
    ".zip",
    ".gz",
    ".tgz",
    ".exe",
    ".msi",
    ".dmg",
    ".apk",
    ".bin",
    ".iso",
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".mp4",
    ".mp3",
    ".wav",
    ".avi",
    ".css",
    ".js",
    ".json",
    ".xml",
    ".woff",
    ".woff2",
)
TRACKERS = {
    "Google Analytics / Tag Manager": ("googletagmanager.com", "google-analytics.com", "gtm-"),
    "Google Ads": ("googleadservices.com", "'aw-", '"aw-'),
    "Meta Pixel": ("connect.facebook.net", "fbevents.js", "fbq("),
}


@dataclass
class PageResult:
    url: str
    depth: int
    status: int | None
    response_ms: int | None
    title: str | None = None
    has_h1: bool = False
    meta_description: str | None = None
    trackers: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class CrawlLimits:
    max_pages: int = 50
    max_depth: int = 3
    concurrency: int = 5
    timeout_seconds: float = 15.0
    max_bytes: int = 2_000_000
    total_seconds: float = 120.0


def _normalise(url: str) -> str:
    return urldefrag(url)[0]


def parse_page(html: str, base_url: str) -> tuple[dict, list[str]]:
    soup = BeautifulSoup(html, "html.parser")
    title_tag = soup.find("title")
    meta = soup.find("meta", attrs={"name": "description"})
    scripts = " ".join(
        ((s.get("src") or "") + " " + (s.string or "")).lower() for s in soup.find_all("script")
    )
    info = {
        "title": title_tag.get_text(strip=True) or None if title_tag else None,
        "has_h1": soup.find("h1") is not None,
        "meta_description": (meta.get("content") or "").strip() or None if meta else None,
        "trackers": [name for name, marks in TRACKERS.items() if any(m in scripts for m in marks)],
    }
    links = [_normalise(urljoin(base_url, a["href"])) for a in soup.find_all("a", href=True)]
    return info, links


class Crawler:
    def __init__(
        self,
        start_url: str,
        limits: CrawlLimits | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        url_check: Callable[[str], str] = check_public_url,
    ) -> None:
        self.start_url = _normalise(url_check(start_url))
        self.limits = limits or CrawlLimits()
        self.transport = transport
        self.url_check = url_check
        self.host = urlsplit(self.start_url).hostname
        self.results: list[PageResult] = []
        self._seen: set[str] = {self.start_url}
        self._robots = urllib.robotparser.RobotFileParser()

    def _in_scope(self, url: str) -> bool:
        parts = urlsplit(url)
        return (
            parts.scheme in ("http", "https")
            and parts.hostname == self.host
            and not parts.path.lower().endswith(SKIP_EXTENSIONS)
        )

    async def _get(self, client: httpx.AsyncClient, url: str) -> tuple[httpx.Response, bytes]:
        # Redirects are followed by hand so each hop passes the SSRF check.
        for _ in range(5):
            self.url_check(url)
            async with client.stream("GET", url) as resp:
                if resp.is_redirect and "location" in resp.headers:
                    url = urljoin(url, resp.headers["location"])
                    continue
                body = b""
                async for chunk in resp.aiter_bytes():
                    body += chunk
                    if len(body) > self.limits.max_bytes:
                        break
                return resp, body
        raise httpx.TooManyRedirects("Too many redirects", request=None)

    async def _load_robots(self, client: httpx.AsyncClient) -> None:
        parts = urlsplit(self.start_url)
        try:
            resp, body = await self._get(client, f"{parts.scheme}://{parts.netloc}/robots.txt")
            lines = body.decode("utf-8", "replace").splitlines() if resp.status_code == 200 else []
        except (httpx.HTTPError, UnsafeURLError):
            lines = []
        self._robots.parse(lines)

    async def _visit(self, client: httpx.AsyncClient, url: str, depth: int) -> list[str]:
        started = time.perf_counter()
        try:
            resp, body = await self._get(client, url)
        except (httpx.HTTPError, UnsafeURLError) as exc:
            self.results.append(PageResult(url, depth, None, None, error=type(exc).__name__))
            return []
        ms = int((time.perf_counter() - started) * 1000)
        result = PageResult(url, depth, resp.status_code, ms)
        links: list[str] = []
        if resp.status_code == 200 and "html" in resp.headers.get("content-type", ""):
            info, links = parse_page(body.decode(resp.encoding or "utf-8", "replace"), url)
            for key, value in info.items():
                setattr(result, key, value)
        self.results.append(result)
        return links

    async def run(self) -> list[PageResult]:
        queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
        await queue.put((self.start_url, 0))
        async with httpx.AsyncClient(
            transport=self.transport,
            timeout=self.limits.timeout_seconds,
            headers={"User-Agent": USER_AGENT},
            follow_redirects=False,
            verify=True,
        ) as client:
            await self._load_robots(client)

            async def worker() -> None:
                while True:
                    url, depth = await queue.get()
                    try:
                        if len(self.results) >= self.limits.max_pages:
                            continue
                        if not self._robots.can_fetch(USER_AGENT, url):
                            continue
                        links = await self._visit(client, url, depth)
                        if depth < self.limits.max_depth:
                            for link in links:
                                if link not in self._seen and self._in_scope(link):
                                    self._seen.add(link)
                                    await queue.put((link, depth + 1))
                    finally:
                        queue.task_done()

            workers = [asyncio.create_task(worker()) for _ in range(self.limits.concurrency)]
            try:
                await asyncio.wait_for(queue.join(), timeout=self.limits.total_seconds)
            except TimeoutError:
                pass
            finally:
                for w in workers:
                    w.cancel()
                await asyncio.gather(*workers, return_exceptions=True)
        return sorted(self.results, key=lambda r: (r.depth, r.url))[: self.limits.max_pages]
