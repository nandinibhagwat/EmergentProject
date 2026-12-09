"""Live checks against a deployed preview URL that the user has proven they own.

All requests are read-only (GET/HEAD), go through the SSRF guard, and are capped
in number, size and time. Nothing is posted, changed or brute-forced.
"""

import asyncio
import base64
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from app.analysis.features import feature_key_for_path
from app.analysis.model import Finding, Route
from app.analysis.repo import Repo
from app.analysis.secrets import scan_secrets
from app.scanner.crawler import Crawler, CrawlLimits
from app.scanner.urlsafety import UnsafeURLError, check_public_url

VERIFY_PATH = "/.well-known/shipgate-verify.txt"
MAX_BODY = 3_000_000
SUPABASE_URL = re.compile(r"https://([a-z0-9]{10,40})\.supabase\.co")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}")
SCRIPT_SRC = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
SENSITIVE = re.compile(
    r"(?i)(admin|users?|accounts?|orders?|payments?|invoices?|customers?|profiles?|bookings?|messages?)"
)


@dataclass
class LiveResult:
    findings: list[Finding] = field(default_factory=list)
    smoke: dict[str, dict] = field(default_factory=dict)  # feature -> {checked, failed, failures}
    pages: list[dict] = field(default_factory=list)
    reachable: bool = True

    @property
    def pass_rate(self) -> float | None:
        checked = sum(s["checked"] for s in self.smoke.values())
        failed = sum(s["failed"] for s in self.smoke.values())
        return None if not checked else (checked - failed) / checked


def verify_ownership(
    base_url: str,
    token: str,
    transport: httpx.BaseTransport | None = None,
    url_check=check_public_url,
) -> bool:
    url = urljoin(base_url, VERIFY_PATH)
    try:
        url_check(url)
        with httpx.Client(transport=transport, timeout=10, follow_redirects=False) as c:
            r = c.get(url)
        return r.status_code == 200 and r.text.strip() == token
    except (httpx.HTTPError, UnsafeURLError):
        return False


class _Client:
    def __init__(self, transport, url_check):
        self.http = httpx.Client(
            transport=transport,
            timeout=12,
            follow_redirects=False,
            headers={"User-Agent": "ShipgateBot/0.1"},
        )
        self.url_check = url_check
        self.count = 0

    def get(self, url: str, headers: dict | None = None) -> httpx.Response | None:
        if self.count >= 120:
            return None
        self.count += 1
        try:
            self.url_check(url)
            r = self.http.get(url, headers=headers or {})
            if r.is_redirect and "location" in r.headers:
                nxt = urljoin(url, r.headers["location"])
                self.url_check(nxt)
                r = self.http.get(nxt, headers=headers or {})
            if len(r.content) > MAX_BODY:
                return None
            return r
        except (httpx.HTTPError, UnsafeURLError):
            return None

    def close(self):
        self.http.close()


def _smoke_add(result: LiveResult, feature: str, ok: bool, detail: str) -> None:
    s = result.smoke.setdefault(feature, {"checked": 0, "failed": 0, "failures": []})
    s["checked"] += 1
    if not ok:
        s["failed"] += 1
        if len(s["failures"]) < 5:
            s["failures"].append(detail)


def _headers_findings(resp: httpx.Response, base: str) -> list[Finding]:
    h = {k.lower(): v for k, v in resp.headers.items()}
    out = []
    https = base.startswith("https://")

    def missing(key, label, sev, fix, cwe):
        out.append(
            Finding(
                f"live-header-{key}",
                "security",
                sev,
                f"Missing {label} header",
                f"The live site does not send {label}.",
                fix,
                file=None,
                evidence=base,
                cwe=cwe,
                confidence=0.95,
            )
        )

    csp = h.get("content-security-policy", "")
    if not csp:
        missing(
            "csp",
            "Content-Security-Policy",
            "medium",
            "Add a Content-Security-Policy that allows only your own scripts.",
            "CWE-1021",
        )
    if "frame-ancestors" not in csp and "x-frame-options" not in h:
        missing(
            "framing",
            "X-Frame-Options / frame-ancestors",
            "low",
            "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
            "CWE-1021",
        )
    if https and "strict-transport-security" not in h:
        missing(
            "hsts",
            "Strict-Transport-Security",
            "low",
            "Send Strict-Transport-Security: max-age=63072000.",
            "CWE-319",
        )
    if h.get("x-content-type-options", "").lower() != "nosniff":
        missing(
            "nosniff",
            "X-Content-Type-Options",
            "low",
            "Send X-Content-Type-Options: nosniff.",
            "CWE-16",
        )
    for cookie in resp.headers.get_list("set-cookie"):
        name = cookie.split("=", 1)[0]
        lower = cookie.lower()
        if re.search(r"sess|token|auth|sid", name, re.I) and (
            "httponly" not in lower or (https and "secure" not in lower)
        ):
            out.append(
                Finding(
                    "live-cookie-flags",
                    "security",
                    "medium",
                    f"Session cookie {name} lacks HttpOnly or Secure",
                    "Scripts or network attackers may read this session cookie.",
                    "Set HttpOnly, Secure and SameSite on session cookies.",
                    evidence=name,
                    cwe="CWE-614",
                    confidence=0.9,
                )
            )
    if "server" in h and re.search(r"\d", h["server"]) or "x-powered-by" in h:
        out.append(
            Finding(
                "live-version-leak",
                "security",
                "info",
                "Server software version is advertised",
                "Headers reveal server software, which helps attackers pick exploits.",
                "Remove X-Powered-By and version numbers from the Server header.",
                evidence=h.get("x-powered-by") or h.get("server"),
                confidence=0.9,
            )
        )
    return out


def _jwt_role(token: str) -> str | None:
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part)).get("role")
    except (ValueError, IndexError):
        return None


def run_live_checks(
    base_url: str,
    routes: list[Route],
    repo: Repo,
    tables: list[str],
    transport: httpx.BaseTransport | None = None,
    async_transport: httpx.AsyncBaseTransport | None = None,
    url_check=check_public_url,
    max_pages: int = 25,
) -> LiveResult:
    result = LiveResult()
    base = base_url.rstrip("/")
    client = _Client(transport, url_check)
    try:
        home = client.get(base + "/")
        if home is None:
            result.reachable = False
            result.findings.append(
                Finding(
                    "live-unreachable",
                    "deploy",
                    "high",
                    "Preview URL did not respond",
                    "The deployed app could not be reached, so live checks were skipped.",
                    "Check the deployment is running and the URL is correct.",
                    evidence=base,
                    confidence=0.9,
                )
            )
            return result
        _smoke_add(result, "home", home.status_code < 500, f"GET / returned {home.status_code}")
        result.findings += _headers_findings(home, base)

        # Crawl pages and record their health per feature.
        try:
            pages = asyncio.run(
                Crawler(
                    base + "/",
                    CrawlLimits(max_pages=max_pages, total_seconds=60),
                    transport=async_transport,
                    url_check=url_check,
                ).run()
            )
        except UnsafeURLError:
            pages = []
        for p in pages:
            path = urlsplit(p.url).path or "/"
            ok = p.status is not None and p.status < 500
            _smoke_add(
                result,
                feature_key_for_path(path),
                ok,
                f"GET {path} returned {p.status if p.status else p.error}",
            )
            result.pages.append(
                {"url": p.url, "status": p.status, "ms": p.response_ms, "title": p.title}
            )

        # Unauthenticated GET on API routes without path parameters.
        for r in routes:
            if r.kind != "api" or r.method not in ("GET", "ANY") or re.search(r"[:{\[<*]", r.path):
                continue
            resp = client.get(base + r.path)
            if resp is None:
                continue
            feature = feature_key_for_path(r.path)
            _smoke_add(
                result, feature, resp.status_code < 500, f"GET {r.path} returned {resp.status_code}"
            )
            if (
                resp.status_code == 200
                and "json" in resp.headers.get("content-type", "")
                and SENSITIVE.search(r.path)
            ):
                try:
                    body = resp.json()
                except ValueError:
                    body = None
                if body and (
                    isinstance(body, list)
                    or (
                        isinstance(body, dict)
                        and any(isinstance(v, list) and v for v in body.values())
                    )
                ):
                    result.findings.append(
                        Finding(
                            "live-open-api",
                            "security",
                            "critical",
                            f"GET {r.path} returns data to anyone (confirmed live)",
                            "Shipgate requested this endpoint without logging in and got records back.",
                            "Require a signed-in user on this route and return only their own records.",
                            file=r.file,
                            line=r.line,
                            evidence=f"{resp.status_code}, {len(resp.content)} bytes",
                            cwe="CWE-306",
                            confidence=0.97,
                            feature=feature,
                        )
                    )

        # Secrets in the JavaScript the browser downloads.
        bundle_text = ""
        for src in SCRIPT_SRC.findall(home.text)[:8]:
            url = urljoin(base + "/", src)
            if urlsplit(url).hostname != urlsplit(base).hostname:
                continue
            js = client.get(url)
            if js is not None and js.status_code == 200:
                bundle_text += js.text + "\n"
                for f in scan_secrets(Repo(files={f"bundle{urlsplit(url).path}": js.text})):
                    if f.rule_id.startswith("secret-") and f.rule_id != "secret-generic":
                        f.title = f.title.replace(
                            "client code", "the live JavaScript bundle"
                        ).replace("source code", "the live JavaScript bundle")
                        f.detail += " Confirmed in the JavaScript served to visitors."
                        f.severity = (
                            "critical" if f.severity in ("high", "critical") else f.severity
                        )
                        f.confidence = 0.99
                        result.findings.append(f)

        # Supabase: is any table readable with the public anon key?
        m = SUPABASE_URL.search(bundle_text)
        anon = next((t for t in JWT.findall(bundle_text) if _jwt_role(t) == "anon"), None)
        if m and anon:
            for table in tables[:15]:
                url = f"https://{m.group(1)}.supabase.co/rest/v1/{table}?select=*&limit=1"
                resp = client.get(url, headers={"apikey": anon, "Authorization": f"Bearer {anon}"})
                if resp is not None and resp.status_code == 200:
                    try:
                        rows = resp.json()
                    except ValueError:
                        rows = []
                    if rows:
                        result.findings.append(
                            Finding(
                                "rls-open-live",
                                "security",
                                "critical",
                                f"Table {table} is readable by anyone (confirmed live)",
                                "Using only the public anon key from your site, Shipgate read a row of this table. "
                                "Anyone can do the same.",
                                f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY; and add policies restricting rows to their owner.",
                                evidence=f"{table}: 1 row returned (not stored)",
                                cwe="CWE-284",
                                confidence=0.99,
                            )
                        )
    finally:
        client.close()

    for feature, s in result.smoke.items():
        if s["failed"]:
            result.findings.append(
                Finding(
                    "live-broken",
                    "quality",
                    "high",
                    f"{feature.replace('-', ' ').title()} is failing on the live site",
                    f"{s['failed']} of {s['checked']} checks failed: " + "; ".join(s["failures"]),
                    "Open these pages, check the server logs for the error, and fix it before shipping.",
                    evidence=s["failures"][0],
                    confidence=0.9,
                    feature=feature,
                )
            )
    return result
