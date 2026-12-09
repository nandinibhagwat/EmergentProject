import asyncio
import socket

import httpx
import pytest

from app.scanner.crawler import Crawler, CrawlLimits, parse_page
from app.scanner.urlsafety import UnsafeURLError, check_public_url


def _fake_resolve(ip):
    def resolve(host, port, type=None):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    return resolve


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://10.0.0.5/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "file:///etc/passwd",
        "gopher://example.com/",
        "https://example.com:8443/",
        "https://user:pw@example.com/",
    ],
)
def test_ssrf_guard_rejects(url):
    with pytest.raises(UnsafeURLError):
        check_public_url(url, resolve=_fake_resolve("93.184.215.14"))


def test_ssrf_guard_rejects_hostname_resolving_to_private_ip():
    with pytest.raises(UnsafeURLError):
        check_public_url("https://internal.example.com/", resolve=_fake_resolve("192.168.1.10"))


def test_ssrf_guard_allows_public_host():
    url = "https://example.com/page"
    assert check_public_url(url, resolve=_fake_resolve("93.184.215.14")) == url


SITE = {
    "/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /private"),
    "/": (
        200,
        "text/html",
        """<html><head><title>Home</title>
        <meta name="description" content="Shop">
        <script src="https://www.googletagmanager.com/gtm.js?id=GTM-1"></script></head>
        <body><h1>Hi</h1><a href="/about">About</a><a href="/login">Login</a>
        <a href="/private/x">Hidden</a><a href="https://other.example/">Off-site</a>
        <a href="/logo.png">Logo</a><a href="/old">Old</a></body></html>""",
    ),
    "/about": (200, "text/html", "<html><head><title>About</title></head><body></body></html>"),
    "/login": (
        200,
        "text/html",
        "<html><head><title>Login</title></head><body><h1>Sign in</h1></body></html>",
    ),
    "/old": (301, "text/html", ""),
    "/new": (404, "text/html", "missing"),
}


def _handler(request: httpx.Request) -> httpx.Response:
    status, ctype, body = SITE.get(request.url.path, (404, "text/html", ""))
    headers = {"content-type": ctype}
    if status == 301:
        headers["location"] = "/new"
    return httpx.Response(status, headers=headers, text=body)


def test_crawler_maps_site_and_respects_robots_and_scope():
    crawler = Crawler(
        "https://shop.example/",
        transport=httpx.MockTransport(_handler),
        url_check=lambda u: u,  # DNS-free test; the guard is tested above
    )
    results = asyncio.run(crawler.run())
    by_url = {r.url: r for r in results}
    assert set(by_url) == {
        "https://shop.example/",
        "https://shop.example/about",
        "https://shop.example/login",
        "https://shop.example/old",
    }
    home = by_url["https://shop.example/"]
    assert (home.title, home.has_h1, home.meta_description) == ("Home", True, "Shop")
    assert home.trackers == ["Google Analytics / Tag Manager"]
    assert by_url["https://shop.example/old"].status == 404  # redirect followed to /new
    assert by_url["https://shop.example/about"].has_h1 is False


def test_crawler_page_limit():
    crawler = Crawler(
        "https://shop.example/",
        limits=CrawlLimits(max_pages=2),
        transport=httpx.MockTransport(_handler),
        url_check=lambda u: u,
    )
    assert len(asyncio.run(crawler.run())) == 2


def test_parse_page_handles_missing_tags():
    info, links = parse_page(
        "<html><body><a href='#top'>x</a></body></html>", "https://a.example/p"
    )
    assert info == {"title": None, "has_h1": False, "meta_description": None, "trackers": []}
    assert links == ["https://a.example/p"]
