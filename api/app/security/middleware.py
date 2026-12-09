"""HTTP hardening: security headers, CSRF checks and a login rate limiter."""

import secrets
import threading
import time
from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.security.tokens import CSRF_COOKIE

_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "font-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, *, hsts: bool) -> None:
        super().__init__(app)
        self.hsts = hsts

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        h = response.headers
        h.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "same-origin")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if request.url.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        if self.hsts:
            h.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        return response


class CSRFMiddleware(BaseHTTPMiddleware):
    """Double-submit check for state-changing API calls.

    The browser holds a random token in a readable cookie and echoes it in the
    X-CSRF-Token header; another site can make the browser send the cookie but
    cannot read it to set the header. Login and sign-up happen before a token
    exists: they accept only JSON bodies, which a cross-site form cannot send
    without a CORS preflight that this API never approves.
    """

    EXEMPT = {"/api/auth/login", "/api/auth/signup"}

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method in _UNSAFE_METHODS and request.url.path.startswith("/api/"):
            if request.url.path.startswith("/api/ci/"):
                pass  # bearer-token API: no cookies are accepted there, so no CSRF risk
            elif request.url.path in self.EXEMPT:
                ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
                if ctype != "application/json":
                    return JSONResponse({"detail": "Expected a JSON body"}, status_code=415)
            else:
                cookie = request.cookies.get(CSRF_COOKIE, "")
                header = request.headers.get("x-csrf-token", "")
                if not cookie or not secrets.compare_digest(cookie, header):
                    return JSONResponse({"detail": "CSRF check failed"}, status_code=403)
        return await call_next(request)


class RateLimiter:
    """Sliding-window limiter kept in memory.

    Good enough for a single instance. With several instances, move this to Redis.
    """

    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            if len(self._hits) > 50_000:  # bound memory under a flood of distinct keys
                self._hits = defaultdict(deque, {k: v for k, v in self._hits.items() if v})
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
