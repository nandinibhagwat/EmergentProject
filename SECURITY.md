# Security

Shipgate will hold other people's source code, so it is built to the same bar it grades.

## Controls in place

| Area | Control |
| --- | --- |
| Passwords | Argon2id hashing; 12 to 128 characters; transparent rehash when parameters change |
| Sessions | HS256-signed token in an `HttpOnly`, `SameSite=Lax` cookie (`Secure` in production), 12-hour expiry, server-side revocation with "sign out everywhere" |
| CSRF | Double-submit token on every state-changing request; login and sign-up accept JSON only |
| Brute force | Per-IP rate limit on login and sign-up; same error and timing for unknown email and wrong password |
| Tenant isolation | Postgres row-level security under a restricted role without `BYPASSRLS` |
| Input | Strict request schemas (unknown fields rejected), GitHub-only repo URLs, HTTPS-only preview URLs without credentials |
| Errors | Generic 500 responses; validation errors never echo submitted values |
| Headers | Strict Content Security Policy, `frame-ancestors 'none'`, `nosniff`, HSTS in production, `no-store` on API responses |
| Hosts | Trusted-host check against `ALLOWED_HOSTS` |
| Outbound requests | SSRF guard: http(s) only, ports 80/443 only, public IPs only, checked on every redirect hop |
| Secrets | Only from environment variables; `.env` files git-ignored; gitleaks in CI |
| Dependencies | Pinned; pip-audit and npm audit in CI; Dependabot weekly |
| Container | Non-root user, read-only app directory, no server header |
| Audit | Sign-ups, logins, team, member, project and CI-token changes recorded in `audit_log` |
| Scanned code | Repositories are downloaded as a tarball from GitHub only (redirects limited to GitHub hosts; the token never follows a redirect elsewhere), size-capped at 60 MB, extracted in memory with path-traversal, symlink and file-count limits, and **never executed** |
| Found secrets | Reports store only a redacted prefix and length of any secret found, never the value |
| Live checks | Only on a preview URL whose owner served a per-project token at `/.well-known/shipgate-verify.txt`; read-only GET requests, capped in number, size and time, through the SSRF guard; changing the URL drops the verification |
| CI tokens | Random 256-bit `sg_` tokens shown once, stored as SHA-256 hashes, scoped to one project and to starting and reading scans; revocable; only owners and admins can create them |
| Abuse limits | One running scan per project, 60 scans per team per day, 50 requested AI fixes per person per day, stale scans retried once then failed |

## Known limits

- The rate limiter is in memory, so it is per instance. Move it to Redis before running several instances.
- The crawler checks DNS before each request, but a hostile DNS server could still change the answer between the check and the connection (DNS rebinding). Live checks only run against verified URLs, which narrows this, and a network-restricted worker would close it.
- Static analysis is pattern-based: it can miss issues and report false positives. Each finding carries a confidence, and `examples/evaluate.py` tracks precision and recall in CI.

## Reporting a problem

Please open a private security advisory on this repository rather than a public issue.
