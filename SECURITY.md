# Security

Shipgate will hold other people's source code, so it is built to the same bar it grades.

## Controls in place (phase 1)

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
| Audit | Sign-ups, logins, team, member and project changes recorded in `audit_log` |

## Known limits

- The rate limiter is in memory, so it is per instance. Move it to Redis before running several instances.
- The crawler checks DNS before each request, but a hostile DNS server could still change the answer between the check and the connection. Scans will run in a network-restricted sandbox from phase 2.

## Reporting a problem

Please open a private security advisory on this repository rather than a public issue.
