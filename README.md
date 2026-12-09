# Shipgate

Shipgate is an AI agent that grades web apps built by AI app builders before they ship. It scores **security**, **code quality** and **deployment readiness**, and when a feature breaks it tells you which related features are likely to break too, how important the broken feature is, and what to fix first.

> Status: **Phase 1 of 7**. Accounts, teams, projects, tenant isolation, the hardened crawler and the deploy pipeline are done. Scanning and grading come next.

## What works today

- Sign up and sign in with email and password (Argon2id hashing, signed HttpOnly session cookie, CSRF protection, login rate limiting, "sign out everywhere").
- Teams with owner, admin and member roles; every new user gets a personal team.
- Projects: a GitHub repo plus an optional preview URL, per team.
- **Tenant isolation enforced by the database**: Postgres row-level security means one team can never read or change another team's data, even if an API query forgets a filter.
- A live-site crawler (ported from SitePulse) with an SSRF guard, TLS verification and hard limits. It will feed the scanner in phase 3.

## Architecture

```
Browser ──HTTPS──▶ FastAPI app ──▶ Postgres (row-level security per team)
                    │  serves the React web app from the same origin
                    └─ scanner/ (crawler today; static and dynamic checks next)
```

| Part | Tech |
| --- | --- |
| API | Python 3.13, FastAPI, SQLAlchemy 2, Alembic, psycopg 3 |
| Web | React 19, TypeScript, Vite |
| Database | Postgres 16 with row-level security |
| Deploy | One Docker image on Render; Postgres on Neon |
| CI | GitHub Actions: ruff, pytest against real Postgres, pip-audit, npm audit, gitleaks, Docker build |

### How tenant isolation works

1. Tables belong to the migration (owner) role.
2. At runtime every database connection switches to `shipgate_app`, a role that does not own the tables and cannot bypass row-level security.
3. Each request's transaction records the signed-in user in `app.user_id`.
4. Policies only expose rows of teams that user belongs to. Sign-up, login and team creation, which need to see rows first, go through small `SECURITY DEFINER` functions that check their own rules.

Tests prove it: `api/tests/test_isolation.py` queries the database directly as another user with no filter and gets nothing back.

## Run locally

### With Docker

```bash
export SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")
docker compose up --build
# open http://localhost:8000
```

### Without Docker

Needs Python 3.13, Node 22 and Postgres 16.

```bash
# 1. Database: an owner role that is NOT a superuser (superusers bypass row-level security)
psql -U postgres -c "CREATE ROLE shipgate_owner LOGIN PASSWORD 'change-me' CREATEROLE"
psql -U postgres -c "CREATE DATABASE shipgate OWNER shipgate_owner"

# 2. API
cd api
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp ../.env.example .env        # then edit DATABASE_URL and SECRET_KEY
alembic upgrade head
uvicorn app.main:app --reload  # http://localhost:8000/api/docs

# 3. Web (second terminal)
cd web && npm ci && npm run dev  # http://localhost:5173, proxies /api to :8000
```

### Tests

```bash
cd api
# Uses DATABASE_URL, default postgresql+psycopg://shipgate_owner:shipgate@localhost:5432/shipgate_test
pytest
ruff check . && ruff format --check .
```

## Deploy

1. Create a free Postgres database on [Neon](https://neon.tech) and copy its connection string.
2. On [Render](https://render.com), create a Blueprint from this repo (it reads `render.yaml`).
3. Set `DATABASE_URL` to the Neon string and `ALLOWED_HOSTS` to your Render hostname. Render generates `SECRET_KEY`.
4. Each push to `main` redeploys. Migrations run on start.

## Security

See [SECURITY.md](SECURITY.md) for the controls in place and how to report a problem.

## Roadmap

| Phase | Output |
| --- | --- |
| 1. Skeleton (done) | Auth, teams, projects, row-level security, CI, deploy |
| 2. Static scan | Sandboxed repo scan: secrets, routes without auth, vulnerable dependencies, deploy-readiness checks, first report card |
| 3. Features and tests | Feature map, generated Playwright tests, live probes, per-feature grades |
| 4. Models | Fine-tuned secret and vulnerability classifiers; correlated-break predictor trained on mutation data |
| 5. Importance | Feature importance ranking and fix-priority lists |
| 6. Gate | GitHub pull request checks and regression re-runs |
| 7. Evaluation | Metrics against baselines, demo |
