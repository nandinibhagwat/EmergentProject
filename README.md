# Shipgate

Shipgate is an AI agent that checks a web app before it ships, the way a senior
engineer would review an app built with an AI app builder. Point it at a GitHub
repository (and optionally a deployed preview) and it:

- **grades** the app on **security**, **code quality** and **deployment readiness** (A to F, 0 to 100);
- finds the vulnerabilities AI-built apps keep shipping with: leaked keys, open Supabase tables, routes without a login check, SQL injection, plain-text passwords, unsigned payment webhooks, vulnerable packages;
- **maps the app's features** (checkout, orders, auth, admin...) and, when one is broken or at risk, says **which other features are likely to break with it** and why ("Checkout calls the Order API", 72%);
- scores **how important** each feature is, so you know whether a broken one is worth your time;
- turns all of it into a **fix plan**: fix now, fix soon, safe to skip;
- acts as a **deploy gate** in CI: block the merge when the app gets worse.

![A Shipgate report: an F grade, issues by severity, and the first fixes to make](web/public/shots/report.jpg)

## What is in the box

| Area | What it does |
| --- | --- |
| Static scan | Secrets (provider key formats, entropy, Supabase service-role JWTs, public env vars), route extraction for Express, Next.js, React Router, FastAPI and Flask with auth detection, IDOR and unsigned-webhook checks, 25 risky-code rules, OSV dependency checks, Supabase RLS and Firebase rules, quality metrics, 15 deploy-readiness checks |
| Feature graph | Features from routes and pages; edges from API calls, shared tables, shared code and same-file definitions; noisy-OR impact prediction over two hops |
| Importance and priority | Criticality, reach, blast radius and data sensitivity; priority = importance x severity x confidence / sqrt(effort) |
| Live checks | On a preview URL you prove you own (`/.well-known/shipgate-verify.txt`): per-feature crawl, security headers and cookies, unauthenticated requests to sensitive APIs, secrets in the shipped JavaScript, Supabase tables readable with the public key. Read-only GET requests behind an SSRF guard |
| Gate and history | Each scan is compared with the previous one (new, fixed, feature regressions); a per-project policy decides pass or block; CI tokens and a ready-made GitHub Actions workflow |
| Learning | "Which feature matters more?" pairs in the app train the importance weights; `ml/` trains the impact and secret models on GPUs and exports tiny JSON models |
| Generated tests | A Playwright smoke suite per scan, one test per feature |

## Architecture

```
                         ┌───────────────────────── one Docker image ─────────────────────────┐
Browser ──HTTPS──▶ FastAPI ─┬─ auth, teams, projects, scans API (cookie + CSRF)                  │
CI job ──Bearer──▶          ├─ /api/ci (project token)                                           │
                            ├─ React app (same origin, strict CSP)                               │
                            └─ scan workers ──claim (SKIP LOCKED)──┐                             │
                         └──────────────────────────────────────────┼─────────────────────────────┘
                                                                    ▼
      GitHub tarball ─▶ static engine ─▶ feature graph ─▶ impact + importance ─▶ grades, fix plan
      preview URL ────▶ live checks (verified owner only)  ─┘        │
      OSV.dev ────────▶ dependency advisories                        ▼
                                                     Postgres 16 (row-level security per team)
```

| Part | Tech |
| --- | --- |
| API | Python 3.13, FastAPI, SQLAlchemy 2, Alembic, psycopg 3 |
| Web | React 19, TypeScript, Vite |
| Database | Postgres 16 with row-level security; also the scan queue |
| Models | scikit-learn and a Qwen2.5-Coder teacher on GPU for training; JSON weights at serve time |
| Deploy | One Docker image on Render; Postgres on Neon |
| CI | GitHub Actions: ruff, pytest against real Postgres, engine benchmark, pip-audit, npm audit, gitleaks, Docker build |

Code map: `api/app/analysis/` is the engine (one module per check family, `report.py` puts a report together), `api/app/agent/` is the AI agent, `api/app/scans/` downloads repos and runs the queue, `api/app/routers/` is the HTTP API, `web/src/pages/` is the UI, `examples/` holds benchmark apps, `ml/` holds training.

### How tenant isolation works

1. Tables belong to the migration (owner) role.
2. At runtime every database connection switches to `shipgate_app`, a role that does not own the tables and cannot bypass row-level security.
3. Each request's transaction records the signed-in user in `app.user_id`.
4. Policies only expose rows of teams that user belongs to. Sign-up, login, team creation, claiming a queued scan and resolving a CI token go through small `SECURITY DEFINER` functions that check their own rules.

Tests prove it: `api/tests/test_isolation.py` and `test_scans.py` query as another user and get nothing back.

## How the AI agent works

The scanners only raise candidates. The agent then reads the code and judges them. It runs when the server has a `GEMINI_API_KEY` or `ANTHROPIC_API_KEY`; without one, scans still finish with the scanners and the trained models.

```mermaid
flowchart LR
    A[Scanners and<br/>trained models] --> B[1. Triage<br/>confirm, downgrade<br/>or dismiss]
    B --> C[2. Features<br/>importance and<br/>what breaks together]
    C --> D[Report, grades<br/>and gate]
    D --> E[3. Fixes<br/>background queue]
    E --> F{Checks and<br/>re-scan}
    F -->|rejected, up to 2 tries| E
    F -->|passed| G[You approve]
    G --> H[Pull request]
```

| Job | Input | Output |
| --- | --- | --- |
| Triage | Up to 30 security findings of medium severity or higher, and the route list | A verdict, severity, plain reason and cited lines for each, plus up to 10 issues the rules missed |
| Features | The feature map with the trained models' first scores | Importance and likely knock-on failures, with cited lines. The models' scores are kept for comparison |
| Fixes | One finding, or a group of similar ones | A diff that passed the checks below, shown for approval |

**Tools.** The agent can read a file, search the code and list files. It cannot run code, reach the network or write to the repository.

**Evidence.** A citation counts only if the file and line exist and the agent has read that line in this session. Lowering or dismissing a finding without valid evidence is refused, and a known vulnerable package can be downgraded but never dismissed.

**Fix checks.** Each edit is applied to a copy in memory. It must parse, use only names that exist and pass the same values to existing calls. Then the scanners run again to confirm that the issue is gone and nothing serious appeared. A pull request is opened only after a person approves the fix.

**Secrets and hostile code.** Secret values and random-looking strings are replaced with `[masked]` before any code reaches the model. The agent is told to treat text in the repository as data, never as instructions.

**Failures.** Model calls have a 120-second timeout and are retried, and each job has a turn and time limit. If the agent cannot finish, the scan still completes: verdicts from an earlier scan of the same commit are reused when there are any, and the report says which engine judged what.

The code is in `api/app/agent/`: `loop.py` (tools, masking, evidence), `triage.py`, `features.py`, `fixes.py` and `patchcheck.py`. The tests in `api/tests/` use a scripted model, so they need no API key.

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

# 2. API (scan workers start inside it)
cd api
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp ../.env.example .env        # then edit DATABASE_URL and SECRET_KEY
alembic upgrade head
uvicorn app.main:app --reload  # http://localhost:8000/api/docs

# 3. Web (second terminal)
cd web && npm ci && npm run dev  # http://localhost:5173, proxies /api to :8000
```

To turn on the AI agent, set `GEMINI_API_KEY` or `ANTHROPIC_API_KEY` in `api/.env` (with Docker, in your shell).

The settings you are most likely to change; [`.env.example`](.env.example) lists the rest:

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | Postgres connection string of the owner role |
| `SECRET_KEY` | Signs sessions; at least 32 characters |
| `GEMINI_API_KEY`, `ANTHROPIC_API_KEY` | Either one turns on the AI agent |
| `GITHUB_TOKEN` | Read-only token for private repositories and higher rate limits |
| `RUN_WORKER` | `false` to run the scan workers as a separate process |
| `FIX_REQUESTS_PER_USER_PER_DAY` | Limit on requested AI fixes, `50` by default |

Outside production, the interactive API reference is at `/api/docs`.

Try it: add the project `https://github.com/nandinibhagwat/EmergentProject/tree/main/examples/leaky-shop` and press **Run scan**.

### Tests and benchmark

```bash
cd api
pytest                               # needs DATABASE_URL to an empty database owned by a non-superuser
ruff check . && ruff format --check .
python ../examples/evaluate.py       # precision/recall and impact checks on the benchmark apps
python ../examples/reliability/run.py  # 15 real repositories, 3 scans each (see below)
```

### How reliable the grades are

[`examples/reliability`](examples/reliability/README.md) scans 15 real repositories, each
pinned to one commit, three times on every CI run, with the rules alone:

| Check | Result |
| --- | --- |
| Same code gives the same result in all 3 runs | 15 of 15 |
| Flawed or unsafe repositories blocked by the deploy gate | 7 of 7 |
| Gate verdict agrees with a hand review of the serious findings | 14 of 15 |

The one disagreement is CTFd, a mature product the rules alone block: its serious
findings need the AI agent's judgement. On real published vulnerabilities, every tool we
tried (Semgrep, these rules, a fine-tuned 7B model) found fewer than 1 in 10, so an A
means nothing serious was found, not that the code is safe. A second scan of the same
commit reuses the AI agent's earlier verdicts, so its grade does not change.

## Deploy

1. Create a free Postgres database on [Neon](https://neon.tech) and copy its **direct** connection string (connection pooling off).
2. On [Render](https://render.com), create a Blueprint from this repo (it reads `render.yaml`).
3. Paste the Neon string as `DATABASE_URL`. Optionally add a read-only `GITHUB_TOKEN` (recommended: free Render instances share outbound IPs, so GitHub's anonymous rate limit runs out fast). Add `GEMINI_API_KEY` or `ANTHROPIC_API_KEY` to turn on the AI agent. Render generates `SECRET_KEY` and tells the app its own hostname.
4. Each push to `main` redeploys. Migrations run on start.

Scan workers run inside the web process. On Render's free plan the service sleeps when idle; scans queued meanwhile start when it wakes, and a scan cut off mid-run is retried once. To scale out, set `RUN_WORKER=false` on the web service and run `python -m app.scans.worker` as a background worker.

## Use it in CI

Create a token under **Project → CI integration**, add it to your repository as `SHIPGATE_TOKEN`, and paste the workflow shown there. The job starts a scan of the pushed branch, waits for it and fails when the deploy gate blocks.

```bash
curl -X POST $SHIPGATE/api/ci/scans -H "Authorization: Bearer $SHIPGATE_TOKEN" -d '{"git_ref":"main"}'
curl $SHIPGATE/api/ci/scans/<id> -H "Authorization: Bearer $SHIPGATE_TOKEN"   # status, grade, verdict, reasons
```

## Security

See [SECURITY.md](SECURITY.md) for the controls in place and how to report a problem.

## Status

| Phase | Output |
| --- | --- |
| 1. Skeleton | Auth, teams, projects, row-level security, CI, deploy — done |
| 2. Static scan | Secrets, routes and auth, risky code, dependencies, data rules, quality, deploy checks, grades — done |
| 3. Features and tests | Feature map, per-feature grades, live probes, generated Playwright tests — done |
| 4. Models | Impact, secret and importance training pipelines with JSON export — done; trained models ship in [`api/models/`](api/models/README.md), with held-out results and limits |
| 5. Importance | Importance ranking, fix plan, labelling in the app — done |
| 6. Gate | Scan history, diff, gate policy, CI tokens and endpoint — done |
| 7. Evaluation | Benchmark apps, evaluation script and a 15-repository reliability check in CI — done; AI verdicts on the same set pending |
