# cyber/cve

Extracts structured vulnerability data from a CVE description with a local language model:
CWE, affected products and all eight CVSS v3.1 base metrics (attack vector, attack complexity,
privileges required, user interaction, scope, confidentiality, integrity and availability impact),
so the base score is computed in full.

Everything runs locally: FastAPI, PostgreSQL, Ollama with `qwen3:1.7b` and `nomic-embed-text`. No data leaves the server.

## How it works

1. The description is turned into a vector with `nomic-embed-text`.
2. The 20 most similar CVEs are found among the known ones (68,791 from 2018–2022).
   If even the closest one is far away, the text is rejected as not a vulnerability description.
3. The model gets a detailed instruction, a reference list of common CWEs,
   5 similar CVEs as solved examples and the 5 most frequent CWEs of the neighbours as candidates.
4. The answer is forced into a JSON schema; the CWE can only be one of the candidates.
5. CVSS metrics come from the 10 nearest CVEs when at least 7 of them agree, otherwise from the model.
6. Product names are matched against a dictionary of NVD products (`linux-kernel` → `linux_kernel`).
7. Every answer has a confidence (how many neighbours agree) and a list of fields worth checking by hand.

Corrections sent by users are reviewed by an admin; approved ones are added to the examples,
so the service gets better without training. `scripts.sync_nvd` adds new CVEs from NVD the same way.

Every result can be downloaded as a PDF report: score and severity, what each CVSS metric means,
the weakness with its consequences and mitigations from the MITRE CWE catalogue, affected products with
the version to upgrade past, similar known CVEs, a priority with a patch timeline and what to check by hand.
The report is built from the result, the model is not called again.

Requests to Ollama and NVD are repeated automatically on temporary errors.

## Project structure

Three parts that depend on each other in one direction only: `server` and `desktop` use `engine`; `engine` knows
nothing about them.

```
engine/                  the extraction pipeline, shared by the site and the Mac app (no web framework, no database)
  config.py                prompt, models, retrieval and voting settings, NVD settings
  exceptions.py            errors the pipeline raises (AppError, LLM errors, CVE not found)
  llm_service.py           prompt, Ollama call, JSON schema, voting and product normalization
  retrieval.py             nearest CVEs from the example index
  knowledge.py             CWE and product dictionaries
  cve_service.py           NVD parsing
  report_service.py        CVSS score, vector and the PDF report
  http.py                  HTTP session with retries
  knowledge/               CWE names, details and reference, NVD product dictionary

server/                  the web service (FastAPI, PostgreSQL)
  api/                     routers (auth, user, chats, jobs, admin, tester, downloads); api.py builds the app
  services/                users, chats, batch jobs, feedback, audit, analytics, e-mail, billing
  core/                    security, rate limits, metrics, logging, system monitor
  db/                      SQLAlchemy models, database setup, Alembic migrations (run on start)
  schemas/                 request models
  config.py, exceptions.py settings and errors of the service
  frontend/                static pages: welcome, login, extractor, batch, account, admin, 404/500
  Dockerfile, alembic.ini, requirements.txt, requirements-dev.txt

desktop/                 the Mac app (llama.cpp, own UI, uses only engine); see desktop/README.md

scripts/                 offline tools, run from the project root as `python -m scripts.<name>`
  build_dataset.py         NVD → train / valid / test sets
  build_knowledge.py       dictionaries and the example index
  backfill_metrics.py      fill attack complexity and scope in the index
  sync_nvd.py              add new CVEs to the index
  evaluate.py              score a setup on a set; results go to data/eval/
  publish_accuracy.py      write the accuracy numbers the welcome page shows
  import_json.py           one-time move of old JSON state into the database

tests/                   pytest; they do not call the model
docs/                    model-history.md (how the accuracy was reached), database.svg, desktop-app-plan.md
data/                    not code, not in git
  nvd/                     cached NVD downloads
  dataset/, dataset_1000/  train (2018–2022), valid (2023) and test (2024–2025) sets
  knowledge/               the example index (examples.jsonl + embeddings.npy)
  cwe/                     MITRE CWE catalogue (1000.csv)
  eval/                    runs of scripts/evaluate.py
  state/                   SQLite database and audit log when PostgreSQL is not configured
  downloads/               Mac app .dmg files
docker-compose.yml, pytest.ini, .env.example, index.md (the written report)
```

All commands run from the project root.

## Run with Docker

Requirements: Docker, about 4 GB of free disk space.

```bash
cp .env.example .env
docker compose run --rm tools scripts.build_dataset
docker compose run --rm tools scripts.build_knowledge
docker compose up -d --build
```

Before the first start set `SECRET_KEY` (any long random string), `ADMIN_PASSWORD` and `POSTGRES_PASSWORD` in `.env`.
The admin account is created on start and the database schema is migrated on every start. The first two commands are needed only once: they download
the NVD data and build the example index in `data/`. The first start also downloads the models.

A service that kept its state in JSON files (`data/users`, `data/state`) moves it into the database once:

```bash
docker compose run --rm tools scripts.import_json
```

An index built before attack complexity and scope were extracted gets them from the cached NVD data
(once; restart the API afterwards):

```bash
docker compose run --rm tools scripts.backfill_metrics
```

Keep the example index fresh:

```bash
docker compose run --rm tools scripts.sync_nvd --days 30
docker compose run --rm tools scripts.sync_nvd
```

The first command looks 30 days back, the next runs continue from the last sync. The API picks up the new index
without a restart. `--splits valid test` also adds the evaluation sets (they are always excluded during evaluation).

On macOS Ollama in Docker runs on CPU. To use Ollama installed on the host (with GPU):

```bash
OLLAMA_URL=http://host.docker.internal:11434/api/chat docker compose up -d --build api
```

## Pages

| Page | Who | |
|---|---|---|
| `/welcome.html` | everyone | what the service does |
| `/` | user | chat: paste a description or a CVE ID, get the answer (compared with the NVD for a CVE ID), correct it, download a PDF report; chats are kept on the server |
| `/batch.html` | Pro | up to 1000 descriptions from text or a `.txt`, `.csv`, `.json`, `.jsonl` file, CSV/JSON export |
| `/login.html`, `/reset.html` | everyone | sign in with username or e-mail, sign up with e-mail, reset a forgotten password |
| `/account.html` | user | plan and upgrade, e-mail, usage, API key, password, sign out other devices, two-factor sign-in, activity |
| `/admin.html` | admin | prompt tester, service status and metrics, users, audit log, review of corrections, analytics |

Light and dark theme, panels can be resized by dragging their edge, `?` shows the keyboard shortcuts.
In the prompt tester a CVE counts as *perfect* when its score is above 80 % (at least 9 of 10 fields right).

## API

Every endpoint except sign-in needs a session cookie or an API key in the `X-API-Key` header.
Full documentation with examples: http://localhost:8000/docs

| Endpoint | Who | |
|---|---|---|
| `POST /extract` | user | one description or a CVE ID (then the NVD values come back as `nvd`); with `chat_id` it is added to that chat |
| `GET /chats`, `GET`, `PATCH`, `DELETE /chats/{id}` | user | chat history |
| `POST /report`, `GET /jobs/{id}/items/{n}/report` | user | PDF report for a result |
| `POST /jobs`, `GET /jobs`, `GET /jobs/{id}`, `DELETE /jobs/{id}`, `GET /jobs/{id}/export` | user | background batches |
| `POST /feedback`, `GET /feedback` | user | corrections |
| `POST /auth/register`, `/login`, `/logout`, `GET /auth/me`, `/auth/me/activity` | user | account (sign-up needs an e-mail) |
| `GET /auth/verify-email`, `POST /auth/forgot`, `/auth/reset`, `/auth/me/email`, `/auth/me/email/verify` | user | e-mail confirmation, password reset |
| `POST /auth/me/sessions/end` | user | sign out on every other device |
| `GET /billing`, `POST /billing/checkout`, `/billing/portal`, `/billing/webhook` | user / Stripe | the Pro plan |
| `POST /auth/me/api-key`, `DELETE /auth/me/api-key`, `POST /auth/me/password`, `/auth/me/2fa/*` | user | security |
| `GET /auth/me/export`, `DELETE /auth/me` | user | download my data, delete my account |
| `GET /health`, `GET /ready` | everyone | the process is up / model, index and database are available |
| `GET /admin/metrics`, `/admin/users`, `/admin/audit?user=&action=`, `/admin/feedback` | admin | service |
| `GET /admin/analytics?days=7\|30\|90`, `/admin/system` | admin | site analytics, server load |
| `PATCH`, `DELETE /admin/users/{name}`, `POST /admin/users/{name}/reset-password` | admin | users |
| `POST /admin/feedback/{id}/approve`, `/reject` | admin | review |
| `GET /test/config`, `POST /test/run` | admin | prompt tester |

```bash
curl -X POST http://localhost:8000/extract -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"description": "SQL injection in the login form of Acme Shop 2.3.1 allows remote attackers to read the database."}'
```

Errors always come as `{"detail": "..."}`: 400 invalid input or not a vulnerability description, 401 not signed in,
403 admins only, 404 not found, 409 conflict, 422 validation, 429 rate or daily limit (with `Retry-After`),
502 NVD or model answer failed, 503 model unavailable.

## Security

Accounts are created with an e-mail address that has to be confirmed before the extractor can be used; forgotten
passwords are reset through a one-time link (stored only as a hash, valid for an hour). Passwords need at least
10 characters, must not be a common password or contain the username. Passwords are stored as PBKDF2 hashes and API keys as SHA-256 hashes. Sessions are signed HttpOnly cookies with
`SameSite=Strict`; changing the password, disabling an account or resetting it ends other sessions.
Optional two-factor sign-in with any authenticator app (TOTP); each code works only once. After an admin resets
a password the user is asked to choose a new one. After 5 wrong passwords an account is locked
for 15 minutes. Sign-in attempts and extractions are rate limited, each user has a daily limit, inputs are validated,
and security headers are set, including a Content Security Policy and cross-origin isolation; changes sent from another
site with the session cookie are refused. A user can sign out every other device. Sign-ins, failed sign-ins and
account changes are written to an audit log.

## Data

Accounts, API keys, daily usage, the audit log, chats with their extractions, batch jobs and corrections are kept in
PostgreSQL (`docs/database.svg` shows the tables). Without `DATABASE_URL` the service uses a SQLite file in `data/state`,
which is enough for local runs and tests. Migrations live in `server/db/migrations` and run on start; a new one is made with
`alembic -c server/alembic.ini revision --autogenerate -m "..."`. Unfinished jobs continue after a restart.

Outside the database: the example index and NVD data in `data/`, prompt-tester runs in the browser, rate limits and
server load samples in memory, sessions in signed cookies. Users can download everything the service keeps about them
and delete their account.

## Plans

| | Free | Pro, $10 a month |
|---|---|---|
| Extractions a day | `DAILY_QUOTA` (50) | `PRO_DAILY_QUOTA` (1000) |
| Chat history, PDF reports, API key, CVE-ID lookups | yes | yes |
| Batches of up to 1000 descriptions | no | yes |

Payments go through Stripe Checkout: create a monthly price of $10, set `STRIPE_SECRET_KEY`, `STRIPE_PRICE_ID` and
`STRIPE_WEBHOOK_SECRET`, and point a webhook at `/billing/webhook` with the events `checkout.session.completed` and
`customer.subscription.*`. Subscribers manage or cancel the plan in the Stripe portal from the Account page. Without
Stripe keys an admin switches users to Pro in the Service tab; admins have every Pro feature.

## Admin analytics

The Analytics tab shows, for the last 7, 30 or 90 days: users and active users, extractions, sign-ins and failed
sign-ins per day, the most active users, the most frequent actions, the severity of results and the most common CWEs.
Server load (CPU, memory, the service process, disk, the batch queue and requests per minute) is sampled every 10 s and
kept for an hour. Clicking a user or an action filters the list of user actions from the audit log.

## Logs

Every response has an `X-Request-ID` header (a valid incoming one is kept). In Docker logs are JSON lines with the
request id, method, path, status and time, so one request can be followed through the logs.

## Evaluation

```bash
docker compose run --rm tools scripts.evaluate --limit 100 --name my_run
```

Results are written to `data/eval/`. The test split contains CVEs from 2024–2025 that are not used as examples.
How the pipeline went from about 50% to 82% without training: `docs/model-history.md`.

A long run on a Mac (Ollama with Metal, about 8 s per CVE) over 1000 unseen CVEs, kept awake and published to the
welcome page when it ends:

```bash
.venv/bin/python -m scripts.build_dataset --eval-size 1000 --out-dir data/dataset_1000   # once, from data/nvd
nohup caffeinate -ims sh -c '.venv/bin/python -m scripts.evaluate --name night_1000 --dataset-dir data/dataset_1000 --limit 0 --resume && .venv/bin/python -m scripts.publish_accuracy night_1000' > data/eval/log_night_1000.txt 2>&1 &
```

`--resume` continues a run that stopped; while Ollama restarts the run waits instead of failing. `publish_accuracy`
writes `server/frontend/accuracy.json`, which section 02 of the welcome page shows (score, CVEs tested, share with 9–10
fields right, time per CVE, every field); without it the page keeps its built-in numbers.

## Development

```bash
python -m venv .venv
.venv/bin/pip install -r server/requirements-dev.txt
.venv/bin/python -m pytest -m "not network" --cov=app
.venv/bin/uvicorn server.api.api:app --reload
```

Tests do not call the model; it is checked with `scripts.evaluate` and the prompt tester.

## Desktop version

`desktop/` holds a separate Mac app for every Apple silicon MacBook (M1 through the MacBook Neo): no registration or
sign-in, paste one CVE description (or a CVE ID), or select text in any app and choose "Extract with cyber/cve" from
the right-click menu. It runs fully locally: the model, the example index and the CVE base are inside the app, and it
makes no network connections. Batches stay on the hosted service (Pro). How to build it: `desktop/README.md`; the plan:
`docs/desktop-app-plan.md`.

The welcome page offers it for download without an account (section "Mac app"). Publish a build by putting
`cyber-cve-<version>.dmg` and its `.sha256` from `desktop/dist/` into `data/downloads/`; the newest version is served.

| Endpoint | Who | |
|---|---|---|
| `GET /downloads/mac` | everyone | the latest version, size and SHA-256, or `available: false` |
| `GET /downloads/mac/<file>.dmg` | everyone | the `.dmg` itself (resumable) |

## Made with Claude

The project was built in collaboration with Claude:

- Claude Code helped develop and test the frontend.
- The 30-second intro video on the welcome page (`server/frontend/media/cve-lab-intro.mp4`) was made with Claude,
  including the 3D scene where the values are pulled out of a description and its original soundtrack.

## Configuration

| Variable | Default | |
|---|---|---|
| `NVD_API_KEY` | – | optional, faster NVD downloads |
| `OLLAMA_URL` | `http://ollama:11434/api/chat` | Ollama chat endpoint |
| `EMBED_MODEL` | `nomic-embed-text` | embedding model |
| `LLM_TIMEOUT` | `300` | seconds to wait for one model answer |
| `API_PORT` | `8000` | port on the host |
| `SECRET_KEY` | random on every start | signs session cookies |
| `DATABASE_URL` | SQLite in `data/state`; PostgreSQL in Docker | database |
| `DOWNLOADS_DIR` | `data/downloads` | the Mac app `.dmg` files offered on the welcome page |
| `POSTGRES_PASSWORD` | `cyber-local` | password of the Docker database |
| `PUBLIC_URL` | `http://localhost:8000` | address used in e-mail links and payment redirects |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_SSL` | – (`587`) | outgoing e-mail; without a host the links are written to the log |
| `REQUIRE_EMAIL_VERIFICATION` | `true` | a confirmed e-mail is needed to use the model |
| `STRIPE_SECRET_KEY`, `STRIPE_PRICE_ID`, `STRIPE_WEBHOOK_SECRET` | – | Pro subscriptions |
| `PRO_DAILY_QUOTA` | `1000` | extractions a day on Pro |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | – | admin account created on start |
| `RATE_LIMIT_PER_MINUTE` | `20` | extractions per user per minute |
| `DAILY_QUOTA` | `50` | extractions per user per day on Free, admins have no limit |
| `COOKIE_SECURE` | `false` | set `true` behind HTTPS, also turns on HSTS |
| `LOG_FORMAT` | `text`, `json` in Docker | log format |

Pipeline settings are in `engine/config.py`.
