# AI-Powered Cybersecurity Threat Analyzer Agent

![Python](https://img.shields.io/badge/python-3.11%2B-1f6feb)
![FastAPI](https://img.shields.io/badge/api-FastAPI-a64a1f)
![React](https://img.shields.io/badge/frontend-React-d17b49)
![Postgres](https://img.shields.io/badge/database-Postgres-6c8a8b)
![Docker](https://img.shields.io/badge/deploy-Docker%20Compose-4f6d7a)

A multi-agent cybersecurity analysis service that uses OpenAI models to inspect network logs and threat descriptions, classify threats, recommend mitigations, assign risk scores, and validate outputs with confidence metrics.

![Portfolio Preview](docs/portfolio-preview.svg)

## Features

- Multi-agent reasoning pipeline with orchestrator, classifier, mitigation, scoring, and validator agents
- Structured JSON outputs using Pydantic schemas
- Confidence scoring based on evidence coverage, validation quality, and cross-agent agreement
- Local retrieval layer for MITRE ATT&CK mappings and response playbooks
- FastAPI endpoint for app integration and a CLI for local testing
- Sample network log payloads for quick demos
- Offline heuristic fallback when `OPENAI_API_KEY` is not configured

## Showcase

### App Preview

![App Preview](docs/portfolio-preview.svg)

### Architecture

![Architecture](docs/architecture.svg)

## Repo Extras

- [Project Summary](c:/Users/sushi/OneDrive/Desktop/projects/PROJECT_SUMMARY.md)
- [Demo Script](c:/Users/sushi/OneDrive/Desktop/projects/DEMO_SCRIPT.md)
- [Deployment Guide](c:/Users/sushi/OneDrive/Desktop/projects/DEPLOYMENT.md)
- [GitHub Metadata Copy](c:/Users/sushi/OneDrive/Desktop/projects/GITHUB_METADATA.md)

## Architecture

1. `RetrievalLayer` enriches network activity with ATT&CK-style context and mitigation playbooks.
2. `ThreatOrchestrator` delegates work across specialized agents.
3. `ThreatClassifierAgent` identifies likely threat families, severity, indicators, and reasoning.
4. `MitigationAgent` produces containment and remediation steps.
5. `RiskScoringAgent` assigns a calibrated risk score and business impact summary.
6. `ValidationAgent` checks unsupported claims, evidence sufficiency, and output consistency.

## Setup

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
Copy-Item .env.example .env
uvicorn threat_analyzer.main:app --reload
```

You can also install it as a local package:

```powershell
pip install -e .
uvicorn threat_analyzer.main:app --reload
```

For tests and local development extras:

```powershell
pip install -e .[dev]
pytest
```

To apply or inspect database migrations manually:

```powershell
python -m threat_analyzer.migrations
```

## Environment Variables

```env
OPENAI_API_KEY=your_api_key_here
OPENAI_MODEL=gpt-5.4
OPENAI_FAST_MODEL=gpt-5-mini
OPENAI_REASONING_EFFORT=medium
THREAT_ANALYZER_MAX_EVIDENCE_ITEMS=6
THREAT_ANALYZER_API_TOKEN=
DATABASE_URL=
THREAT_ANALYZER_DB_PATH=data/threat_analyzer.db
THREAT_ANALYZER_REQUIRE_AUTH=false
THREAT_ANALYZER_ADMIN_USERNAME=admin
THREAT_ANALYZER_ADMIN_PASSWORD=change-me-now
THREAT_ANALYZER_ADMIN_FULL_NAME=Platform Admin
THREAT_ANALYZER_JWT_SECRET=replace-this-secret
THREAT_ANALYZER_JWT_EXPIRE_MINUTES=480
```

Use a long random value for `THREAT_ANALYZER_JWT_SECRET` in any real environment. A 32-byte-or-longer secret is strongly recommended.

## API Usage

```powershell
Invoke-RestMethod -Method Post `
  -Uri http://localhost:8000/analyze `
  -ContentType 'application/json' `
  -InFile .\samples\suspicious_dns_log.json
```

## CLI Usage

```powershell
python -m threat_analyzer.cli --input .\samples\suspicious_dns_log.json
```

If you install the package with `pip install -e .`, you can also run:

```powershell
python -m threat_analyzer.cli --input .\samples\ransomware_lateral_movement.json
```

## Dashboard

Once the API is running, open `http://localhost:8000` to use the built-in dashboard. It lets you load a sample case, paste JSON input, and inspect structured output without Postman or curl.

If you configure `THREAT_ANALYZER_API_TOKEN`, enter the same token in the dashboard before making requests. You can also register and sign in with an analyst account directly from the dashboard.

The dashboard also supports:

- uploading `.json` or `.csv` files for immediate analysis
- browsing saved cases from SQLite history
- adding analyst comments to any saved case
- downloading Markdown or PDF reports for the currently selected case

## Persistence

Every analysis is saved to the configured database. Use:

- `DATABASE_URL` for Postgres
- `THREAT_ANALYZER_DB_PATH` for local SQLite fallback

If `DATABASE_URL` is set, the backend prefers Postgres automatically. The API includes:

- `GET /cases` to list recent saved analyses
- `GET /cases/{case_id}` to fetch one saved analysis
- `GET /cases/{case_id}/report` to export a Markdown report
- `GET /cases/{case_id}/report.pdf` to export a PDF report

Saved cases also appear in the dashboard history panel.

## Upload Format

`POST /upload` accepts:

- `.json` files matching the `ThreatAnalysisRequest` schema
- `.csv` files with columns such as `case_id`, `organization`, `threat_description`, `timestamp`, `source_ip`, `destination_ip`, `destination_domain`, `protocol`, `destination_port`, `action`, `bytes_sent`, `bytes_received`, `user`, `process_name`, `event_description`, and `raw_log`

Each CSV row becomes one `network_event`.

## Comments

The API also supports case collaboration:

- `GET /cases/{case_id}/comments`
- `POST /cases/{case_id}/comments`

Use this to store analyst triage notes, escalation updates, and investigation breadcrumbs alongside the saved analysis. Creating comments now uses the signed-in analyst identity.

## Auth

The app now supports analyst accounts with JWT-based login:

- `POST /auth/register`
- `POST /auth/login`
- `GET /auth/me`
- `POST /auth/logout`

If `THREAT_ANALYZER_REQUIRE_AUTH=true`, API access requires either:

- a signed-in analyst JWT using `Authorization: Bearer <token>`
- or the admin-style `x-api-token` header when `THREAT_ANALYZER_API_TOKEN` is configured

Leave `THREAT_ANALYZER_REQUIRE_AUTH=false` to keep the API open during local development while still allowing analyst sign-in for comments and attribution.

## Roles

Users now have one of two roles:

- `analyst`: can sign in, analyze cases, upload files, and add comments
- `admin`: can do everything an analyst can do, plus list users, change roles, and delete saved cases

On first run, the app bootstraps an admin account from:

- `THREAT_ANALYZER_ADMIN_USERNAME`
- `THREAT_ANALYZER_ADMIN_PASSWORD`
- `THREAT_ANALYZER_ADMIN_FULL_NAME`

Change the default admin password before using the project beyond local development.

## Docker

Build and run the container:

```powershell
docker build -t threat-analyzer .
docker run --rm -p 8000:8000 --env-file .env threat-analyzer
```

If you want to use the offline fallback only, you can omit `--env-file .env`.

## Docker Compose

Run the backend, React frontend, and a persistent Docker volume together:

```powershell
docker compose up --build
```

This starts:

- FastAPI backend on `http://localhost:8000`
- React frontend on `http://localhost:5173` served by Nginx
- Postgres on `http://localhost:5432`
- named Docker volumes for both app data and Postgres storage

## PDF Export

PDF reports are generated with `reportlab` and are available from both the dashboard and the `GET /cases/{case_id}/report.pdf` endpoint.

## React Frontend

A separate React frontend is included in [frontend/package.json](c:/Users/sushi/OneDrive/Desktop/projects/frontend/package.json). It uses the same backend APIs for auth, case analysis, uploads, comments, reports, and admin role management.

Run it with:

```powershell
cd frontend
npm install
npm run dev
```

The Vite dev server proxies requests to `http://localhost:8000`, so start the FastAPI backend first.

When using Docker Compose, the frontend container proxies API traffic to the backend service automatically.

## Database Migrations

The project now uses a lightweight built-in migration runner in [migrations.py](c:/Users/sushi/OneDrive/Desktop/projects/src/threat_analyzer/migrations.py). Migrations are applied automatically when the backend repository initializes, and the applied set is tracked in the `schema_migrations` table.

Current migration coverage includes:

- initial schema creation
- user roles
- JWT revocation storage

## Render Deployment

A Render blueprint is included in [render.yaml](c:/Users/sushi/OneDrive/Desktop/projects/render.yaml). It provisions:

- a managed Postgres database
- a Python backend service
- a static React frontend service

The backend service runs migrations during `preDeployCommand` and uses the managed database connection string through `DATABASE_URL`.

## CI/CD

GitHub Actions CI is configured in [ci.yml](c:/Users/sushi/OneDrive/Desktop/projects/.github/workflows/ci.yml). It currently:

- installs backend dependencies
- runs `pytest`
- installs frontend dependencies with the lockfile
- runs the React production build
- exercises API integration flows through FastAPI `TestClient`

## Relevant OpenAI Docs

- Responses API: https://platform.openai.com/docs/guides/responses
- Structured Outputs: https://platform.openai.com/docs/guides/structured-outputs/introduction
- Agents SDK: https://platform.openai.com/docs/guides/agents-sdk/
- Model selection: https://developers.openai.com/api/docs/models
