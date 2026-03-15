# Demo Script

## 60-Second Version

1. Open the React frontend at `http://localhost:5173`.
2. Sign in as an analyst or admin.
3. Load a sample threat payload or upload a JSON file.
4. Run the analysis and show the structured output:
   - threat classification
   - mitigation plan
   - risk score
   - confidence metrics
5. Open the saved case history.
6. Add an analyst comment.
7. Download the Markdown or PDF report.
8. If needed, switch to the admin view and show user-role management.

## 3-Minute Walkthrough

### 1. Problem

Security teams often have fragmented evidence across logs, analyst notes, and threat descriptions. This project demonstrates how an AI-assisted workflow can accelerate initial triage while keeping outputs structured and reviewable.

### 2. Input

Show one of the bundled sample files:

- `samples/suspicious_dns_log.json`
- `samples/ransomware_lateral_movement.json`

Explain that the service accepts threat descriptions plus normalized network events, and can also ingest uploads.

### 3. Analysis Flow

Explain the pipeline briefly:

- retrieval enriches the case with ATT&CK-style context
- specialized agents handle classification, mitigation, scoring, and validation
- outputs are structured and persisted
- confidence metrics help indicate reliability

### 4. Collaboration

Show:

- analyst login
- saved cases
- case comments
- PDF/Markdown export

### 5. Production Readiness

Call out:

- JWT authentication
- admin and analyst roles
- Postgres support
- Docker Compose
- Render blueprint
- GitHub Actions CI

## Good Interview Sound Bites

- “I wanted this to be more than a prompt demo, so I built the surrounding product surface too: auth, persistence, exports, deployment, and testing.”
- “I used structured outputs and validation because they make LLM behavior easier to store, render, and evaluate.”
- “I kept local development lightweight with SQLite fallback, but production-ready deployment uses Postgres.”
