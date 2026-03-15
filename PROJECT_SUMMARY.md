# Project Summary

## One-Line Pitch

AI-powered cybersecurity threat analyzer that ingests network evidence, applies multi-agent reasoning, persists investigations, and supports analyst/admin workflows with JWT auth, reports, and production deployment tooling.

## GitHub Summary

This project is a full-stack cybersecurity analysis platform built around an LLM-driven threat triage workflow. It accepts network logs and threat descriptions, enriches them with ATT&CK-style context, generates structured threat classifications and mitigation plans, assigns calibrated risk scores, and validates output quality with confidence metrics. The platform includes analyst accounts, admin role management, Markdown/PDF report export, Postgres persistence, Docker Compose support, Render deployment config, and CI-backed integration tests.

## Resume Version

### Option A

- Built a full-stack AI-powered cybersecurity threat analyzer using FastAPI, React, JWT auth, and Postgres
- Implemented a multi-agent LLM workflow for threat classification, mitigation planning, risk scoring, and structured validation
- Added analyst/admin role-based access, case history, report export, Docker deployment, Render configuration, and CI-backed integration testing

### Option B

- Developed an LLM-based cybersecurity threat analysis platform to process network logs, classify threats, recommend mitigations, and score risk
- Designed multi-agent reasoning and validation workflows with structured outputs, confidence metrics, and retrieval-based enrichment
- Productionized the system with React UI, JWT authentication, Postgres persistence, Docker Compose, Render deployment, and GitHub Actions CI

## Interview Talking Points

- Why multi-agent instead of one prompt:
  Separating classification, mitigation, scoring, and validation made the outputs easier to constrain, evaluate, and improve independently.

- Why structured outputs:
  They made the system much easier to validate, persist, render in the UI, and test automatically.

- Why both SQLite and Postgres:
  SQLite keeps local development friction low; Postgres makes deployment and multi-user persistence much more realistic.

- What makes it production-leaning:
  JWT auth, RBAC, deployment config, CI, report export, migration support, and containerized services make it more than a demo script.

## Suggested Repo Subtitle

Full-stack AI SOC assistant for threat triage, analyst workflows, and production-ready deployment.
