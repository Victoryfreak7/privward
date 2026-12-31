# PrivWard Documentation Index

Start here instead of scrolling through every file alphabetically.

---

## Start Here & Demo
- [Demo & Launch Guide](DEMO_AND_LAUNCH.md) — 2-minute offline demo script, launch drafts, CV bullets, and honesty checklist
- [Evaluation & OSS Benchmarks](EVALUATION.md) — synthetic fixtures vs. in-sample vs. out-of-sample OSS results + `PW006-06` notes
- [Testing Guide](TESTING.md) — exact CI commands for scanner, API, web, Terraform/Checkov, and secret scanning

## Architecture & Engineering
- [Architecture](ARCHITECTURE.md) — modular monolith overview, diagrams, data plane vs. control plane
- [API Reference](API.md) — implemented FastAPI endpoints, auth/RBAC, webhooks, draft-PR preview
- [Database Schema](DATABASE_SCHEMA.md) — 15 SQLAlchemy models, Alembic migrations, Postgres RLS & role SQL
- [Deployment Guide](DEPLOYMENT.md) — local Docker Compose, Vercel web preview, AWS Terraform baseline & cost notes
- [Tech Stack & Feasibility](TECH_STACK.md) — language, framework, and engine choices
- [ADR-001: Scanner Engines](ADR-001-scanner-engines.md) — why Opengrep `v2.2.0` was chosen over Semgrep CE

## Security & Legal References
- [Threat Model](THREAT_MODEL.md) — `T01`–`T15` threats & mitigations (prompt injection, sandboxing, multi-tenancy)
- [DPDP Rule Catalogue](RULE_CATALOGUE.md) — schemas, separation of concerns, and verified MeitY PDF summary
- Root security policy: [../SECURITY.md](../SECURITY.md)

## Product Planning
- [Project Plan & PRD](PROJECT_PLAN.md) — problem statement, scope, MVP vs. post-MVP
- [Development Roadmap](DEVELOPMENT_ROADMAP.md) — phased milestones
- [Competitive Analysis](COMPETITIVE_ANALYSIS.md) — market positioning

---

> Contributing rules live at the repo root in [../CONTRIBUTING.md](../CONTRIBUTING.md), and release history is in [../CHANGELOG.md](../CHANGELOG.md).
