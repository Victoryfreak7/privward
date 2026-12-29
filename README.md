# PrivWard

> **Status:** Phase 1, Milestone 1.1 (Scanner scaffold & tool spike) — **scanning rules are not implemented yet.**

Developer-focused privacy engineering and security checks tailored for India's Digital Personal Data Protection Act, 2023 (DPDP Act) and DPDP Rules, 2025.

> **Legal Disclaimer:** PrivWard is an engineering tool, not legal advice or a compliance certification product.

## Planning Docs (Phase 0)

- [Project Plan & PRD](docs/PROJECT_PLAN.md)
- [Competitive Analysis](docs/COMPETITIVE_ANALYSIS.md)
- [Tech Stack & Feasibility](docs/TECH_STACK.md)
- [DPDP Rule Catalogue & Schemas](docs/RULE_CATALOGUE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md)

## Local Setup (Milestone 1.1)

Requires [`uv`](https://docs.astral.sh/uv/) (Python 3.12 pinned automatically for Checkov compatibility).

```bash
cd packages/scanner
uv sync --dev
uv run privward --help
uv run privward version
uv run pytest
```
