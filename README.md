# PrivWard

> **Privacy and security checks that developers can actually fix.**  
> **Status:** Phases 1–4 built (offline CLI scanner `PW001`–`PW006`, versioned DPDP engineering catalogue, SARIF 2.1.0 / Markdown / JSON / Terminal reports, hardened Dockerfile, GitHub Action, CI workflow, opt-in AI remediation + isolated patch validator). **Hosted SaaS (Phase 5) is not implemented yet.**

> **Legal Disclaimer:** PrivWard is a developer privacy-engineering and security tool, **not** legal advice or a DPDP compliance certification product. All statutory mappings in `rules/dpdp/` are engineering review references pending review by qualified Indian counsel.

## What Works Today

- **Offline multi-engine scanner (`privward scan <path>`):**
  - `PW001` — Potential personal data exposure in logs (Python, JS/TS via Opengrep `--taint-intrafile`)
  - `PW002` — Potential personal data in browser storage (`localStorage` / `sessionStorage`)
  - `PW003` — Suspicious personal data flow to analytics/telemetry SDKs (marked `needs_runtime_check`)
  - `PW004` — Insecure Terraform AWS S3/IAM configurations (Checkov `3.4.20`, offline)
  - `PW005` — Exposed secrets/credentials (Gitleaks `8.30.1`, `not_dpdp_specific`, redacted)
  - `PW006` — Repository-level privacy inventory validator (`.privward.yaml`, advisory only)
- **Versioned DPDP Engineering Rule Catalogue (`privward rules list`):** `rules/dpdp/v2026.12/catalogue.yaml` tracks statutory provisions, official portal references, effective dates (`2027-05-13`), commencement statuses, and legal certainty levels separately from scanner detectors.
- **Defense-in-depth redaction:** Verhoeff checksum validation for Aadhaar literals, valid-holder-code PAN, `+91`-prefixed Indian mobiles, and full secret scrubbing prior to any report output.
- **Output formats:** `--format terminal|json|sarif|markdown` (`SARIF 2.1.0` for GitHub Code Scanning).
- **CI & Container:** Hardened non-root `Dockerfile`, SHA-256-verified `scripts/install_tools.sh`, Docker-based GitHub Action (`integrations/github-action/action.yml`), and `.github/workflows/ci.yml` (verified green on GitHub Actions).
- **Opt-in AI Remediation & Verified Patch Loop (`privward remediate`):** Vendor-neutral BYO-key LLM abstraction (`openai`, `anthropic`, `gemini`, stdlib HTTPS only), random-nonce XML fencing against indirect prompt injection, strict Pydantic JSON output (no invented legal citations), pure-Python single-file diff validator, disposable temp workspace, syntax check, scrubbed-env test hook, and targeted before/after rescan. **Never auto-merges.**

## Quick Start (Local)

Requires [`uv`](https://docs.astral.sh/uv/) (Python 3.12 pinned automatically).

```bash
# 1. Install pinned SHA-256-verified scanner engines (Opengrep v2.2.0, Gitleaks 8.30.1, Checkov 3.4.20)
bash scripts/install_tools.sh

# 2. Install scanner CLI
cd packages/scanner
uv sync --dev

# 3. Run scans
uv run privward rules list
uv run privward scan ../../fixtures/vulnerable-python
uv run privward scan ../../fixtures/vulnerable-nextjs --format sarif --output out.sarif --fail-on medium
uv run privward scan ../../fixtures/terraform-examples/insecure
```

## Known Limitations

- Single-file cross-function taint analysis (`--taint-intrafile`) is enabled; **cross-file taint tracking** is deferred.
- Gitleaks scans raw literals, not runtime string concatenation (`"ghp_" + "..."`).
- Primary Gazette PDF SHA-256 checksums (`rules/dpdp/sources.yaml`) and companion Rule clause under Section 12 remain pending primary PDF verification.
- Benchmark harness (`scripts/eval_fixtures.py`) currently covers small synthetic fixtures only — real-world OSS repo benchmarks are next.
- AI-assisted remediation uses BYO API keys (dry-run by default via `--confirm-send` opt-in); hosted managed AI quotas and SaaS dashboard (Phase 5) are not yet built.
- For untrusted third-party repositories, optional `test_command` hooks in `validate_patch()` must run inside a `--network=none` non-root container rather than directly on a developer host.

## Documentation

- [Project Plan & PRD](docs/PROJECT_PLAN.md)
- [Competitive Analysis](docs/COMPETITIVE_ANALYSIS.md)
- [Tech Stack & Feasibility](docs/TECH_STACK.md)
- [ADR-001: Scanner Engine Selection](docs/ADR-001-scanner-engines.md)
- [DPDP Rule Catalogue & Schemas](docs/RULE_CATALOGUE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md)
- [Security Policy](SECURITY.md)
