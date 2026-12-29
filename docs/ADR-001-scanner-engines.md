# ADR-001: Primary Scanner Engine Selection (Milestone 1.1 Spike)

> **Date:** 2026-12-29  
> **Status:** Accepted  
> **Environment:** macOS arm64 · CPython 3.12.16 (via `uv`) · Local offline sandbox + controlled network check  
> **Scope:** Selecting pinned engines for `PW001`–`PW005` in PrivWard v0.1.

---

## Context

PrivWard needs three deterministic engines (wrapped behind adapters so they remain swappable):
1. **Code SAST (PW001–PW003):** Custom YAML + taint rules for Python, JS, TS, React, Next.js.
2. **IaC Scanner (PW004):** Terraform AWS S3 / IAM misconfigurations.
3. **Secret Scanner (PW005):** Fast credential/token detection with clean JSON output.

We benchmarked **Opengrep `v2.2.0`** directly against **Semgrep CE `1.190.0`** on an identical scratch rule (`pw001-spike.yaml`, `mode: taint`) and Python target (`sample_logs.py`) containing:
- **Case A (Line 9):** Intra-function flow (`email = user.email; logger.info(..., email)`)
- **Case B (Line 13):** Cross-function intra-file flow (`_emit_audit(user.email)` → `logger.info(..., value)`)
- **Case C (Line 23):** Safe boolean flag (`logger.info("email_verified=%s", True)`)

*(Scratch files live outside the repo; permanent evaluation fixtures arrive in Milestone 1.2.)*

---

## Measured Results

| Tool & Version | Install Method | Offline Sandbox Run | Case A (Intra-Func) | Case B (Cross-Func) | Case C (FP Check) | `extra.lines` Snippet | Telemetry / License Notes |
|---|---|---|---|---|---|---|---|
| **Opengrep `v2.2.0`** | GitHub Release binary (`osx_arm64`, SHA-256 verified) | **Pass** (0 errors) | **Caught** (line 9) | **Caught** with `--taint-intrafile` (line 13); missed without flag | **0 FP** | **Actual code line** | No `--metrics` flag; LGPL-2.1; supports `--enable-interfile` |
| **Semgrep CE `1.190.0`** | `uv tool install --python 3.12 semgrep` | **Crashed** (`ca-certs: empty trust anchors`) even with `--metrics=off` | **Caught** (line 9, outside sandbox) | **Missed** | **0 FP** | **`"requires login"`** *(unusable without login!)* | Proprietary Semgrep Rules License v1.0 trap; engine LGPL-2.1 |
| **Checkov `3.4.20`** | `uv tool install --python 3.12 checkov` | **Pass** (4.78s, `--skip-download`) | N/A | N/A | 7 S3 checks fired on bare `aws_s3_bucket` | Full resource metadata | Apache-2.0; Python 3.12 pin worked cleanly |
| **Gitleaks `8.30.1`** | `brew install gitleaks` | **Pass** (`2.01ms` via `gitleaks dir`) | N/A | N/A | Caught contiguous synthetic `github-pat` (line 2); missed `"ghp_" + "..."` concatenation | Raw `Match` & `Secret` keys present (**must redact!**) | MIT; use `gitleaks dir` / `gitleaks git` (`detect` deprecated); avoid `/dev/stdout` on macOS sandbox |

### Verified Checkov Rules Fired on Bare S3 Bucket
`CKV2_AWS_62`, `CKV2_AWS_6`, `CKV2_AWS_61`, `CKV_AWS_18`, `CKV_AWS_145`, `CKV_AWS_144`, `CKV_AWS_21`.

### Verified Opengrep Binary Supply-Chain Check
- Release: `v2.2.0` (`opengrep_osx_arm64`)
- Verified SHA-256: `d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618` (matched release metadata digest).

---

## Decision

1. **Adopt `Opengrep v2.2.0` (with `--taint-intrafile`) as PrivWard's primary SAST engine** behind `SastEngine` (`scanners/sast_adapter.py`).
   - Keep rules 100% original and Semgrep-YAML-compatible so an optional Semgrep adapter stays trivial later if a customer requires it.
   - Do **not** pass `--metrics=off` to Opengrep (unknown flag in v2.2.0).
   - Defer `--enable-interfile` evaluation until after Phase 1 fixtures are built (measure runtime & memory first).
2. **Adopt `Checkov 3.4.20` (with `--skip-download`, Python 3.12)** for `PW004`.
3. **Adopt `Gitleaks 8.30.1` (`gitleaks dir` / `gitleaks git` writing to a temp JSON report file, never `/dev/stdout`)** for `PW005`.
   - Always scrub both `Match` and `Secret` immediately in `findings/redactor.py` (and evaluate `--redact` flag in Milestone 1.4 as defense-in-depth).

## Known Limitations Discovered
- Gitleaks scans raw literals, not runtime string concatenation (`"ghp_" + "..."`). Document clearly under `PW005`.
- Checkov cold start on a 1-file Terraform dir took ~4.78s — acceptable for CI, keep `--framework terraform` scoped so we don't scan unrelated dirs.
- Semgrep CE returned `"requires login"` for `extra.lines`, which would break evidence display & AI remediation unless reading files separately.

## Follow-Up (Milestone 1.2–1.5)
- Add `scripts/install_tools.sh` pinned to `opengrep v2.2.0` (with SHA-256 check), `gitleaks 8.30.1`, and `checkov 3.4.20`.
- Build permanent `fixtures/` repos and `core/discovery.py` + `Finding` schema + `redactor.py`.
