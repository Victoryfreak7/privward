# PrivWard — Real-World Open-Source Evaluation & False-Positive Benchmark

> **Date Scanned:** 2026-12-29  
> **PrivWard Commit:** `ca4aedcd4d24467be1349817cde6d30941afebc4` (CLI `0.1.0`, DPDP catalogue `2026.12.1`)  
> **Engines Verified Locally:** `opengrep` `2.2.0` · `gitleaks` `8.30.1` · `checkov` `3.4.20` *(skipped cleanly on repos with zero `.tf` files)*  
> **Scope Note:** No PrivWard scanner code or rules were modified for this evaluation. All external repositories were shallow-cloned (`git clone --depth 1`) into an isolated scratch directory outside the git repository and scanned read-only via `uv run --offline privward scan <target> --format json --output <out.json>`.

---

## 1. Executive Summary

- **8 public GitHub repositories** spanning FastAPI, full-stack FastAPI+React/TS, and Next.js were scanned (**1,592 files**, **7,196 ms** cumulative wall time, **0 scanner warnings**).
  - **Initial cohort (4 canonical starters/examples):** Produced **0** `PW001`–`PW003` findings — indicating very low noise on minimal templates, but leaving `PW001`–`PW003` precision undefined (`0/0`).
  - **Supplemental cohort (4 richer OSS boilerplates/libraries):** Added transparently (without hiding the 0-hit baseline) to stress-test `PW001`–`PW003` on real application scripts, seeders, Sentry, and Mixpanel integrations.
- **Measured `PW001`–`PW003` precision (100% manually inspected, `n = 6`):**
  - **`PW001` (logs):** **2 TP / 4 FP / 0 Uncertain → Precision `2 / 6 = 33.3%` (`0.3333`)** *(small sample: `PW001-PY` = `0/2`, `PW001-JS` = `2/4`)*.
  - **`PW002` (browser storage):** `0` findings → Precision **`N/A (0/0)`**.
  - **`PW003` (analytics/telemetry):** `0` findings → Precision **`N/A (0/0)`**.
  - **Overall `PW001`–`PW003`:** **2 TP / 4 FP / 0 Uncertain → Precision `2 / 6 = 33.3%` (`0.3333`)**.
- **Separate non-`PW001–PW003` outputs (never conflated with code-rule FPs):**
  - **`PW004` (Terraform/Checkov):** `0` findings (`0` `.tf` files across all 8 repos).
  - **`PW005` (Gitleaks):** `27` findings across 5 repos — **100% redacted** (`evidence.redacted: true`) in PrivWard JSON output. All 27 appear in non-production paths (`docs/`, `tests/`, `.env*`, mock-SAML CI workflow, OpenAPI `"example"` dict). Precision was **not computed** for `PW005` because external liveness of test/example literals was not verified.
  - **`PW006` (missing `.privward.yaml`):** `8` `PW006-01` (`info`) advisories (1 per repo). Expected because none of these external repos adopt PrivWard; excluded from precision/FP calculations.
- **Recall / F1 limitation:** Real-world **recall and F1 cannot be computed** on unlabeled open-source repositories because ground-truth labels for all privacy issues do not exist. Known synthetic recall exists only from `scripts/eval_fixtures.py` (Section 4). Manual spot-checks did uncover concrete qualitative false negatives / coverage gaps (Section 5).

---

## 2. Scanned Repositories & Raw CLI Results

Cloned read-only (`--depth 1`) to `/Users/saksham/.gemini/antigravity/brain/9c65b620-2928-4b2d-ba87-24c070742351/scratch/oss_repos/` (kept outside the PrivWard repo; our own conversation scratch dir was used because standard sandbox isolation blocks writing to the coordinator's brain dir).

### 2.1 Repository Metadata

| Cohort | Repository | GitHub URL | Commit SHA (`HEAD`) | Commit Date | Stack |
|---|---|---|---|---|---|
| Primary | `full-stack-fastapi-template` | https://github.com/fastapi/full-stack-fastapi-template.git | `7578e890e346fad139e34ce8900fd6b72ef7ccb1` | `2026-12-21T23:02:56Z` | FastAPI + React/TS |
| Primary | `fastapi-realworld-example-app` | https://github.com/nsidnev/fastapi-realworld-example-app.git | `029eb7781c60d5f563ee8990a0cbfb79b244538c` | `2022-08-21T02:23:41Z` | FastAPI (Python) |
| Primary | `nextjs-subscription-payments` | https://github.com/vercel/nextjs-subscription-payments.git | `bdd0813206e47e6b218d42f15a7976c8a0d3c3eb` | `2025-01-23T09:21:42-06:00` | Next.js + Supabase + Stripe |
| Primary | `commerce` | https://github.com/vercel/commerce.git | `f7521d57d29f0eb3d23c1399cf9bb299d61fcd21` | `2026-10-19T13:00:02-04:00` | Next.js Commerce |
| Supplemental | `fastapi-users` | https://github.com/fastapi-users/fastapi-users.git | `e9c57ff7ff2fd385bb0f6f795b524e9736b64290` | `2026-08-17T08:26:27+02:00` | FastAPI auth library |
| Supplemental | `fastapi-boilerplate` | https://github.com/benavlabs/fastapi-boilerplate.git | `2d0ca1a79a09f6b4ec2c23520d6d63496536489a` | `2026-10-25T17:48:50-03:00` | FastAPI backend boilerplate |
| Supplemental | `Next-js-Boilerplate` | https://github.com/ixartz/Next-js-Boilerplate.git | `bdb82ed7a8527830f67c11cd9964d57386f30d97` | `2026-12-19T18:45:53+01:00` | Next.js + Sentry + Clerk |
| Supplemental | `saas-starter-kit` | https://github.com/boxyhq/saas-starter-kit.git | `abc9b686823cbfb4973c79bc36fea37a3244be6c` | `2026-05-08T23:28:06+01:00` | Next.js + Prisma + Sentry + Mixpanel |

### 2.2 Scan Performance & Findings by Rule (`2026-12-29`)

| Repository | Files Scanned | Total (ms) | Opengrep (ms) | Gitleaks (ms) | PW001 | PW002 | PW003 | PW004 | PW005 | PW006* | Warnings |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `full-stack-fastapi-template` | 239 | 950 | 557 | 316 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `fastapi-realworld-example-app` | 124 | 611 | 429 | 127 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `nextjs-subscription-payments` | 84 | 477 | 357 | 79 | 0 | 0 | 0 | 0 | 1 | 1 | 0 |
| `commerce` | 76 | 410 | 305 | 66 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| **Subtotal — Primary (4)** | **523** | **2,448** | — | — | **0** | **0** | **0** | **0** | **1** | **4** | **0** |
| `fastapi-users` | 149 | 693 | 479 | 155 | 0 | 0 | 0 | 0 | 16 | 1 | 0 |
| `fastapi-boilerplate` | 498 | 2,105 | 1,334 | 606 | 2 | 0 | 0 | 0 | 7 | 1 | 0 |
| `Next-js-Boilerplate` | 99 | 756 | 300 | 407 | 0 | 0 | 0 | 0 | 1 | 1 | 0 |
| `saas-starter-kit` | 323 | 1,194 | 743 | 353 | 4 | 0 | 0 | 0 | 2 | 1 | 0 |
| **Subtotal — Supplemental (4)** | **1,069** | **4,748** | — | — | **6** | **0** | **0** | **0** | **26** | **4** | **0** |
| **Total (8 repos)** | **1,592** | **7,196** | — | — | **6** | **0** | **0** | **0** | **27** | **8** | **0** |

*\*`PW006` entries are all `PW006-01` (`info`, `missing: .privward.yaml`) advisories, not code-rule findings.*  
*\*\*`Checkov` ran in `0 ms` with `version: null` on every repo because `CheckovAdapter` targets `.tf` files only, and none of the 8 repos contain Terraform files (some contain `Dockerfile` / `docker-compose.yml`, which `CheckovAdapter` does not currently scan).*

Skipped-file summary from JSON reports (`oversized=0`, `unreadable=0`, `limit_reached=false` across all 8 repos):
- `full-stack-fastapi-template`: `symlinks=4`, `ignored=2`, `binary=9`
- `fastapi-realworld-example-app`: `ignored=1`, `binary=1`
- `nextjs-subscription-payments`: `ignored=1`, `binary=6`
- `commerce`: `ignored=1`, `binary=2`
- `fastapi-users`: `ignored=1`, `binary=2`
- `fastapi-boilerplate`: `ignored=1`, `binary=13`
- `Next-js-Boilerplate`: `ignored=1`, `binary=19`
- `saas-starter-kit`: `ignored=1`, `binary=4`

Scan UTC timestamps: `2026-12-29T11:00:24Z`–`2026-12-29T11:00:27Z` (primary 4) and `2026-12-29T11:01:45Z`–`2026-12-29T11:01:50Z` (supplemental 4).

---

## 3. Manual Classification of Every `PW001`, `PW002`, and `PW003` Finding

All **6** `PW001`–`PW003` findings (`6` `PW001`, `0` `PW002`, `0` `PW003`) were manually inspected along with their full Opengrep `--dataflow-traces` paths.

Classification definitions:
- **`TP`:** Genuine privacy/security exposure risk worth developer review.
- **`FP`:** Clear false positive (no personal data actually reaches the sink, or synthetic generator misclassified as a PII field).
- **`Uncertain`:** Requires runtime/business context that static source inspection cannot resolve.

| # | Repo | Rule / Sub-Rule | Location | Logged Line | Opengrep Taint Trace Summary | Verdict | Reason |
|---:|---|---|---|---|---|---|---|
| 1 | `fastapi-boilerplate` | `PW001` / `PW001-PY-LOG-TAINT` | `backend/scripts/canonicalize_emails.py:90` | `logger.info(f"Addresses rewritten: {len(rewrites)}. {INDEX_NAME} is in place.")` | `User.email` (L40) → `stored` (L42, L69) → `rewrites` (L78–L80) → `len(rewrites)` (L90) | **`FP`** | Logs an **integer row count** (`len(rewrites)`), never any email address. Missing `len(...)` sanitizer in `pw001_logs.yaml`. |
| 2 | `fastapi-boilerplate` | `PW001` / `PW001-PY-LOG-TAINT` | `backend/scripts/unlock_account.py:105` | `logger.info(f"Login lockout cleared for {len(cleared)} identifiers of one account.")` | `select(User.username, User.email)` (L90) → `found` (L89) → `account` (L94) → `len(cleared)` (L105) | **`FP`** | Logs a **constant integer count** (`len((str(account.username), str(account.email))) == 2`), zero personal data. Missing `len(...)` sanitizer. |
| 3 | `saas-starter-kit` | `PW001` / `PW001-JS-LOG-TAINT` | `delete-team.js:395` | `console.log('Deleting user:', user.email);` | `user.email` (L395) → `console.log(...)` (L395) | **`TP`** | Emits unmasked `user.email` to stdout during account deletion, even though L387 already logs the opaque `user.id`. CLI script (not HTTP handler), so log retention depends on operator environment, but still worth developer review. |
| 4 | `saas-starter-kit` | `PW001` / `PW001-JS-LOG-TAINT` | `delete-team.js:401` | `console.log('User deleted:', user.email);` | `user.email` (L401) → `console.log(...)` (L401) | **`TP`** | Same as #3: writes unmasked `user.email` directly to stdout after deleting the user record; should log `user.id` instead. |
| 5 | `saas-starter-kit` | `PW001` / `PW001-JS-LOG-TAINT` | `prisma/seed.ts:50` | `console.error('Duplicate email', email);` | `faker.internet.email()` (L33) → `email` (L33) → `console.error(...)` (L50) | **`FP`** | Opengrep matched the method call `faker.internet.email()` as source pattern `$OBJ.email` inside a synthetic DB seed script (`prisma/seed.ts`, called with `admin@example.com`, `user@example.com`, and faker-generated addresses). |
| 6 | `saas-starter-kit` | `PW001` / `PW001-JS-LOG-TAINT` | `prisma/seed.ts:148` | `console.log('Seeded invitations', newInvitations.length);` | `faker.internet.email()` (L133) → `invitation` (L129) → `newInvitations.push(invitation)` (L141) → `newInvitations.length` (L148) | **`FP`** | **Double FP:** (a) `faker.internet.email()` falsely matched `$OBJ.email`, and (b) `newInvitations.length` is an **integer array count**, not personal data. Missing `.length` sanitizer. |

### 3.1 Redacted `PW005` (Gitleaks) Context Summary

All **27** `PW005` findings had `evidence.redacted: true` in PrivWard's JSON reports. **No secret literals are reproduced here.**

| Repo | Total PW005 | `docs/` | `tests/` | `.env*` | `.github/` CI | `src/` | Notes (strictly redacted) |
|---|---:|---:|---:|---:|---:|---:|---|
| `nextjs-subscription-payments` | 1 | 0 | 0 | 1 | 0 | 0 | `.env.local.example:4` — `NEXT_PUBLIC_SUPABASE_ANON_KEY` (JWT format, redacted) |
| `fastapi-users` | 16 | 12 | 3 | 0 | 0 | 1 | 12 doc examples, 3 unit-test keys/tokens, 1 OpenAPI `"example"` dict (`fastapi_users/authentication/transport/bearer.py:39`, redacted) |
| `fastapi-boilerplate` | 7 | 0 | 7 | 0 | 0 | 0 | All 7 in `backend/tests/` (`generic-api-key`, redacted) |
| `Next-js-Boilerplate` | 1 | 0 | 0 | 1 | 0 | 0 | `.env:9` — `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` under `# FIXME: Configure environment variables` (redacted) |
| `saas-starter-kit` | 2 | 0 | 0 | 1 | 1 | 0 | `.env.example:4` (`NEXTAUTH_SECRET`, redacted) + `.github/workflows/main.yml:66` (`PRIVATE_KEY` env var for `boxyhq/mock-saml:1.3.9` CI mock container, redacted) |
| **Total** | **27** | **12** | **10** | **3** | **1** | **1** | **27/27 `evidence.redacted: true`** |

*(Classification as TP/FP was intentionally omitted for `PW005` because validating whether committed test/doc/mock keys are unused/dummy or ever reused externally is out of scope for static code inspection.)*

---

## 4. Measured Precision vs. Synthetic Fixture Baseline

### 4.1 Real-World OSS Benchmark (`n = 8` repos, `1,592` files)

| Rule Category | Findings | TP | FP | Uncertain | Measured Precision `TP / (TP + FP)` | Recall / F1 |
|---|---:|---:|---:|---:|---|---|
| `PW001` (`PW001-PY-LOG-TAINT`) | 2 | 0 | 2 | 0 | `0 / 2 = 0.0%` (`0.0000`) | Cannot compute (unlabeled) |
| `PW001` (`PW001-JS-LOG-TAINT`) | 4 | 2 | 2 | 0 | `2 / 4 = 50.0%` (`0.5000`) | Cannot compute (unlabeled) |
| **`PW001` (combined)** | **6** | **2** | **4** | **0** | **`2 / 6 = 33.3%` (`0.3333`)** | Cannot compute (unlabeled) |
| `PW002` (browser storage) | 0 | 0 | 0 | 0 | `N/A (0/0)` | Cannot compute (unlabeled) |
| `PW003` (analytics/telemetry) | 0 | 0 | 0 | 0 | `N/A (0/0)` | Cannot compute (unlabeled) |
| **Overall Code Privacy (`PW001`–`PW003`)** | **6** | **2** | **4** | **0** | **`2 / 6 = 33.3%` (`0.3333`)** | **Cannot compute (unlabeled)** |
| `PW004` (Terraform/Checkov) | 0 | — | — | — | `N/A (0 .tf files)` | Not evaluated |
| `PW005` (Gitleaks secrets) | 27 | — | — | — | Not computed *(see §3.1)* | Not evaluated |
| `PW006` (missing `.privward.yaml` advisory) | 8 | — | — | — | *Excluded (governance advisory, not code FP)* | `N/A` |

> **Statistical Caution:** `n = 6` is far too small to treat `33.3%` as a general population precision rate. Notice that **3 of the 4 FPs (75%)** stem from one exact missing sanitizer class (`len(...)` / `.length`), and **2 of the 4 FPs** come from a single synthetic-data method name (`faker.internet.email()`).

### 4.2 Synthetic Reference Fixture Baseline (`scripts/eval_fixtures.py`, measured 2026-12-29)

For context only — **do not conflate synthetic fixture metrics with real-world OSS accuracy**:

- Evaluated rules: `PW001`, `PW002`, `PW003` across 4 synthetic suites (`vulnerable-python`, `secure-python`, `vulnerable-nextjs`, `secure-nextjs`):
  - `vulnerable-python`: TP=6, FP=0, FN=0, P=1.0000, R=1.0000, F1=1.0000, 612 ms *(+1 `PW006` advisory)*
  - `secure-python`: TP=0, FP=0, FN=0, P/R/F1=null, 386 ms
  - `vulnerable-nextjs`: TP=7, FP=0, FN=0, P=1.0000, R=1.0000, F1=1.0000, 405 ms *(+1 `PW006` advisory)*
  - `secure-nextjs`: TP=0, FP=0, FN=0, P/R/F1=null, 394 ms *(+1 `PW006` advisory)*
  - **Synthetic Overall:** **TP=13, FP=0, FN=0, Precision=`1.0000`, Recall=`1.0000`, F1=`1.0000`, Exact-line accuracy=`1.0000`, Total=`1,797 ms`, Peak RSS=`33.92 MiB`.**

The contrast between `100%` synthetic precision and `33.3%` on these `6` real-world `PW001` hits highlights why real-world OSS benchmarking is essential: synthetic suites rarely include `len(collection)` logging, `faker.internet.email()` seeders, exception-mediated log leaks, or SDK init options like `maskAllInputs: false`.

---

## 5. Observed Qualitative Coverage Gaps (False Negatives / Near-Misses)

Although recall cannot be quantified on unlabeled repos, manual spot-checks surfaced **4 concrete real-world patterns** that current rules miss:

1. **Exception-mediated email leak (`PW001` gap):**
   - `fastapi-boilerplate/backend/scripts/canonicalize_emails.py:72-76, 98-99`: builds `SeedError(f"... {', '.join(shared)} ...")` containing duplicate user email addresses and later executes `logger.error(str(error))` in `main()`. Missed because Opengrep intra-file taint did not propagate through `raise SeedError(...)` → `except SeedError as error:` across functions — even while falsely flagging `len(rewrites)` in the same file (L90).
2. **Auth bearer token in `localStorage` (`PW002` gap):**
   - `full-stack-fastapi-template/frontend/src/hooks/useAuth.ts:45`: `localStorage.setItem("access_token", response.data.access_token)`. Exposes bearer tokens to XSS; missed because `pw002_browser_storage.yaml` checks only PII key names (`email|phone|...|user_profile|customer|...`) and not token/session keys (`access_token`, `id_token`, `refresh_token`, `jwt`).
3. **Sentry Session Replay PII-capture config (`PW003` gap):**
   - `Next-js-Boilerplate/src/instrumentation-client.ts:18-22`: configures `Sentry.replayIntegration({ maskAllText: false, maskAllInputs: false, blockAllMedia: false })` plus `enableLogs: true` (L41). Missed because `pw003_analytics.yaml` only matches `Sentry.setUser({...})`.
4. **Mixpanel `init` privacy flags (`PW003` gap):**
   - `saas-starter-kit/pages/_app.tsx:24-28`: calls `mixpanel.init(env.mixpanel.token, { debug: true, ignore_dnt: true, track_pageview: true })`. Missed because `pw003_analytics.yaml` only matches `mixpanel.track(...)`.

---

## 6. Actionable Rule-Tuning Recommendations

> *No rules were edited during this benchmark. Apply these changes in a follow-up PR and re-run both `scripts/eval_fixtures.py` and this 8-repo benchmark to measure before/after impact.*

### 6.1 `rules/semgrep/pw001_logs.yaml` (Fixes 4/4 Observed FPs)

1. **Add aggregate/cardinality sanitizers (fixes 3 of 4 FPs: `canonicalize_emails.py:90`, `unlock_account.py:105`, `prisma/seed.ts:148`):**
   - In `privward.python.pw001.log-pii-taint` → `pattern-sanitizers`:
     ```yaml
     - pattern: len(...)
     - pattern: bool(...)
     - pattern: type(...)
     - pattern: isinstance(...)
     ```
   - In `privward.js.pw001.log-pii-taint` → `pattern-sanitizers`:
     ```yaml
     - pattern: $X.length
     - pattern: $X.size
     - pattern: Boolean(...)
     - pattern: typeof $X
     ```
   - *Expected impact on this benchmark:* Eliminates 3 FPs → `PW001` moves from `2/6 (33.3%)` to `2/3 (66.7%)` *(with zero loss of the 2 TPs in `delete-team.js`)*.

2. **Exclude synthetic data-generator calls from `$OBJ.email` taint sources (fixes 2 of 4 FPs: `prisma/seed.ts:50` and `prisma/seed.ts:148`):**
   - In `privward.js.pw001.log-pii-taint` → add `pattern-sources` with negative guards (or switch `$OBJ.email` to `patterns: [{pattern: $OBJ.email}, {pattern-not: $OBJ.email(...)}]`):
     ```yaml
     - patterns:
         - pattern: $OBJ.email
         - pattern-not: $OBJ.email(...)
         - pattern-not: faker.$MOD.email
     ```
   - Apply the same `pattern-not: $OBJ.<field>(...)` guard to `.phone`, `.mobile`, `.address`, etc., so method calls (e.g., `faker.internet.email()`, `validator.email()`, `mailer.email()`) are not mistaken for personal-data attribute reads.
   - *Note:* Also add equivalent `pattern-not: $OBJ.email(...)` in Python (`privward.python.pw001.log-pii-taint`) so `fake.email()` does not match `$OBJ.email`.
   - *Expected combined impact with #1 on this benchmark:* Eliminates all 4 FPs → `PW001` moves from **`2/6 (33.3%)`** to **`2/2 (100.0%)`** on this small corpus *(must be re-verified on larger repos to avoid confirmation bias)*.

3. **Add `paths.exclude` opt-in or lower-severity metadata for seed/test files (optional noise control):**
   - Consider splitting or tagging matches under `**/seed.{js,ts,py}`, `**/seeds/**`, and `**/tests/**` as `confidence: low` / `severity: info` rather than silently deleting them (since a misconfigured seed script could still import real fixtures).

4. **Follow-up recall check (separate from FP tuning):**
   - Evaluate whether `logger.error(str(error))` inside `except` blocks (where `raise` includes a PII-tainted variable in the same file) can be covered by a dedicated opt-in rule without blowing up FP rates.

### 6.2 `rules/semgrep/pw002_browser_storage.yaml` (No FPs Observed; 1 Coverage Gap)

1. **No FP-driven tightening needed yet** (`0` hits across 8 repos). Keep existing `theme`/`locale`/`sidebar_collapsed` exclusions, and consider adding `dark_mode`, `color_scheme`, and `i18n` / `language` allowlist entries preemptively if future benchmarks hit them.
2. **Add an auth-token storage sub-rule (`PW002-JS-STORAGE-TOKEN`, `severity: high`):**
   - Triggered directly by `full-stack-fastapi-template/frontend/src/hooks/useAuth.ts:45` (`localStorage.setItem("access_token", response.data.access_token)`):
     ```yaml
     - patterns:
         - pattern-either:
             - pattern: localStorage.setItem($KEY, $VAL)
             - pattern: sessionStorage.setItem($KEY, $VAL)
         - metavariable-regex:
             metavariable: $KEY
             regex: '(?i)^["''`].*(access_?token|refresh_?token|id_?token|auth_?token|jwt|session_?token).*["''`]$'
     ```
   - Keep this as a distinct `sub_rule_id` (`PW002-JS-STORAGE-TOKEN`) because XSS token theft differs from storing profile PII, and verify against test files (`frontend/tests/login.spec.ts:112` in `full-stack-fastapi-template` would also match — either downgrade `tests/**` or document it).

### 6.3 `rules/semgrep/pw003_analytics.yaml` (No FPs Observed; 2 Coverage Gaps)

1. **No FP-driven tightening needed yet** (`0` hits across 8 repos). Note that `PW003-PY-ANALYTICS-PII` matches `$KEY` strictly with exact string quotes (`"email"`, etc.) — keep that precision, and be cautious before broadening `name` (`$KEY: "name"` in Python `PW003` could fire on non-PII event properties like product/plan `name` in e-commerce repos).
2. **Add config-level privacy-risk sub-rules (`confidence: medium`, `verification_status: needs_runtime_check`):**
   - **Sentry Session Replay unmasked capture** (observed in `Next-js-Boilerplate/src/instrumentation-client.ts:18-22`):
     ```yaml
     - pattern-either:
         - pattern: 'Sentry.replayIntegration({..., maskAllText: false, ...})'
         - pattern: 'Sentry.replayIntegration({..., maskAllInputs: false, ...})'
     ```
   - **Mixpanel `ignore_dnt: true` / `debug: true` initialization** (observed in `saas-starter-kit/pages/_app.tsx:24-28`):
     ```yaml
     - pattern: 'mixpanel.init($TOKEN, {..., ignore_dnt: true, ...})'
     ```
   - Keep `posthog.identify($ID, {..., email: ..., ...})` as a candidate high-signal rule addition as well (common in Next.js SaaS apps, currently absent from `pw003_analytics.yaml`).

### 6.4 Secondary Observation — `PW005` (Gitleaks) Noise Hygiene

- All `27` `PW005` hits occurred outside runtime production code (`12` in `docs/`, `10` in `tests/`, `3` in `.env*` example templates, `1` in a mock-SAML CI workflow, `1` in an OpenAPI `"example"` schema dict).
- Keep default Gitleaks rules strict for real security posture, but consider **reporting `PW005` matches in `docs/`, `tests/`, `*.example`, and `*.sample` in a lower-priority `"test/example"` triage bucket** (without suppressing real leaked keys silently) so developers aren't desensitized by 16 alerts on `fastapi-users`'s own documentation.

---

## 7. Before vs. After Rule Tuning (`2026-12-29`)

Following the Section 6.1 recommendations, narrow false-positive reductions were applied to `rules/semgrep/pw001_logs.yaml` (without modifying `pw002_browser_storage.yaml`, `pw003_analytics.yaml`, or weakening real PII taint detection):

- **Python (`privward.python.pw001.log-pii-taint`):** Added `pattern-not-inside: $OBJ.<field>(...)` guards on `.email`, `.phone`, `.mobile`, and `.phone_number`, plus `pattern-sanitizers`: `len(...)`, `bool(...)`, `type(...)`, `isinstance(...)`.
- **JS/TS (`privward.js.pw001.log-pii-taint`):** Added `pattern-not-inside: $OBJ.<field>(...)` guards on `.email`, `.phone`, `.mobile`, and `.phoneNumber` (plus `pattern-not: faker.$MOD.email`), plus `pattern-sanitizers`: `$X.length`, `$X.size`, `Boolean(...)`, `typeof $X`.
- **CLI readability fix (`packages/scanner/privward/cli/main.py:342`):** Switched dry-run prompt output to `console.print(result.prompt_preview.user_prompt, markup=False)` so Rich preserves literal brackets such as `dict[str, Any]` and `payload['mobile']`. Verified directly on `fixtures/vulnerable-python` (`pw_f_bef08a0c80b40568`).

### 7.1 Per-Repository & Aggregate Comparison (`8` OSS Repos, `1,592` Files)

| Repository | Files | Before (ms) | After (ms) | PW001 Before | PW001 After | PW002 | PW003 | PW004 | PW005 (redacted) | PW006* | Warnings |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `full-stack-fastapi-template` | 239 | 950 | 1,061 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `fastapi-realworld-example-app` | 124 | 611 | 571 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `nextjs-subscription-payments` | 84 | 477 | 492 | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 0 |
| `commerce` | 76 | 410 | 415 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `fastapi-users` | 149 | 693 | 781 | 0 | 0 | 0 | 0 | 0 | 16 | 1 | 0 |
| `fastapi-boilerplate` | 498 | 2,105 | 2,871 | 2 | 0 | 0 | 0 | 0 | 7 | 1 | 0 |
| `Next-js-Boilerplate` | 99 | 756 | 867 | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 0 |
| `saas-starter-kit` | 323 | 1,194 | 1,379 | 4 | 2 | 0 | 0 | 0 | 2 | 1 | 0 |
| **Total (8 repos)** | **1,592** | **7,196** | **8,437** | **6** | **2** | **0** | **0** | **0** | **27 (27/27)** | **8** | **0** |

*\*`PW006` entries remain `PW006-01` missing `.privward.yaml` `info` advisories (excluded from code-rule precision).*

### 7.2 Precision & Regression Summary

| Metric | Before Tuning (`ca4aedc`) | After Tuning (working tree) | Delta |
|---|---:|---:|---:|
| `PW001` findings (8 OSS repos) | 6 (`2 TP / 4 FP`) | 2 (`2 TP / 0 FP`) | `-4 FPs`, `0 TPs lost` |
| `PW001-PY-LOG-TAINT` precision | `0 / 2 = 0.0%` | `N/A (0 hits)` | `-2 FPs` |
| `PW001-JS-LOG-TAINT` precision | `2 / 4 = 50.0%` | `2 / 2 = 100.0%` | `+50.0 pp` (`-2 FPs`) |
| **`PW001` / Overall `PW001`–`PW003` precision** | **`2 / 6 = 33.3%` (`0.3333`)** | **`2 / 2 = 100.0%` (`1.0000`)** | **`+66.7 pp`** |
| Remaining `PW001` findings | 6 hits | `saas-starter-kit/delete-team.js:395, 401` (`TP`) | Both TPs retained |
| Unlabeled OSS recall / F1 | Cannot compute | Cannot compute | Unchanged |
| Synthetic `eval_fixtures.py` (`PW001`–`PW003`) | `13 TP / 0 FP / 0 FN`, `1,797 ms`, `33.92 MiB` | `13 TP / 0 FP / 0 FN`, `1,403 ms`, `33.98 MiB` | No regression (`P=R=F1=1.0`) |
| Scanner suite (`pytest`, `ruff`, `mypy`) | 62 passed | **63 passed**, `ruff` clean, `mypy` clean (`42` files) | `+1` targeted FP/TP test |

> **Honest Sample-Size Caveat:** Achieving `2 / 2 (100.0%)` after fixing the exact 4 FPs discovered on this small 8-repo corpus is **not** evidence of `100%` real-world precision in general — it confirms only that those 4 observed FP classes were eliminated without losing either observed TP or regressing synthetic fixtures. Larger, unseen repositories are required to measure out-of-sample precision.

Targeted regression test added in `packages/scanner/tests/test_sast_adapter.py` (`test_pw001_tuning_suppresses_known_fps_without_weakening_real_leaks`): verifies `len(user.email)`, `len(rewrites)`, `fake.email()`, `bool(user.email)`, `user.email.length`, `faker.internet.email()`, `items.length`, `Boolean(user.email)`, and `typeof user.email` do **not** trigger `PW001`, while `logger.info(user.email)`, `logger.info(user.email.strip())`, `logger.info(f'len={len(rows)} email={user.email}')`, and `console.log('Deleting user:', user.email)` / `console.log('User deleted:', user.email)` **still** trigger.

---

## 8. Out-of-Sample Unseen Corpus Evaluation (`2026-12-29`)

To avoid overfitting to the 8 repos used in Sections 1–7, the tuned rules from commit **`034e34056369aa3998a2af8f0efdec212a4eff0a`** were evaluated untouched on **5 completely unseen public GitHub repositories** (zero overlap with Sections 1–7): **3 richer FastAPI/Next.js apps** (`2,543` files) and **2 canonical AWS Terraform modules** (`204` `.tf` files across `50` directories) for PrivWard's first real-world **`PW004` (Checkov)** evaluation.

Cloned read-only (`git clone --depth 1`) to `/Users/saksham/.gemini/antigravity/brain/9c65b620-2928-4b2d-ba87-24c070742351/scratch/oss_repos_oos/` outside the repo. No scanner code or YAML rules were modified.

### 8.1 Unseen Repository Metadata

| Category | Repository | GitHub URL | Commit SHA (`HEAD`) | Commit Date | Stack |
|---|---|---|---|---|---|
| App | `fief` | https://github.com/fief-dev/fief.git | `a77e7fb65fc54d7994740619684a87e85d1293ed` | `2025-04-26T15:07:18+02:00` | FastAPI OAuth/user server (`loguru`, Sentry, PostHog) |
| App | `taxonomy` | https://github.com/shadcn-ui/taxonomy.git | `298a8557c7128a0d121e7f699dfd729f23b3966d` | `2026-04-20T16:01:37+04:00` | Next.js + Prisma + Stripe app |
| App | `umami` | https://github.com/umami-software/umami.git | `71b7be542490e6b7b342e4cf6873af592fbc1833` | `2026-12-02T17:22:02-08:00` | Next.js web-analytics platform |
| IaC | `terraform-aws-s3-bucket` | https://github.com/terraform-aws-modules/terraform-aws-s3-bucket.git | `65413ddedcd584e8e7601bc72792a827ec773c23` | `2026-11-17T13:46:54Z` | AWS S3 Terraform module (`105` `.tf`, `26` dirs) |
| IaC | `terraform-aws-iam` | https://github.com/terraform-aws-modules/terraform-aws-iam.git | `f8a3d656c0922572bfb6efa4a6e2cc6193c01f4b` | `2026-12-20T08:02:19-06:00` | AWS IAM Terraform module (`99` `.tf`, `24` dirs) |

### 8.2 Scan Performance & Findings by Rule (`2026-12-29`)

| Repository | Files Scanned | Total (ms) | Opengrep (ms) | Checkov (ms) | Gitleaks (ms) | PW001 | PW002 | PW003 | PW004 | PW005 | PW006* | Warnings |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `fief` | 500 | 1,768 | 1,295 | 0 | 327 | 0 | 0 | 0 | 0 | 1 | 1 | 0 |
| `taxonomy` | 169 | 516 | 327 | 0 | 84 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| `umami` | 1,874 | 6,624 | 4,173 | 0 | 1,592 | 0 | 0 | 0 | 0 | 1 | 1 | 0 |
| **Subtotal — Apps (3)** | **2,543** | **8,908** | — | — | — | **0** | **0** | **0** | **0** | **2** | **3** | **0** |
| `terraform-aws-s3-bucket` | 144 | 149,185 | 0 | 148,962 | 163 | 0 | 0 | 0 | 27 | 1 | 1 | 0 |
| `terraform-aws-iam` | 138 | 137,812 | 0 | 137,520 | 231 | 0 | 0 | 0 | 27 | 0 | 1 | 0 |
| **Subtotal — IaC (2)** | **282** | **286,997** | — | — | — | **0** | **0** | **0** | **54** | **1** | **2** | **0** |
| **Total (5 unseen repos)** | **2,825** | **295,905** | — | — | — | **0** | **0** | **0** | **54** | **3** | **5** | **0** |

*\*`PW006` entries are all `PW006-01` (`info`, `missing: .privward.yaml`) advisories (excluded from code-rule precision).*

Skipped-file summary (`oversized=0`, `unreadable=0`, `symlinks=0`, `limit_reached=false` across all 5 repos): `fief` (`ignored=1`, `binary=0`), `taxonomy` (`ignored=1`, `binary=19`), `umami` (`ignored=1`, `binary=330`), `terraform-aws-s3-bucket` (`ignored=1`, `binary=0`), `terraform-aws-iam` (`ignored=1`, `binary=0`).

### 8.3 Out-of-Sample `PW001`–`PW003` & `PW005` Results

- **`PW001`, `PW002`, `PW003`:** **`0` findings** across all `2,543` files in `fief`, `taxonomy`, and `umami`.
  - **Measured out-of-sample precision:** **`N/A (0/0)`** — encouraging zero false-positive noise on three production-scale OSS repos (including `fief`'s privacy-safe SHA-256 PostHog telemetry in `fief/services/posthog.py`, which rightly produced zero `PW003` hits), **but** because there were `0` positive hits, this corpus does not bound positive-hit precision out-of-sample.
  - **Recall / F1:** Cannot be computed on unlabeled OSS repositories.
- **`PW005` (Gitleaks, `3/3` `evidence.redacted: true`, zero secret literals printed):**
  - `fief/.github/actions/test/action.yml:53` — `ENCRYPTION_KEY` (CI test action, redacted; liveness not verified).
  - `umami/docker-compose.test.yml:36` — `TWO_FACTOR_ENCRYPTION_KEY` (test Compose config, redacted; liveness not verified).
  - `terraform-aws-s3-bucket/main.tf:739` — Gitleaks `generic-api-key` flagged a Terraform `#` comment block (`main.tf:739-740`, both lines start with `#`, `100` chars describing resource chaining) — **clear Gitleaks comment false positive**.

### 8.4 First Real-World `PW004` (Checkov `3.4.20`) Evaluation (`54` Findings)

Severity breakdown across both Terraform modules: **`3 critical`, `2 high`, `47 medium`, `2 low`** (`54` total; `0` warnings).

#### `terraform-aws-s3-bucket` (`27` findings — `6` root, `20` `examples/`, `1` `modules/`)

| Checkov ID | Count | Severity | Location Scope | Notes (True Risk vs. Module/Example Pattern) |
|---|---:|---|---|---|
| `CKV_TF_1` | 16 | `medium` | `examples/*` | `59.3%` of S3 findings: unpinned Terraform module source commit hashes in example callers (supply-chain hygiene, not S3 data-exposure config). |
| `CKV_AWS_145` | 1 | `high` | `main.tf:77` (`aws_s3_bucket.this`) | Reusable-module conditional `count` resource — static Checkov without resolved `tfvars` sees no unconditional KMS encryption attached. |
| `CKV_AWS_19` | 1 | `high` | `main.tf:77` (`aws_s3_bucket.this`) | Same root conditional `count` pattern for S3 SSE-at-rest encryption. |
| `CKV_AWS_21` | 1 | `medium` | `main.tf:77` (`aws_s3_bucket.this`) | Same root conditional `count` pattern for versioning. |
| `CKV_AWS_300` | 1 | `medium` | `main.tf:373` (`aws_s3_bucket_lifecycle_configuration.this[0]`) | Lifecycle rule missing abort-incomplete-multipart-upload period (cost/hygiene, low privacy impact). |
| `CKV_AWS_27` | 2 | `medium` | `examples/notification/main.tf:211` | Example SQS queues created without SSE configured (intentional minimal example, genuine misconfig if copied verbatim to prod). |
| `CKV_AWS_394` | 2 | `medium` | `examples/*/main.tf` | `aws_availability_zones` data source without pinned zone identity (reliability hygiene, not privacy). |
| `CKV2_AWS_5` | 1 | `medium` | `modules/file-system/main.tf:326` | Standalone reusable submodule Security Group appears unattached without caller graph. |
| `CKV2_AWS_62` | 1 | `low` | `main.tf:77` (`aws_s3_bucket.this`) | Event notifications not unconditionally attached on root module. |
| `CKV_AWS_144` | 1 | `low` | `main.tf:77` (`aws_s3_bucket.this`) | Cross-region replication not unconditionally enabled (often undesired under data-residency requirements). |

#### `terraform-aws-iam` (`27` findings — `6` `examples/`, `21` `modules/`)

| Checkov ID | Count | Severity | Location Scope | Notes (True Risk vs. Module/Example Pattern) |
|---|---:|---|---|---|
| `CKV_AWS_356` | 8 | `medium` | `modules/iam-role-for-service-accounts/policies.tf` | `Resource: "*"` for restrictable actions in reusable EKS IRSA controller policies (some AWS APIs require `*`, others can be scoped; needs per-action review). |
| `CKV_AWS_111` | 5 | `medium` | `modules/iam-role-for-service-accounts/policies.tf` | Unconstrained write actions in reusable IRSA policies (`gateway_controller`, `fsx_*`, `load_balancer_controller`, `velero`). |
| `CKV_AWS_355` | 3 | `critical` | `examples/*` | `Resource: "*"` in example IAM policies (e.g., `examples/iam-group/main.tf:75-96` grants `ec2:Describe*` on `*` with description `"Example policy"`). |
| `CKV_TF_1` | 2 | `medium` | `examples/iam-role-for-service-accounts/main.tf` | Unpinned example module sources (`vpc`, `eks`). |
| `CKV_AWS_10` / `CKV_AWS_9` | 2 (1+1) | `medium` | `modules/iam-account/main.tf:15` | Variable-driven password-policy module (`min_length >= 14`, `max_age <= 90`) appears failing without caller `tfvars`. |
| `CKV2_AWS_14` / `CKV2_AWS_21` | 2 (1+1) | `medium` | `modules/iam-group/main.tf:29` | Conditional IAM group membership resource lacks static user attachment in isolated module. |
| `CKV_AWS_109` | 1 | `medium` | `modules/iam-role-for-service-accounts/policies.tf:47` | Permissions-management/resource-exposure action without constraint in reusable gateway controller policy. |
| `CKV2_AWS_22` / `CKV_AWS_273` / `CKV_AWS_40` | 3 (1+1+1) | `medium` | `modules/iam-user/main.tf:5,16` | Reusable IAM-user submodule flags console access / non-SSO IAM user / direct policy attachment by design of the module. |
| `CKV_AWS_394` | 1 | `medium` | `examples/iam-role-for-service-accounts/main.tf:5` | `aws_availability_zones` pinning hygiene. |

**Key `PW004` operational takeaways (no scanner/rule edits applied yet):**
1. **`CKV_TF_1` accounts for `18 / 54 (33.3%)`** of all `PW004` findings (all inside `examples/`). Consider separating supply-chain pinning checks (`CKV_TF_1`) and AZ/reliability checks (`CKV_AWS_394`) from DPDP data-protection storage/IAM checks.
2. **Conditional module noise:** Scanning reusable Terraform modules without caller `tfvars` produces expected static noise on `count = ... ? 1 : 0` blocks (`aws_s3_bucket.this`, `aws_iam_account_password_policy.this[0]`, `modules/iam-user`).
3. **Checkov latency bottleneck:** `CheckovAdapter` currently invokes one `checkov` subprocess per `.tf` parent directory (`26` dirs → `148.96 s`; `24` dirs → `137.52 s`). Consolidating directory scans or supporting `-d` batching with path-allowlist post-filtering would cut multi-module IaC scan time substantially.

### 8.5 New Out-of-Sample Qualitative Coverage Gaps (No Rules Edited)

1. **OTP / verification-code logging (`PW001` gap):** `fief/fief/tasks/email_verification.py:57-61` logs `logger.warning("Email verification requested with NULL email provider", email_verification_id=email_verification_id, code=code)`. Missed because `pw001_logs.yaml` checks PII fields (`email`, `phone`, etc.) rather than sensitive authentication artifacts (`code`, `otp`, `verification_code`).
2. **Direct auth-token in `sessionStorage` (`PW002` gap, second independent repo):** `umami/src/app/login/LoginForm.tsx:28` executes `sessionStorage.setItem('umami.partial-token', response.partialToken)`. Confirms the same missing `*-token` key rule seen earlier in `full-stack-fastapi-template`.
3. **Helper-wrapped auth-token in `localStorage` (`PW002` gap):** `umami/src/lib/client.ts:9` calls `setItem(AUTH_TOKEN, token)` which delegates to `umami/src/lib/storage.ts:3` (`(session ? sessionStorage : localStorage).setItem(key, JSON.stringify(data))`). Missed because `pw002_browser_storage.yaml` only matches direct `localStorage`/`sessionStorage` calls with literal string keys, not wrapper helpers or constant keys.

---

## 9. Checkov Staging Fix & Gap-Closure Re-Benchmark (`2026-12-29`)

Implemented roadmap items **#2** and **#3** from Section 8 and re-benchmarked all **13 warm clones** (`5` unseen OOS + `8` original, `4,417` total files, `0` warnings):

- **`packages/scanner/privward/scanners/checkov_adapter.py`:** Replaced per-subdirectory `checkov -f ...` loops (`50` subprocesses across S3+IAM) with a single ephemeral `TemporaryDirectory` staging only validated regular `.tf` files (zero symlinks, strict `is_relative_to` mapping back to `repo_root`) scanned via **one** `checkov --directory <staged_root>` call. Added `include_example_checks: bool = False`, suppressing **only** `CKV_TF_1` inside `examples/`/`example/`/`tests/`/`test/`/`fixtures/` (never suppressing storage, encryption, public-access, or IAM findings anywhere).
- **`rules/semgrep/pw001_logs.yaml`:** Added narrow `privward.python.pw001.log-otp-code` (`PW001-PY-LOG-OTP`, `category: security`, `severity: high`) covering explicit `otp`/`otp_code`/`verification_code`/`reset_code`/`mfa_code`/`totp_code` log kwargs and `code=` when the log message mentions OTP/verification/MFA/2FA/TOTP/reset (excluding `None`/`True`/`False`/`len(`/ `bool(`/ `mask(`/ `redact(`).
- **`rules/semgrep/pw002_browser_storage.yaml`:** Added general `privward.js.pw002.browser-storage-auth-token` (`PW002-JS-STORAGE-TOKEN`, `category: security`, `severity: high`) covering direct `localStorage`/`sessionStorage` auth/session token keys (`access_token`, `refresh_token`, `id_token`, `auth_token`, `partial_token`, `session_token`, `bearer_token`, `\bjwt\b`) and `setItem(<TOKEN_CONST>, ...)` wrapper calls (no repo-specific strings hardcoded).

### 9.1 Before vs. After Performance & Finding Counts (`13` Repos, `4,417` Files)

| Repo | Files | Before (ms) | After (ms) | Checkov Before (ms) | Checkov After (ms) | Speedup | PW001 b→a | PW002 b→a | PW003 b→a | PW004 b→a (unique locs*) | PW005 b→a |
|---|---:|---:|---:|---:|---:|---:|---|---|---|---|---|
| `fief` | 500 | 1,768 | 1,577 | 0 | 0 | — | `0→1` | `0→0` | `0→0` | `0→0` | `1→1` |
| `taxonomy` | 169 | 516 | 526 | 0 | 0 | — | `0→0` | `0→0` | `0→0` | `0→0` | `0→0` |
| `umami` | 1,874 | 6,624 | 6,712 | 0 | 0 | — | `0→0` | `0→3` | `0→0` | `0→0` | `1→1` |
| `terraform-aws-s3-bucket` | 144 | 149,185 | **56,120** | 148,962 | **55,894** | **2.67×** (`-62.5%`) | `0→0` | `0→0` | `0→0` | `27→154` (`26→16`) | `1→1` |
| `terraform-aws-iam` | 138 | 137,812 | **30,971** | 137,520 | **30,738** | **4.47×** (`-77.6%`) | `0→0` | `0→0` | `0→0` | `27→378` (`27→35`) | `0→0` |
| `full-stack-fastapi-template` | 239 | 1,061 | 904 | 0 | 0 | — | `0→0` | `0→2` | `0→0` | `0→0` | `0→0` |
| `fastapi-realworld-example-app` | 124 | 571 | 597 | 0 | 0 | — | `0→0` | `0→0` | `0→0` | `0→0` | `0→0` |
| `nextjs-subscription-payments` | 84 | 492 | 494 | 0 | 0 | — | `0→0` | `0→0` | `0→0` | `0→0` | `1→1` |
| `commerce` | 76 | 415 | 394 | 0 | 0 | — | `0→0` | `0→0` | `0→0` | `0→0` | `0→0` |
| `fastapi-users` | 149 | 781 | 697 | 0 | 0 | — | `0→0` | `0→0` | `0→0` | `0→0` | `16→16` |
| `fastapi-boilerplate` | 498 | 2,871 | 2,314 | 0 | 0 | — | `0→0` | `0→0` | `0→0` | `0→0` | `7→7` |
| `Next-js-Boilerplate` | 99 | 867 | 755 | 0 | 0 | — | `0→0` | `0→0` | `0→0` | `0→0` | `1→1` |
| `saas-starter-kit` | 323 | 1,379 | 1,232 | 0 | 0 | — | `2→2` | `0→0` | `0→0` | `0→0` | `2→2` |
| **Combined Terraform Checkov** | **282** | **286,997** | **87,091** | **286,482** | **86,632** | **3.31×** (`-69.8%`) | `0→0` | `0→0` | `0→0` | `54→532` (`53→51`) | `1→1` |

*\*Unique `(check_id, file_path, start_line)` locations; see §9.3 for why `--directory` expands reusable-module callers into per-instance records. `PW006` stayed `13` (`1` missing-config advisory per repo); warnings stayed `0` across all 13 repos; all `30` `PW005` findings stayed `evidence.redacted: true`.*

### 9.2 Classification of All `PW001`–`PW003` Hits After Gap Closure (`8` Total Across `13` Repos)

| Repo | Rule / Sub-Rule | Location | Verdict | Reason |
|---|---|---|---|---|
| `fief` | `PW001` / `PW001-PY-LOG-OTP` | `fief/tasks/email_verification.py:57` | **`TP`** | Logs OTP/verification `code=code` in `Null` email provider fallback warning. |
| `saas-starter-kit` | `PW001` / `PW001-JS-LOG-TAINT` | `delete-team.js:395` | **`TP`** | Retained: unmasked `user.email` to stdout. |
| `saas-starter-kit` | `PW001` / `PW001-JS-LOG-TAINT` | `delete-team.js:401` | **`TP`** | Retained: unmasked `user.email` to stdout. |
| `umami` | `PW002` / `PW002-JS-STORAGE-TOKEN` | `src/app/login/LoginForm.tsx:28` | **`TP`** | Stores `response.partialToken` in `sessionStorage` (`'umami.partial-token'`). |
| `umami` | `PW002` / `PW002-JS-STORAGE-TOKEN` | `src/lib/client.ts:9` | **`TP`** | Wrapper `setItem(AUTH_TOKEN, token)` persists auth token to `localStorage`. |
| `umami` | `PW002` / `PW002-JS-STORAGE-TOKEN` | `src/app/login/two-factor/LoginTwoFactorPage.test.tsx:37` | **`FP`** *(test mock)* | Unit test fixture passing literal `'partial-token'`. |
| `full-stack-fastapi-template` | `PW002` / `PW002-JS-STORAGE-TOKEN` | `frontend/src/hooks/useAuth.ts:45` | **`TP`** | Stores `response.data.access_token` in `localStorage`. |
| `full-stack-fastapi-template` | `PW002` / `PW002-JS-STORAGE-TOKEN` | `frontend/tests/login.spec.ts:112` | **`FP`** *(test mock)* | Playwright E2E test storing literal `"invalid_token"`. |

- **`PW001`:** `3 TP / 0 FP` (`3/3 = 100.0%` on this 13-repo corpus).
- **`PW002`:** `3 TP / 2 FP` (`3/5 = 60.0%` overall; `3/3 = 100.0%` excluding the 2 test-file mock literals).
- **`PW003`:** `0` hits (`N/A`).
- **Combined `PW001`–`PW003`:** `6 TP / 2 FP` (`6/8 = 75.0%` overall; `6/6` in production source files). *Caveat: rules were written after observing these gaps on this same corpus — re-measure on a fresh unseen set before claiming general precision; unlabeled recall/F1 remain uncomputed.*
- **Follow-up tuning note:** Consider tagging/downgrading `PW002-JS-STORAGE-TOKEN` matches inside `*.test.*`, `*.spec.*`, and `**/tests/**` as `low`/`info` (without suppressing real app code).

### 9.3 Important `Checkov --directory` Trade-Off Discovered

1. **`CKV_TF_1` cleanup succeeded:** `16 → 0` (S3) and `2 → 0` (IAM) in `examples/` — `0` remaining `CKV_TF_1` hits.
2. **Deeper cross-module graph checks unlocked (`+16` unique locations):** S3 gained `6` unique root findings (`CKV2_AWS_6` on `main.tf:77`, `CKV_AWS_53`–`56` on `main.tf:1298`, `CKV2_AWS_65` on `main.tf:1316`), and IAM gained `10` unique module findings (`CKV_AWS_11/12/14/15` on `modules/iam-account/main.tf:15`, `CKV_AWS_355` on `modules/iam-policy/main.tf:5`, `CKV_AWS_111/356` on `policies.tf:1065,1270`, `CKV_AWS_40` on `modules/iam-user/main.tf:79`).
3. **Caller-expansion duplication side effect (`54 → 532` raw records):** Running Checkov on `--directory <staged_root>` evaluates every local `module.<caller>.*` instantiation across `examples/*`, producing distinct `symbol_context` fingerprints pointing at the same source line (e.g., `main.tf:77` repeated `20×` in S3; `modules/iam-role-for-service-accounts/policies.tf:47` repeated `22×` in IAM). **Recommended follow-up:** deduplicate `PW004` findings by `(check_id, file_path, start_line, end_line)` (collecting caller instance names in metadata) so UI/PR reports stay crisp.

### 9.4 Verification Suite Results

- `uv run --offline ruff check . ../../scripts/eval_fixtures.py`: `All checks passed!`
- `uv run --offline mypy`: `Success: no issues found in 42 source files`
- `uv run --offline pytest -v`: **`65 passed in 45.83s`** (`+2` new tests: `test_staged_multidir_runs_single_checkov_invocation_and_filters_example_ckv_tf_1` and `test_pw001_otp_logging_and_pw002_auth_token_storage_gaps_closed`)
- `uv run --offline python ../../scripts/eval_fixtures.py`: **`13 TP / 0 FP / 0 FN`**, `P=R=F1=1.0`, `exact_line_accuracy=1.0`, `1,426 ms`, `34.28 MiB` RSS (synthetic only).

### 9.5 Follow-Up Polish — `PW004` Deduplication & `PW002` Test-File Downgrade (`2026-12-29`)

Applied the two follow-up recommendations from §9.2 and §9.3:

- **`packages/scanner/privward/scanners/checkov_adapter.py`:** Deduplicated Checkov `--directory` per-caller module expansions deterministically by `(check_id, file_path, start_line, end_line)`, sorting first so the shortest canonical `symbol_context` wins (e.g., `aws_s3_bucket.this` over `module.example.*`) while preserving distinct checks on the same line.
- **`packages/scanner/privward/scanners/sast_adapter.py`:** For `PW002` matches in test paths (`*.test.*`, `*.spec.*`, `tests/`, `__tests__/`, `test/`), downgraded `severity` to `info` and `confidence` to `low` and appended `(test-file context: verify no real token/PII)` to `explanation` (kept visible, never dropped; `fixtures/vulnerable-nextjs` unaffected).

Re-measured results across the affected repos (`0` warnings):

| Repo | Checkov v3 → v4 (ms) | Total v4 (ms) | `PW004` v3 → v4 | `PW004` Severity Breakdown (v4) | `PW002` v4 Breakdown |
|---|---:|---:|---:|---|---|
| `terraform-aws-s3-bucket` | `55,894 → 75,995` *(1.96× vs orig `148,962`)* | 76,266 | **`154 → 16`** (`-89.6%`) | `7 high, 7 medium, 2 low` | — |
| `terraform-aws-iam` | `30,738 → 33,730` *(4.08× vs orig `137,520`)* | 34,028 | **`378 → 35`** (`-90.7%`) | `4 critical, 31 medium` | — |
| **Combined Terraform** | `86,632 → 109,725` *(2.61× vs orig `286,482`)* | **110,294** | **`532 → 51`** (**`-90.4%`**) | `4 critical, 7 high, 38 medium, 2 low` | — |
| `umami` | — | 6,666 | `0` | — | `2` prod **`high/medium`** (`LoginForm.tsx:28`, `lib/client.ts:9`); `1` test **`info/low`** (`LoginTwoFactorPage.test.tsx:37`) |
| `full-stack-fastapi-template` | — | 965 | `0` | — | `1` prod **`high/medium`** (`useAuth.ts:45`); `1` test **`info/low`** (`login.spec.ts:112`) |

*(Note: Checkov timings in this run overlapped with concurrent `pytest` CPU load; original pre-staging baseline was `286,482 ms` combined.)*

Verification suite after §9.5 polish:
- `uv run --offline ruff check . ../../scripts/eval_fixtures.py`: `All checks passed!`
- `uv run --offline mypy`: `Success: no issues found in 42 source files`
- `uv run --offline pytest -v`: **`67 passed in 61.77s`** (`+2` new unit tests: `test_deduplicates_caller_expanded_checkov_findings_per_line` and `test_pw002_test_files_are_downgraded_to_info_low`)
- `uv run --offline python ../../scripts/eval_fixtures.py`: **`13 TP / 0 FP / 0 FN`**, `P=R=F1=1.0`, `exact_line_accuracy=1.0`, `1,307 ms`, `34.33 MiB` RSS (synthetic only).

---

## 10. `PW006-06` Code-to-Inventory Drift & `PW003` Targeted Audit (`2026-12-31`)

### 10.1 `PW006-06` Code-to-Inventory Drift Design & Status

- Implemented in `packages/scanner/privward/scanners/pw006_validator.py` and wired via `orchestrator.py` (`files=discovery.files`):
  - Detects unambiguous analytics/telemetry SDK imports (`import`/`require`/dynamic `import()`) in Python/JS/TS source files plus runtime dependencies in `package.json` (`dependencies`, `optionalDependencies`, `peerDependencies`; `devDependencies` excluded unless imported) and `pyproject.toml` (`project.dependencies`, `tool.poetry.dependencies`).
  - Covers `posthog`, `mixpanel`, `segment`, `amplitude`, `clevertap`, and `sentry` SDK package families; matches declared `.privward.yaml` `third_party_processors` entries case-insensitively by `name` or `sdk_packages` (normalizing `-`/`_` and grouping package aliases).
  - Respects `scanner_overrides.ignore_paths`, skips symlinks and files >1 MiB, skips gracefully when `.privward.yaml` is missing or `processes_personal_data: false`, and ignores prose/links (e.g., `<a href="https://posthog.com">`).
  - Emits one `LOW`/`MEDIUM`-confidence advisory per undeclared processor with `applicability_status: needs_manual_review` (preserved through `rules/catalogue.py:enrich_findings`). Explicitly states that importing an SDK does **not** prove personal data transmission or legal non-compliance.
- Unit & integration coverage added in `packages/scanner/tests/test_pw006_validator.py` (`+6` tests: undeclared JS/TS/Py/manifest detection, declared aliases zero-drift, `ignore_paths` & non-import links, missing-config/opt-out skip, symlink skip, and end-to-end `run_scan` wiring).

### 10.2 Targeted `PW003` Rule Additions (`rules/semgrep/pw003_analytics.yaml`)

Added three narrow, low-FP patterns documented in §6.3 (zero repo-specific strings):
- `PW003-JS-SENTRY-REPLAY-UNMASKED` (`medium`, `needs_runtime_check`): `Sentry.replayIntegration({..., maskAllText: false, ...})` and `maskAllInputs: false`.
- `PW003-JS-MIXPANEL-IGNORE-DNT` (`low`, `needs_runtime_check`): `mixpanel.init($TOKEN, {..., ignore_dnt: true, ...})`.
- Added `posthog.identify($ID, {..., $KEY: $VAL, ...})` to `PW003-JS-ANALYTICS-PII` (reusing the strict PII `$KEY` regex).

Verified on warm scratch clones (`0` warnings; `PW003` hits only — no fabricated benchmark precision claimed):
- `Next-js-Boilerplate`: `1` `PW003` hit (`PW003-JS-SENTRY-REPLAY-UNMASKED` at `src/instrumentation-client.ts:18`).
- `saas-starter-kit`: `1` `PW003` hit (`PW003-JS-MIXPANEL-IGNORE-DNT` at `pages/_app.tsx:24`).
- `fief` (`500` files, incl. `posthog.group_identify`), `umami` (`1,874` files), and `taxonomy` (`169` files): `0` `PW003` hits.

### 10.3 Cross-File Taint Roadmap Note (Deferred)

- Opengrep currently runs strictly with `--taint-intrafile`. Cross-file taint propagation (e.g., PII read in a repository module, wrapped in a custom exception or storage helper like `umami/src/lib/storage.ts`, and logged/sent in another file) remains **deferred** beyond MVP — it is not implemented in `0.1.0`, and unlabeled OSS recall remains uncomputed.




