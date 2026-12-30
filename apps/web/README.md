# PrivWard Web (`apps/web`)

Developer SaaS frontend for **PrivWard** — *"Privacy and security checks that developers can actually fix."*

> **Legal Disclaimer:** Engineering tool only — **NOT** legal advice or DPDP compliance certification.

## Stack

- Next.js (App Router) + React + TypeScript (`strict: true`)
- Tailwind CSS v4 (dark-navy / neutral security SaaS palette, system font stack for offline builds)
- Typed API client (`src/lib/api.ts`) aligned with `apps/api/app/schemas/`

## Pages

| Route | Purpose |
|---|---|
| `/` | Landing page, GitHub Action YAML, May 13, 2027 DPDP context, honest measured benchmarks (`docs/EVALUATION.md`), provisional pricing sketch |
| `/dashboard` | Connected repositories, latest scans, open findings, severity bar, remediation status, rule coverage |
| `/repositories` | Repository table with scan counts, `.privward.yaml` presence, and links to filtered findings |
| `/findings` | Interactive client-side search + severity, confidence, rule, status, and repo filters |
| `/findings/[id]` | Description, `file:line`, redacted evidence, DPDP mapping, remediation hint, AI fix preview (human approval required) |
| `/remediations` | Unified patch diff view (`verified_resolved` / `regression_detected` / `tests_status`), before/after counts, never auto-merges notice |
| `/login` | GitHub OAuth status probe (`GET /api/v1/auth/github/status`, fail-closed when offline/`503`), Sample Fixture Preview entry, and Settings link |
| `/settings` | Session-only API URL & bearer token config, GitHub App read-only docs, RBAC roles, active `/api/v1/rules` catalogue viewer |

## Offline Preview vs. Live API

- Optional build/env variable: `NEXT_PUBLIC_PRIVWARD_API_URL` (e.g., `http://localhost:8000` for local Docker Compose dev).
- When no API URL and bearer token are configured, tenant views fall back to clearly labeled **Sample Fixture Data (Offline Preview)** derived from PrivWard's local synthetic fixtures (`PW001`–`PW006`, DPDP catalogue `v2026.12.1`). Preview data is never presented as live customer telemetry.
- When configured via `/settings`, the session token is kept **only** in React state and tab-scoped `sessionStorage` (never `localStorage`, never hardcoded). Clear it anytime via **Clear Session Credentials**.
- Public read-only `GET /api/v1/rules` is fetched whenever an API URL is set, even without a bearer token.
- Ensure the FastAPI backend's `PRIVWARD_CORS_ORIGINS` includes your frontend origin (default dev value in `docker-compose.yml` is `http://localhost:3000`).
- When connected to a live API, `/remediations` loads org-scoped attempts from `GET /api/v1/remediations` with owner/admin `POST /api/v1/remediations/{id}/review` controls (`403` surfaced cleanly for `developer`/`viewer` tokens), and `/settings` loads linked installations and `permission_mode` from `GET /api/v1/integrations/github/status`. When offline, both fall back cleanly to clearly labeled preview content.

## Local Commands

```bash
npm install
npm run dev       # http://localhost:3000
npm run lint
npm run typecheck # tsc --noEmit
npm run build
```

## Security Notes

- Zero `dangerouslySetInnerHTML` — diffs and evidence render strictly as React text nodes.
- Remote API URLs must use `https://` (`http://` is allowed only for `localhost` / `127.0.0.1`), and all API fetches abort cleanly after 12 s so slow/offline backends never stall rendering.
- App Router resilience boundaries (`error.tsx`, `global-error.tsx`, `not-found.tsx`, `loading.tsx`) hide stack traces and offer retry/preview navigation; baseline security headers (`nosniff`, `DENY`, `no-referrer`, `Permissions-Policy`) are set in `next.config.ts`.
- No tokens or secrets are stored in source code or committed env files.
