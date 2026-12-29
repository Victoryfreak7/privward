# Security Policy — PrivWard

> **Status:** Pre-release (`v0.1.0`, private development repository).

## Supported Versions

Only the latest commit on `main` receives security updates during pre-release development.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (especially issues involving secret leakage, symlink escapes, command injection, prompt injection, or sandbox bypasses).

Report privately via GitHub Private Vulnerability Reporting (once the repository is public) or directly to the maintainer.

## Security Design Guarantees (Current Scope)

1. **Local / runner-only execution:** PrivWard does not upload source code to external servers during deterministic scanning.
2. **Evidence redaction:** Secret matches (Gitleaks `Secret`/`Match`) and verified Aadhaar/PAN/`+91` literals are scrubbed prior to emitting Terminal, JSON, SARIF, or Markdown output.
3. **Subprocess & path safety:** All scanner engines execute with `shell=False`, timeouts, and repository-root containment checks (`discovery.py` + adapter validation).
4. **GitHub Actions usage:** Use `pull_request` (never `pull_request_target` on untrusted fork code) and grant minimal permissions (`contents: read`; add `security-events: write` only when uploading SARIF to GitHub Code Scanning).
5. **No auto-merge:** Future AI remediation features will never merge code automatically.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full STRIDE threat analysis.
