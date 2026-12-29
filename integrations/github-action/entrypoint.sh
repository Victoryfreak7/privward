#!/usr/bin/env bash
# Hardened GitHub Action entrypoint for PrivWard.
# Runs inside the Docker container on the customer's GitHub-hosted runner
# (no source code leaves the runner).

set -euo pipefail

WORKSPACE="${GITHUB_WORKSPACE:-$(pwd)}"
SCAN_REL="${INPUT_PATH:-.}"
FAIL_ON="${INPUT_FAIL_ON:-}"
SARIF_REL="${INPUT_SARIF_OUTPUT:-privward-results.sarif}"
MD_REL="${INPUT_MARKDOWN_OUTPUT:-privward-summary.md}"
WRITE_SUMMARY="${INPUT_WRITE_STEP_SUMMARY:-true}"

RULES_DIR="${PRIVWARD_RULES_DIR:-/opt/privward/rules/semgrep}"
CATALOGUE_PATH="${PRIVWARD_CATALOGUE_PATH:-/opt/privward/rules/dpdp/v2026.12/catalogue.yaml}"

# Reject path traversal outside workspace (Threat Model control T01).
resolve_inside_workspace() {
  python3 - "$WORKSPACE" "$1" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve(strict=True)
candidate = Path(sys.argv[2])
resolved = candidate.resolve(strict=False) if candidate.is_absolute() else (root / candidate).resolve(strict=False)
if not resolved.is_relative_to(root):
    print(f"ERROR: path escapes workspace: {sys.argv[2]}", file=sys.stderr)
    sys.exit(2)
print(resolved)
PY
}

TARGET_PATH="$(resolve_inside_workspace "${SCAN_REL}")"
SARIF_PATH="$(resolve_inside_workspace "${SARIF_REL}")"
MD_PATH="$(resolve_inside_workspace "${MD_REL}")"

mkdir -p "$(dirname "${SARIF_PATH}")" "$(dirname "${MD_PATH}")"

ARGS=(
  scan "${TARGET_PATH}"
  --rules-dir "${RULES_DIR}"
  --catalogue "${CATALOGUE_PATH}"
  --format sarif
  --output "${SARIF_PATH}"
)

if [[ -n "${FAIL_ON}" ]]; then
  ARGS+=(--fail-on "${FAIL_ON}")
fi

set +e
privward "${ARGS[@]}"
SCAN_EXIT=$?
set -e

# Emit Markdown report (non-failing copy) for PR summary visibility.
set +e
privward scan "${TARGET_PATH}" \
  --rules-dir "${RULES_DIR}" \
  --catalogue "${CATALOGUE_PATH}" \
  --format markdown \
  --output "${MD_PATH}"
set -e

if [[ "${WRITE_SUMMARY}" == "true" && -n "${GITHUB_STEP_SUMMARY:-}" && -f "${MD_PATH}" ]]; then
  cat "${MD_PATH}" >> "${GITHUB_STEP_SUMMARY}"
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "sarif-file=${SARIF_REL}"
    echo "markdown-file=${MD_REL}"
    echo "exit-code=${SCAN_EXIT}"
  } >> "${GITHUB_OUTPUT}"
fi

exit "${SCAN_EXIT}"
