#!/usr/bin/env bash
# Reproducible 2-minute offline demo for PrivWard (Phases 1-4).
# Copies fixtures/vulnerable-python into a temporary directory so fixtures/ is NEVER modified.
# Requires pinned scanner engines on PATH (see scripts/install_tools.sh) and uv (Python 3.12).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SCANNER_DIR="${REPO_ROOT}/packages/scanner"
FIXTURE_SRC="${REPO_ROOT}/fixtures/vulnerable-python"

export PATH="${HOME}/.local/bin:${PATH}"

for bin in uv opengrep gitleaks checkov; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "ERROR: Required tool '${bin}' not found on PATH." >&2
    echo "Install pinned scanner engines with: bash scripts/install_tools.sh" >&2
    exit 1
  fi
done

if [[ ! -d "${FIXTURE_SRC}" ]]; then
  echo "ERROR: Fixture directory not found: ${FIXTURE_SRC}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/privward-demo.XXXXXX")"
if [[ "${KEEP_DEMO_DIR:-0}" == "1" ]]; then
  echo "KEEP_DEMO_DIR=1 set — demo artifacts will remain in: ${TMP_DIR}"
else
  trap 'rm -rf "${TMP_DIR}"' EXIT
fi

DEMO_REPO="${TMP_DIR}/vulnerable-python"
OUT_DIR="${TMP_DIR}/reports"
mkdir -p "${OUT_DIR}"
cp -R "${FIXTURE_SRC}" "${DEMO_REPO}"

JSON_REPORT="${OUT_DIR}/report.json"
SARIF_REPORT="${OUT_DIR}/report.sarif"
MD_REPORT="${OUT_DIR}/report.md"
PATCH_FILE="${TMP_DIR}/fix_pw001_line46.diff"

# Wait-free banner helper for clean terminal output during recording.
step() {
  printf '\n\033[1;36m=== %s ===\033[0m\n' "$1"
}

step "1/6 Inspect versioned DPDP engineering rule catalogue (offline)"
uv run --offline --project "${SCANNER_DIR}" privward rules list

step "2/6 Scan copied synthetic fixture in terminal view (fixtures/ untouched)"
uv run --offline --project "${SCANNER_DIR}" privward scan "${DEMO_REPO}"

step "3/6 Export JSON, SARIF 2.1.0, and Markdown reports"
uv run --offline --project "${SCANNER_DIR}" privward scan "${DEMO_REPO}" --format json --output "${JSON_REPORT}"
uv run --offline --project "${SCANNER_DIR}" privward scan "${DEMO_REPO}" --format sarif --output "${SARIF_REPORT}"
uv run --offline --project "${SCANNER_DIR}" privward scan "${DEMO_REPO}" --format markdown --output "${MD_REPORT}"
ls -lh "${JSON_REPORT}" "${SARIF_REPORT}" "${MD_REPORT}"

step "4/6 Locate PW001 finding on app/auth.py:46 and preview AI dry-run (nothing sent)"
FINDING_ID="$(uv run --offline --project "${SCANNER_DIR}" python -c '
import json, sys
data = json.loads(open(sys.argv[1], encoding="utf-8").read())
for f in data["findings"]:
    if f["rule_id"] == "PW001" and f["location"]["file_path"] == "app/auth.py" and f["location"]["start_line"] == 46:
        print(f["finding_id"])
        raise SystemExit(0)
raise SystemExit("ERROR: Expected PW001 finding on app/auth.py:46 not found")
' "${JSON_REPORT}")"
echo "Selected finding ID: ${FINDING_ID}"
uv run --offline --project "${SCANNER_DIR}" privward remediate "${JSON_REPORT}" "${FINDING_ID}" --repo "${DEMO_REPO}"

step "5/6 Write unified diff replacing raw email log with existing mask_email() helper"
cat > "${PATCH_FILE}" <<'EOF'
--- a/app/auth.py
+++ b/app/auth.py
@@ -44,4 +44,4 @@
 def handle_signup_vulnerable(user: UserProfile, payload: dict[str, Any]) -> None:
     email = user.email
-    logger.info("User signed up email=%s", email)  # EXPECTED: PW001 (intra-func taint)
+    logger.info("User signed up user_id=%s masked=%s", user.id, mask_email(email))
 
EOF
cat "${PATCH_FILE}"

step "6/6 Validate patch in disposable temp workspace (offline rescan, no auto-merge)"
uv run --offline --project "${SCANNER_DIR}" privward remediate "${JSON_REPORT}" "${FINDING_ID}" --repo "${DEMO_REPO}" --patch-file "${PATCH_FILE}"

echo ""
echo "Demo check: confirm copied repo was NOT mutated by validate_patch():"
grep -n 'User signed up email=%s' "${DEMO_REPO}/app/auth.py"
echo "Demo complete. Original fixtures/ directory was never modified."
echo "Note: Synthetic fixture demo only — not a real-world accuracy benchmark or legal advice."
