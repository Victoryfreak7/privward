#!/usr/bin/env bash
# Installs pinned, SHA-256-verified scanner engines for PrivWard (ADR-001).
# Avoids unverified remote shell scripts (Threat Model control T11).

set -euo pipefail

OPENGREP_VERSION="v2.2.0"
GITLEAKS_VERSION="8.30.1"
CHECKOV_VERSION="3.4.20"
INSTALL_DIR="${PRIVWARD_BIN_DIR:-${HOME}/.local/bin}"

mkdir -p "${INSTALL_DIR}"

OS="$(uname -s)"
ARCH="$(uname -m)"

sha256_check() {
  local file="$1"
  local expected="$2"
  local actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${file}" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "${file}" | awk '{print $1}')"
  fi
  if [[ "${actual}" != "${expected}" ]]; then
    echo "ERROR: SHA-256 mismatch for ${file}: expected ${expected}, got ${actual}" >&2
    exit 1
  fi
}

case "${OS}:${ARCH}" in
  Darwin:arm64)
    OG_ASSET="opengrep_osx_arm64"
    OG_SHA="d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618"
    GL_ASSET="gitleaks_${GITLEAKS_VERSION}_darwin_arm64.tar.gz"
    GL_SHA="b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"
    ;;
  Darwin:x86_64)
    OG_ASSET="opengrep_osx_x86"
    OG_SHA="764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc"
    GL_ASSET="gitleaks_${GITLEAKS_VERSION}_darwin_x64.tar.gz"
    GL_SHA="dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709"
    ;;
  Linux:x86_64|Linux:amd64)
    OG_ASSET="opengrep_linux_x86"
    OG_SHA="c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"
    GL_ASSET="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
    GL_SHA="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
    ;;
  Linux:aarch64|Linux:arm64)
    OG_ASSET="opengrep_linux_aarch64"
    OG_SHA="135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca"
    GL_ASSET="gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz"
    GL_SHA="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"
    ;;
  *)
    echo "Unsupported platform: ${OS}:${ARCH}" >&2
    exit 1
    ;;
esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Installing Opengrep ${OPENGREP_VERSION} (${OG_ASSET})..."
curl -fsSL \
  "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/${OG_ASSET}" \
  -o "${TMP_DIR}/${OG_ASSET}"
sha256_check "${TMP_DIR}/${OG_ASSET}" "${OG_SHA}"
install -m 755 "${TMP_DIR}/${OG_ASSET}" "${INSTALL_DIR}/opengrep"

echo "Installing Gitleaks v${GITLEAKS_VERSION} (${GL_ASSET})..."
curl -fsSL \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GL_ASSET}" \
  -o "${TMP_DIR}/${GL_ASSET}"
sha256_check "${TMP_DIR}/${GL_ASSET}" "${GL_SHA}"
tar -xzf "${TMP_DIR}/${GL_ASSET}" -C "${TMP_DIR}" gitleaks
install -m 755 "${TMP_DIR}/gitleaks" "${INSTALL_DIR}/gitleaks"

echo "Installing Checkov ${CHECKOV_VERSION} via uv tool (Python 3.12)..."
UV_TOOL_BIN_DIR="${INSTALL_DIR}" uv tool install --python 3.12 --force "checkov==${CHECKOV_VERSION}"

echo "Done. Ensure ${INSTALL_DIR} is on PATH."
"${INSTALL_DIR}/opengrep" --version
"${INSTALL_DIR}/gitleaks" version
"${INSTALL_DIR}/checkov" --version
