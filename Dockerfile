# Hardened, offline-capable PrivWard scanner image (non-root, pinned SHA-256 tools).
# Designed to run with: --network=none --read-only --tmpfs /tmp --cap-drop=ALL
#                       --security-opt=no-new-privileges

FROM python:3.12-slim

ARG TARGETARCH
ARG OPENGREP_VERSION=v2.2.0
ARG GITLEAKS_VERSION=8.30.1
ARG CHECKOV_VERSION=3.4.20

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp \
    PATH="/opt/privward-venv/bin:/opt/checkov-venv/bin:/usr/local/bin:${PATH}" \
    PRIVWARD_RULES_DIR="/opt/privward/rules/semgrep" \
    PRIVWARD_CATALOGUE_PATH="/opt/privward/rules/dpdp/v2026.12/catalogue.yaml"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tar \
    && rm -rf /var/lib/apt/lists/*

# Download and SHA-256-verify Opengrep and Gitleaks binaries.
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) \
        OG_ASSET="opengrep_linux_x86"; \
        OG_SHA="c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"; \
        GL_ASSET="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
        GL_SHA="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"; \
        ;; \
      arm64) \
        OG_ASSET="opengrep_linux_aarch64"; \
        OG_SHA="135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca"; \
        GL_ASSET="gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz"; \
        GL_SHA="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"; \
        ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/${OG_ASSET}" \
      -o "/tmp/${OG_ASSET}"; \
    echo "${OG_SHA}  /tmp/${OG_ASSET}" | sha256sum -c -; \
    install -m 755 "/tmp/${OG_ASSET}" /usr/local/bin/opengrep; \
    rm "/tmp/${OG_ASSET}"; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GL_ASSET}" \
      -o "/tmp/${GL_ASSET}"; \
    echo "${GL_SHA}  /tmp/${GL_ASSET}" | sha256sum -c -; \
    tar -xzf "/tmp/${GL_ASSET}" -C /tmp gitleaks; \
    install -m 755 /tmp/gitleaks /usr/local/bin/gitleaks; \
    rm "/tmp/${GL_ASSET}" /tmp/gitleaks

# Install Checkov in an isolated venv matching ADR-001.
RUN python -m venv /opt/checkov-venv \
    && /opt/checkov-venv/bin/pip install --upgrade pip \
    && /opt/checkov-venv/bin/pip install "checkov==${CHECKOV_VERSION}"

# Install PrivWard scanner into its own minimal venv.
WORKDIR /opt/privward
COPY packages/scanner/pyproject.toml packages/scanner/README.md /opt/privward/packages/scanner/
COPY packages/scanner/privward /opt/privward/packages/scanner/privward/
COPY rules /opt/privward/rules/
COPY integrations/github-action/entrypoint.sh /usr/local/bin/privward-action-entrypoint

RUN python -m venv /opt/privward-venv \
    && /opt/privward-venv/bin/pip install --upgrade pip \
    && /opt/privward-venv/bin/pip install /opt/privward/packages/scanner \
    && chmod 755 /usr/local/bin/privward-action-entrypoint \
    && groupadd --gid 10001 privward \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /tmp --shell /sbin/nologin privward

USER 10001:10001
WORKDIR /workspace

ENTRYPOINT ["privward"]
CMD ["--help"]
