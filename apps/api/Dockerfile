# Non-root Python 3.12 container for PrivWard Phase 5 SaaS API.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp \
    PATH="/opt/api-venv/bin:${PATH}" \
    PRIVWARD_CATALOGUE_PATH="/opt/privward/rules/dpdp/v2026.12/catalogue.yaml"

WORKDIR /opt/privward

COPY apps/api/pyproject.toml apps/api/README.md /opt/privward/apps/api/
COPY apps/api/app /opt/privward/apps/api/app/
COPY rules/dpdp /opt/privward/rules/dpdp/

RUN python -m venv /opt/api-venv \
    && /opt/api-venv/bin/pip install --upgrade pip \
    && /opt/api-venv/bin/pip install /opt/privward/apps/api \
    && groupadd --gid 10001 privward \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /tmp --shell /sbin/nologin privward

USER 10001:10001
WORKDIR /opt/privward/apps/api

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
