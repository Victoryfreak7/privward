"""Authentication, RBAC, hashed token storage, and cross-tenant IDOR negative tests."""

from __future__ import annotations

import sqlite3
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.auth import generate_api_token, hash_token
from app.core.config import Settings
from tests.conftest import SeededTenants, auth_headers, make_scan_payload


def test_health_endpoint_and_security_headers(api_env: tuple[TestClient, SeededTenants]) -> None:
    client, _seeded = api_env
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'none'" in response.headers["content-security-policy"]


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/organizations",
        "/api/v1/repositories",
        "/api/v1/scans",
        "/api/v1/findings",
    ],
)
def test_auth_required_missing_and_invalid_tokens(
    api_env: tuple[TestClient, SeededTenants],
    path: str,
) -> None:
    client, seeded = api_env
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"Authorization": "Basic abc"}).status_code == 401
    assert client.get(path, headers=auth_headers("wrong_token_value_1234")).status_code == 401
    assert client.get(path, headers=auth_headers(seeded.expired_token)).status_code == 401
    assert client.get(path, headers=auth_headers(seeded.revoked_token)).status_code == 401
    assert client.get(path, headers=auth_headers(seeded.inactive_user_token)).status_code == 401
    assert client.get(path, headers=auth_headers(seeded.no_membership_token)).status_code == 401


def test_organizations_returns_only_callers_org(api_env: tuple[TestClient, SeededTenants]) -> None:
    client, seeded = api_env
    resp_a = client.get("/api/v1/organizations", headers=auth_headers(seeded.org_a_owner_token))
    assert resp_a.status_code == 200
    assert resp_a.headers["cache-control"] == "no-store"
    orgs_a = resp_a.json()
    assert len(orgs_a) == 1
    assert orgs_a[0]["id"] == seeded.org_a_id

    resp_b = client.get("/api/v1/organizations", headers=auth_headers(seeded.org_b_owner_token))
    assert resp_b.status_code == 200
    orgs_b = resp_b.json()
    assert len(orgs_b) == 1
    assert orgs_b[0]["id"] == seeded.org_b_id


def test_rbac_viewer_cannot_mutate(api_env: tuple[TestClient, SeededTenants]) -> None:
    client, seeded = api_env
    viewer_headers = auth_headers(seeded.org_a_viewer_token)

    assert client.get("/api/v1/repositories", headers=viewer_headers).status_code == 200
    assert client.get("/api/v1/scans", headers=viewer_headers).status_code == 200
    assert client.get("/api/v1/findings", headers=viewer_headers).status_code == 200

    repo_resp = client.post(
        "/api/v1/repositories",
        headers=viewer_headers,
        json={"full_name": "alpha/viewer-blocked"},
    )
    assert repo_resp.status_code == 403

    scan_resp = client.post(
        "/api/v1/scans",
        headers=viewer_headers,
        json=make_scan_payload(seeded.org_a_repo_id),
    )
    assert scan_resp.status_code == 403


def test_cross_tenant_idor_returns_404_and_isolates_lists(
    api_env: tuple[TestClient, SeededTenants],
) -> None:
    client, seeded = api_env
    headers_a = auth_headers(seeded.org_a_dev_token)
    headers_b = auth_headers(seeded.org_b_owner_token)

    # Org B ingests a scan with a finding into Org B's repo.
    ingest_b = client.post(
        "/api/v1/scans",
        headers=headers_b,
        json=make_scan_payload(seeded.org_b_repo_id),
    )
    assert ingest_b.status_code == 201
    scan_b_id = ingest_b.json()["id"]

    findings_b = client.get("/api/v1/findings", headers=headers_b).json()
    assert findings_b["total"] == 1
    finding_b_id = findings_b["items"][0]["id"]

    # Org A cannot list Org B's repositories, scans, or findings.
    repos_a = client.get("/api/v1/repositories", headers=headers_a).json()
    assert [r["id"] for r in repos_a["items"]] == [seeded.org_a_repo_id]

    scans_a = client.get("/api/v1/scans", headers=headers_a).json()
    assert scans_a["total"] == 0
    scans_a_filtered = client.get(
        f"/api/v1/scans?repository_id={seeded.org_b_repo_id}", headers=headers_a
    ).json()
    assert scans_a_filtered["total"] == 0

    findings_a = client.get("/api/v1/findings", headers=headers_a).json()
    assert findings_a["total"] == 0
    findings_a_filtered = client.get(
        f"/api/v1/findings?repo_id={seeded.org_b_repo_id}", headers=headers_a
    ).json()
    assert findings_a_filtered["total"] == 0

    # Direct UUID lookups return 404 (never 403) so existence is not leaked.
    assert client.get(f"/api/v1/scans/{scan_b_id}", headers=headers_a).status_code == 404
    assert client.get(f"/api/v1/findings/{finding_b_id}", headers=headers_a).status_code == 404

    # Attaching a scan to Org B's repository fails with 404 and stores nothing.
    attach_scan = client.post(
        "/api/v1/scans",
        headers=headers_a,
        json=make_scan_payload(seeded.org_b_repo_id),
    )
    assert attach_scan.status_code == 404
    assert client.get("/api/v1/scans", headers=headers_b).json()["total"] == 1

    # Attaching a repository to Org B's GitHub installation fails with 404.
    attach_repo = client.post(
        "/api/v1/repositories",
        headers=headers_a,
        json={
            "full_name": "alpha/spoofed-install",
            "github_installation_id": seeded.org_b_installation_id,
        },
    )
    assert attach_repo.status_code == 404


def test_tokens_stored_as_sha256_hashes_only(api_env: tuple[TestClient, SeededTenants]) -> None:
    _client, seeded = api_env
    plaintext_tokens = [
        seeded.org_a_owner_token,
        seeded.org_a_dev_token,
        seeded.org_a_viewer_token,
        seeded.org_b_owner_token,
        seeded.expired_token,
        seeded.revoked_token,
    ]
    raw_db_bytes = seeded.db_path.read_bytes()
    for token in plaintext_tokens:
        assert token.encode("utf-8") not in raw_db_bytes

    conn = sqlite3.connect(seeded.db_path)
    try:
        rows: list[tuple[str]] = conn.execute("SELECT hashed_token FROM api_tokens").fetchall()
    finally:
        conn.close()

    stored_hashes = {row[0] for row in rows}
    assert hash_token(seeded.org_a_owner_token) in stored_hashes
    for digest in stored_hashes:
        assert len(digest) == 64
        assert all(ch in "0123456789abcdef" for ch in digest)

    generated_plain, generated_hash = generate_api_token()
    assert generated_hash == hash_token(generated_plain)
    assert generated_plain != generated_hash


def test_settings_fail_closed_validation() -> None:
    with pytest.raises(ValidationError):
        Settings(environment="test", auth_enabled=False)

    with pytest.raises(ValidationError):
        Settings(environment="development", cors_origins_raw="*", cors_allow_credentials=True)

    with pytest.raises(ValidationError):
        Settings(environment="production", database_url="sqlite:///./local.db")

    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            database_url="postgresql+psycopg://u:p@db:5432/privward",
            enable_docs=True,
        )

    # CORS origin parsing must reject host-prefix bypasses, bare schemes, paths, and prod HTTP.
    with pytest.raises(ValidationError):
        Settings(environment="development", cors_origins_raw="http://localhost.evil.com")

    with pytest.raises(ValidationError):
        Settings(environment="development", cors_origins_raw="https://")

    with pytest.raises(ValidationError):
        Settings(environment="development", cors_origins_raw="https://app.example.com/subpath")

    with pytest.raises(ValidationError):
        Settings(environment="development", cors_origins_raw="https://user:pass@app.example.com")

    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            database_url="postgresql+psycopg://u:p@db:5432/privward",
            cors_origins_raw="http://localhost:3000",
        )

    valid_prod = Settings(
        environment="production",
        database_url="postgresql+psycopg://u:p@db:5432/privward",
        cors_origins_raw="https://app.example.com",
    )
    assert valid_prod.cors_origins == ["https://app.example.com"]


def test_cors_locked_to_allowlist(api_env: tuple[TestClient, SeededTenants]) -> None:
    client, _seeded = api_env
    allowed = client.options(
        "/api/v1/rules",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert allowed.headers.get("access-control-allow-origin") != "*"

    disallowed: Any = client.options(
        "/api/v1/rules",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert disallowed.headers.get("access-control-allow-origin") is None
