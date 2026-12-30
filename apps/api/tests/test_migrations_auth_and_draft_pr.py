"""Tests for Alembic migrations, Postgres RLS SQL, session auth, OAuth, and draft PR preview."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.core.auth import create_user_session, hash_token
from app.core.config import Settings
from app.db.models import AuditEvent, Base, OAuthState, UserSession
from app.main import create_app
from tests.conftest import SeededTenants, auth_headers, make_scan_payload

_API_ROOT = Path(__file__).resolve().parents[1]
_VALID_DIFF = """--- a/app/service.py
+++ b/app/service.py
@@ -10,3 +10,3 @@ def handle_signup(email: str) -> None:
-    logger.info("email=%s", email)
+    logger.info("email=%s", mask_email(email))
"""


def _dummy_oauth_secret() -> str:
    return "_".join(["test", "oauth", "secret", "0001"])


def test_alembic_upgrade_and_downgrade_match_orm_models(tmp_path: Path) -> None:
    db_path = tmp_path / "alembic_test.db"
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{db_path}"}

    upgrade = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=_API_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert upgrade.returncode == 0, upgrade.stderr

    conn = sqlite3.connect(db_path)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name != 'alembic_version'"
            ).fetchall()
        }
    finally:
        conn.close()

    assert tables == set(Base.metadata.tables.keys())

    downgrade = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "alembic", "downgrade", "base"],
        cwd=_API_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert downgrade.returncode == 0, downgrade.stderr


def test_postgres_rls_and_role_sql_scripts_sanity() -> None:
    rls_sql = (_API_ROOT / "migrations" / "001_postgres_rls.sql").read_text(encoding="utf-8")
    role_sql = (_API_ROOT / "migrations" / "002_app_role_template.sql").read_text(
        encoding="utf-8"
    )
    readme = (_API_ROOT / "migrations" / "README.md").read_text(encoding="utf-8")

    expected_tenant_tables = [
        "org_memberships",
        "api_tokens",
        "user_sessions",
        "github_installations",
        "repositories",
        "scan_runs",
        "security_findings",
        "remediation_attempts",
        "audit_events",
        "subscription_plans",
    ]
    for table in expected_tenant_tables:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in rls_sql
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in rls_sql
    assert "current_setting('app.current_org_id', true)" in rls_sql
    assert "::uuid" in rls_sql
    assert "SQLite" in rls_sql

    assert "NOBYPASSRLS" in role_sql
    assert "REVOKE UPDATE, DELETE ON TABLE audit_events FROM privward_app;" in role_sql
    assert "SQLite" in readme


def test_session_auth_me_expiry_and_logout(api_env: tuple[TestClient, SeededTenants]) -> None:
    client, seeded = api_env
    app: Any = client.app
    session_factory: sessionmaker[Any] = app.state.session_factory

    with session_factory() as db:
        raw_session, session_row = create_user_session(
            db,
            user_id=seeded.org_a_owner_id,
            organization_id=seeded.org_a_id,
            ttl_hours=4,
            auth_method="session",
        )
        expired_session, expired_row = create_user_session(
            db,
            user_id=seeded.org_a_owner_id,
            organization_id=seeded.org_a_id,
            ttl_hours=1,
            auth_method="session",
        )
        expired_row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        db.commit()
        session_id = session_row.id

    # Plaintext session token is never stored in DB.
    assert raw_session.encode("utf-8") not in seeded.db_path.read_bytes()
    with session_factory() as db:
        stored = db.execute(
            select(UserSession).where(UserSession.id == session_id)
        ).scalar_one()
        assert stored.hashed_token == hash_token(raw_session)

    # Expired session fails closed with 401.
    assert client.get("/api/v1/auth/me", headers=auth_headers(expired_session)).status_code == 401

    # Valid API token also works on /auth/me, but logout rejects API tokens safely.
    me_api = client.get("/api/v1/auth/me", headers=auth_headers(seeded.org_a_owner_token))
    assert me_api.status_code == 200
    assert me_api.json()["auth_source"] == "api_token"
    assert (
        client.post(
            "/api/v1/auth/logout", headers=auth_headers(seeded.org_a_owner_token)
        ).status_code
        == 400
    )

    # Valid session token accesses /auth/me and tenant endpoints.
    me_sess = client.get("/api/v1/auth/me", headers=auth_headers(raw_session))
    assert me_sess.status_code == 200
    assert me_sess.json()["auth_source"] == "session"
    assert me_sess.json()["session_id"] == session_id
    assert me_sess.json()["organization_id"] == seeded.org_a_id
    assert client.get("/api/v1/repositories", headers=auth_headers(raw_session)).status_code == 200

    # Logout revokes session and records AuditEvent.
    logout = client.post("/api/v1/auth/logout", headers=auth_headers(raw_session))
    assert logout.status_code == 200
    assert logout.json() == {"status": "logged_out", "revoked": True}
    assert client.get("/api/v1/auth/me", headers=auth_headers(raw_session)).status_code == 401

    with session_factory() as db:
        events = (
            db.execute(
                select(AuditEvent).where(
                    AuditEvent.organization_id == seeded.org_a_id,
                    AuditEvent.action == "auth.logout",
                    AuditEvent.resource_id == session_id,
                )
            )
            .scalars()
            .all()
        )
    assert len(events) == 1


def test_github_oauth_fail_closed_and_state_validation(tmp_path: Path) -> None:
    db_path = tmp_path / "oauth_test.db"

    # Unconfigured OAuth fails closed with 503.
    unconfigured = Settings(
        environment="test",
        database_url=f"sqlite:///{db_path}",
        auth_enabled=True,
        auto_init_db=True,
    )
    with TestClient(create_app(unconfigured)) as client:
        status_resp = client.get("/api/v1/auth/github/status")
        assert status_resp.status_code == 200
        assert status_resp.json() == {
            "configured": False,
            "provider": "github",
            "mode": "unconfigured",
        }
        assert client.get("/api/v1/auth/github/start").status_code == 503
        assert (
            client.get("/api/v1/auth/github/callback?code=abc&state=1234567890123456").status_code
            == 503
        )

    # Configured OAuth never leaks client_secret in repr(), rejects HTTP in prod, validates state.
    secret = _dummy_oauth_secret()
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            database_url="postgresql+psycopg://u:p@db:5432/privward",
            github_oauth_redirect_uri="http://localhost:8000/api/v1/auth/github/callback",
        )

    configured = Settings(
        environment="test",
        database_url=f"sqlite:///{db_path}",
        auth_enabled=True,
        github_oauth_client_id="gh_client_test_id",
        github_oauth_client_secret=secret,
        github_oauth_redirect_uri="http://localhost:8000/api/v1/auth/github/callback",
        auto_init_db=True,
    )
    assert secret not in repr(configured)

    app = create_app(configured)
    with TestClient(app) as client:
        status_resp = client.get("/api/v1/auth/github/status")
        assert status_resp.status_code == 200
        assert status_resp.json()["configured"] is True
        assert "gh_client_test_id" not in status_resp.text
        assert secret not in status_resp.text

        start_resp = client.get("/api/v1/auth/github/start")
        assert start_resp.status_code == 200
        auth_url = start_resp.json()["authorization_url"]
        raw_state = parse_qs(urlparse(auth_url).query)["state"][0]
        assert raw_state.encode("utf-8") not in db_path.read_bytes()

        # Bad state rejected with 400.
        assert (
            client.get("/api/v1/auth/github/callback?code=abc&state=" + ("x" * 32)).status_code
            == 400
        )

        # Valid single-use state is consumed and never creates fake users (returns 501).
        cb_first = client.get(f"/api/v1/auth/github/callback?code=abc&state={raw_state}")
        assert cb_first.status_code == 501

        # Replaying the same state fails with 400.
        cb_replay = client.get(f"/api/v1/auth/github/callback?code=abc&state={raw_state}")
        assert cb_replay.status_code == 400

        session_factory: sessionmaker[Any] = app.state.session_factory
        with session_factory() as db:
            row = db.execute(
                select(OAuthState).where(OAuthState.hashed_state == hash_token(raw_state))
            ).scalar_one()
            assert row.used_at is not None


def test_draft_pr_preview_rbac_and_gates(api_env: tuple[TestClient, SeededTenants]) -> None:
    client, seeded = api_env
    owner_a = auth_headers(seeded.org_a_owner_token)
    dev_a = auth_headers(seeded.org_a_dev_token)
    viewer_a = auth_headers(seeded.org_a_viewer_token)
    owner_b = auth_headers(seeded.org_b_owner_token)

    assert (
        client.post(
            "/api/v1/scans", headers=dev_a, json=make_scan_payload(seeded.org_a_repo_id)
        ).status_code
        == 201
    )
    finding_id = client.get("/api/v1/findings", headers=dev_a).json()["items"][0]["id"]

    # Create unverified remediation draft (no verified_resolved status).
    unverified_id = client.post(
        "/api/v1/remediations",
        headers=dev_a,
        json={
            "finding_id": finding_id,
            "llm_provider": "manual",
            "model_name": "human-draft",
            "proposed_diff": _VALID_DIFF,
            "validation_report": {"validation_status": "failed_tests"},
        },
    ).json()["id"]

    # Unapproved draft rejected with 409.
    assert (
        client.post(
            f"/api/v1/remediations/{unverified_id}/draft-pr-preview", headers=owner_a
        ).status_code
        == 409
    )

    # Approve unverified draft -> still rejected with 409 (must be verified_resolved).
    assert (
        client.post(
            f"/api/v1/remediations/{unverified_id}/review",
            headers=owner_a,
            json={"decision": "approved_for_manual_pr"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/remediations/{unverified_id}/draft-pr-preview", headers=owner_a
        ).status_code
        == 409
    )

    # Create verified remediation draft and approve as owner.
    verified_id = client.post(
        "/api/v1/remediations",
        headers=dev_a,
        json={
            "finding_id": finding_id,
            "llm_provider": "anthropic",
            "model_name": "claude-sonnet-draft",
            "proposed_diff": _VALID_DIFF,
            "validation_report": {"validation_status": "verified_resolved"},
        },
    ).json()["id"]
    assert (
        client.post(
            f"/api/v1/remediations/{verified_id}/review",
            headers=owner_a,
            json={"decision": "approved_for_manual_pr", "note": "Verified locally."},
        ).status_code
        == 200
    )

    # RBAC & tenant isolation: developer/viewer -> 403, cross-tenant owner -> 404.
    assert (
        client.post(
            f"/api/v1/remediations/{verified_id}/draft-pr-preview", headers=dev_a
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/remediations/{verified_id}/draft-pr-preview", headers=viewer_a
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/remediations/{verified_id}/draft-pr-preview", headers=owner_b
        ).status_code
        == 404
    )

    # Owner succeeds with draft-only payload (no external API call, no auto-merge).
    preview = client.post(
        f"/api/v1/remediations/{verified_id}/draft-pr-preview", headers=owner_a
    )
    assert preview.status_code == 200
    body = preview.json()
    assert body["draft"] is True
    assert body["auto_merge_allowed"] is False
    assert body["external_api_called"] is False
    assert body["repository_full_name"] == "alpha/payments-api"
    assert body["branch_name"].startswith("privward/fix-pw001-")
    assert body["diff"] == _VALID_DIFF
    assert "not legal advice" in body["body"]

    # Audit event recorded.
    session_factory: sessionmaker[Any] = client.app.state.session_factory  # type: ignore[attr-defined]
    with session_factory() as db:
        events = (
            db.execute(
                select(AuditEvent).where(
                    AuditEvent.organization_id == seeded.org_a_id,
                    AuditEvent.action == "remediation.draft_pr_preview_generated",
                    AuditEvent.resource_id == verified_id,
                )
            )
            .scalars()
            .all()
        )
    assert len(events) == 1
