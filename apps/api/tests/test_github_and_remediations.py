"""Tests for HMAC-verified GitHub App webhooks and remediation draft/review APIs."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings
from app.db.models import AuditEvent, GitHubInstallation, PendingGitHubInstallation
from app.main import create_app
from tests.conftest import SeededTenants, auth_headers, make_scan_payload

_VALID_DIFF = """--- a/app/service.py
+++ b/app/service.py
@@ -10,3 +10,3 @@ def handle_signup(email: str) -> None:
-    logger.info("email=%s", email)
+    logger.info("email=%s", mask_email(email))
"""


def _make_webhook_secret() -> str:
    """Assemble dummy webhook secret dynamically so secret scanners ignore it."""
    return "_".join(["test", "whsec", "local", "0001"])


def _sign_body(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def test_webhook_returns_503_when_secret_unconfigured(
    api_env: tuple[TestClient, SeededTenants],
) -> None:
    client, _seeded = api_env
    body = json.dumps({"zen": "keep it simple"}).encode("utf-8")
    resp = client.post(
        "/api/v1/integrations/github/webhook",
        headers={"X-GitHub-Event": "ping", "Content-Type": "application/json"},
        content=body,
    )
    assert resp.status_code == 503


def test_webhook_hmac_verification_events_and_status_isolation(
    api_env: tuple[TestClient, SeededTenants],
) -> None:
    client, seeded = api_env
    secret = _make_webhook_secret()
    app: Any = client.app
    app.state.settings = app.state.settings.model_copy(update={"github_webhook_secret": secret})

    ping_body = json.dumps({"zen": "security first"}).encode("utf-8")

    # Missing or invalid HMAC signatures fail closed with 401.
    missing_sig = client.post(
        "/api/v1/integrations/github/webhook",
        headers={"X-GitHub-Event": "ping", "Content-Type": "application/json"},
        content=ping_body,
    )
    assert missing_sig.status_code == 401

    bad_sig = client.post(
        "/api/v1/integrations/github/webhook",
        headers={
            "X-GitHub-Event": "ping",
            "X-Hub-Signature-256": "sha256=" + ("0" * 64),
            "Content-Type": "application/json",
        },
        content=ping_body,
    )
    assert bad_sig.status_code == 401

    # Valid HMAC ping returns 200 pong.
    valid_ping = client.post(
        "/api/v1/integrations/github/webhook",
        headers={
            "X-GitHub-Event": "ping",
            "X-Hub-Signature-256": _sign_body(secret, ping_body),
            "Content-Type": "application/json",
        },
        content=ping_body,
    )
    assert valid_ping.status_code == 200
    assert valid_ping.json() == {"status": "pong", "event": "ping", "action": None,
                                 "installation_id": None}

    # Linked installation event (10001 -> Org A) updates snapshot and writes AuditEvent.
    linked_payload = json.dumps(
        {
            "action": "suspended",
            "installation": {
                "id": 10001,
                "account": {"login": "alpha-org"},
                "permissions": {"contents": "read", "pull_requests": "write"},
            },
        }
    ).encode("utf-8")
    linked_resp = client.post(
        "/api/v1/integrations/github/webhook",
        headers={
            "X-GitHub-Event": "installation",
            "X-Hub-Signature-256": _sign_body(secret, linked_payload),
            "Content-Type": "application/json",
        },
        content=linked_payload,
    )
    assert linked_resp.status_code == 200
    assert linked_resp.json()["status"] == "processed"

    session_factory: sessionmaker[Any] = app.state.session_factory
    with session_factory() as db:
        inst_a = db.execute(
            select(GitHubInstallation).where(GitHubInstallation.installation_id == 10001)
        ).scalar_one()
        assert inst_a.permissions_snapshot["status"] == "suspended"
        assert inst_a.permissions_snapshot["account_login"] == "alpha-org"
        events = (
            db.execute(
                select(AuditEvent).where(
                    AuditEvent.organization_id == seeded.org_a_id,
                    AuditEvent.action == "github.installation.suspended",
                )
            )
            .scalars()
            .all()
        )
        assert len(events) == 1

    # Linked installation_repositories event updates snapshot and audits.
    repo_evt_body = json.dumps(
        {
            "action": "added",
            "installation": {"id": 10001, "account": {"login": "alpha-org"}},
            "repositories_added": [{"full_name": "alpha/new-repo"}],
            "repositories_removed": [],
        }
    ).encode("utf-8")
    repo_evt_resp = client.post(
        "/api/v1/integrations/github/webhook",
        headers={
            "X-GitHub-Event": "installation_repositories",
            "X-Hub-Signature-256": _sign_body(secret, repo_evt_body),
            "Content-Type": "application/json",
        },
        content=repo_evt_body,
    )
    assert repo_evt_resp.status_code == 200
    assert repo_evt_resp.json()["status"] == "processed"

    # Unlinked installation ID (99999) is stored honestly without guessing any tenant org.
    unlinked_body = json.dumps(
        {
            "action": "created",
            "installation": {
                "id": 99999,
                "account": {"login": "unlinked-org"},
                "permissions": {"contents": "read"},
            },
        }
    ).encode("utf-8")
    unlinked_resp = client.post(
        "/api/v1/integrations/github/webhook",
        headers={
            "X-GitHub-Event": "installation",
            "X-Hub-Signature-256": _sign_body(secret, unlinked_body),
            "Content-Type": "application/json",
        },
        content=unlinked_body,
    )
    assert unlinked_resp.status_code == 200
    assert unlinked_resp.json()["status"] == "unlinked"

    with session_factory() as db:
        pending = db.execute(
            select(PendingGitHubInstallation).where(
                PendingGitHubInstallation.installation_id == 99999
            )
        ).scalar_one()
        assert pending.status == "pending_link"
        assert pending.account_login == "unlinked-org"

    # Authenticated status endpoint isolates tenants strictly.
    assert client.get("/api/v1/integrations/github/status").status_code == 401
    status_a = client.get(
        "/api/v1/integrations/github/status", headers=auth_headers(seeded.org_a_owner_token)
    )
    assert status_a.status_code == 200
    assert status_a.json()["permission_mode"] == "read_only_default"
    assert [item["installation_id"] for item in status_a.json()["items"]] == [10001]

    status_b = client.get(
        "/api/v1/integrations/github/status", headers=auth_headers(seeded.org_b_owner_token)
    )
    assert status_b.status_code == 200
    assert [item["installation_id"] for item in status_b.json()["items"]] == [20002]


def test_webhook_rejects_oversized_payload(tmp_path: Path) -> None:
    db_path = tmp_path / "webhook_limit.db"
    dummy_secret = _make_webhook_secret()
    settings = Settings(
        environment="test",
        database_url=f"sqlite:///{db_path}",
        auth_enabled=True,
        github_webhook_secret=dummy_secret,
        max_webhook_payload_bytes=2048,
        auto_init_db=True,
    )
    assert dummy_secret not in repr(settings)
    app = create_app(settings)
    with TestClient(app) as client:
        oversized = json.dumps({"pad": "x" * 4096}).encode("utf-8")
        resp = client.post(
            "/api/v1/integrations/github/webhook",
            headers={"X-GitHub-Event": "ping", "Content-Type": "application/json"},
            content=oversized,
        )
        assert resp.status_code == 413


def test_remediations_lifecycle_rbac_and_tenant_isolation(
    api_env: tuple[TestClient, SeededTenants],
) -> None:
    client, seeded = api_env
    owner_a = auth_headers(seeded.org_a_owner_token)
    dev_a = auth_headers(seeded.org_a_dev_token)
    viewer_a = auth_headers(seeded.org_a_viewer_token)
    owner_b = auth_headers(seeded.org_b_owner_token)

    # Seed one finding in Org A and one finding in Org B.
    assert (
        client.post(
            "/api/v1/scans", headers=dev_a, json=make_scan_payload(seeded.org_a_repo_id)
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/scans", headers=owner_b, json=make_scan_payload(seeded.org_b_repo_id)
        ).status_code
        == 201
    )
    finding_a_id = client.get("/api/v1/findings", headers=dev_a).json()["items"][0]["id"]
    finding_b_id = client.get("/api/v1/findings", headers=owner_b).json()["items"][0]["id"]

    # Auth required.
    assert client.get("/api/v1/remediations").status_code == 401

    # Viewer cannot create remediation draft (403).
    viewer_create = client.post(
        "/api/v1/remediations",
        headers=viewer_a,
        json={
            "finding_id": finding_a_id,
            "llm_provider": "manual",
            "model_name": "human-draft",
            "proposed_diff": _VALID_DIFF,
        },
    )
    assert viewer_create.status_code == 403

    # Cross-tenant finding attachment fails with 404 (no IDOR leak).
    cross_create = client.post(
        "/api/v1/remediations",
        headers=dev_a,
        json={
            "finding_id": finding_b_id,
            "llm_provider": "manual",
            "model_name": "human-draft",
            "proposed_diff": _VALID_DIFF,
        },
    )
    assert cross_create.status_code == 404

    # Unsafe diffs rejected (path traversal, workflow edits, binary patch).
    traversal_diff = "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n"
    assert (
        client.post(
            "/api/v1/remediations",
            headers=dev_a,
            json={
                "finding_id": finding_a_id,
                "llm_provider": "manual",
                "model_name": "human-draft",
                "proposed_diff": traversal_diff,
            },
        ).status_code
        == 422
    )
    workflow_diff = (
        "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\n"
    )
    assert (
        client.post(
            "/api/v1/remediations",
            headers=dev_a,
            json={
                "finding_id": finding_a_id,
                "llm_provider": "manual",
                "model_name": "human-draft",
                "proposed_diff": workflow_diff,
            },
        ).status_code
        == 422
    )
    binary_diff = "GIT binary patch\nliteral 0\n"
    assert (
        client.post(
            "/api/v1/remediations",
            headers=dev_a,
            json={
                "finding_id": finding_a_id,
                "llm_provider": "manual",
                "model_name": "human-draft",
                "proposed_diff": binary_diff,
            },
        ).status_code
        == 422
    )

    # Developer creates draft remediation -> 201 pending_review, human review required.
    created = client.post(
        "/api/v1/remediations",
        headers=dev_a,
        json={
            "finding_id": finding_a_id,
            "llm_provider": "anthropic",
            "model_name": "claude-sonnet-draft",
            "proposed_diff": _VALID_DIFF,
            "validation_report": {"syntax": "passed", "tests": "skipped_none_configured"},
        },
    )
    assert created.status_code == 201
    attempt = created.json()
    attempt_id = attempt["id"]
    assert attempt["validation_status"] == "pending_review"
    assert attempt["human_review_required"] is True
    assert attempt["auto_merge_allowed"] is False

    # Viewer can read own org's remediations; Org B gets empty list and 404 on direct GET.
    assert client.get("/api/v1/remediations", headers=viewer_a).json()["total"] == 1
    assert client.get(f"/api/v1/remediations/{attempt_id}", headers=viewer_a).status_code == 200
    assert client.get("/api/v1/remediations", headers=owner_b).json()["total"] == 0
    assert client.get(f"/api/v1/remediations/{attempt_id}", headers=owner_b).status_code == 404

    # Only owner/admin may review (developer & viewer -> 403; cross-tenant owner -> 404).
    review_body = {"decision": "approved_for_manual_pr", "note": "Looks safe for manual PR."}
    assert (
        client.post(
            f"/api/v1/remediations/{attempt_id}/review", headers=dev_a, json=review_body
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/remediations/{attempt_id}/review", headers=viewer_a, json=review_body
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/remediations/{attempt_id}/review", headers=owner_b, json=review_body
        ).status_code
        == 404
    )

    reviewed = client.post(
        f"/api/v1/remediations/{attempt_id}/review", headers=owner_a, json=review_body
    )
    assert reviewed.status_code == 200
    reviewed_data = reviewed.json()
    assert reviewed_data["validation_status"] == "approved_for_manual_pr"
    assert reviewed_data["reviewed_by_user_id"] == seeded.org_a_owner_id
    assert reviewed_data["auto_merge_allowed"] is False

    # Verify audit events written for both creation and review without raw diff text.
    session_factory: sessionmaker[Any] = client.app.state.session_factory  # type: ignore[attr-defined]
    with session_factory() as db:
        actions = {
            row.action: row.event_metadata
            for row in db.execute(
                select(AuditEvent).where(
                    AuditEvent.organization_id == seeded.org_a_id,
                    AuditEvent.resource_id == attempt_id,
                )
            )
            .scalars()
            .all()
        }
    assert set(actions) == {"remediation.created", "remediation.reviewed"}
    assert "mask_email" not in json.dumps(actions)
