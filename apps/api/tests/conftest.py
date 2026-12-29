"""Shared fixtures creating two isolated organizations with SHA-256 hashed tokens."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.core.auth import hash_token
from app.core.config import Settings
from app.db.models import (
    ApiToken,
    GitHubInstallation,
    Organization,
    OrgMembership,
    Repository,
    User,
)
from app.main import create_app


def _make_dummy_token(label: str) -> str:
    """Assemble a non-secret dummy token dynamically so secret scanners ignore it."""
    return "_".join(["test", "bearer", label, "0001"])


@dataclass(frozen=True)
class SeededTenants:
    org_a_id: str
    org_b_id: str
    org_a_owner_id: str
    org_a_dev_id: str
    org_a_viewer_id: str
    org_b_owner_id: str
    org_a_installation_id: str
    org_b_installation_id: str
    org_a_repo_id: str
    org_b_repo_id: str
    org_a_owner_token: str
    org_a_dev_token: str
    org_a_viewer_token: str
    org_b_owner_token: str
    expired_token: str
    revoked_token: str
    inactive_user_token: str
    no_membership_token: str
    db_path: Path


def _auth_header(raw_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {raw_token}"}


def auth_headers(raw_token: str) -> dict[str, str]:
    return _auth_header(raw_token)


def make_finding_payload(
    *,
    suffix: str = "1",
    rule_id: str = "PW001",
    sub_rule_id: str = "PW001-PY-LOG",
    severity: str = "medium",
    confidence: str = "high",
    file_path: str = "app/service.py",
    redacted: bool = True,
    snippet: str = "logger.info('email=<REDACTED>')",
    remediation_status: str = "open",
) -> dict[str, Any]:
    hex_char = suffix[-1] if suffix[-1] in "0123456789abcdef" else "a"
    return {
        "finding_id": "pw_f_" + (hex_char * 16),
        "fingerprint": "sha256:" + (hex_char * 64),
        "rule_id": rule_id,
        "sub_rule_id": sub_rule_id,
        "source_engine": "opengrep" if rule_id != "PW005" else "gitleaks",
        "engine_rule_id": "privward.test.rule",
        "title": f"Test finding {suffix}",
        "category": "privacy" if rule_id != "PW005" else "security",
        "severity": severity,
        "confidence": confidence,
        "location": {
            "file_path": file_path,
            "start_line": 12,
            "end_line": 12,
            "start_column": 1,
            "end_column": 35,
            "symbol_context": "handle_signup",
        },
        "evidence": {
            "snippet": snippet,
            "redacted": redacted,
            "redaction_reason": "masked_pii" if redacted else None,
            "data_types_suspected": ["email"],
            "sink_type": "logger",
        },
        "explanation": "Potential unmasked personal data written to logs.",
        "potential_impact": "Log exposure could widen breach scope.",
        "suggested_remediation": "Mask or replace with opaque identifiers.",
        "legal_mappings": [
            {
                "dpdp_rule_id": "DPDP-R6-1A",
                "catalogue_version": "2026.12.1",
                "act_section": "Section 8(5)",
                "dpdp_rule": "Rule 6(1)(a)",
                "official_reference": "DPDP Act, 2023, s.8(5)",
                "official_url": "https://www.meity.gov.in/data-protection-framework",
                "effective_date": "2027-05-13",
                "commencement_status": "enacted_not_yet_commenced",
                "legal_certainty": "requires_legal_interpretation",
                "applicability_status": "potentially_applicable",
                "relevance_note": "Engineering mapping for review.",
            }
        ],
        "applicability_status": "potentially_applicable",
        "technical_verification_status": "unverified_static_match",
        "remediation_status": remediation_status,
        "suppressed": False,
        "suppression_reason": None,
        "scan_metadata": {
            "scan_id": "scan_unit_001",
            "timestamp_utc": "2026-12-29T10:00:00Z",
            "scanner_version": "0.1.0",
            "catalogue_version": "2026.12.1",
        },
    }


def make_scan_payload(
    repository_id: str,
    findings: list[dict[str, Any]] | None = None,
    *,
    commit_sha: str = "abcdef1234567",
    target_root: str | None = "/Users/example/private-checkout",
) -> dict[str, Any]:
    items = findings if findings is not None else [make_finding_payload()]
    return {
        "repository_id": repository_id,
        "commit_sha": commit_sha,
        "pr_number": "42",
        "report": {
            "scan_id": "scan_unit_001",
            "target_root": target_root,
            "timestamp_utc": "2026-12-29T10:00:00Z",
            "scanner_version": "0.1.0",
            "catalogue_version": "2026.12.1",
            "duration_ms": 145,
            "files_scanned": 12,
            "privacy_config_found": True,
            "skipped": {
                "symlinks": 0,
                "non_regular": 0,
                "ignored": 2,
                "oversized": 0,
                "binary": 1,
                "unreadable": 0,
                "limit_reached": False,
            },
            "engines": [
                {
                    "engine": "opengrep",
                    "version": "2.2.0",
                    "duration_ms": 100,
                    "findings_count": len(items),
                }
            ],
            "warnings": [],
            "summary_by_severity": {"critical": 999},  # Must be recomputed server-side!
            "summary_by_rule": {"PW999": 999},
            "findings": items,
        },
    }


@pytest.fixture()
def api_env(tmp_path: Path) -> Iterator[tuple[TestClient, SeededTenants]]:
    db_path = tmp_path / "test_privward.db"
    catalogue_path = (
        Path(__file__).resolve().parents[3] / "rules" / "dpdp" / "v2026.12" / "catalogue.yaml"
    )
    settings = Settings(
        environment="test",
        database_url=f"sqlite:///{db_path}",
        auth_enabled=True,
        cors_origins_raw="http://localhost:3000",
        cors_allow_credentials=True,
        catalogue_path=catalogue_path,
        max_scan_payload_bytes=32 * 1024,
        max_findings_per_scan=5,
        auto_init_db=True,
        enable_docs=False,
    )
    app = create_app(settings)

    with TestClient(app) as client:
        session_factory: sessionmaker[Any] = app.state.session_factory
        with session_factory() as db:
            org_a = Organization(name="Alpha Fintech", slug="alpha-fintech")
            org_b = Organization(name="Beta Health", slug="beta-health")
            db.add_all([org_a, org_b])
            db.flush()

            user_a_owner = User(email="owner@alpha.example", full_name="Alpha Owner")
            user_a_dev = User(email="dev@alpha.example", full_name="Alpha Dev")
            user_a_viewer = User(email="viewer@alpha.example", full_name="Alpha Viewer")
            user_b_owner = User(email="owner@beta.example", full_name="Beta Owner")
            user_inactive = User(
                email="inactive@alpha.example", full_name="Inactive User", is_active=False
            )
            user_orphan = User(email="orphan@alpha.example", full_name="Orphan User")
            db.add_all(
                [user_a_owner, user_a_dev, user_a_viewer, user_b_owner, user_inactive, user_orphan]
            )
            db.flush()

            db.add_all(
                [
                    OrgMembership(
                        organization_id=org_a.id, user_id=user_a_owner.id, role="owner"
                    ),
                    OrgMembership(
                        organization_id=org_a.id, user_id=user_a_dev.id, role="developer"
                    ),
                    OrgMembership(
                        organization_id=org_a.id, user_id=user_a_viewer.id, role="viewer"
                    ),
                    OrgMembership(
                        organization_id=org_b.id, user_id=user_b_owner.id, role="owner"
                    ),
                    OrgMembership(
                        organization_id=org_a.id, user_id=user_inactive.id, role="developer"
                    ),
                ]
            )

            inst_a = GitHubInstallation(
                organization_id=org_a.id,
                installation_id=10001,
                permissions_snapshot={"contents": "read"},
            )
            inst_b = GitHubInstallation(
                organization_id=org_b.id,
                installation_id=20002,
                permissions_snapshot={"contents": "read"},
            )
            db.add_all([inst_a, inst_b])
            db.flush()

            repo_a = Repository(
                organization_id=org_a.id,
                github_installation_id=inst_a.id,
                full_name="alpha/payments-api",
            )
            repo_b = Repository(
                organization_id=org_b.id,
                github_installation_id=inst_b.id,
                full_name="beta/patient-portal",
            )
            db.add_all([repo_a, repo_b])
            db.flush()

            tok_a_owner = _make_dummy_token("alpha_owner")
            tok_a_dev = _make_dummy_token("alpha_dev")
            tok_a_viewer = _make_dummy_token("alpha_viewer")
            tok_b_owner = _make_dummy_token("beta_owner")
            tok_expired = _make_dummy_token("expired")
            tok_revoked = _make_dummy_token("revoked")
            tok_inactive = _make_dummy_token("inactive")
            tok_orphan = _make_dummy_token("orphan")

            now = datetime.now(UTC)
            db.add_all(
                [
                    ApiToken(
                        organization_id=org_a.id,
                        user_id=user_a_owner.id,
                        name="alpha-owner",
                        hashed_token=hash_token(tok_a_owner),
                    ),
                    ApiToken(
                        organization_id=org_a.id,
                        user_id=user_a_dev.id,
                        name="alpha-dev",
                        hashed_token=hash_token(tok_a_dev),
                    ),
                    ApiToken(
                        organization_id=org_a.id,
                        user_id=user_a_viewer.id,
                        name="alpha-viewer",
                        hashed_token=hash_token(tok_a_viewer),
                    ),
                    ApiToken(
                        organization_id=org_b.id,
                        user_id=user_b_owner.id,
                        name="beta-owner",
                        hashed_token=hash_token(tok_b_owner),
                    ),
                    ApiToken(
                        organization_id=org_a.id,
                        user_id=user_a_owner.id,
                        name="expired",
                        hashed_token=hash_token(tok_expired),
                        expires_at=now - timedelta(minutes=5),
                    ),
                    ApiToken(
                        organization_id=org_a.id,
                        user_id=user_a_owner.id,
                        name="revoked",
                        hashed_token=hash_token(tok_revoked),
                        revoked_at=now - timedelta(minutes=1),
                    ),
                    ApiToken(
                        organization_id=org_a.id,
                        user_id=user_inactive.id,
                        name="inactive",
                        hashed_token=hash_token(tok_inactive),
                    ),
                    ApiToken(
                        organization_id=org_a.id,
                        user_id=user_orphan.id,
                        name="orphan",
                        hashed_token=hash_token(tok_orphan),
                    ),
                ]
            )
            db.commit()

            seeded = SeededTenants(
                org_a_id=org_a.id,
                org_b_id=org_b.id,
                org_a_owner_id=user_a_owner.id,
                org_a_dev_id=user_a_dev.id,
                org_a_viewer_id=user_a_viewer.id,
                org_b_owner_id=user_b_owner.id,
                org_a_installation_id=inst_a.id,
                org_b_installation_id=inst_b.id,
                org_a_repo_id=repo_a.id,
                org_b_repo_id=repo_b.id,
                org_a_owner_token=tok_a_owner,
                org_a_dev_token=tok_a_dev,
                org_a_viewer_token=tok_a_viewer,
                org_b_owner_token=tok_b_owner,
                expired_token=tok_expired,
                revoked_token=tok_revoked,
                inactive_user_token=tok_inactive,
                no_membership_token=tok_orphan,
                db_path=db_path,
            )

        yield client, seeded
