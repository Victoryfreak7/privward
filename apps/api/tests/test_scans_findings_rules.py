"""Tests for scan ingestion guards, findings filtering/pagination, rules, and audit logs."""

from __future__ import annotations

import json
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.db.models import AuditEvent
from tests.conftest import SeededTenants, auth_headers, make_finding_payload, make_scan_payload


def test_repository_create_duplicate_and_audit(api_env: tuple[TestClient, SeededTenants]) -> None:
    client, seeded = api_env
    headers_a = auth_headers(seeded.org_a_owner_token)
    headers_b = auth_headers(seeded.org_b_owner_token)

    created = client.post(
        "/api/v1/repositories",
        headers=headers_a,
        json={
            "full_name": "alpha/shared-name",
            "default_branch": "main",
            "github_installation_id": seeded.org_a_installation_id,
        },
    )
    assert created.status_code == 201
    repo_id = created.json()["id"]

    # Duplicate inside same organization returns 409.
    dup = client.post(
        "/api/v1/repositories",
        headers=headers_a,
        json={"full_name": "alpha/shared-name"},
    )
    assert dup.status_code == 409

    # Same repo name inside a different organization succeeds cleanly.
    other_org = client.post(
        "/api/v1/repositories",
        headers=headers_b,
        json={"full_name": "alpha/shared-name"},
    )
    assert other_org.status_code == 201

    # Invalid repo name with traversal rejected with 422.
    bad_repo = client.post(
        "/api/v1/repositories",
        headers=headers_a,
        json={"full_name": "alpha/../etc"},
    )
    assert bad_repo.status_code == 422

    # Audit event recorded for repository creation in Org A.
    session_factory: sessionmaker[Any] = client.app.state.session_factory  # type: ignore[attr-defined]
    with session_factory() as db:
        events = (
            db.execute(
                select(AuditEvent).where(
                    AuditEvent.organization_id == seeded.org_a_id,
                    AuditEvent.action == "repository.created",
                    AuditEvent.resource_id == repo_id,
                )
            )
            .scalars()
            .all()
        )
    assert len(events) == 1
    assert events[0].actor_user_id == seeded.org_a_owner_id


def test_scan_ingestion_guards_and_server_summary(
    api_env: tuple[TestClient, SeededTenants],
) -> None:
    client, seeded = api_env
    headers = auth_headers(seeded.org_a_dev_token)

    # Server recomputes summary counts instead of trusting tampered client numbers.
    payload = make_scan_payload(
        seeded.org_a_repo_id,
        [
            make_finding_payload(
                suffix="1", rule_id="PW001", severity="medium", confidence="high"
            ),
            make_finding_payload(
                suffix="2",
                rule_id="PW005",
                sub_rule_id="PW005-SECRET",
                severity="critical",
                confidence="high",
                redacted=True,
                snippet="api_key = '***REDACTED***'",
            ),
        ],
    )
    resp = client.post("/api/v1/scans", headers=headers, json=payload)
    assert resp.status_code == 201
    scan = resp.json()
    assert scan["summary_counts"] == {
        "total": 2,
        "by_severity": {"medium": 1, "critical": 1},
        "by_rule": {"PW001": 1, "PW005": 1},
    }
    # Host filesystem path target_root is not persisted or returned.
    assert "private-checkout" not in json.dumps(scan)

    # Audit event logged without raw snippet content.
    session_factory: sessionmaker[Any] = client.app.state.session_factory  # type: ignore[attr-defined]
    with session_factory() as db:
        audit_events = (
            db.execute(
                select(AuditEvent).where(
                    AuditEvent.organization_id == seeded.org_a_id,
                    AuditEvent.action == "scan.ingested",
                    AuditEvent.resource_id == scan["id"],
                )
            )
            .scalars()
            .all()
        )
    assert len(audit_events) == 1
    assert audit_events[0].event_metadata["findings_count"] == 2
    assert "REDACTED" not in json.dumps(audit_events[0].event_metadata)

    # Reject unredacted PW005 secret finding without echoing snippet in 422 response.
    sensitive_marker = "do_not_echo_raw_value"
    unredacted = make_scan_payload(
        seeded.org_a_repo_id,
        [
            make_finding_payload(
                suffix="3",
                rule_id="PW005",
                sub_rule_id="PW005-SECRET",
                severity="critical",
                redacted=False,
                snippet=sensitive_marker,
            )
        ],
    )
    unredacted_resp = client.post("/api/v1/scans", headers=headers, json=unredacted)
    assert unredacted_resp.status_code == 422
    assert sensitive_marker not in unredacted_resp.text

    # Reject path traversal inside finding location.
    traversal = make_scan_payload(
        seeded.org_a_repo_id,
        [make_finding_payload(suffix="4", file_path="../../etc/passwd")],
    )
    assert client.post("/api/v1/scans", headers=headers, json=traversal).status_code == 422

    # Reject unexpected extra field (extra="forbid").
    extra_field = make_scan_payload(seeded.org_a_repo_id)
    extra_field["unexpected"] = "nope"
    assert client.post("/api/v1/scans", headers=headers, json=extra_field).status_code == 422

    # Reject oversized finding count (> max_findings_per_scan=5 in test settings).
    too_many = make_scan_payload(
        seeded.org_a_repo_id,
        [make_finding_payload(suffix=hex(i)) for i in range(6)],
    )
    assert client.post("/api/v1/scans", headers=headers, json=too_many).status_code == 422

    # Reject oversized raw HTTP payload (> 32 KiB in test settings) -> 413.
    oversized_body = json.dumps({"pad": "x" * (40 * 1024)}).encode("utf-8")
    oversized_resp = client.post(
        "/api/v1/scans",
        headers={**headers, "Content-Type": "application/json"},
        content=oversized_body,
    )
    assert oversized_resp.status_code == 413

    # Reject chunked oversized body (without Content-Length header) -> 413.
    def _chunked_body() -> Any:
        for _ in range(5):
            yield b"x" * (8 * 1024)

    chunked_resp = client.post(
        "/api/v1/scans",
        headers={**headers, "Content-Type": "application/json"},
        content=_chunked_body(),
    )
    assert chunked_resp.status_code == 413


def test_findings_filtering_and_pagination(api_env: tuple[TestClient, SeededTenants]) -> None:
    client, seeded = api_env
    headers = auth_headers(seeded.org_a_owner_token)

    repo_two = client.post(
        "/api/v1/repositories",
        headers=headers,
        json={"full_name": "alpha/web-app"},
    ).json()["id"]

    scan_one = client.post(
        "/api/v1/scans",
        headers=headers,
        json=make_scan_payload(
            seeded.org_a_repo_id,
            [
                make_finding_payload(
                    suffix="a", rule_id="PW001", severity="medium", confidence="high"
                ),
                make_finding_payload(
                    suffix="b",
                    rule_id="PW002",
                    sub_rule_id="PW002-STORAGE",
                    severity="high",
                    confidence="medium",
                    remediation_status="resolved",
                ),
            ],
        ),
    )
    assert scan_one.status_code == 201

    scan_two = client.post(
        "/api/v1/scans",
        headers=headers,
        json=make_scan_payload(
            repo_two,
            [
                make_finding_payload(
                    suffix="c",
                    rule_id="PW003",
                    sub_rule_id="PW003-SDK",
                    severity="medium",
                    confidence="low",
                    remediation_status="open",
                ),
            ],
        ),
    )
    assert scan_two.status_code == 201

    # Pagination
    page1 = client.get("/api/v1/findings?limit=2&offset=0", headers=headers).json()
    assert page1["total"] == 3
    assert len(page1["items"]) == 2
    assert page1["has_more"] is True

    page2 = client.get("/api/v1/findings?limit=2&offset=2", headers=headers).json()
    assert page2["total"] == 3
    assert len(page2["items"]) == 1
    assert page2["has_more"] is False

    # Individual filters
    by_sev = client.get("/api/v1/findings?severity=high", headers=headers).json()
    assert by_sev["total"] == 1
    assert by_sev["items"][0]["rule_id"] == "PW002"

    by_conf = client.get("/api/v1/findings?confidence=low", headers=headers).json()
    assert by_conf["total"] == 1
    assert by_conf["items"][0]["rule_id"] == "PW003"

    by_rule = client.get("/api/v1/findings?rule_id=PW001", headers=headers).json()
    assert by_rule["total"] == 1

    by_repo = client.get(f"/api/v1/findings?repo_id={repo_two}", headers=headers).json()
    assert by_repo["total"] == 1
    assert by_repo["items"][0]["repository_id"] == repo_two

    by_status = client.get("/api/v1/findings?status=resolved", headers=headers).json()
    assert by_status["total"] == 1
    assert by_status["items"][0]["remediation_status"] == "resolved"

    # Detail lookup works for owning tenant.
    finding_id = by_status["items"][0]["id"]
    detail = client.get(f"/api/v1/findings/{finding_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["id"] == finding_id


def test_rules_endpoint_serves_real_dpdp_catalogue(
    api_env: tuple[TestClient, SeededTenants],
) -> None:
    client, _seeded = api_env
    resp = client.get("/api/v1/rules")
    assert resp.status_code == 200
    body = resp.json()
    assert body["catalogue_version"] == "2026.12.1"
    assert body["total"] >= 10
    assert "NOT legal advice" in body["disclaimer"]
    assert any(entry["dpdp_rule_id"] == "DPDP-R6-1A" for entry in body["entries"])

    filtered = client.get("/api/v1/rules?rule_id=PW005").json()
    assert filtered["total"] == 1
    assert filtered["entries"][0]["dpdp_rule_id"] == "SEC-GEN-SECRET"

    by_status = client.get(
        "/api/v1/rules?commencement_status=enacted_not_yet_commenced"
    ).json()
    assert by_status["total"] >= 1
    assert all(
        entry["commencement_status"] == "enacted_not_yet_commenced"
        for entry in by_status["entries"]
    )
