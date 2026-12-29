"""Tenant-scoped audit logging helper."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.auth import AuthContext
from app.db.models import AuditEvent


def record_audit_event(
    db: Session,
    auth: AuthContext,
    *,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditEvent:
    """Stage an ``AuditEvent`` row in the active transaction (caller commits)."""
    event = AuditEvent(
        organization_id=auth.organization_id,
        actor_user_id=auth.user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        event_metadata=metadata or {},
    )
    db.add(event)
    return event
