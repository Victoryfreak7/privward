"""Clean Python reference fixture — expected ZERO PW001/PW003 findings."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class UserProfile:
    id: str
    email: str
    phone: str


class DummyAnalytics:
    def capture(self, distinct_id: str, event: str, properties: dict[str, Any]) -> None:
        pass

    def track(self, distinct_id: str, event: str, properties: dict[str, Any]) -> None:
        pass


posthog = DummyAnalytics()
mixpanel = DummyAnalytics()


def mask_email(email: str) -> str:
    _, domain = email.split("@", 1)
    return f"***@{domain}"


def hash_identifier(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def handle_signup_clean(user: UserProfile) -> None:
    logger.info("User signed up user_id=%s", user.id)
    logger.info("Contact notification email_sent=%s", True)
    logger.info("Masked contact=%s", mask_email(user.email))
    logger.debug("Lookup hash=%s", hash_identifier(user.email))
    posthog.capture(user.id, "signup_completed", {"plan": "starter", "email_verified": True})
    mixpanel.track(user.id, "page_view", {"route": "/pricing"})
