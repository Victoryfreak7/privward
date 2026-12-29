"""Deliberately vulnerable Python fixture for PrivWard PW001 and PW003 testing.

Contains NO real personal data or real credentials.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class UserProfile:
    id: str
    email: str
    phone: str
    full_name: str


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


def _write_audit_log(value: str) -> None:
    logger.warning("audit_detail=%s", value)  # EXPECTED: PW001 (cross-func taint)


def handle_signup_vulnerable(user: UserProfile, payload: dict[str, Any]) -> None:
    email = user.email
    logger.info("User signed up email=%s", email)  # EXPECTED: PW001 (intra-func taint)

    _write_audit_log(user.phone)

    logger.error(f"OTP failed for mobile={payload['mobile']}")  # EXPECTED: PW001 (f-string key)

    print(user)  # EXPECTED: PW001 (customer/user object dump)

    posthog.capture(
        user.id,
        "signup_completed",
        {"email": user.email, "plan": "starter"},  # EXPECTED: PW003
    )

    mixpanel.track(
        user.id,
        "onboarding_step",
        {"phone": user.phone, "step": 2},  # EXPECTED: PW003
    )


def handle_signup_safe_patterns(user: UserProfile) -> None:
    # Safe lines inside the vulnerable file (MUST NOT fire!)
    logger.info("email_verified=%s", True)
    logger.info("user_id=%s masked=%s", user.id, mask_email(user.email))
    posthog.capture(user.id, "signup_completed", {"plan": "starter", "has_phone": True})
