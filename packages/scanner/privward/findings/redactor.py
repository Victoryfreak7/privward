"""Defense-in-depth redaction for secrets and high-confidence Indian PII literals.

All raw matches from secret scanners (e.g., Gitleaks ``Secret`` / ``Match``)
and checksum-verified Aadhaar/PAN/phone literals MUST pass through this module
before writing Terminal, JSON, SARIF, Markdown reports, logs, or LLM prompts
(Threat Model control T04).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from privward.findings.models import Evidence

# Standard Verhoeff checksum tables used by UIDAI for Aadhaar 12-digit numbers.
_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

# Private keys may span multiple lines.
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)

# Common credential token formats caught as defense-in-depth alongside Gitleaks.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", _PRIVATE_KEY_RE),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("api_secret_prefix", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
)

# Aadhaar candidate: 12 digits (optionally grouped 4-4-4), excluding leading 0/1.
_AADHAAR_CANDIDATE_RE = re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)")

# Indian PAN: 5 letters (4th = valid holder type), 4 digits, 1 letter.
_PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")

# Indian mobile only when explicitly prefixed with +91 to avoid masking arbitrary ints.
_INDIA_MOBILE_RE = re.compile(r"(?<!\w)\+91[\s-]?[6-9]\d{4}[\s-]?\d{5}\b")


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Output of redacting a text snippet."""

    text: str
    redacted: bool
    reasons: tuple[str, ...] = ()


def is_valid_verhoeff(digits: str) -> bool:
    """Return True if ``digits`` passes the Verhoeff checksum algorithm."""
    if not digits or not digits.isdigit():
        return False
    checksum = 0
    for idx, ch in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


def is_valid_aadhaar_candidate(raw: str) -> bool:
    """Return True if ``raw`` matches Aadhaar format (12 digits, starts 2-9) and Verhoeff."""
    digits = re.sub(r"[ -]", "", raw)
    if len(digits) != 12 or not digits.isdigit() or digits[0] in {"0", "1"}:
        return False
    return is_valid_verhoeff(digits)


def redact_secret_value(value: str) -> str:
    """Mask an extracted secret value while preserving at most a short type prefix."""
    if len(value) >= 12 and "_" in value[:10]:
        prefix = value.split("_", 1)[0]
        if 2 <= len(prefix) <= 6 and prefix.isalpha():
            return f"{prefix}_****REDACTED****"
    return "****REDACTED****"


def redact_text(text: str, *, extra_secrets: Sequence[str] = ()) -> RedactionResult:
    """Scrub exact known secrets, token patterns, and verified Indian PII literals."""
    scrubbed = text
    reasons: list[str] = []

    # 1. Exact caller-provided secrets (longest first to avoid partial leftovers).
    for secret in sorted({s for s in extra_secrets if s}, key=len, reverse=True):
        if secret in scrubbed:
            scrubbed = scrubbed.replace(secret, redact_secret_value(secret))
            if "explicit_secret" not in reasons:
                reasons.append("explicit_secret")

    # 2. Known token & private-key patterns.
    for reason, pattern in _SECRET_PATTERNS:
        if pattern.search(scrubbed):
            if reason == "private_key":
                scrubbed = pattern.sub("[REDACTED:private_key]", scrubbed)
            else:
                scrubbed = pattern.sub(lambda m: redact_secret_value(m.group(0)), scrubbed)
            if reason not in reasons:
                reasons.append(reason)

    # 3. Verhoeff-verified Aadhaar literals only (prevents flagging random 12-digit IDs).
    aadhaar_hit = False

    def _mask_aadhaar(match: re.Match[str]) -> str:
        nonlocal aadhaar_hit
        candidate = match.group(0)
        if is_valid_aadhaar_candidate(candidate):
            aadhaar_hit = True
            return "[REDACTED:aadhaar_like]"
        return candidate

    scrubbed = _AADHAAR_CANDIDATE_RE.sub(_mask_aadhaar, scrubbed)
    if aadhaar_hit:
        reasons.append("aadhaar_like")

    # 4. Indian PAN literals (valid 4th-character holder type).
    if _PAN_RE.search(scrubbed):
        scrubbed = _PAN_RE.sub("[REDACTED:pan_like]", scrubbed)
        reasons.append("pan_like")

    # 5. Explicitly +91-prefixed Indian mobile literals.
    if _INDIA_MOBILE_RE.search(scrubbed):
        scrubbed = _INDIA_MOBILE_RE.sub("[REDACTED:phone_in]", scrubbed)
        reasons.append("phone_in")

    return RedactionResult(
        text=scrubbed,
        redacted=bool(reasons),
        reasons=tuple(reasons),
    )


def redact_evidence(evidence: Evidence, *, extra_secrets: Sequence[str] = ()) -> Evidence:
    """Return a copy of ``evidence`` with its snippet scrubbed of secrets and PII."""
    res = redact_text(evidence.snippet, extra_secrets=extra_secrets)
    if not res.redacted:
        return evidence
    merged_reasons = [r for r in (evidence.redaction_reason, *res.reasons) if r]
    # Preserve order while deduplicating.
    deduped = list(dict.fromkeys(merged_reasons))
    return evidence.model_copy(
        update={
            "snippet": res.text,
            "redacted": True,
            "redaction_reason": ",".join(deduped),
        }
    )
