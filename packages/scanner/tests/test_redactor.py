"""Tests for secret and Indian PII redaction (Threat Model control T04)."""

from __future__ import annotations

from privward.findings.models import Evidence
from privward.findings.redactor import (
    _VERHOEFF_D,
    _VERHOEFF_P,
    is_valid_aadhaar_candidate,
    is_valid_verhoeff,
    redact_evidence,
    redact_text,
)


def _compute_verhoeff_check_digit(body_digits: str) -> str:
    """Compute valid Verhoeff trailing check digit for test-vector generation."""
    checksum = 0
    for idx, ch in enumerate(reversed(body_digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    for candidate in range(10):
        if _VERHOEFF_D[checksum][_VERHOEFF_P[0][candidate]] == 0:
            return str(candidate)
    raise AssertionError("No valid Verhoeff check digit found")


def test_verhoeff_accepts_valid_and_rejects_transposition_or_bad_digit() -> None:
    body = "23456789012"
    check = _compute_verhoeff_check_digit(body)
    valid = body + check
    assert is_valid_verhoeff(valid) is True
    assert is_valid_aadhaar_candidate(f"{valid[:4]} {valid[4:8]} {valid[8:]}") is True

    # Corrupt final digit -> must fail.
    bad_last = body + str((int(check) + 1) % 10)
    assert is_valid_verhoeff(bad_last) is False
    assert is_valid_aadhaar_candidate(bad_last) is False

    # Adjacent transposition -> Verhoeff guarantees detection.
    transposed = valid[0] + valid[2] + valid[1] + valid[3:]
    assert is_valid_verhoeff(transposed) is False

    # Leading 0 or 1 is invalid for Aadhaar even if checksum passes.
    zero_body = "12345678901"
    zero_valid = zero_body + _compute_verhoeff_check_digit(zero_body)
    assert is_valid_verhoeff(zero_valid) is True
    assert is_valid_aadhaar_candidate(zero_valid) is False


def test_redacts_explicit_secrets_and_known_token_patterns() -> None:
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    fake_custom = "custom_super_secret_token_999"
    snippet = f'TOKEN = "{fake_gh}"\nAPI_KEY = "{fake_custom}"'

    res = redact_text(snippet, extra_secrets=(fake_custom,))
    assert res.redacted is True
    assert fake_gh not in res.text
    assert fake_custom not in res.text
    assert "ghp_****REDACTED****" in res.text
    assert "explicit_secret" in res.reasons
    assert "github_token" in res.reasons


def test_redacts_private_key_block() -> None:
    # Assembled at runtime so secret scanners and push protection see zero key headers in Git.
    begin_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
    end_hdr = "-----END " + "RSA PRIVATE KEY-----"
    fake_pem = f"{begin_hdr}\nNOTAREALKEYDATA1234567890\n{end_hdr}"
    res = redact_text(fake_pem)
    assert res.redacted is True
    assert "NOTAREALKEYDATA" not in res.text
    assert "[REDACTED:private_key]" in res.text


def test_redacts_verhoeff_aadhaar_but_leaves_non_verhoeff_order_id() -> None:
    body = "45678901234"
    check = _compute_verhoeff_check_digit(body)
    valid_aadhaar = f"{body[:4]} {body[4:8]} {body[8:]}{check}"
    bad_order_id = body + str((int(check) + 1) % 10)

    res_valid = redact_text(f"id={valid_aadhaar}")
    assert res_valid.redacted is True
    assert valid_aadhaar not in res_valid.text
    assert "[REDACTED:aadhaar_like]" in res_valid.text

    res_invalid = redact_text(f"order_id={bad_order_id}")
    assert res_invalid.redacted is False
    assert bad_order_id in res_invalid.text


def test_redacts_valid_pan_and_plus91_mobile_only() -> None:
    # 4th character 'P' = Individual (valid PAN holder code); 'X' = invalid.
    real_fmt_pan = "ABCPK1234F"
    invalid_pan_4th = "ABCXK1234F"

    sample = f"pan={real_fmt_pan} ref={invalid_pan_4th} phone=+91 98765 43210 ts=9876543210"
    res1 = redact_text(sample)
    assert res1.redacted is True
    assert real_fmt_pan not in res1.text
    assert "[REDACTED:pan_like]" in res1.text
    assert invalid_pan_4th in res1.text
    assert "+91 98765 43210" not in res1.text
    assert "[REDACTED:phone_in]" in res1.text
    assert "9876543210" in res1.text


def test_redact_evidence_updates_flags_without_mutating_original() -> None:
    fake_aws = "AKIA" + "1234567890ABCDEF"
    original = Evidence(snippet=f'aws_key = "{fake_aws}"', sink_type="source_code")
    scrubbed = redact_evidence(original)

    assert original.redacted is False
    assert fake_aws in original.snippet
    assert scrubbed.redacted is True
    assert fake_aws not in scrubbed.snippet
    assert scrubbed.redaction_reason == "aws_access_key"
