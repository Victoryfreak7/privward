"""Strict remediation draft and human-review schemas (never auto-merges)."""

from __future__ import annotations

import json
import re
from datetime import datetime
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import ConfigDict, Field, field_validator

from app.schemas.common import StrictSchema

_MAX_DIFF_CHARS = 64_000
_MAX_VALIDATION_REPORT_BYTES = 8_000
_SENSITIVE_PREFIXES = (".git/", ".github/workflows/")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")


class RemediationReviewDecision(StrEnum):
    APPROVED_FOR_MANUAL_PR = "approved_for_manual_pr"
    REJECTED = "rejected"


def _validate_diff_path(raw_path: str) -> None:
    path_token = raw_path.split("\t", 1)[0].strip()
    if path_token in {"", "/dev/null"}:
        return
    if "\\" in path_token or "\x00" in path_token:
        raise ValueError("Unified diff contains disallowed path characters.")
    if path_token.startswith(("a/", "b/")):
        path_token = path_token[2:]
    if path_token.startswith("/") or _DRIVE_LETTER_RE.match(path_token):
        raise ValueError("Unified diff must not target absolute paths.")
    parsed = PurePosixPath(path_token)
    if ".." in parsed.parts:
        raise ValueError("Unified diff must not contain path traversal ('..').")
    normalized = parsed.as_posix()
    if any(
        normalized == prefix.rstrip("/") or normalized.startswith(prefix)
        for prefix in _SENSITIVE_PREFIXES
    ):
        raise ValueError("Unified diff must not modify repository metadata or workflow files.")


def validate_unified_diff(diff_text: str) -> str:
    """Validate that ``diff_text`` is a bounded, non-binary, traversal-free unified diff."""
    if not diff_text or not diff_text.strip():
        raise ValueError("proposed_diff must not be empty.")
    if "\x00" in diff_text:
        raise ValueError("proposed_diff must not contain NUL bytes.")
    if "GIT binary patch" in diff_text or "Binary files " in diff_text:
        raise ValueError("Binary diffs are not permitted.")

    has_file_header = False
    has_hunk_header = False
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            parts = line.split(" ")
            if len(parts) < 4:
                raise ValueError("Malformed 'diff --git' header.")
            _validate_diff_path(parts[2])
            _validate_diff_path(parts[3])
            has_file_header = True
        elif line.startswith("--- "):
            _validate_diff_path(line[4:])
            has_file_header = True
        elif line.startswith("+++ "):
            _validate_diff_path(line[4:])
            has_file_header = True
        elif line.startswith("@@ "):
            has_hunk_header = True

    if not has_file_header or not has_hunk_header:
        raise ValueError("proposed_diff must include unified diff file and hunk headers.")
    return diff_text


class RemediationCreateRequest(StrictSchema):
    finding_id: str = Field(min_length=1, max_length=36)
    llm_provider: str = Field(min_length=1, max_length=64)
    model_name: str = Field(min_length=1, max_length=120)
    proposed_diff: str = Field(min_length=1, max_length=_MAX_DIFF_CHARS)
    validation_report: dict[str, Any] = Field(default_factory=dict)

    @field_validator("proposed_diff")
    @classmethod
    def _check_diff(cls, value: str) -> str:
        return validate_unified_diff(value)

    @field_validator("validation_report")
    @classmethod
    def _check_report_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        serialized = json.dumps(value, separators=(",", ":"))
        if len(serialized.encode("utf-8")) > _MAX_VALIDATION_REPORT_BYTES:
            raise ValueError("validation_report exceeds maximum allowed size.")
        return value


class RemediationReviewRequest(StrictSchema):
    decision: RemediationReviewDecision
    note: str | None = Field(default=None, max_length=1000)


class RemediationResponse(StrictSchema):
    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: str
    organization_id: str
    finding_id: str
    llm_provider: str
    model_name: str
    proposed_diff: str
    validation_status: str
    validation_report: dict[str, Any]
    reviewed_by_user_id: str | None
    created_at: datetime
    human_review_required: bool = True
    auto_merge_allowed: bool = False


class RemediationDraftPrPreviewResponse(StrictSchema):
    draft: Literal[True] = True
    auto_merge_allowed: Literal[False] = False
    external_api_called: Literal[False] = False
    repository_full_name: str
    base_branch: str
    branch_name: str
    title: str
    body: str
    diff: str
