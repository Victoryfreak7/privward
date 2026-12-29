"""Strict Pydantic v2 schemas for AI remediation input/output.

Notice: ``RemediationProposal`` intentionally contains NO free-form legal
citation or compliance-certification fields so the LLM cannot invent statutory
requirements (Threat Model control T12).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _StrictAIModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RemediationContext(_StrictAIModel):
    """Minimum necessary redacted context extracted for a single finding."""

    finding_id: str
    rule_id: str
    sub_rule_id: str
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    snippet_start_line: int = Field(ge=1)
    snippet_end_line: int = Field(ge=1)
    redacted_snippet: str
    redacted: bool
    redaction_reasons: tuple[str, ...] = ()
    injection_warning: bool = False
    title: str
    explanation: str
    suggested_remediation: str
    approved_dpdp_refs: tuple[str, ...] = ()


class PromptPayload(_StrictAIModel):
    """Exact outbound prompt payload (shown verbatim during ``--dry-run``)."""

    system_prompt: str
    user_prompt: str
    delimiter_nonce: str


class RemediationProposal(_StrictAIModel):
    """Strict structured response required from any LLM provider."""

    vulnerability_explanation: str = Field(min_length=10, max_length=2000)
    why_fix_is_appropriate: str = Field(min_length=10, max_length=2000)
    unified_diff: str = Field(min_length=10, max_length=40000)
    secure_coding_notes: tuple[str, ...] = ()
    test_suggestions: tuple[str, ...] = ()

    @field_validator("unified_diff")
    @classmethod
    def _validate_diff_markers(cls, value: str) -> str:
        if "--- " not in value or "+++ " not in value or "@@ " not in value:
            raise ValueError("unified_diff must contain '--- ', '+++ ', and '@@ ' hunk headers.")
        return value


class RemediationResult(_StrictAIModel):
    """Envelope returned by ``propose_remediation``."""

    status: Literal["dry_run", "proposed"]
    finding_id: str
    provider: str | None = None
    model: str | None = None
    context: RemediationContext
    prompt_preview: PromptPayload
    proposal: RemediationProposal | None = None
    human_review_required: bool = True
    disclaimer: str = (
        "AI-generated patch is NOT verified until applied and rescanned by PatchValidator. "
        "Never auto-merge without human review."
    )
