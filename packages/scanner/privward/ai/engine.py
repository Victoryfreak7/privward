"""Remediation orchestrator enforcing opt-in egress and strict JSON validation."""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import ValidationError

from privward.ai.models import RemediationProposal, RemediationResult
from privward.ai.prompts import DEFAULT_CONTEXT_RADIUS_LINES, build_prompt, extract_minimal_context
from privward.ai.provider import LLMProvider
from privward.findings.models import Finding

_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL | re.IGNORECASE)


class RemediationError(ValueError):
    """Raised when an LLM returns malformed JSON or violates the strict output schema."""


def parse_proposal(raw_output: str) -> RemediationProposal:
    """Parse and strictly validate raw LLM text into a ``RemediationProposal``."""
    cleaned = raw_output.strip()
    fence_match = _FENCE_RE.match(cleaned)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise RemediationError(f"LLM output was not valid JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise RemediationError("LLM output JSON root must be an object.")

    try:
        return RemediationProposal.model_validate(payload)
    except ValidationError as exc:
        raise RemediationError(f"LLM output violated RemediationProposal schema: {exc}") from exc


def propose_remediation(
    *,
    repo_root: Path,
    finding: Finding,
    provider: LLMProvider | None,
    confirm_send: bool = False,
    radius_lines: int = DEFAULT_CONTEXT_RADIUS_LINES,
) -> RemediationResult:
    """Prepare redacted prompt and optionally request a structured diff proposal.

    When ``confirm_send`` is False, returns a ``dry_run`` result with the exact
    outbound payload preview and NEVER contacts any external provider.
    """
    context = extract_minimal_context(
        repo_root=repo_root,
        finding=finding,
        radius_lines=radius_lines,
    )
    prompt = build_prompt(context)

    if not confirm_send:
        return RemediationResult(
            status="dry_run",
            finding_id=finding.finding_id,
            provider=provider.provider_name if provider is not None else None,
            model=provider.model_name if provider is not None else None,
            context=context,
            prompt_preview=prompt,
            proposal=None,
        )

    if provider is None:
        raise RemediationError("An LLM provider must be configured when confirm_send=True.")

    raw_response = provider.complete_json(
        system_prompt=prompt.system_prompt,
        user_prompt=prompt.user_prompt,
    )
    proposal = parse_proposal(raw_response)

    return RemediationResult(
        status="proposed",
        finding_id=finding.finding_id,
        provider=provider.provider_name,
        model=provider.model_name,
        context=context,
        prompt_preview=prompt,
        proposal=proposal,
    )
