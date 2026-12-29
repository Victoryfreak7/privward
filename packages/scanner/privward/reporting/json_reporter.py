"""JSON reporter emitting the validated ScanReport schema."""

from __future__ import annotations

from privward.core.orchestrator import ScanReport


def render_json(report: ScanReport) -> str:
    """Serialize ``report`` to formatted JSON (all evidence already redacted)."""
    return report.model_dump_json(indent=2)
