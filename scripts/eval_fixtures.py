"""Quantitative fixture evaluation harness for PrivWard (Precision / Recall / F1).

Measures actual scanner performance against ``fixtures/expected_findings.yaml``
for PW001-PW003 suites (and reports PW006 advisory counts separately so missing
config notices are never conflated with code-rule false positives).

Usage:
    cd packages/scanner && uv run --offline python ../../scripts/eval_fixtures.py
"""

from __future__ import annotations

import json
import resource
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from privward.core.orchestrator import run_scan

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "fixtures"
MANIFEST_PATH = FIXTURES_DIR / "expected_findings.yaml"
EVALUATED_CODE_RULES: frozenset[str] = frozenset({"PW001", "PW002", "PW003"})


@dataclass
class SuiteMetrics:
    suite: str
    tp: int
    fp: int
    fn: int
    exact_line_matches: int
    within_1_line_matches: int
    precision: float | None
    recall: float | None
    f1: float | None
    duration_ms: int
    other_rule_findings: dict[str, int]


def _safe_div(num: float, den: float) -> float | None:
    return round(num / den, 4) if den > 0 else None


def _compute_metrics(
    suite_name: str,
    expected: list[dict[str, Any]],
    report_findings: tuple[Any, ...],
    duration_ms: int,
) -> SuiteMetrics:
    code_findings = [f for f in report_findings if f.rule_id in EVALUATED_CODE_RULES]
    other_counts: dict[str, int] = {}
    for f in report_findings:
        if f.rule_id not in EVALUATED_CODE_RULES:
            other_counts[f.rule_id] = other_counts.get(f.rule_id, 0) + 1

    matched_actual_idx: set[int] = set()
    tp = 0
    exact_line = 0
    within_1 = 0

    for exp in expected:
        exp_rule = exp["rule_id"]
        exp_file = exp["file"]
        exp_line = int(exp["line"])

        best_idx: int | None = None
        best_delta = 10**9
        for idx, actual in enumerate(code_findings):
            if idx in matched_actual_idx:
                continue
            if actual.rule_id != exp_rule or actual.location.file_path != exp_file:
                continue
            delta = abs(actual.location.start_line - exp_line)
            if delta <= 1 and delta < best_delta:
                best_delta = delta
                best_idx = idx

        if best_idx is not None:
            matched_actual_idx.add(best_idx)
            tp += 1
            within_1 += 1
            if best_delta == 0:
                exact_line += 1

    fp = len(code_findings) - tp
    fn = len(expected) - tp

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1: float | None = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)

    return SuiteMetrics(
        suite=suite_name,
        tp=tp,
        fp=fp,
        fn=fn,
        exact_line_matches=exact_line,
        within_1_line_matches=within_1,
        precision=precision,
        recall=recall,
        f1=f1,
        duration_ms=duration_ms,
        other_rule_findings=other_counts,
    )


def main() -> int:
    manifest = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
    suites = manifest["suites"]

    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_exact = 0
    total_ms = 0
    results: list[SuiteMetrics] = []

    for suite_name, spec in suites.items():
        target = FIXTURES_DIR / suite_name
        start = time.monotonic()
        report = run_scan(target)
        elapsed_ms = int((time.monotonic() - start) * 1000)

        metrics = _compute_metrics(
            suite_name, spec.get("expected", []), report.findings, elapsed_ms
        )
        results.append(metrics)
        total_tp += metrics.tp
        total_fp += metrics.fp
        total_fn += metrics.fn
        total_exact += metrics.exact_line_matches
        total_ms += elapsed_ms

    overall_precision = _safe_div(total_tp, total_tp + total_fp)
    overall_recall = _safe_div(total_tp, total_tp + total_fn)
    overall_f1 = (
        round(
            2 * overall_precision * overall_recall / (overall_precision + overall_recall),
            4,
        )
        if overall_precision is not None
        and overall_recall is not None
        and (overall_precision + overall_recall) > 0
        else None
    )

    # macOS returns ru_maxrss in bytes; Linux returns KiB.
    raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
    peak_rss_mib = round(raw_rss / divisor, 2)

    output = {
        "evaluated_rules": sorted(EVALUATED_CODE_RULES),
        "suites": [asdict(m) for m in results],
        "overall": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "precision": overall_precision,
            "recall": overall_recall,
            "f1": overall_f1,
            "exact_line_accuracy": _safe_div(total_exact, total_tp),
            "total_duration_ms": total_ms,
            "python_process_peak_rss_mib": peak_rss_mib,
        },
        "note": (
            "Measured strictly on PrivWard reference fixtures (small synthetic repos). "
            "Real-world OSS repo benchmarks are tracked separately."
        ),
    }
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
