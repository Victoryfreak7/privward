"""Safe unified-diff parser, disposable patch applier, and rescan verifier.

Security guarantees (Threat Model T02, T07, T09, T15):
- Parses and applies unified diffs in pure Python (no ``patch`` / ``git apply``).
- Rejects binary diffs, file mode changes, deletions, renames, path traversal,
  ``.git/`` / ``.github/workflows/``, and edits to any file other than the target.
- Copies only safe regular files from ``core.discovery`` into an ephemeral
  ``TemporaryDirectory`` — the original repository is NEVER mutated.
- Runs optional test commands with ``shell=False``, timeout, and scrubbed env vars
  (no ``AWS_*``, ``GITHUB_TOKEN``, or LLM API keys).
- Never auto-merges; human review is always mandatory.
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict

from privward.core.discovery import DiscoveredFile, discover_repository
from privward.findings.models import Finding
from privward.scanners.checkov_adapter import CheckovAdapter
from privward.scanners.gitleaks_adapter import GitleaksAdapter
from privward.scanners.sast_adapter import OpengrepAdapter

DEFAULT_TEST_TIMEOUT_SECONDS = 60

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_FORBIDDEN_DIFF_MARKERS: tuple[str, ...] = (
    "GIT binary patch",
    "Binary files ",
    "rename from ",
    "rename to ",
    "new file mode ",
    "deleted file mode ",
    "old mode ",
    "new mode ",
)
_FORBIDDEN_TARGET_PREFIXES: tuple[str, ...] = (".git/", ".github/workflows/")
_JS_CHECKABLE_SUFFIXES: frozenset[str] = frozenset({".js", ".mjs", ".cjs"})


class ValidationStatus(StrEnum):
    VERIFIED_RESOLVED = "verified_resolved"
    STILL_PRESENT = "still_present"
    REGRESSION_DETECTED = "regression_detected"
    SYNTAX_ERROR = "syntax_error"
    TESTS_FAILED = "tests_failed"
    UNSAFE_PATCH_REJECTED = "unsafe_patch_rejected"
    PATCH_APPLY_FAILED = "patch_apply_failed"


class UnsafePatchError(ValueError):
    """Raised when a proposed diff fails safety or containment checks."""


class PatchApplyError(ValueError):
    """Raised when a safe diff's hunk context does not match the target file."""


@dataclass(frozen=True, slots=True)
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ParsedFilePatch:
    target_path: str
    hunks: tuple[DiffHunk, ...]


class PatchValidationReport(BaseModel):
    """Honest, auditable verification report comparing before vs. after scans."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str
    target_file: str
    status: ValidationStatus
    reason: str
    patch_applied: bool = False
    syntax_check_status: Literal["passed", "failed", "skipped"] = "skipped"
    syntax_check_detail: str | None = None
    tests_status: Literal["passed", "failed", "skipped_none_configured"] = "skipped_none_configured"
    tests_detail: str | None = None
    before_findings_count: int = 0
    after_findings_count: int = 0
    target_resolved: bool = False
    new_regressions: tuple[str, ...] = ()
    human_review_required: bool = True
    isolation_note: str = (
        "Executed in a disposable temp copy. For untrusted third-party repos, run optional "
        "test commands inside a --network=none non-root container."
    )


def _normalize_diff_header_path(raw: str) -> str:
    cleaned = raw.split("\t", 1)[0].strip()
    if cleaned == "/dev/null" or not cleaned or "\x00" in cleaned or "\\" in cleaned:
        raise UnsafePatchError(f"Disallowed diff path header: {raw!r}")
    if cleaned.startswith(("a/", "b/")):
        cleaned = cleaned[2:]
    pure = PurePosixPath(cleaned)
    if pure.is_absolute() or ".." in pure.parts:
        raise UnsafePatchError(f"Diff path escapes repository root: {raw!r}")
    normalized = pure.as_posix()
    for prefix in _FORBIDDEN_TARGET_PREFIXES:
        if normalized.startswith(prefix) or normalized == prefix.rstrip("/"):
            raise UnsafePatchError(f"Diff targets protected path: {normalized}")
    return normalized


def validate_and_parse_diff(diff_text: str, *, allowed_file_path: str) -> ParsedFilePatch:
    """Strictly validate and parse a single-file unified diff."""
    if not diff_text.strip():
        raise UnsafePatchError("Diff is empty.")

    for marker in _FORBIDDEN_DIFF_MARKERS:
        if marker in diff_text:
            raise UnsafePatchError(f"Disallowed diff directive detected: {marker.strip()!r}")

    allowed_norm = _normalize_diff_header_path(allowed_file_path)
    lines = diff_text.splitlines()
    file_headers_seen = 0
    old_path: str | None = None
    new_path: str | None = None
    hunks: list[DiffHunk] = []
    idx = 0

    while idx < len(lines):
        line = lines[idx]
        if line.startswith(("diff --git ", "index ")):
            idx += 1
            continue
        if line.startswith("--- "):
            if idx + 1 >= len(lines) or not lines[idx + 1].startswith("+++ "):
                raise UnsafePatchError("Malformed unified diff: '--- ' missing '+++ ' header.")
            old_path = _normalize_diff_header_path(line[4:])
            new_path = _normalize_diff_header_path(lines[idx + 1][4:])
            file_headers_seen += 1
            if file_headers_seen > 1:
                raise UnsafePatchError("Only single-file patches are permitted in MVP validation.")
            if old_path != allowed_norm or new_path != allowed_norm:
                raise UnsafePatchError(
                    f"Patch targets {old_path!r}->{new_path!r}, expected {allowed_norm!r}."
                )
            idx += 2
            continue
        if line.startswith("@@ "):
            match = _HUNK_HEADER_RE.match(line)
            if not match:
                raise UnsafePatchError(f"Malformed hunk header: {line!r}")
            old_start = int(match.group(1))
            old_count = int(match.group(2)) if match.group(2) is not None else 1
            new_start = int(match.group(3))
            new_count = int(match.group(4)) if match.group(4) is not None else 1
            idx += 1
            hunk_lines: list[str] = []
            while idx < len(lines):
                cur = lines[idx]
                if cur.startswith(("@@ ", "--- ", "diff --git ")):
                    break
                if cur.startswith("\\ No newline"):
                    idx += 1
                    continue
                if not cur.startswith((" ", "+", "-")):
                    raise UnsafePatchError(f"Unexpected diff line prefix: {cur!r}")
                hunk_lines.append(cur)
                idx += 1
            hunks.append(
                DiffHunk(
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                    lines=tuple(hunk_lines),
                )
            )
            continue
        idx += 1

    if file_headers_seen != 1 or old_path is None or new_path is None:
        raise UnsafePatchError("Diff must contain exactly one '---'/'+++' file header pair.")
    if not hunks:
        raise UnsafePatchError("Diff contains no hunks.")

    return ParsedFilePatch(target_path=allowed_norm, hunks=tuple(hunks))


def apply_parsed_patch(original_text: str, patch: ParsedFilePatch) -> str:
    """Apply parsed hunks deterministically in memory; fail cleanly on context drift."""
    had_trailing_newline = original_text.endswith("\n")
    src_lines = original_text.splitlines()
    result: list[str] = []
    cursor = 0

    for hunk in patch.hunks:
        start_idx = max(0, hunk.old_start - 1) if hunk.old_start > 0 else 0
        if start_idx < cursor or start_idx > len(src_lines):
            raise PatchApplyError(f"Hunk start line {hunk.old_start} is out of bounds.")

        result.extend(src_lines[cursor:start_idx])
        pos = start_idx

        for entry in hunk.lines:
            tag, content = entry[0], entry[1:]
            if tag == " ":
                if pos >= len(src_lines) or src_lines[pos] != content:
                    raise PatchApplyError(
                        f"Context mismatch at line {pos + 1}: expected {content!r}."
                    )
                result.append(src_lines[pos])
                pos += 1
            elif tag == "-":
                if pos >= len(src_lines) or src_lines[pos] != content:
                    raise PatchApplyError(
                        f"Removal mismatch at line {pos + 1}: expected {content!r}."
                    )
                pos += 1
            elif tag == "+":
                result.append(content)

        cursor = pos

    result.extend(src_lines[cursor:])
    joined = "\n".join(result)
    if had_trailing_newline or (result and not original_text):
        joined += "\n"
    return joined


def _check_syntax(file_path: Path) -> tuple[Literal["passed", "failed", "skipped"], str]:
    suffix = file_path.suffix.lower()
    if suffix == ".py":
        try:
            source = file_path.read_text(encoding="utf-8")
            ast.parse(source, filename=file_path.name)
        except SyntaxError as exc:
            return "failed", f"Python SyntaxError at line {exc.lineno}: {exc.msg}"
        return "passed", "Python ast.parse succeeded"

    if suffix in _JS_CHECKABLE_SUFFIXES:
        node = shutil.which("node")
        if node is None:
            return "skipped", "node binary unavailable for JS syntax check"
        try:
            proc = subprocess.run(  # noqa: S603
                [node, "--check", str(file_path)],
                shell=False,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return "skipped", f"JS syntax check could not run: {exc}"
        if proc.returncode != 0:
            return "failed", (proc.stderr or proc.stdout).strip()[:300]
        return "passed", "node --check succeeded"

    return "skipped", f"No offline syntax checker configured for {suffix or 'file'}."


def _scrubbed_env(temp_home: Path) -> dict[str, str]:
    """Return a minimal environment stripping all cloud, GitHub, and LLM secrets."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(temp_home),
        "TMPDIR": str(temp_home),
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _scan_target_file(
    *,
    workspace: Path,
    target_rel: str,
    rule_id: str,
    rules_dir: Path,
) -> list[Finding]:
    discovered = discover_repository(workspace)
    matched: list[DiscoveredFile] = [f for f in discovered.files if f.relative_path == target_rel]
    if not matched:
        return []

    if rule_id in {"PW001", "PW002", "PW003"}:
        res = OpengrepAdapter().scan(
            repo_root=discovered.root,
            files=matched,
            rules_dir=rules_dir,
            scan_id="scan_patch_validate",
        )
        return res.findings
    if rule_id == "PW004":
        res = CheckovAdapter().scan(
            repo_root=discovered.root,
            files=matched,
            scan_id="scan_patch_validate",
        )
        return res.findings
    if rule_id == "PW005":
        res = GitleaksAdapter().scan(
            repo_root=discovered.root,
            files=matched,
            scan_id="scan_patch_validate",
        )
        return res.findings
    return []


def _default_rules_dir() -> Path:
    repo_candidate = Path(__file__).resolve().parents[4] / "rules" / "semgrep"
    if repo_candidate.is_dir():
        return repo_candidate
    return Path.cwd() / "rules" / "semgrep"


def validate_patch(
    *,
    repo_root: Path,
    finding: Finding,
    diff_text: str,
    rules_dir: Path | None = None,
    test_command: Sequence[str] | None = None,
    test_timeout_seconds: int = DEFAULT_TEST_TIMEOUT_SECONDS,
) -> PatchValidationReport:
    """Validate a proposed unified diff inside an isolated temporary workspace."""
    target_rel = finding.location.file_path

    # 1. Strict diff safety & containment validation before touching any file.
    try:
        parsed_patch = validate_and_parse_diff(diff_text, allowed_file_path=target_rel)
    except UnsafePatchError as exc:
        return PatchValidationReport(
            finding_id=finding.finding_id,
            target_file=target_rel,
            status=ValidationStatus.UNSAFE_PATCH_REJECTED,
            reason=str(exc),
        )

    resolved_rules = (rules_dir or _default_rules_dir()).resolve(strict=True)
    source_discovery = discover_repository(repo_root)

    with tempfile.TemporaryDirectory(prefix="privward-patch-") as tmpdir:
        workspace = Path(tmpdir) / "repo"
        temp_home = Path(tmpdir) / "home"
        workspace.mkdir()
        temp_home.mkdir()

        # Copy ONLY safe, validated regular files from discovery (blocks symlinks!).
        for item in source_discovery.files:
            dest = workspace / item.relative_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item.absolute_path, dest)

        target_abs = workspace / target_rel
        if not target_abs.is_file():
            return PatchValidationReport(
                finding_id=finding.finding_id,
                target_file=target_rel,
                status=ValidationStatus.PATCH_APPLY_FAILED,
                reason=f"Target file not present in safe discovery snapshot: {target_rel}",
            )

        # 2. Baseline before-scan on the untouched temp copy.
        before_findings = _scan_target_file(
            workspace=workspace,
            target_rel=target_rel,
            rule_id=finding.rule_id,
            rules_dir=resolved_rules,
        )
        before_fps = {f.fingerprint for f in before_findings}

        # 3. Apply parsed diff strictly in memory, then write inside temp workspace only.
        original_text = target_abs.read_text(encoding="utf-8")
        try:
            patched_text = apply_parsed_patch(original_text, parsed_patch)
        except PatchApplyError as exc:
            return PatchValidationReport(
                finding_id=finding.finding_id,
                target_file=target_rel,
                status=ValidationStatus.PATCH_APPLY_FAILED,
                reason=str(exc),
                before_findings_count=len(before_findings),
            )
        target_abs.write_text(patched_text, encoding="utf-8")

        # 4. Offline syntax check (non-executing for Python and JS).
        syntax_status, syntax_detail = _check_syntax(target_abs)
        if syntax_status == "failed":
            return PatchValidationReport(
                finding_id=finding.finding_id,
                target_file=target_rel,
                status=ValidationStatus.SYNTAX_ERROR,
                reason=f"Patched file failed syntax check: {syntax_detail}",
                patch_applied=True,
                syntax_check_status="failed",
                syntax_check_detail=syntax_detail,
                before_findings_count=len(before_findings),
            )

        # 5. Optional explicit test command (shell=False, scrubbed env, timeout).
        tests_status: Literal["passed", "failed", "skipped_none_configured"] = (
            "skipped_none_configured"
        )
        tests_detail: str | None = "No test command configured."
        if test_command:
            try:
                proc = subprocess.run(  # noqa: S603
                    list(test_command),
                    shell=False,
                    capture_output=True,
                    text=True,
                    cwd=workspace,
                    env=_scrubbed_env(temp_home),
                    timeout=test_timeout_seconds,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                return PatchValidationReport(
                    finding_id=finding.finding_id,
                    target_file=target_rel,
                    status=ValidationStatus.TESTS_FAILED,
                    reason=f"Test command failed to execute: {exc}",
                    patch_applied=True,
                    syntax_check_status=syntax_status,
                    syntax_check_detail=syntax_detail,
                    tests_status="failed",
                    tests_detail=str(exc),
                    before_findings_count=len(before_findings),
                )
            if proc.returncode != 0:
                snippet = (proc.stderr or proc.stdout).strip()[:400]
                return PatchValidationReport(
                    finding_id=finding.finding_id,
                    target_file=target_rel,
                    status=ValidationStatus.TESTS_FAILED,
                    reason=f"Test command exited with code {proc.returncode}.",
                    patch_applied=True,
                    syntax_check_status=syntax_status,
                    syntax_check_detail=syntax_detail,
                    tests_status="failed",
                    tests_detail=snippet or f"exit_code={proc.returncode}",
                    before_findings_count=len(before_findings),
                )
            tests_status = "passed"
            tests_detail = "Configured test command exited 0."

        # 6. Targeted after-scan and regression comparison.
        after_findings = _scan_target_file(
            workspace=workspace,
            target_rel=target_rel,
            rule_id=finding.rule_id,
            rules_dir=resolved_rules,
        )
        new_regressions = tuple(
            f"{f.rule_id} ({f.sub_rule_id}) at line {f.location.start_line}: {f.title}"
            for f in after_findings
            if f.fingerprint not in before_fps
        )
        target_still_present = any(
            f.fingerprint == finding.fingerprint
            or (
                f.sub_rule_id == finding.sub_rule_id
                and f.location.start_line == finding.location.start_line
            )
            for f in after_findings
        )

        if target_still_present:
            status = ValidationStatus.STILL_PRESENT
            reason = (
                f"Target finding {finding.finding_id} ({finding.sub_rule_id}) "
                "was still detected after applying the patch."
            )
        elif new_regressions:
            status = ValidationStatus.REGRESSION_DETECTED
            reason = (
                f"Target finding cleared, but {len(new_regressions)} new finding(s) "
                "appeared in the patched file."
            )
        else:
            status = ValidationStatus.VERIFIED_RESOLVED
            reason = (
                "Patch applied cleanly, target finding disappeared on rescan, "
                "and no new findings appeared in the modified file."
            )

        return PatchValidationReport(
            finding_id=finding.finding_id,
            target_file=target_rel,
            status=status,
            reason=reason,
            patch_applied=True,
            syntax_check_status=syntax_status,
            syntax_check_detail=syntax_detail,
            tests_status=tests_status,
            tests_detail=tests_detail,
            before_findings_count=len(before_findings),
            after_findings_count=len(after_findings),
            target_resolved=not target_still_present,
            new_regressions=new_regressions,
        )
