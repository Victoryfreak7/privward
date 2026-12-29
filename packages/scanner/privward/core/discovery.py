"""Safe, deterministic repository file discovery.

Enforces Threat Model controls T01 (path containment), T02 (symlink-escape
prevention), and T03 (size/count/binary DoS guards). Never executes or imports
code from the target repository.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from pathspec import PathSpec

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        ".turbo",
        ".terraform",
        ".privward-tmp",
        "dist",
        "build",
    }
)

DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB
DEFAULT_MAX_TOTAL_BYTES = 250 * 1024 * 1024  # 250 MiB
DEFAULT_MAX_FILES = 10_000
BINARY_SNIFF_BYTES = 8_192

PRIVACY_CONFIG_FILENAMES: frozenset[str] = frozenset({".privward.yaml", ".privward.yml"})


class FileLanguage(StrEnum):
    """Supported source and configuration file classifications."""

    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    TERRAFORM = "terraform"
    YAML = "yaml"
    JSON = "json"
    OTHER = "other"


_EXTENSION_MAP: dict[str, FileLanguage] = {
    ".py": FileLanguage.PYTHON,
    ".pyi": FileLanguage.PYTHON,
    ".js": FileLanguage.JAVASCRIPT,
    ".mjs": FileLanguage.JAVASCRIPT,
    ".cjs": FileLanguage.JAVASCRIPT,
    ".jsx": FileLanguage.JAVASCRIPT,
    ".ts": FileLanguage.TYPESCRIPT,
    ".mts": FileLanguage.TYPESCRIPT,
    ".cts": FileLanguage.TYPESCRIPT,
    ".tsx": FileLanguage.TYPESCRIPT,
    ".tf": FileLanguage.TERRAFORM,
    ".tfvars": FileLanguage.TERRAFORM,
    ".hcl": FileLanguage.TERRAFORM,
    ".yaml": FileLanguage.YAML,
    ".yml": FileLanguage.YAML,
    ".json": FileLanguage.JSON,
}


class DiscoveryError(ValueError):
    """Raised when the target directory is invalid or cannot be scanned safely."""


@dataclass(frozen=True, slots=True)
class DiscoveredFile:
    """Metadata for a safe, regular file inside the target repository."""

    absolute_path: Path
    relative_path: str  # Normalized POSIX path relative to repo root
    language: FileLanguage
    size_bytes: int


@dataclass(slots=True)
class SkippedCounts:
    """Audit counters explaining why entries were skipped during discovery."""

    symlinks: int = 0
    non_regular: int = 0
    ignored: int = 0
    oversized: int = 0
    binary: int = 0
    unreadable: int = 0
    limit_reached: bool = False


@dataclass(slots=True)
class DiscoveryResult:
    """Deterministic result of scanning a target directory tree."""

    root: Path
    files: list[DiscoveredFile] = field(default_factory=list)
    privacy_config_path: Path | None = None
    skipped: SkippedCounts = field(default_factory=SkippedCounts)
    total_bytes: int = 0

    def by_language(self, *languages: FileLanguage) -> list[DiscoveredFile]:
        """Return discovered files matching any of the given languages."""
        wanted = set(languages)
        return [item for item in self.files if item.language in wanted]


def _load_ignore_spec(root: Path, filename: str) -> PathSpec[Any] | None:
    """Load a root-level ignore file safely without following symlinks."""
    candidate = root / filename
    try:
        st = os.lstat(candidate)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > 256 * 1024:
        return None
    try:
        lines = candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None
    return PathSpec.from_lines("gitignore", lines)


def _is_binary(path: Path) -> bool:
    """Detect likely binary files by checking the leading chunk for NUL bytes."""
    with path.open("rb") as fh:
        chunk = fh.read(BINARY_SNIFF_BYTES)
    return b"\x00" in chunk


def _classify_language(path: Path) -> FileLanguage:
    return _EXTENSION_MAP.get(path.suffix.lower(), FileLanguage.OTHER)


def _is_ignored(rel_posix: str, is_dir: bool, specs: list[PathSpec[Any]]) -> bool:
    probe = f"{rel_posix}/" if is_dir else rel_posix
    return any(spec.match_file(probe) for spec in specs)


def discover_repository(
    target_path: Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> DiscoveryResult:
    """Walk ``target_path`` safely and return a deterministic list of files.

    Guarantees:
    - Never follows directory or file symlinks.
    - Verifies every accepted path resolves strictly inside ``root``.
    - Skips special files (FIFOs, sockets, device nodes), binaries, and
      files exceeding ``max_file_bytes``.
    - Respects root ``.gitignore`` and ``.privwardignore`` files.
    """
    try:
        root = target_path.resolve(strict=True)
    except OSError as exc:
        raise DiscoveryError(
            f"Target path does not exist or cannot be resolved: {target_path}"
        ) from exc

    if not root.is_dir():
        raise DiscoveryError(f"Target path must be a directory: {root}")

    if max_file_bytes <= 0 or max_total_bytes <= 0 or max_files <= 0:
        raise DiscoveryError("Discovery limits must be positive integers.")

    ignore_specs: list[PathSpec[Any]] = []
    for ignore_file in (".gitignore", ".privwardignore"):
        spec = _load_ignore_spec(root, ignore_file)
        if spec is not None:
            ignore_specs.append(spec)

    result = DiscoveryResult(root=root)

    for current_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current_dir)

        # Prune excluded, symlinked, and ignored subdirectories deterministically.
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            dir_path = current_path / dirname
            rel_dir = dir_path.relative_to(root).as_posix()

            if dirname in excluded_dirs:
                result.skipped.ignored += 1
                continue
            if dir_path.is_symlink():
                result.skipped.symlinks += 1
                continue
            if _is_ignored(rel_dir, is_dir=True, specs=ignore_specs):
                result.skipped.ignored += 1
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if len(result.files) >= max_files or result.total_bytes >= max_total_bytes:
                result.skipped.limit_reached = True
                result.files.sort(key=lambda item: item.relative_path)
                return result

            file_path = current_path / filename
            try:
                st = os.lstat(file_path)
            except OSError:
                result.skipped.unreadable += 1
                continue

            if stat.S_ISLNK(st.st_mode):
                result.skipped.symlinks += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                result.skipped.non_regular += 1
                continue

            # Defense-in-depth containment check against resolved root.
            try:
                resolved_file = file_path.resolve(strict=True)
            except OSError:
                result.skipped.unreadable += 1
                continue
            if not resolved_file.is_relative_to(root):
                result.skipped.symlinks += 1
                continue

            rel_posix = resolved_file.relative_to(root).as_posix()

            if _is_ignored(rel_posix, is_dir=False, specs=ignore_specs):
                result.skipped.ignored += 1
                continue

            if st.st_size > max_file_bytes:
                result.skipped.oversized += 1
                continue

            if result.total_bytes + st.st_size > max_total_bytes:
                result.skipped.limit_reached = True
                continue

            try:
                if _is_binary(resolved_file):
                    result.skipped.binary += 1
                    continue
            except OSError:
                result.skipped.unreadable += 1
                continue

            if current_path == root and filename in PRIVACY_CONFIG_FILENAMES:
                result.privacy_config_path = resolved_file

            result.files.append(
                DiscoveredFile(
                    absolute_path=resolved_file,
                    relative_path=rel_posix,
                    language=_classify_language(resolved_file),
                    size_bytes=st.st_size,
                )
            )
            result.total_bytes += st.st_size

    result.files.sort(key=lambda item: item.relative_path)
    return result
