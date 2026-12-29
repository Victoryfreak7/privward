"""Unit and negative security tests for safe repository discovery."""

from __future__ import annotations

from pathlib import Path

import pytest

from privward.core.discovery import DiscoveryError, FileLanguage, discover_repository


def test_classifies_languages_and_finds_privacy_config(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "page.tsx").write_text(
        "export default function P() { return null; }\n", encoding="utf-8"
    )
    (tmp_path / "helper.js").write_text("export const x = 1;\n", encoding="utf-8")
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    (tmp_path / ".privward.yaml").write_text('schema_version: "1.0"\n', encoding="utf-8")

    result = discover_repository(tmp_path)
    rels = [f.relative_path for f in result.files]

    assert rels == sorted(rels)
    assert ".privward.yaml" in rels
    assert result.privacy_config_path == (tmp_path / ".privward.yaml").resolve()
    assert [f.relative_path for f in result.by_language(FileLanguage.PYTHON)] == ["app.py"]
    assert [f.relative_path for f in result.by_language(FileLanguage.TYPESCRIPT)] == ["page.tsx"]
    assert [f.relative_path for f in result.by_language(FileLanguage.JAVASCRIPT)] == ["helper.js"]
    assert [f.relative_path for f in result.by_language(FileLanguage.TERRAFORM)] == ["main.tf"]


def test_blocks_file_and_directory_symlink_escapes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_file = outside / "aws_creds.txt"
    secret_file.write_text("TOP_SECRET=1\n", encoding="utf-8")

    (repo / "safe.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "escape_file.py").symlink_to(secret_file)
    (repo / "escape_dir").symlink_to(outside)

    result = discover_repository(repo)
    assert [f.relative_path for f in result.files] == ["safe.py"]
    assert result.skipped.symlinks == 2


def test_respects_gitignore_privwardignore_and_excluded_dirs(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("ignored.py\ngen/\n", encoding="utf-8")
    (tmp_path / ".privwardignore").write_text("skip_me.ts\n", encoding="utf-8")
    (tmp_path / "keep.py").write_text("a = 1\n", encoding="utf-8")
    (tmp_path / "ignored.py").write_text("a = 2\n", encoding="utf-8")
    (tmp_path / "skip_me.ts").write_text("export const a = 1;\n", encoding="utf-8")
    (tmp_path / "gen").mkdir()
    (tmp_path / "gen" / "auto.py").write_text("a = 3\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("module.exports = {};\n", encoding="utf-8")

    result = discover_repository(tmp_path)
    rels = [f.relative_path for f in result.files]
    assert rels == [".gitignore", ".privwardignore", "keep.py"]
    assert result.skipped.ignored >= 4


def test_skips_oversized_and_binary_files(tmp_path: Path) -> None:
    (tmp_path / "small.py").write_text("ok = True\n", encoding="utf-8")
    (tmp_path / "big.py").write_text("x" * 200, encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(b"ELF\x00\x01\x02\x03")

    result = discover_repository(tmp_path, max_file_bytes=100)
    assert [f.relative_path for f in result.files] == ["small.py"]
    assert result.skipped.oversized == 1
    assert result.skipped.binary == 1


def test_enforces_max_files_limit(tmp_path: Path) -> None:
    for idx in range(5):
        (tmp_path / f"f{idx}.py").write_text("x = 1\n", encoding="utf-8")

    result = discover_repository(tmp_path, max_files=2)
    assert len(result.files) == 2
    assert result.skipped.limit_reached is True


def test_rejects_missing_or_file_target(tmp_path: Path) -> None:
    with pytest.raises(DiscoveryError):
        discover_repository(tmp_path / "does_not_exist")

    single_file = tmp_path / "only.py"
    single_file.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(DiscoveryError):
        discover_repository(single_file)
