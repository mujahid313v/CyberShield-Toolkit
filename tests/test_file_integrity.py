"""Tests for file integrity checker module."""

from pathlib import Path
from unittest.mock import patch

import pytest

from cybershield.file_integrity import (
    hash_file,
    save_baseline,
    scan_path,
    verify_baseline,
)


def test_hash_file(tmp_path: Path):
    f = tmp_path / "test.txt"
    f.write_text("hello integrity", encoding="utf-8")
    h = hash_file(f)
    assert isinstance(h, str)
    assert len(h) == 64


def test_scan_single_file(tmp_path: Path):
    f = tmp_path / "single.txt"
    f.write_text("content", encoding="utf-8")
    res = scan_path(f)
    assert "single.txt" in res
    assert "hash" in res["single.txt"]
    assert res["single.txt"]["size"] == 7


def test_scan_missing_path():
    with pytest.raises(FileNotFoundError):
        scan_path(Path("nonexistent_path_12345"))


def test_baseline_save_and_verify_ok(tmp_path: Path):
    d = tmp_path / "project"
    d.mkdir()
    f1 = d / "a.txt"
    f1.write_text("file a", encoding="utf-8")
    f2 = d / "b.txt"
    f2.write_text("file b", encoding="utf-8")

    baseline_json = tmp_path / "baseline.json"
    data = save_baseline(d, baseline_json)
    assert len(data) == 2

    res = verify_baseline(d, baseline_json)
    assert res["ok"] is True
    assert len(res["modified"]) == 0
    assert len(res["new"]) == 0
    assert len(res["deleted"]) == 0


def test_baseline_verify_violations(tmp_path: Path):
    d = tmp_path / "project"
    d.mkdir()
    f1 = d / "a.txt"
    f1.write_text("file a", encoding="utf-8")
    f2 = d / "b.txt"
    f2.write_text("file b", encoding="utf-8")

    baseline_json = tmp_path / "baseline.json"
    save_baseline(d, baseline_json)

    # 1. Modify f1
    f1.write_text("modified content", encoding="utf-8")

    # 2. Delete f2
    f2.unlink()

    # 3. Add new file f3
    f3 = d / "c.txt"
    f3.write_text("new file", encoding="utf-8")

    res = verify_baseline(d, baseline_json)
    assert res["ok"] is False
    assert "a.txt" in res["modified"]
    assert "b.txt" in res["deleted"]
    assert "c.txt" in res["new"]


def test_verify_missing_baseline(tmp_path: Path):
    d = tmp_path / "project"
    d.mkdir()
    with pytest.raises(FileNotFoundError):
        verify_baseline(d, tmp_path / "nonexistent.json")


def test_exclusions_and_baseline_omission(tmp_path: Path):
    d = tmp_path / "project"
    d.mkdir()

    # Excluded dir
    git_dir = d / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("git config", encoding="utf-8")

    # Regular file
    f = d / "code.py"
    f.write_text("print('hello')", encoding="utf-8")

    # Baseline file inside project directory
    baseline_json = d / "baseline.json"
    data = save_baseline(d, baseline_json)

    # Baseline file itself and .git should be excluded
    assert "baseline.json" not in data
    assert ".git/config" not in data
    assert "code.py" in data


def test_symlink_outside(tmp_path: Path):
    d = tmp_path / "project"
    d.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")

    symlink = d / "link.txt"
    try:
        symlink.symlink_to(outside)
    except OSError:
        pytest.skip("Symlinks not supported on this platform/user permissions")

    res = scan_path(d)
    assert "link.txt" not in res


@patch(
    "cybershield.file_integrity.hash_file",
    side_effect=PermissionError("Permission denied"),
)
def test_scan_permission_error_file(mock_hash, tmp_path: Path):
    f = tmp_path / "secret.txt"
    f.write_text("secret", encoding="utf-8")
    res = scan_path(f)
    assert res == {}


@patch(
    "cybershield.file_integrity.hash_file",
    side_effect=PermissionError("Permission denied"),
)
def test_scan_permission_error_dir(mock_hash, tmp_path: Path):
    d = tmp_path / "project"
    d.mkdir()
    f = d / "a.txt"
    f.write_text("a", encoding="utf-8")
    res = scan_path(d)
    assert res == {}


def test_scan_file_permission_error(tmp_path: Path):
    target = tmp_path / "blocked.txt"
    target.write_text("blocked", encoding="utf-8")
    with patch(
        "cybershield.file_integrity.hash_file",
        side_effect=PermissionError("Permission denied"),
    ):
        assert scan_path(target) == {}


def test_scan_baseline_file_is_excluded(tmp_path: Path):
    target = tmp_path / "project"
    target.mkdir()
    (target / "data.txt").write_text("data", encoding="utf-8")
    baseline = tmp_path / "nested" / "baseline.json"
    save_baseline(target, baseline)
    assert baseline.exists()
    assert "data.txt" in scan_path(target, baseline_file=baseline)


def test_save_baseline_creates_parent_directory(tmp_path: Path):
    target = tmp_path / "project"
    target.mkdir()
    (target / "data.txt").write_text("data", encoding="utf-8")
    output = tmp_path / "nested" / "baseline.json"
    data = save_baseline(target, output)
    assert output.exists()
    assert list(data) == ["data.txt"]


def test_verify_baseline_reports_sorted_changes(tmp_path: Path):
    target = tmp_path / "project"
    target.mkdir()
    (target / "b.txt").write_text("b", encoding="utf-8")
    (target / "a.txt").write_text("a", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    save_baseline(target, baseline)
    (target / "a.txt").write_text("changed", encoding="utf-8")
    (target / "c.txt").write_text("new", encoding="utf-8")
    (target / "b.txt").unlink()
    result = verify_baseline(target, baseline)
    assert result["modified"] == ["a.txt"]
    assert result["new"] == ["c.txt"]
    assert result["deleted"] == ["b.txt"]
