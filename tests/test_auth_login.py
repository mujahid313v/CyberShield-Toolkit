"""Tests for secure authentication and login module."""

from pathlib import Path

import pytest

from cybershield.auth.login import login_user, register_user, validate_username


def test_validate_username():
    validate_username("alice_123")
    validate_username("bob-456")

    with pytest.raises(ValueError):
        validate_username("ab")  # too short

    with pytest.raises(ValueError):
        validate_username("a" * 31)  # too long

    with pytest.raises(ValueError):
        validate_username("alice; DROP TABLE users;")  # invalid characters

    with pytest.raises(ValueError):
        validate_username("")


def test_register_success(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    res = register_user("testuser", "StrongP@ssw0rd123!", db_path=db_file)
    assert res is True


def test_register_weak_password(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    with pytest.raises(ValueError, match="Password is too weak"):
        register_user("testuser", "weak", db_path=db_file)


def test_register_duplicate_user(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    register_user("testuser", "StrongP@ssw0rd123!", db_path=db_file)
    with pytest.raises(ValueError, match="already taken"):
        register_user("testuser", "AnotherStrong123!", db_path=db_file)


def test_register_empty_password(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    with pytest.raises(ValueError, match="Password cannot be empty"):
        register_user("testuser", "", db_path=db_file)


def test_login_success(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    register_user("testuser", "StrongP@ssw0rd123!", db_path=db_file)
    res = login_user("testuser", "StrongP@ssw0rd123!", db_path=db_file)
    assert res is True


def test_login_wrong_password(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    register_user("testuser", "StrongP@ssw0rd123!", db_path=db_file)
    with pytest.raises(ValueError, match="Invalid username or password"):
        login_user("testuser", "WrongP@ssw0rd123!", db_path=db_file)


def test_login_nonexistent_user(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    with pytest.raises(ValueError, match="Invalid username or password"):
        login_user("nobody", "StrongP@ssw0rd123!", db_path=db_file)


def test_login_empty_password(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    with pytest.raises(ValueError, match="Password cannot be empty"):
        login_user("testuser", "", db_path=db_file)


def test_account_lockout(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    register_user("testuser", "StrongP@ssw0rd123!", db_path=db_file)

    # 5 failed attempts
    for _ in range(5):
        with pytest.raises(ValueError):
            login_user("testuser", "WrongPassword1!", db_path=db_file)

    # 6th attempt should trigger lockout message
    with pytest.raises(ValueError, match="Account is temporarily locked"):
        login_user("testuser", "StrongP@ssw0rd123!", db_path=db_file)
