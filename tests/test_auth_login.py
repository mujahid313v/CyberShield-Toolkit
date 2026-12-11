"""Tests for secure authentication and login module."""

from pathlib import Path

import pyotp
import pytest

from cybershield.auth.login import (
    login_user,
    register_user,
    setup_totp,
    validate_username,
)
from cybershield.auth.otp import generate_totp_secret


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
    assert res["status"] == "SUCCESS"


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


def test_totp_setup_and_login(tmp_path: Path):
    db_file = tmp_path / "test_users.db"
    register_user("totpuser", "StrongP@ssw0rd123!", db_path=db_file)

    secret = generate_totp_secret()
    # Setup TOTP with wrong password should fail
    with pytest.raises(ValueError, match="Incorrect password"):
        setup_totp("totpuser", "WrongPassword1!", secret, db_path=db_file)

    # Setup TOTP with correct password should succeed
    assert setup_totp("totpuser", "StrongP@ssw0rd123!", secret, db_path=db_file) is True

    # Login without TOTP code should request 2FA
    res1 = login_user("totpuser", "StrongP@ssw0rd123!", db_path=db_file)
    assert res1["status"] == "2FA_REQUIRED"

    # Login with wrong TOTP code should fail
    with pytest.raises(ValueError, match="Invalid 2FA verification code"):
        login_user(
            "totpuser", "StrongP@ssw0rd123!", totp_code="000000", db_path=db_file
        )

    # Login with correct TOTP code should succeed
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()
    res2 = login_user(
        "totpuser", "StrongP@ssw0rd123!", totp_code=valid_code, db_path=db_file
    )
    assert res2["status"] == "SUCCESS"


def test_totp_lockout_on_wrong_codes(tmp_path: Path):
    """Test that 5 wrong TOTP codes trigger account lockout."""
    db_file = tmp_path / "test_users.db"
    register_user("locktest", "StrongP@ssw0rd123!", db_path=db_file)

    secret = generate_totp_secret()
    setup_totp("locktest", "StrongP@ssw0rd123!", secret, db_path=db_file)

    # 5 failed TOTP attempts with correct password
    for i in range(5):
        with pytest.raises(
            ValueError, match="Invalid 2FA verification code|Account locked"
        ):
            login_user(
                "locktest", "StrongP@ssw0rd123!", totp_code="000000", db_path=db_file
            )

    # 6th attempt should be locked even with correct credentials
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()
    with pytest.raises(ValueError, match="Account is temporarily locked"):
        login_user(
            "locktest", "StrongP@ssw0rd123!", totp_code=valid_code, db_path=db_file
        )


def test_totp_counter_resets_after_success(tmp_path: Path):
    """Test that failed attempt counter resets after successful login."""
    db_file = tmp_path / "test_users.db"
    register_user("resettest", "StrongP@ssw0rd123!", db_path=db_file)

    secret = generate_totp_secret()
    setup_totp("resettest", "StrongP@ssw0rd123!", secret, db_path=db_file)

    # 3 failed TOTP attempts
    for _ in range(3):
        with pytest.raises(ValueError, match="Invalid 2FA verification code"):
            login_user(
                "resettest", "StrongP@ssw0rd123!", totp_code="000000", db_path=db_file
            )

    # Successful login with correct code
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()
    res = login_user(
        "resettest", "StrongP@ssw0rd123!", totp_code=valid_code, db_path=db_file
    )
    assert res["status"] == "SUCCESS"

    # Counter should be reset, so we can fail 5 more times before lockout
    for i in range(4):
        with pytest.raises(ValueError, match="Invalid 2FA verification code"):
            login_user(
                "resettest", "StrongP@ssw0rd123!", totp_code="111111", db_path=db_file
            )

    # 5th attempt should still work (not locked yet)
    with pytest.raises(
        ValueError, match="Invalid 2FA verification code|Account locked"
    ):
        login_user(
            "resettest", "StrongP@ssw0rd123!", totp_code="111111", db_path=db_file
        )


def test_totp_lockout_rejects_correct_code(tmp_path: Path):
    """Test that lockout rejects even correct password + correct TOTP code."""
    db_file = tmp_path / "test_users.db"
    register_user("lockeduser", "StrongP@ssw0rd123!", db_path=db_file)

    secret = generate_totp_secret()
    setup_totp("lockeduser", "StrongP@ssw0rd123!", secret, db_path=db_file)

    # Trigger lockout with 5 wrong TOTP codes
    for _ in range(5):
        with pytest.raises(ValueError):
            login_user(
                "lockeduser", "StrongP@ssw0rd123!", totp_code="000000", db_path=db_file
            )

    # Try with correct password AND correct TOTP code - should still be locked
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()
    with pytest.raises(ValueError, match="Account is temporarily locked"):
        login_user(
            "lockeduser", "StrongP@ssw0rd123!", totp_code=valid_code, db_path=db_file
        )
