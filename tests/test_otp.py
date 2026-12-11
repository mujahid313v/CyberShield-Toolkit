"""Tests for TOTP-based 2FA module."""

import pyotp

from cybershield.auth.otp import (
    generate_totp_secret,
    get_provisioning_uri,
    verify_totp_code,
)


def test_generate_secret():
    secret = generate_totp_secret()
    assert isinstance(secret, str)
    assert len(secret) >= 16


def test_provisioning_uri():
    secret = generate_totp_secret()
    uri = get_provisioning_uri("testuser", secret)
    assert "otpauth://totp/" in uri
    assert "testuser" in uri
    assert secret in uri


def test_verify_totp_success():
    secret = generate_totp_secret()
    totp = pyotp.TOTP(secret)
    code = totp.now()
    assert verify_totp_code(secret, code) is True


def test_verify_totp_wrong_code():
    secret = generate_totp_secret()
    assert verify_totp_code(secret, "000000") is False


def test_verify_totp_malformed_input():
    secret = generate_totp_secret()
    assert verify_totp_code(secret, "abcdef") is False
    assert verify_totp_code(secret, "12345") is False  # too short
    assert verify_totp_code(secret, None) is False
    assert verify_totp_code(secret, 123456) is False  # type: ignore
