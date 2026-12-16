"""Tests for CLI skeleton."""

from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from cybershield import __version__
from cybershield.cli import app

runner = CliRunner()


def test_cli_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "Beginner-friendly defensive cybersecurity toolkit" in result.output


def test_cli_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"CyberShield-Toolkit v{__version__}" in result.output


def test_subcommand_helps():
    subcommands = ["password", "caesar", "integrity", "phishing", "iplookup", "auth"]
    for cmd in subcommands:
        result = runner.invoke(app, [cmd, "--help"])
        assert result.exit_code == 0
        assert "Usage:" in result.output


def test_password_cli():
    result = runner.invoke(app, ["password", "P@ssw0rd123!Secure"])
    assert result.exit_code == 0
    assert "Score:" in result.output
    assert "Strength:" in result.output
    assert (
        "P@ssw0rd123!Secure" not in result.output
    )  # Ensure password is not echoed back


def test_caesar_cli():
    result = runner.invoke(app, ["caesar", "abc", "--shift", "1"])
    assert result.exit_code == 0
    assert "bcd" in result.output

    result_dec = runner.invoke(app, ["caesar", "bcd", "--shift", "1", "--decrypt"])
    assert result_dec.exit_code == 0
    assert "abc" in result_dec.output

    result_brute = runner.invoke(app, ["caesar", "abc", "--brute"])
    assert result_brute.exit_code == 0
    assert "Shift" in result_brute.output


def test_integrity_cli(tmp_path: Path):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "file.txt").write_text("hello", encoding="utf-8")
    baseline = tmp_path / "base.json"

    # Create baseline
    res = runner.invoke(app, ["integrity", str(d), "--baseline", str(baseline)])
    assert res.exit_code == 0
    assert "Baseline saved successfully" in res.output

    # Verify OK
    res_v = runner.invoke(
        app, ["integrity", str(d), "--baseline", str(baseline), "--verify"]
    )
    assert res_v.exit_code == 0
    assert "Status: OK" in res_v.output

    # Modify file -> verify fail (exit code 1)
    (d / "file.txt").write_text("modified", encoding="utf-8")
    res_m = runner.invoke(
        app, ["integrity", str(d), "--baseline", str(baseline), "--verify"]
    )
    assert res_m.exit_code == 1
    assert "WARNING" in res_m.output
    assert "[Error]" not in res_m.output


def test_phishing_cli():
    result = runner.invoke(app, ["phishing", "https://www.example.com"])
    assert result.exit_code == 0
    assert "Risk Score:" in result.output
    assert "Risk Level: Low" in result.output

    result_high = runner.invoke(app, ["phishing", "http://192.168.1.1/login@evil.com"])
    assert result_high.exit_code == 1
    assert "Risk Level: High" in result_high.output


@patch("cybershield.ip_lookup.requests.get")
def test_iplookup_cli(mock_get):
    mock_response = mock_get.return_value
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "ip": "8.8.8.8",
        "country_name": "United States",
        "city": "Mountain View",
        "asn": "AS15169 Google LLC",
        "org": "Google LLC",
        "timezone": "America/Los_Angeles",
    }

    result = runner.invoke(app, ["iplookup", "8.8.8.8"])
    assert result.exit_code == 0
    assert "Country:  United States" in result.output
    assert "City:     Mountain View" in result.output


def test_auth_cli(tmp_path, monkeypatch):
    db_file = tmp_path / "cli_users.db"
    monkeypatch.setenv("CYBERSHIELD_DB_PATH", str(db_file))

    # Register user (input password twice for confirmation)
    reg_res = runner.invoke(
        app,
        ["auth", "register", "cliuser"],
        input="StrongP@ssw0rd123!\nStrongP@ssw0rd123!\n",
    )
    assert reg_res.exit_code == 0
    assert "registered successfully" in reg_res.output

    # Login user
    login_res = runner.invoke(
        app, ["auth", "login", "cliuser"], input="StrongP@ssw0rd123!\n"
    )
    assert login_res.exit_code == 0
    assert "Welcome back" in login_res.output


def test_auth_otp_setup_cli(tmp_path, monkeypatch):
    """Test auth otp-setup command via CLI."""
    db_file = tmp_path / "cli_otp_users.db"
    monkeypatch.setenv("CYBERSHIELD_DB_PATH", str(db_file))

    # Register user first
    reg_res = runner.invoke(
        app,
        ["auth", "register", "otpuser"],
        input="StrongP@ssw0rd123!\nStrongP@ssw0rd123!\n",
    )
    assert reg_res.exit_code == 0

    # Setup OTP with wrong password should fail
    otp_fail_res = runner.invoke(
        app, ["auth", "otp-setup", "otpuser"], input="WrongPassword!\n"
    )
    assert otp_fail_res.exit_code == 1
    assert "Error" in otp_fail_res.output

    # Setup OTP with correct password should succeed
    otp_res = runner.invoke(
        app, ["auth", "otp-setup", "otpuser"], input="StrongP@ssw0rd123!\n"
    )
    assert otp_res.exit_code == 0
    assert "Secret (Base32):" in otp_res.output
    assert "Provisioning URI:" in otp_res.output
    assert "2FA successfully enabled" in otp_res.output


def test_auth_login_with_2fa_cli(tmp_path, monkeypatch):
    """Test auth login command with 2FA via CLI."""
    import pyotp

    from cybershield.auth.login import register_user, setup_totp
    from cybershield.auth.otp import generate_totp_secret

    db_file = tmp_path / "cli_2fa_users.db"
    monkeypatch.setenv("CYBERSHIELD_DB_PATH", str(db_file))

    # Setup user with 2FA programmatically
    register_user("2fauser", "StrongP@ssw0rd123!", db_path=db_file)
    secret = generate_totp_secret()
    setup_totp("2fauser", "StrongP@ssw0rd123!", secret, db_path=db_file)

    # Login without 2FA code should prompt for it
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()

    login_res = runner.invoke(
        app,
        ["auth", "login", "2fauser"],
        input=f"StrongP@ssw0rd123!\n{valid_code}\n",
    )
    assert login_res.exit_code == 0
    assert "Welcome back" in login_res.output

    # Login with wrong 2FA code should fail
    login_fail_res = runner.invoke(
        app, ["auth", "login", "2fauser"], input="StrongP@ssw0rd123!\n000000\n"
    )
    assert login_fail_res.exit_code == 1
    assert "Error" in login_fail_res.output


def test_password_cli_prompt():
    result = runner.invoke(app, ["password"], input="PromptP@ssw0rd123!\n")
    assert result.exit_code == 0
    assert "Password Strength Analysis" in result.output
    assert "PromptP@ssw0rd123!" not in result.output


def test_integrity_cli_missing_path(tmp_path: Path):
    missing = tmp_path / "missing"
    result = runner.invoke(app, ["integrity", str(missing)])
    assert result.exit_code == 1
    assert "Path not found" in result.output


def test_integrity_cli_missing_baseline(tmp_path: Path):
    target = tmp_path / "target.txt"
    target.write_text("content", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "integrity",
            str(target),
            "--baseline",
            str(tmp_path / "missing.json"),
            "--verify",
        ],
    )
    assert result.exit_code == 1
    assert "Baseline file not found" in result.output


@patch("cybershield.cli.lookup_ip", side_effect=ValueError("invalid IP"))
def test_iplookup_cli_error(mock_lookup):
    result = runner.invoke(app, ["iplookup", "192.168.1.1"])
    assert result.exit_code == 1
    assert "[Error] invalid IP" in result.output
    mock_lookup.assert_called_once_with("192.168.1.1")


def test_auth_register_error(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_DB_PATH", str(tmp_path / "users.db"))
    result = runner.invoke(
        app,
        ["auth", "register", "bad"],
        input="weak\nweak\n",
    )
    assert result.exit_code == 1
    assert "Password is too weak" in result.output


def test_auth_login_error(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_DB_PATH", str(tmp_path / "users.db"))
    result = runner.invoke(
        app,
        ["auth", "login", "nobody"],
        input="SomeStrongP@ssw0rd!\n",
    )
    assert result.exit_code == 1
    assert "Invalid username or password" in result.output


def test_auth_otp_verify_cli():
    result = runner.invoke(app, ["auth", "otp-verify", "123456"])
    assert result.exit_code == 0
    assert "[auth] Verifying OTP: 123456" in result.output
