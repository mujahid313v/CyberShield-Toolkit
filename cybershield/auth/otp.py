"""TOTP-based two-factor authentication module using pyotp."""

import pyotp


def generate_totp_secret() -> str:
    """Generate a secure random base32 TOTP secret."""
    return pyotp.random_base32()


def get_provisioning_uri(username: str, secret: str) -> str:
    """Generate provisioning URI for authenticator app QR codes."""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=username, issuer_name="CyberShield-Toolkit")


def verify_totp_code(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code with time window tolerance."""
    if not code or not isinstance(code, str):
        return False
    # Validate format: exactly 6 numeric digits
    if not code.isdigit() or len(code) != 6:
        return False

    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)
