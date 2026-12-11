"""Secure login module with bcrypt, SQLite storage, account lockout, and 2FA."""

import os
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import bcrypt

from cybershield.auth.otp import verify_totp_code
from cybershield.password_checker import check_password_strength

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION_MINUTES = 5


def get_db_path() -> Path:
    """Get SQLite database path from environment or default home directory."""
    env_path = os.environ.get("CYBERSHIELD_DB_PATH")
    if env_path:
        return Path(env_path).expanduser().resolve()
    return Path.home() / ".cybershield" / "users.db"


def init_db(db_path: Path | None = None) -> Path:
    """Initialize SQLite database and users table with parameterized setup."""
    path = db_path if db_path else get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(path))
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            lock_until TEXT DEFAULT NULL,
            created_at TEXT NOT NULL,
            totp_secret TEXT DEFAULT NULL,
            totp_enabled INTEGER DEFAULT 0
        )
        """)
    # Migration check for existing databases without totp columns
    cursor.execute("PRAGMA table_info(users)")
    columns = [col[1] for col in cursor.fetchall()]
    if "totp_secret" not in columns:
        cursor.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT DEFAULT NULL")
    if "totp_enabled" not in columns:
        cursor.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0")

    conn.commit()
    conn.close()
    return path


def validate_username(username: str) -> None:
    """Validate username rules (3-30 chars, alphanumeric and underscore/hyphen only)."""
    import re

    if not username or not isinstance(username, str):
        raise ValueError("Username cannot be empty.")
    if not re.match(r"^[a-zA-Z0-9_-]{3,30}$", username):
        raise ValueError(
            "Username must be 3-30 characters long and contain only letters, numbers, underscores, and hyphens."
        )


def register_user(username: str, password: str, db_path: Path | None = None) -> bool:
    """Register a new user with bcrypt-hashed password and password strength validation."""
    validate_username(username)

    if not password:
        raise ValueError("Password cannot be empty.")

    # Enforce minimum password policy using password strength checker
    strength_res = check_password_strength(password)
    if strength_res["score"] < 40:
        raise ValueError(
            f"Password is too weak (Score: {strength_res['score']}/100). Please choose a stronger password."
        )

    path = init_db(db_path)
    conn = sqlite3.connect(str(path))
    cursor = conn.cursor()

    # Check if user already exists
    cursor.execute("SELECT username FROM users WHERE username = ?", (username,))
    if cursor.fetchone():
        conn.close()
        raise ValueError(f"Username '{username}' is already taken.")

    # Hash password with bcrypt
    salt = bcrypt.gensalt()
    pwd_hash = bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")
    now = datetime.now(UTC).isoformat()

    cursor.execute(
        """
        INSERT INTO users (username, password_hash, failed_attempts, lock_until, created_at, totp_secret, totp_enabled)
        VALUES (?, ?, 0, NULL, ?, NULL, 0)
        """,
        (username, pwd_hash, now),
    )
    conn.commit()
    conn.close()
    return True


def setup_totp(
    username: str, password: str, secret: str, db_path: Path | None = None
) -> bool:
    """Enable TOTP 2FA for user after verifying password."""
    validate_username(username)
    if not password or not secret:
        raise ValueError("Password and secret cannot be empty.")

    path = init_db(db_path)
    conn = sqlite3.connect(str(path))
    cursor = conn.cursor()

    cursor.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        raise ValueError("User not found.")

    pwd_hash = row[0]
    if not bcrypt.checkpw(password.encode("utf-8"), pwd_hash.encode("utf-8")):
        conn.close()
        raise ValueError("Incorrect password.")

    cursor.execute(
        "UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE username = ?",
        (secret, username),
    )
    conn.commit()
    conn.close()
    return True


def login_user(
    username: str,
    password: str,
    totp_code: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Authenticate user with bcrypt and optional 2FA, accounting for lockout."""
    validate_username(username)

    if not password:
        raise ValueError("Password cannot be empty.")

    path = init_db(db_path)
    conn = sqlite3.connect(str(path))
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT password_hash, failed_attempts, lock_until, totp_secret, totp_enabled
        FROM users WHERE username = ?
        """,
        (username,),
    )
    row = cursor.fetchone()

    generic_error = "Invalid username or password."

    if not row:
        conn.close()
        bcrypt.checkpw(
            b"dummy_password", bcrypt.hashpw(b"dummy_password", bcrypt.gensalt())
        )
        raise ValueError(generic_error)

    pwd_hash, failed_attempts, lock_until_str, totp_secret, totp_enabled = row
    now = datetime.now(UTC)

    # Check if currently locked out (must happen BEFORE any credential verification)
    if lock_until_str:
        lock_until = datetime.fromisoformat(lock_until_str)
        if now < lock_until:
            remaining = int((lock_until - now).total_seconds() / 60) + 1
            conn.close()
            # Perform timing-attack-resistant dummy check even when locked
            bcrypt.checkpw(password.encode("utf-8"), pwd_hash.encode("utf-8"))
            raise ValueError(
                f"Account is temporarily locked due to repeated failed login attempts. Try again in ~{remaining} minute(s)."
            )
        else:
            # Lockout period expired, reset counters
            cursor.execute(
                "UPDATE users SET failed_attempts = 0, lock_until = NULL WHERE username = ?",
                (username,),
            )
            conn.commit()
            failed_attempts = 0

    # Verify password with bcrypt
    is_valid = bcrypt.checkpw(password.encode("utf-8"), pwd_hash.encode("utf-8"))

    if not is_valid:
        failed_attempts += 1
        if failed_attempts >= MAX_FAILED_ATTEMPTS:
            lock_until = now + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
            cursor.execute(
                "UPDATE users SET failed_attempts = ?, lock_until = ? WHERE username = ?",
                (failed_attempts, lock_until.isoformat(), username),
            )
            conn.commit()
            conn.close()
            raise ValueError(
                "Account locked due to 5 consecutive failed login attempts. Please try again later."
            )
        else:
            cursor.execute(
                "UPDATE users SET failed_attempts = ? WHERE username = ?",
                (failed_attempts, username),
            )
            conn.commit()
            conn.close()
            raise ValueError(generic_error)

    # If 2FA is enabled, verify TOTP code
    if totp_enabled == 1:
        if not totp_code:
            conn.close()
            return {"status": "2FA_REQUIRED", "username": username}
        if not verify_totp_code(totp_secret, totp_code):
            # Failed TOTP verification counts as a failed login attempt
            failed_attempts += 1
            if failed_attempts >= MAX_FAILED_ATTEMPTS:
                lock_until = now + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
                cursor.execute(
                    "UPDATE users SET failed_attempts = ?, lock_until = ? WHERE username = ?",
                    (failed_attempts, lock_until.isoformat(), username),
                )
                conn.commit()
                conn.close()
                raise ValueError(
                    "Account locked due to 5 consecutive failed login attempts. Please try again later."
                )
            else:
                cursor.execute(
                    "UPDATE users SET failed_attempts = ? WHERE username = ?",
                    (failed_attempts, username),
                )
                conn.commit()
                conn.close()
                raise ValueError("Invalid 2FA verification code.")

    # Successful login: reset failed attempts
    cursor.execute(
        "UPDATE users SET failed_attempts = 0, lock_until = NULL WHERE username = ?",
        (username,),
    )
    conn.commit()
    conn.close()
    return {"status": "SUCCESS", "username": username}
