# Security Policy

## Supported Versions

This project is currently in active development (pre-v1.0.0). Security updates are applied to the main branch.

| Version | Supported          |
| ------- | ------------------ |
| main    | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability in CyberShield-Toolkit, please report it responsibly:

### Private Disclosure via GitHub Security Advisories (Recommended)

1. Navigate to the [Security Advisories page](https://github.com/mujahid313v/CyberShield-Toolkit/security/advisories)
2. Click "Report a vulnerability"
3. Fill out the advisory form with:
   - Detailed description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if available)

### Alternative Reporting Methods

- **DO NOT** open a public GitHub issue for security vulnerabilities
- Contact the maintainer via GitHub's private messaging or email if Security Advisories are unavailable

### What to Expect

- **Acknowledgment**: We will acknowledge receipt within 48 hours
- **Timeline**: Security fixes are prioritized and typically released within 7-14 days for critical issues
- **Credit**: You will be credited in the security advisory and changelog (unless you prefer to remain anonymous)
- **Disclosure**: Please allow reasonable time for a fix before public disclosure

We take security seriously and will respond to all legitimate vulnerability reports promptly.

## Security Considerations

### Authentication & 2FA

- **Password Storage**: Passwords are hashed using bcrypt with automatically generated salts before storage in SQLite. Plain-text passwords are never stored.
- **TOTP Secret Storage**: TOTP secrets for two-factor authentication are stored **unencrypted** in the local SQLite database (`~/.cybershield/users.db` by default). This means anyone with file system access to the database file can extract TOTP secrets.
  - **Mitigation**: Ensure the database file has appropriate file permissions (readable only by the owner)
  - **Environment Variable**: You can set `CYBERSHIELD_DB_PATH` to store the database in a custom location
  - **Future Enhancement**: Full encryption-at-rest for TOTP secrets would require additional key management infrastructure
- **Account Lockout**: After 5 consecutive failed login attempts (password or 2FA code), accounts are temporarily locked for 5 minutes to prevent brute-force attacks
- **Timing Attacks**: Password verification uses bcrypt's constant-time comparison. Failed username lookups perform a dummy bcrypt operation to prevent username enumeration via timing analysis.

### Database Security

- **Local Storage**: User data is stored in a local SQLite database
- **File Permissions**: On Unix-like systems, ensure `~/.cybershield/` has mode `700` (owner-only access)
- **Backups**: If backing up the database, ensure backups are encrypted and secured appropriately

### Educational Purpose

This toolkit is designed for **educational and defensive security purposes only**:
- Password strength checking
- Caesar cipher demonstrations (not for real encryption)
- File integrity monitoring
- Phishing URL analysis
- IP address lookup

**DO NOT** use this toolkit for:
- Attacking systems you don't own or have explicit permission to test
- Circumventing security controls
- Any illegal activities

### Dependencies

This project relies on third-party libraries. Regularly update dependencies to receive security patches:

```bash
pip install --upgrade -r requirements.txt
```

Key security-critical dependencies:
- `bcrypt`: Password hashing
- `pyotp`: TOTP/2FA implementation
- `requests`: HTTP client for IP lookup

## Security Best Practices for Users

1. **Strong Passwords**: Use passwords with:
   - At least 12 characters
   - Mix of uppercase, lowercase, numbers, and symbols
   - No dictionary words or personal information

2. **2FA Setup**: 
   - Store your TOTP secret securely (e.g., password manager)
   - Use a dedicated authenticator app (Google Authenticator, Authy, etc.)
   - **Do not paste secrets into online tools** (QR generators, etc.) — this exposes your 2FA secret

3. **System Security**:
   - Keep your operating system and Python environment updated
   - Use file system encryption where available
   - Regular backups of important data

4. **Database Location**:
   - Consider storing the database in an encrypted volume
   - Set `CYBERSHIELD_DB_PATH` to a secure location
   - Restrict file permissions to owner-only access

## Known Limitations

- **TOTP Secrets**: Stored unencrypted in the local SQLite database — anyone with file system access can extract them
- **Username Enumeration**: Locked accounts reveal different error messages than unknown usernames, allowing an attacker to confirm a username exists once it becomes locked
- **Physical Access**: No protection against someone with physical access to the system or database file
- **No Encryption-at-Rest**: SQLite database is stored in plaintext
- **Local-Only**: Authentication has no network/server component
- **Database Modification**: Account lockout can be bypassed by directly editing the database file (requires file system access)

## Changelog of Security Fixes

### 2026-12-15
- **Extended**: Added detailed vulnerability reporting via GitHub Security Advisories
- **Documented**: Username enumeration limitation through lockout message differences

### 2026-12-11
- **Fixed**: TOTP verification failures now correctly increment the failed attempt counter and trigger account lockout after 5 failures, preventing brute-force attacks on 2FA codes
- **Fixed**: Account lockout now occurs before credential verification, ensuring locked accounts cannot be accessed even with correct credentials

---

**Disclaimer**: This is an educational project. While we implement security best practices, it should not be used as the sole authentication system for production applications handling sensitive data.
