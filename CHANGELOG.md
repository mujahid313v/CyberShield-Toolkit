# Changelog

All notable changes to CyberShield-Toolkit are documented here.

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-17

### Added

- Password strength checker with scoring and suggestions
- Educational Caesar cipher encryption, decryption, and brute-force commands
- SHA-256 file integrity checker with baseline creation and verification
- Rule-based phishing URL detector
- Public IP geolocation and network lookup through ipapi.co
- Secure login with bcrypt password hashing, SQLite storage, and account lockout
- TOTP-based two-factor authentication using pyotp
- GitHub Actions CI for linting, formatting, and tests
- Comprehensive project, security, contribution, and community documentation

### Security

- Failed passwords and failed TOTP codes share the five-attempt, five-minute
  account lockout mechanism
- Locked accounts reject login attempts before credential verification
- TOTP secrets are stored unencrypted in the local SQLite database
- A locked account displays a different error from an unknown username, so
  username existence can be determined after lockout

[1.0.0]: https://github.com/mujahid313v/CyberShield-Toolkit/releases/tag/v1.0.0
