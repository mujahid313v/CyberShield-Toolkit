# CyberShield-Toolkit v1.0.0

**Release date:** 2026-12-17

CyberShield-Toolkit v1.0.0 is the first documented release of this beginner-friendly,
defensive cybersecurity toolkit for Python 3.11+.

## Included Features

- Password strength analysis with scores and suggestions
- Educational Caesar cipher encryption, decryption, and brute-force analysis
- SHA-256 file integrity baselines and verification
- Offline, rule-based phishing URL analysis
- Public IP lookup through the third-party ipapi.co API
- Bcrypt-backed local authentication with SQLite storage
- Five-attempt, five-minute lockout for failed passwords and TOTP codes
- Optional TOTP two-factor authentication using pyotp
- GitHub Actions CI with linting, formatting, tests, and an 80% coverage floor
- Documentation for installation, usage, security, contribution, and conduct

## Verification

The release candidate was verified with:

```text
ruff check .
black --check .
pytest -q
```

The test suite reports 94 passed, 1 skipped, and 95.95% total coverage.

## Known Limitations

- TOTP secrets are stored unencrypted in the local SQLite database.
- A locked account shows a lockout message while an unknown username shows the
  generic "Invalid username or password" message; this reveals username
  existence after lockout.
- The toolkit is local and educational; it is not a production authentication
  service or a replacement for a dedicated security product.
- The IP lookup command sends queried IP addresses to ipapi.co and is subject
  to that service's terms and free-tier rate limits.
- The Caesar cipher is for learning only and must not protect real data.

## Ethical Use

Use this project only for defensive, educational, and authorized purposes. Do
not use it to access systems without permission or to circumvent security
controls. See [SECURITY.md](https://github.com/mujahid313v/CyberShield-Toolkit/blob/main/SECURITY.md) for the full security policy.
