# CyberShield-Toolkit

[![CI Status](https://github.com/mujahid313v/CyberShield-Toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/mujahid313v/CyberShield-Toolkit/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

> **Beginner-friendly defensive cybersecurity toolkit in Python (CLI)**

A collection of educational security tools built as a learning project, demonstrating defensive cybersecurity concepts including password security, cryptography basics, file integrity monitoring, phishing detection, and secure authentication with two-factor authentication (2FA).

## ⚠️ Ethical Use Disclaimer

**This toolkit is designed exclusively for educational and defensive security purposes.**

- ✅ **Permitted uses**: Learning, password auditing on your own systems, file integrity monitoring, phishing awareness training, authorized security testing
- ❌ **Prohibited uses**: Attacking systems you don't own, circumventing security controls, unauthorized access, any illegal activities

**You are solely responsible for ensuring your use complies with all applicable laws and regulations.** The author assumes no liability for misuse of these tools.

## 🌟 Features

- **Password Strength Checker**: Evaluate password security with detailed scoring and actionable suggestions
- **Caesar Cipher Tool**: Educational encryption/decryption and brute-force demonstration (not for real security!)
- **File Integrity Checker**: SHA-256 hash-based monitoring to detect unauthorized file modifications
- **Phishing URL Detector**: Rule-based analysis to identify common phishing indicators in URLs
- **IP Address Lookup**: Geolocation and network information lookup using ipapi.co
- **Secure Authentication**: Bcrypt password hashing, SQLite storage, account lockout protection
- **Two-Factor Authentication (2FA)**: TOTP-based second factor using pyotp (compatible with Google Authenticator, Authy, etc.)

## 📋 Requirements

- Python 3.11 or higher
- Internet connection (for IP lookup feature only)

## 🚀 Installation

### 1. Clone the repository

```bash
git clone https://github.com/mujahid313v/CyberShield-Toolkit.git
cd CyberShield-Toolkit
```

### 2. Create a virtual environment

```bash
# Windows
python -m venv .venv
.venv\Scripts\activate

# macOS/Linux
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install the package

```bash
# Install in editable mode with development dependencies
pip install -e ".[dev]"
```

This installs the `cybershield` command globally in your virtual environment.

## 📖 Usage

### Password Strength Checker

Evaluate password security with detailed analysis and suggestions.

**⚠️ Security Note**: For sensitive passwords, use the interactive prompt (without passing the password as an argument) to avoid exposing it in shell history.

```bash
# Interactive mode (recommended for real passwords)
cybershield password
# Enter password to evaluate: [hidden input]

# Command-line mode (safe for examples/testing only)
cybershield password "Test123"
```

**Example output:**

```
[Password Strength Analysis]
  Score:      35/100
  Strength:   Very Weak
  Suggestions:
    - Increase password length to at least 12 characters (16+ recommended).
    - Add special characters (e.g., !@#$%^&*).
```

**Strong password example:**

```bash
cybershield password "MyStr0ng!P@ssw0rd#2024"
```

```
[Password Strength Analysis]
  Score:      80/100
  Strength:   Strong
  Suggestions:
    - Great password! Consider using a password manager to store it securely.
```

### Caesar Cipher

**⚠️ Educational Only**: The Caesar cipher is a classical encryption technique that is NOT secure for real data. Use modern encryption algorithms (AES, RSA) for actual security needs.

#### Encrypt

```bash
cybershield caesar "Hello World" --shift 3
```

```
[Notice] Caesar cipher is an educational tool for demonstration.

[Caesar Encryption] (shift=3)
  Result: Khoor Zruog
```

#### Decrypt

```bash
cybershield caesar "Khoor Zruog" --shift 3 --decrypt
```

```
[Notice] Caesar cipher is an educational tool for demonstration.

[Caesar Decryption] (shift=3)
  Result: Hello World
```

#### Brute-force (try all possible shifts)

```bash
cybershield caesar "Mjqqt" --brute
```

```
[Notice] Caesar cipher is an educational tool for demonstration.

[Caesar Brute-Force Demo] Text: 'Mjqqt'

  Shift  1: Lipps
  Shift  2: Khoor
  Shift  3: Jgnnq
  Shift  4: Ifmmp
  Shift  5: Hello
  Shift  6: Gdkkn
  Shift  7: Fcjjm
  Shift  8: Ebiil
  Shift  9: Dahhk
  Shift 10: Czggj
  Shift 11: Byffi
  Shift 12: Axeeh
  Shift 13: Zwddg
  Shift 14: Yvccf
  Shift 15: Xubbe
  Shift 16: Wtaad
  Shift 17: Vszzc
  Shift 18: Uryyb
  Shift 19: Tqxxa
  Shift 20: Spwwz
  Shift 21: Rovvy
  Shift 22: Qnuux
  Shift 23: Pmttw
  Shift 24: Olssv
  Shift 25: Nkrru
```

### File Integrity Checker

Monitor file changes using SHA-256 cryptographic hashes.

#### Create a baseline

```bash
# Create baseline for a directory
cybershield integrity /path/to/directory --baseline baseline.json
```

```
[file-integrity] Generating baseline for /path/to/directory -> baseline.json...

Baseline saved successfully to baseline.json (1 files recorded).
```

#### Verify against baseline

```bash
# Check for modifications, additions, or deletions
cybershield integrity /path/to/directory --baseline baseline.json --verify
```

**When files match:**

```
[Integrity Verification Results]
  Baseline files: 1
  Current files:  1
  Modified:       0
  New:            0
  Deleted:        0

Status: OK — All files match baseline.
```

**When violations detected:**

```
[Integrity Verification Results]
  Baseline files: 1
  Current files:  1
  Modified:       1
    - test.txt
  New:            0
  Deleted:        0

Status: WARNING — Integrity violations detected!
```

### Phishing URL Detector

Analyze URLs for common phishing indicators using rule-based heuristics (offline analysis).

```bash
cybershield phishing "https://www.google.com"
```

```
[Notice] Phishing detector performs offline heuristic analysis only.

[Phishing Analysis Results]
  URL:       https://www.google.com
  Risk Score: 0/100
  Risk Level: Low
  Reasons:
    - No obvious phishing indicators detected.
```

**Suspicious URL example:**

```bash
cybershield phishing "http://paypal.com@evil.example.xyz/verify"
```

```
[Notice] Phishing detector performs offline heuristic analysis only.

[Phishing Analysis Results]
  URL:       http://paypal.com@evil.example.xyz/verify
  Risk Score: 65/100
  Risk Level: High
  Reasons:
    - URL does not use secure HTTPS protocol.
    - URL contains '@' symbol, which can obscure the true destination.
    - Domain uses a frequently abused TLD (.xyz).
```

### IP Address Lookup

Query geolocation and network information for public IP addresses.

**⚠️ Privacy Notice**: This feature uses the third-party API service **ipapi.co**. The IP address you look up is sent to their servers. No API key is required, but free-tier rate limits apply. Check their [current terms and limits](https://ipapi.co/terms/).

```bash
cybershield iplookup 8.8.8.8
```

```
[ip-lookup] Querying info for 8.8.8.8...

[IP Geolocation & Network Info]
  IP:       8.8.8.8
  Country:  United States
  City:     Mountain View
  ISP/ASN:  AS15169
  Org:      Google LLC
  Timezone: America/Los_Angeles
```

**Note**: Private IP addresses (192.168.x.x, 10.x.x.x, etc.) and localhost (127.0.0.1) are rejected with an error.

### Authentication & 2FA

Secure user authentication with bcrypt password hashing, account lockout protection, and optional TOTP-based two-factor authentication.

#### Database Location

User data is stored in a local SQLite database:

- **Default location**: `~/.cybershield/users.db` (Linux/macOS: `/home/username/.cybershield/users.db`, Windows: `C:\Users\username\.cybershield\users.db`)
- **Custom location**: Set the `CYBERSHIELD_DB_PATH` environment variable

```bash
# Example: Use a custom database location
export CYBERSHIELD_DB_PATH="/secure/location/users.db"  # Linux/macOS
set CYBERSHIELD_DB_PATH=C:\secure\location\users.db    # Windows CMD
```

#### Account Lockout Behavior

**Protection against brute-force attacks:**

- After **5 consecutive failed login attempts** (wrong password OR wrong 2FA code), the account is locked for **5 minutes**
- During lockout, all login attempts are rejected, even with correct credentials
- The failed attempt counter resets after a successful login

**Limitation**: A locked account shows a lockout message, while unknown usernames always show the generic "Invalid username or password" error. This means an attacker can determine that a username exists once it becomes locked.

#### Register a new user

```bash
cybershield auth register alice
# Enter password: [hidden]
# Repeat for confirmation: [hidden]
```

```
[Success] User 'alice' registered successfully.
```

**Note**: Passwords must score at least 40/100 on the strength checker to be accepted.

#### Login

```bash
cybershield auth login alice
# Enter password: [hidden]
```

```
[Success] Welcome back, alice!
```

#### Enable 2FA (Two-Factor Authentication)

```bash
cybershield auth otp-setup alice
# Enter password to confirm setup: [hidden]
```

```
[Warning] Store your TOTP secret securely! It will not be shown again.
  Secret (Base32): JBSWY3DPEHPK3PXP
  Provisioning URI: otpauth://totp/CyberShield-Toolkit:alice?secret=JBSWY3DPEHPK3PXP&issuer=CyberShield-Toolkit

[Success] 2FA successfully enabled for 'alice'.
```

**Setup steps:**

1. Run the `otp-setup` command and note the secret
2. Add the secret to your authenticator app (Google Authenticator, Authy, Microsoft Authenticator, etc.) by manually entering the Base32 secret
   - **Do not paste the secret into online tools** (QR generators, etc.) — this exposes your 2FA secret

**⚠️ Security Note**: TOTP secrets are stored **unencrypted** in the local database. Ensure the database file has appropriate file permissions. See [SECURITY.md](SECURITY.md) for details.

#### Login with 2FA

After enabling 2FA, you'll be prompted for a 6-digit code:

```bash
cybershield auth login alice
# Enter password: [hidden]
# Enter 6-digit 2FA code: 123456
```

```
[Success] Welcome back, alice!
```

## 📂 Project Structure

```
CyberShield-Toolkit/
├── cybershield/              # Main package
│   ├── __init__.py
│   ├── __main__.py           # Entry point for python -m cybershield
│   ├── cli.py                # Typer CLI application
│   ├── password_checker.py   # Password strength analysis
│   ├── caesar.py             # Caesar cipher implementation
│   ├── file_integrity.py     # SHA-256 hash-based file monitoring
│   ├── phishing_detector.py  # URL phishing heuristics
│   ├── ip_lookup.py          # IP geolocation via ipapi.co
│   └── auth/                 # Authentication module
│       ├── __init__.py
│       ├── login.py          # User registration, login, lockout
│       └── otp.py            # TOTP 2FA implementation
├── tests/                    # Pytest test suite
│   ├── test_password_checker.py
│   ├── test_caesar.py
│   ├── test_file_integrity.py
│   ├── test_phishing_detector.py
│   ├── test_ip_lookup.py
│   ├── test_auth_login.py
│   ├── test_otp.py
│   ├── test_cli.py
│   └── ...
├── .github/
│   └── workflows/
│       └── ci.yml            # GitHub Actions CI pipeline
├── pyproject.toml            # Project metadata and dependencies
├── LICENSE                   # MIT License
├── SECURITY.md               # Security policy and disclosures
└── README.md                 # This file
```

## 🧪 Running Tests

The project uses pytest with coverage reporting.

```bash
# Run all tests with coverage
pytest

# Run specific test file
pytest tests/test_password_checker.py

# Run tests with verbose output
pytest -v

# Generate HTML coverage report
pytest --cov=cybershield --cov-report=html
```

**Current test coverage**: 95.95% (94 tests passed, 1 skipped)

## 🔧 Development

### Code Quality Tools

The project uses ruff for linting and black for formatting:

```bash
# Check code with ruff
ruff check .

# Format code with black
black .

# Check formatting without modifying files
black --check .
```

### Pre-commit Checks

Before committing, ensure:

1. All tests pass: `pytest`
2. Code is formatted: `black .`
3. No linting errors: `ruff check .`

## 🗺️ Roadmap

- [x] Project structure and CLI skeleton
- [x] Password strength checker
- [x] Caesar cipher (encryption/decryption/brute-force)
- [x] File integrity checker (SHA-256 baseline & verification)
- [x] Phishing URL detector (rule-based heuristics)
- [x] IP address lookup (geolocation)
- [x] Secure authentication (bcrypt + SQLite)
- [x] Account lockout protection
- [x] TOTP-based 2FA
- [x] Comprehensive test suite (95.95% coverage)
- [x] GitHub Actions CI
- [x] Full documentation (README, SECURITY.md)
- [x] Additional documentation (CONTRIBUTING.md, CODE_OF_CONDUCT.md)
- [x] v1.0.0 release

## 🤖 AI-Assisted Development

Built by mujahid313v as a learning project using AI coding agents
(Claude and other models), which wrote code, tests and docs and opened
pull requests. The author directed the work, tested features manually,
reviewed pull requests and merged them.

## What It Does

CyberShield-Toolkit is a Python command-line tool (`cybershield <command>`)
that bundles seven small defensive security tools for learning and
personal use:

| Command | What it does |
|---|---|
| `password` | Scores a password from 0 to 100 and suggests improvements. Uses a hidden prompt, so the password is never shown. |
| `caesar` | Encrypts, decrypts and brute-forces a Caesar cipher. For learning only: it is easy to break. |
| `integrity` | Saves SHA-256 hashes of a folder as a baseline, then reports modified, new and deleted files. |
| `phishing` | Checks a URL's text offline for warning signs (no HTTPS, `@`, IP host, odd TLD, very long URL, punycode) and gives a risk level. |
| `iplookup` | Shows country, city, organization and timezone for a public IP using ipapi.co (needs internet). |
| `auth register` / `auth login` | Local accounts with bcrypt-hashed passwords, SQLite storage and a 5-minute lockout after 5 failed attempts. |
| `auth otp-setup` | Adds optional TOTP two-factor authentication (Google Authenticator and similar apps). |

## 📚 What I Learned

I built this project with AI coding agents, so most of my learning came from
testing and reviewing their work rather than typing every line myself.

- **Hashing is not encryption.** Passwords are hashed with bcrypt and cannot
  be reversed, while the Caesar cipher can be broken with just 25 guesses.
- **Testing finds real bugs.** The 2FA code first worked, but when I tried
  5 wrong codes by hand, the account did not lock. I reported it and it was
  fixed. Passing tests are not the same as secure code.
- **Small details leak information.** Different error messages for locked and
  unknown users can reveal which usernames exist, so I documented it as a
  known limitation.
- **Git workflow.** I worked with issues, branches, pull requests, CI checks
  and a tagged release.

Topics covered in this project:

- Secure password storage with bcrypt
- TOTP-based two-factor authentication (RFC 6238)
- SQL injection prevention via parameterized queries
- Basic timing-difference reduction in login
- Account lockout mechanisms
- Cryptographic hashing (SHA-256 for files, bcrypt for passwords)
- Python CLI development with Typer
- Writing and running tests with pytest
- CI/CD with GitHub Actions
- Security documentation and responsible disclosure

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

**Copyright (c) 2026 mujahid313v**

## 🔒 Security

For security disclosures and detailed security information, see [SECURITY.md](SECURITY.md).

## 🤝 Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to contribute to this project.

This project follows a [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to uphold this code.

## 🙏 Acknowledgments

- Built with [Typer](https://typer.tiangolo.com/) for the CLI framework
- Uses [bcrypt](https://github.com/pyca/bcrypt/) for secure password hashing
- Uses [pyotp](https://github.com/pyauth/pyotp) for TOTP 2FA
- IP lookup powered by [ipapi.co](https://ipapi.co/)
- Developed with assistance from Claude (Anthropic)

---

**Happy learning, and remember: use these tools ethically! 🛡️**
