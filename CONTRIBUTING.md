# Contributing to CyberShield-Toolkit

Thank you for your interest in contributing to CyberShield-Toolkit! This document provides guidelines for contributing to the project.

## Code of Conduct

This project adheres to a [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code. Please report unacceptable behavior via GitHub issues.

## Getting Started

### Prerequisites

- Python 3.11 or higher
- Git
- A GitHub account

### Development Setup

1. **Fork and clone the repository**

```bash
git clone https://github.com/YOUR_USERNAME/CyberShield-Toolkit.git
cd CyberShield-Toolkit
```

2. **Create a virtual environment**

```bash
# Windows
python -m venv .venv
.venv\Scripts\activate

# macOS/Linux
python3 -m venv .venv
source .venv/bin/activate
```

3. **Install in development mode**

```bash
pip install -e ".[dev]"
```

This installs the package in editable mode with all development dependencies (pytest, ruff, black, pytest-cov).

## Development Workflow

### Branch Naming

Use descriptive branch names with the following prefixes:

- `feature/` - New features (e.g., `feature/15-hash-analyzer`)
- `fix/` - Bug fixes (e.g., `fix/password-validation-edge-case`)
- `docs/` - Documentation updates (e.g., `docs/api-reference`)
- `test/` - Test additions or fixes (e.g., `test/increase-coverage`)
- `refactor/` - Code refactoring (e.g., `refactor/auth-module`)

**Example**:
```bash
git checkout -b feature/16-port-scanner
```

### Commit Messages

Follow the [Conventional Commits](https://www.conventionalcommits.org/) specification:

```
<type>: <description>

[optional body]

[optional footer]
```

**Types**:
- `feat:` - New feature
- `fix:` - Bug fix
- `docs:` - Documentation changes
- `test:` - Test additions or modifications
- `refactor:` - Code refactoring without feature changes
- `chore:` - Maintenance tasks (dependencies, CI config)
- `style:` - Code style changes (formatting, missing semicolons)

**Examples**:

```bash
feat: add password generator module with entropy calculation

fix: handle edge case in caesar cipher with non-ASCII characters

docs: update README with installation troubleshooting section

test: add edge case tests for file integrity checker
```

### Code Quality

Before committing, ensure your code passes all quality checks:

#### 1. Run Tests

```bash
# Run all tests
pytest

# Run with coverage report
pytest --cov=cybershield --cov-report=term-missing

# Run specific test file
pytest tests/test_your_module.py
```

**All tests must pass before submitting a PR.**

#### 2. Lint with Ruff

```bash
# Check for linting errors
ruff check .

# Auto-fix issues where possible
ruff check . --fix
```

**No ruff errors should remain.**

#### 3. Format with Black

```bash
# Format all files
black .

# Check formatting without modifying files
black --check .
```

**All code must be formatted with Black.**

### Pre-Commit Checklist

Before pushing your changes:

- [ ] All tests pass (`pytest`)
- [ ] No linting errors (`ruff check .`)
- [ ] Code is formatted (`black .`)
- [ ] New features have tests (aim for 90%+ coverage)
- [ ] Documentation is updated (README, docstrings, SECURITY.md if applicable)
- [ ] Commit messages follow Conventional Commits format
- [ ] No secrets or sensitive data in code

## Pull Request Process

### 1. Create a Pull Request

- Push your branch to your fork
- Open a PR against the `main` branch
- Use a descriptive title following Conventional Commits format
- Reference the issue number (e.g., "Closes #16")

### 2. PR Description Template

```markdown
## Summary
Brief description of what this PR does.

## Changes
- List of specific changes made
- Include any breaking changes

## Testing
- How you tested the changes
- Any manual testing steps

## Checklist
- [ ] Tests pass locally
- [ ] Code is formatted and linted
- [ ] Documentation updated
- [ ] No secrets in code

Closes #<issue_number>
```

### 3. Code Review

- Address reviewer feedback promptly
- Push additional commits to the same branch (do not force-push)
- Ensure CI checks pass on GitHub Actions

### 4. Merge

Once approved and CI passes:
- Maintainer will merge your PR
- Your contribution will be credited in the commit history

## Development Guidelines

### Writing Tests

- Place tests in the `tests/` directory
- Use descriptive test function names: `test_<feature>_<scenario>`
- Use `tmp_path` fixture for file operations
- Mock external API calls (see `tests/test_ip_lookup.py` for examples)

**Example**:

```python
def test_password_checker_strong_password(tmp_path: Path):
    """Test that strong passwords receive high scores."""
    result = check_password_strength("MyStr0ng!P@ssw0rd#2024")
    assert result["score"] >= 70
    assert result["strength"] in ["Strong", "Very Strong"]
```

### Code Style

- Follow PEP 8 (enforced by Black and Ruff)
- Use type hints for function signatures
- Write docstrings for public functions and classes
- Keep functions focused and small
- Prefer explicit over implicit

### Security Considerations

This is a **defensive security education project**. All contributions must:

- ✅ **Be defensive and educational** - Tools for learning, testing your own systems, security awareness
- ❌ **Not enable offensive actions** - No exploits, attack tools, or techniques for unauthorized access
- ✅ **Include appropriate warnings** - Educational disclaimers for demonstration tools (like Caesar cipher)
- ✅ **Follow secure coding practices** - Input validation, parameterized queries, secure defaults

**If in doubt, ask first by opening an issue.**

## Project Structure

```
CyberShield-Toolkit/
├── cybershield/              # Main package
│   ├── __init__.py
│   ├── cli.py                # Typer CLI application
│   ├── <module>.py           # Feature modules
│   └── auth/                 # Authentication subpackage
├── tests/                    # Test suite
│   ├── conftest.py           # Pytest fixtures
│   └── test_<module>.py      # Test files
├── .github/
│   └── workflows/
│       └── ci.yml            # GitHub Actions CI
├── pyproject.toml            # Project metadata
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
└── CODE_OF_CONDUCT.md
```

## Adding New Features

### 1. Open an Issue First

Before starting work on a new feature:
- Open an issue describing the feature
- Discuss the approach with maintainers
- Wait for approval before beginning implementation

### 2. Implementation Steps

1. Create a feature branch
2. Implement the module in `cybershield/<module>.py`
3. Add CLI command in `cybershield/cli.py`
4. Write comprehensive tests in `tests/test_<module>.py`
5. Update README.md with usage examples
6. Update SECURITY.md if security considerations apply

### 3. Feature Requirements

- **CLI Integration**: All features must be accessible via the `cybershield` command
- **Testing**: Minimum 90% coverage for new code
- **Documentation**: README examples with real output
- **Error Handling**: Graceful error messages, no stack traces for user errors
- **Educational Value**: Clear warnings for demonstration-only tools

## Questions or Need Help?

- **Questions about contributing**: Open a GitHub Discussion or issue
- **Security concerns**: See [SECURITY.md](SECURITY.md)
- **Bugs**: Open an issue with steps to reproduce

## Recognition

Contributors are credited in:
- Git commit history
- Pull request acknowledgments
- Security advisories (for vulnerability reports)

Thank you for contributing to CyberShield-Toolkit! 🛡️
