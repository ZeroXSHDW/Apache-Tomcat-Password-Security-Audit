---
description: Analyze test coverage for the project
---
# Test Coverage Analysis

## Purpose

Analyze and report on test coverage for the Apache Tomcat Password Security Audit project. This command helps you understand the current test coverage status, identify untested code, and ensure minimum coverage thresholds are met.

## Usage

```
/test-coverage [--threshold=<percentage>] [--fail-under]
```

## Options

| Option | Description |
|--------|-------------|
| `--threshold=<percentage>` | Set minimum coverage threshold (default: 80) |
| `--fail-under` | Exit with non-zero status if coverage is below threshold |

## Coverage Analysis

### Running Coverage

```bash
# Run all unit tests with coverage
python3 -m pytest tests/unit --cov --cov-report=term-missing

# Run with a specific threshold
python3 -m pytest tests/unit --cov --cov-report=term-missing --cov-fail-under=80

# Generate HTML coverage report
python3 -m pytest tests/unit --cov --cov-report=html
```

### Coverage Report

The coverage report shows:

- **Total coverage percentage** - Overall percentage of code covered by tests
- **Missing lines** - Lines not covered by any test
- **Executable statements** - Number of executable statements in the codebase
- **Covered/Uncovered blocks** - Detailed breakdown by module/file

### Interpreting Results

| Coverage Level | Action |
|----------------|--------|
| **≥ 80%** | ✅ Minimum threshold met - all good |
| **70-79%** | ⚠️ Below threshold - add tests for critical paths |
| **< 70%** | ❌ Significantly below - prioritize test coverage |

## Coverage by Module

The project has the following coverage areas:

| Module | Purpose | Coverage Focus |
|--------|---------|----------------|
| `src/unix/Audit/python` | Password type detection | All `detect_password_type` functions |
| `tests/unit` | Unit tests | All public functions and edge cases |
| `CheckTomcatConfigUnix.py` | Main audit logic | Configuration validation, compliance checks |

## Minimum Coverage Requirements

- **80% code coverage** minimum for all production code
- **100%** coverage for public API functions
- **90%+** coverage for security-critical code paths
- New features must include tests before implementation

## Troubleshooting

### Low Coverage Detected?

1. **Identify missing lines** using `--cov-report=term-missing`
2. **Write tests** for uncovered functions and edge cases
3. **Run coverage again** to verify improvement
4. **Commit with coverage message**: `git commit -m "test: improve coverage to 85%"`

### Common Coverage Gaps

- Private helper functions without tests
- Error handling paths
- Boundary conditions and edge cases
- Integration between modules

## Related Commands

- `/tdd` - Test-Driven Development workflow
- `/api` - API endpoint testing

## Related Skills

- `skills/tdd/` - Detailed TDD methodology and best practices
- `skills/tomcat-security/` - Apache Tomcat security compliance requirements