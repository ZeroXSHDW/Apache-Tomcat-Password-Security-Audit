---
description: Display test coverage report for the Tomcat security audit codebase
---

# Test Coverage

## Purpose

Display comprehensive test coverage information for the Apache Tomcat Password Security Audit tool. Reports coverage percentages, missed lines, and provides recommendations for improvement.

## Usage

```
/test-coverage
```

## Workflow

### Step 1: Run Coverage Analysis

Execute pytest with coverage measurement:

```bash
python3 -m pytest tests/unit --cov=src/unix/Audit/python --cov=src/api --cov-report=term-missing
```

### Step 2: Generate HTML Report (Optional)

For detailed HTML coverage report:

```bash
python3 -m pytest tests/unit --cov=src/unix/Audit/python --cov=src/api --cov-report=html
```

Open the report:
```bash
open htmlcov/index.html  # macOS
xdg-open htmlcov/index.html  # Linux
```

### Step 3: Review Coverage Summary

The command outputs:
- Total statements and missed lines
- Coverage percentage per module
- List of uncovered lines with context

## Coverage Targets

| Metric | Minimum | Current | Status |
|--------|---------|---------|--------|
| Overall Coverage | 80% | 95% | ✅ Pass |
| Statements Covered | - | 458/482 | ✅ Pass |

## Running Tests

```bash
# Run all unit tests
python3 -m pytest tests/unit -v

# Run with coverage
python3 -m pytest tests/unit --cov=src/unix/Audit/python --cov=src/api --cov-report=term-missing

# Run specific test file
python3 -m pytest tests/unit/test_password_detection.py -v

# Run specific test
python3 -m pytest tests/unit/test_compliance.py::TestCompliance::test_check_config_compliance_70_sha256 -v
```

## Coverage by Module

| Module | Statements | Covered | Missed | Coverage |
|--------|------------|---------|--------|----------|
| `src/api/__init__.py` | 2 | 2 | 0 | 100% |
| `src/api/security_scan.py` | 134 | 118 | 16 | 88% |
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | 346 | 334 | 12 | 97% |

## Understanding Uncovered Lines

Most uncovered lines represent:

1. **Exception handling branches** - Error paths that are difficult to trigger in tests
2. **CLI argument handling** - Command-line argument parsing edge cases
3. **Security-sensitive paths** - Code paths for symlink protection (O_NOFOLLOW fallback)
4. **Optional import fallbacks** - Code paths when optional dependencies (FastAPI) are not installed

## Improving Coverage

To improve coverage and reach 100%:

1. **Add tests for exception paths** - Test error handling in `_parse_xml_file()`, `detect_tomcat_version()`
2. **Test CLI edge cases** - Add tests for `main()` argument handling
3. **Mock missing dependencies** - Test FastAPI import fallback paths
4. **Test security paths** - Add tests for CSV log error handling

## Related Commands

- `/audit` - Run Tomcat configuration security audit with CLI
- `/security-scan` - Run security scan via API
- `/tdd` - Enforce Test-Driven Development workflow

## Output

- Console output with coverage percentages
- Detailed listing of uncovered lines
- Exit code 0 (successful run)