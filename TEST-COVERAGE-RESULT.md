# Test Coverage Result

**Date**: Sat Dec 05 2026

## Summary

- **Total tests**: 194 passed
- **Coverage**: **83%** (Stmts: 352, Missed: 47)
- **Minimum required**: 80%
- **Status**: ✅ **Pass** (3% above minimum)

## Coverage Details

The `coverage` tool measured statement coverage across the source code in `src/unix/Audit/python/CheckTomcatConfigUnix.py`.

| Metric | Value |
|--------|-------|
| Total Statements | 352 |
| Missed Statements | 47 |
| Coverage Percentage | 83% |

## Test Results

All 194 unit tests passed across the following test files:

- `tests/unit/test_account_hygiene.py`
- `tests/unit/test_bash_generate_hash.sh`
- `tests/unit/test_compliance.py`
- `tests/unit/test_main_audit.py`
- `tests/unit/test_password_detection.py`
- `tests/unit/test_security_parsing.py`
- `tests/unit/test_xml_helpers.py`

## Coverage Report

HTML coverage report is available at: `htmlcov/index.html`

The missed lines are primarily in:
- Constructor/init methods and property getters/setters
- Error handling branches  
- `__main__` guard sections
- Some algorithm-specific code paths

## Command

```bash
python3 -m pytest tests/unit --cov=src/unix/Audit/python --cov-report=term-missing
```