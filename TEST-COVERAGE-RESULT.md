# Test Coverage Result

**Date**: Sun Dec 06 2026

## Summary

- **Total tests**: 287 passed
- **Coverage**: **94%** (Stmts: 483, Missed: 25)
- **Minimum required**: 80%
- **Status**: ✅ **Pass** (14% above minimum)

## Coverage Details

The `coverage` tool measured statement coverage across the source code in:
- `src/unix/Audit/python/CheckTomcatConfigUnix.py`
- `src/api/security_scan.py`

| Metric | Value |
|--------|-------|
| Total Statements | 483 |
| Missed Statements | 25 |
| Coverage Percentage | 94% |

## Test Results

All 287 unit tests passed across the following test files:

- `tests/unit/test_account_hygiene.py`
- `tests/unit/test_bash_generate_hash.sh`
- `tests/unit/test_compliance.py`
- `tests/unit/test_main_audit.py`
- `tests/unit/test_password_detection.py`
- `tests/unit/test_security_parsing.py`
- `tests/unit/test_security_scan_api.py`

## Coverage Report

HTML coverage report is available at: `htmlcov/index.html`

### Coverage by Module

| Module | Statements | Covered | Missed | Coverage |
|--------|------------|---------|--------|----------|
| `src/api/__init__.py` | 2 | 2 | 0 | 100% |
| `src/api/security_scan.py` | 134 | 118 | 16 | 88% |
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | 347 | 338 | 9 | 97% |

## Remaining Uncovered Lines

The missed lines are primarily in:

### src/api/security_scan.py
- Lines 24-25: FastAPI import fallback (when FastAPI is not installed)
- Lines 198->183, 235->326: Branches in user compliance checking
- Lines 239, 284-285, 308-309, 332-342: Exception handling and endpoint error paths

### src/unix/Audit/python/CheckTomcatConfigUnix.py
- Lines 27->35: Branch in map_full_version
- Lines 164->161, 175->179, 193->188, 195-196: Exception handling in detect_tomcat_version
- Lines 248->251: Edge case in password type detection
- Lines 329-330: Exception handling in XML parsing
- Line 491: Edge case in compliance checking
- Lines 604->600, 632, 640: find_tomcat_config branches
- Lines 687-688: Security-sensitive code paths (O_NOFOLLOW handling)
- Lines 803->807: main() CLI argument handling (root check)

## Command

```bash
python3 -m pytest tests/unit --cov=src/unix/Audit/python --cov=src/api --cov-report=term-missing
```

## Notes

The uncovered lines represent:
1. **Exception handling branches** - Error paths that are difficult to trigger in tests
2. **CLI argument handling** - Command-line argument parsing is partially covered
3. **Security-sensitive paths** - Some security-critical code paths (e.g., symlink protection in CSV logging) have partial coverage
4. **Optional import fallbacks** - Code paths for when optional dependencies are not installed

The coverage exceeds the 80% minimum requirement, with both modules meeting the threshold.