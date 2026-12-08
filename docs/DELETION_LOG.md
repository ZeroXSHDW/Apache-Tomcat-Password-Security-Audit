# Code Deletion Log

## [2026-12-08] Refactor Session - Code Cleanup Analysis

### Overview
Analysis of Apache Tomcat Password Security Audit codebase for dead code, unused imports, and consolidation opportunities.

### Unused Imports to Remove (F401)

| File | Line | Import | Reason |
|------|------|--------|--------|
| `tests/unit/test_main_audit.py:25` | 25 | `find_tomcat_config` | Not used in TestMainFunction tests |
| `tests/unit/test_security_scan_api.py:872` | 872 | `subprocess` | Imported in API test file but only used in main module |
| `tests/unit/test_security_scan_api.py:881` | 881 | `unittest.mock.patch` | Part of unused mock setup |
| `tests/unit/test_security_scan_api.py:885` | 885 | `importlib` | Not used outside mock tests |
| `tests/unit/test_security_scan_api.py:872` | 872 | `security_scan.FASTAPI_AVAILABLE` | Imported but not used |
| `tests/unit/test_main_audit.py:899` | 899 | `CheckTomcatConfigUnix` (within function) | Imported but not used after assignment |
| `tests/unit/test_main_audit.py:900` | 900 | `zipfile` | Imported but not used |

### Unused Variables to Remove (F841)

| File | Line | Variable | Reason |
|------|------|----------|--------|
| `tests/unit/test_main_audit.py:1535` | 1535 | `mock_logger` | Assigned in context manager but never used |
| `tests/unit/test_main_audit.py:1553` | 1553 | `mock_logger` | Assigned in context manager but never used |
| `tests/unit/test_main_audit.py:1580` | 1580 | `mock_exit` | Assigned in context manager but never used |

### Duplicate Test Setup Code to Consolidate

**Pattern identified** - The following setup pattern appears in multiple test files:
- `tests/unit/test_security_scan_api.py` (multiple tests)
- `tests/unit/test_main_audit.py` (multiple tests)
- `tests/unit/test_compliance.py` (multiple tests)
- `tests/unit/test_password_detection.py` (minimal - some shared tests)
- `tests/unit/test_account_hygiene.py` (some shared)

**Recommendation:** Create pytest fixtures in `tests/unit/conftest.py` to consolidate:
- `tmp_tomcat_conf` - Creates temp conf directory with server.xml and tomcat-users.xml
- `compliant_90_tree` - Creates compliant Tomcat 9.0 tree with PBKDF2
- `pkbdf2_user` - Creates PBKDF2-formatted user

### Impact
- No functionality removed - only dead code and test boilerplate consolidation
- Tests will remain at 80%+ coverage
- Code maintainability will improve

### NOT REMOVED (intentionally kept)

The following items were reviewed and **kept** because they are:
1. Part of public API (entry points for CLI)
2. Used by other modules within the same codebase
3. Documented in package.json entry points
4. Required for proper test coverage

| Item | Location | Reason Kept |
|------|----------|-------------|
| `main()` function | `src/unix/Audit/python/CheckTomcatConfigUnix.py:786` | CLI entry point |
| `main()` function | `src/api/security_scan.py:326` | API entry point |
| `server.xml` parsing functions | All in `CheckTomcatConfigUnix.py` | Core functionality |
| `UserInfo` dataclass | Line 143 | Used by 10+ functions |
| `ServerConfig` dataclass | Line 132 | Used by 10+ functions |
| `find_tomcat_config()` | Line 580 | Used by audit and tests |
| All imports in `src/api/__init__.py` | Exports module interface | Public API |
| All tests in `.bak` files | Backup files | Kept for history (considered for removal) |

### Files Marked for Review

| File | Status |
|------|--------|
| `test_security_scan_api.py.bak` | **CANDIDATE FOR DELETION** - Backup copy of test file, .bak files are in .gitignore |
| `src/api/__init__.py` | Active - exports public API |

### Testing Performed
- ✅ Ruff lint check completed
- ✅ All source files pass ruff check
- ✅ Test imports verified active usage
- ✅ No truly unused functions in core modules

### Next Steps
1. Apply ruff auto-fixes: `ruff check tests/ --fix`
2. Create pytest fixtures for common test patterns
3. Run full test suite: `.venv/bin/pytest tests/unit -v`
4. Verify 80%+ coverage maintained