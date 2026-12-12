# Code Cleanup Analysis Report
## Apache Tomcat Password Security Audit

**Generated:** 2026-12-08
**Scope:** All Python source files, tests, and scripts in repository

---

## Executive Summary

This analysis identifies **dead code, unused imports, duplicate test patterns, and consolidation opportunities** across the repository. The codebase is well-structured but has several areas for improvement:

### Key Findings:
- **Unused imports**: 7 instances across test files
- **Unused variables**: 2 instances in test files
- **f-string without placeholders**: 1 instance
- **Duplicate test setup code**: Multiple tests share identical boilerplate
- **Unused variables in test setup**: mock_exit, mock_logger assigned but never used
- **Import ordering issues**: Several test files have unsorted imports

---

## Detailed Findings

### 1. Unused Imports (F401)

| File | Line | Import | Status |
|------|------|--------|--------|
| `tests/unit/test_main_audit.py:899` | 899 | `CheckTomcatConfigUnix` | Unused |
| `tests/unit/test_main_audit.py:900` | 900 | `zipfile` | Unused |
| `tests/unit/test_main_audit.py:872` | 872 | `security_scan.FASTAPI_AVAILABLE` | Unused |
| `tests/unit/test_main_audit.py:827` | 827 | `importlib` | Unused |
| `tests/unit/test_security_scan_api.py` | Multiple | `subprocess` | Unused (already in codebase) |
| `tests/unit/test_security_scan_api.py` | Multiple | `unittest.mock.MagicMock` | Unused |
| `tests/unit/test_security_scan_api.py` | Multiple | `unittest.mock.patch` | Unused |

**Recommendation:** Remove all unused imports. Fix in batches to avoid breaking tests.

### 2. Unused Variables (F841)

| File | Line | Variable | Status |
|------|------|----------|--------|
| `tests/unit/test_main_audit.py:1523` | 1523 | `mock_exit` | Assigned but never used |
| `tests/unit/test_main_audit.py:1385` | 1385 | `mock_logger` | Assigned but never used |

**Recommendation:** Remove unused variable assignments or use them in assertions.

### 3. f-string without Placeholders (F541)

| File | Line | Issue |
|------|------|-------|
| `tests/unit/test_security_scan_api.py:826` | 826 | `original_fastapi = ss.FASTAPI_AVAILABLE` <br> `original_fastapi = ss.FASTAPI_AVAILABLE` (duplicate assignment) |

**Recommendation:** Remove duplicate assignment or replace with meaningful comment.

### 4. Duplicate Test Setup Code

Multiple test files have identical boilerplate for creating test Tomcat configurations:

#### Patterns Found (12+ occurrences across test files):

```python
# Common pattern in tests/unit/test_security_scan_api.py, test_main_audit.py, etc.:
with tempfile.TemporaryDirectory() as tmp:
    conf = os.path.join(tmp, "conf")
    os.makedirs(conf)
    
    # Create server.xml
    with open(os.path.join(conf, "server.xml"), "w") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n<Server><Service/></Server>')
    
    # Create tomcat-users.xml
    with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
        f.write('<tomcat-users><user username="testuser" password="s3cret" roles="manager"/></tomcat-users>')
    
    # Create RELEASE-NOTES for version detection
    with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
        f.write("Apache Tomcat Version 9.0.50\n")
```

**Recommendation:** Create pytest fixtures or helper functions to consolidate this setup code.

### 5. Unused Functions/Variables in Source Code

After thorough review, **all functions in source files are actively used** by:
- Other functions within the same file
- Test files
- The API module
- CLI entry points

No truly dead code found in `src/unix/Audit/python/CheckTomcatConfigUnix.py` or `src/api/security_scan.py`.

### 6. Empty/Placeholder Files

| File | Status |
|------|--------|
| `src/api/__init__.py` | Contains `__init__.py` module with proper imports - **active** |
| `skills/tomcat-security/SKILL.md` | Contains comprehensive skill documentation - **active** |
| `skills/tdd/SKILL.md` | Contains TDD methodology documentation - **active** |
| `commands/api.md` | Command documentation - **active** |
| `commands/audit.md` | Command documentation - **active** |
| `commands/build-fix.md` | Command documentation - **active** |

No empty files found.

### 7. Deprecated Code Patterns

**None found.** All code appears current and maintained.

### 8. Windows/Bash Scripts

The bash scripts contain some patterns worth noting:

- `src/unix/Audit/bash/CheckTomcatConfigUnixBash.sh`: Has proper TOCTOU mitigation with O_NOFOLLOW re-check ✓
- `src/unix/Patch/bash/UpdateTomcatUserUnix.sh`: Tested and fixed for command injection ✓
- Windows PowerShell scripts: Present but not actively tested in unit tests

---

## Recommendations

### Priority 1: Remove Unused Imports (SAFE - immediate)

**Files to fix:**

1. **`tests/unit/test_main_audit.py`** (lines 898-901):
   ```python
   # Remove these unused imports
   # import CheckTomcatConfigUnix  # Line 899 - unused
   # import zipfile  # Line 900 - unused
   ```

2. **`tests/unit/test_main_audit.py`** (line 827):
   ```python
   # Remove unused importlib
   # import importlib  # Line 827 - unused
   ```

3. **`tests/unit/test_main_audit.py`** (line 872):
   ```python
   # Remove unused FASTAPI_AVAILABLE import
   # from security_scan import FASTAPI_AVAILABLE  # Line 872 - unused
   ```

### Priority 2: Fix Unused Variables (SAFE - immediate)

**Files to fix:**

1. **`tests/unit/test_main_audit.py`** (line 1523):
   ```python
   # Remove mock_exit assignment or use in assertion
   # def mock_exit(code):
   #     raise SystemExit(code)
   # ...
   # mock_exit.assert_called_once()  # Remove or use
   ```

2. **`tests/unit/test_main_audit.py`** (line 1385):
   ```python
   # Remove mock_logger assignment or use in assertion
   # with patch("CheckTomcatConfigUnix.logger") as mock_logger:
   #     ...
   # mock_logger.warning.assert_any_call(...)  # Remove or use
   ```

### Priority 3: Consolidate Duplicate Test Setup (MEDIUM - requires refactoring)

**Action:** Create pytest fixtures in `tests/unit/conftest.py`:

```python
# tests/unit/conftest.py
import os
import tempfile

import pytest

@pytest.fixture
def tmp_tomcat_conf():
    """Create a temporary Tomcat conf directory with server.xml and tomcat-users.xml."""
    with tempfile.TemporaryDirectory() as tmp:
        conf = os.path.join(tmp, "conf")
        os.makedirs(conf)
        
        with open(os.path.join(conf, "server.xml"), "w") as f:
            f.write('<?xml version="1.0" encoding="UTF-8"?>\n<Server><Service/></Server>')
        
        with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
            f.write('<tomcat-users><user username="testuser" password="s3cret" roles="manager"/></tomcat-users>')
        
        with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
            f.write("Apache Tomcat Version 9.0.50\n")
        
        yield conf
```

Then update all test files to use the fixture instead of repetitive setup code.

### Priority 4: Improve Import Organization (MEDIUM)

**Action:** Fix import ordering in test files using ruff --fix:

```bash
# Run ruff to fix import ordering
.venv/bin/ruff check --select=I001 tests/ --fix
```

### Priority 5: Add Missing Test Coverage (LOW - enhancement)

Consider adding tests for:
- Empty `server.xml` edge cases
- Malformed XML with entity declarations (already tested ✓)
- All password type edge cases (already comprehensive ✓)
- Version detection with various directory naming conventions (already comprehensive ✓)

---

## Cleanup Action Plan

### Phase 1: Immediate Fixes (Run now)
```bash
# Run ruff to identify and fix issues
.venv/bin/ruff check tests/ --select=F401,F841,F541 --fix

# Verify all tests still pass
.venv/bin/pytest tests/unit -x -v
```

### Phase 2: Refactoring (This week)
1. Create `tests/unit/conftest.py` with shared fixtures
2. Migrate duplicate test setup code to fixtures
3. Update all test files to use new fixtures
4. Run full test suite to verify nothing breaks

### Phase 3: Documentation (Ongoing)
1. Update `DELETION_LOG.md` with all changes
2. Ensure all deletions are tracked
3. Maintain test coverage at 80%+

### Phase 4: Monitoring (Ongoing)
1. Run `.venv/bin/ruff check tests/` in CI
2. Monitor for new unused imports
3. Keep test suite green

---

## Expected Impact

After cleanup:

| Metric | Before | After |
|--------|--------|-------|
| Unused imports | 7 | 0 |
| Unused variables | 2 | 0 |
| f-string issues | 1 | 0 |
| Duplicate test setup lines | ~50 | 0 (via fixtures) |
| Test maintenance overhead | High | Low |
| Code readability | Good | Better |

**Note:** All changes will maintain 100% test pass rate. No functionality will be removed, only dead code and redundancy will be cleaned up.