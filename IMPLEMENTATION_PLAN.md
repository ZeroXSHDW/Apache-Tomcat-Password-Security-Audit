# Implementation Plan: Apache Tomcat Password Security Audit

## Overview

This plan provides a comprehensive roadmap for the Apache-Tomcat-Password-Security-Audit project. The project is a Python-based tool for auditing Apache Tomcat configuration compliance with NIST 800-53 IA-5 and CIS Apache Tomcat Benchmark requirements. It includes CLI audit functionality, a FastAPI HTTP API, password type detection, and compliance checking across Tomcat versions 7.0 through 10.1.

**Current State:**
- Version: 1.0.0
- Tests: 287 passed with 94% coverage (80%+ minimum required)
- Python: 3.10+ compatible
- Tomcat Versions: 7.0, 8.0, 8.5, 9.0, 10.0, 10.1

## 1. Project Understanding & Goals

### 1.1 Purpose
The Apache Tomcat Password Security Audit tool examines Tomcat configuration files (`server.xml` and `tomcat-users.xml`) to verify security compliance. It checks:

- **Password storage format**: Detects plaintext, MD5, SHA1, SHA-256, SHA-512, PBKDF2, and salted variants
- **Credential handler configuration**: Validates algorithm, iterations, and salt length per Tomcat version
- **Default Tomcat accounts**: Flags stock accounts (tomcat, admin, manager, role1, both)
- **Duplicate usernames**: Detects ambiguous user entries
- **Compliance standards**: NIST 800-53 IA-5 and CIS Apache Tomcat Benchmark

### 1.2 Goals
- Maintain 80%+ test coverage
- Ensure all existing 287 tests continue to pass
- Extend support for edge cases and newer Tomcat versions
- Improve API functionality and error handling
- Document the codebase for ECC (OpenCode) integration

## 2. Key Components & Dependencies

### 2.1 Core Source Files

| File | Purpose |
|------|---------|
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | Main audit logic: version detection, password type detection, compliance checking, account hygiene |
| `src/api/security_scan.py` | FastAPI HTTP endpoint for security scans (`/security-scan`, `/health`, `/`) |
| `src/unix/Audit/bash/CheckTomcatConfigUnixBash.sh` | Bash implementation of audit |
| `src/windows/Patch/powershell/UpdateTomcatUserWin.ps1` | PowerShell scripts for Windows |
| `src/unix/Patch/bash/UpdateTomcatUserUnix.sh` | Bash scripts for Unix |

### 2.2 Test Suite (287 tests across 7 files)

| Test File | Focus |
|-----------|-------|
| `tests/unit/test_password_detection.py` | `detect_password_type()` function - 91 tests |
| `tests/unit/test_compliance.py` | `check_config_compliance()` and `check_user_compliance()` - 61 tests |
| `tests/unit/test_account_hygiene.py` | `find_duplicate_usernames()` and `find_default_accounts()` - 20 tests |
| `tests/unit/test_main_audit.py` | `audit_tomcat_config()` and `main()` - 25 tests |
| `tests/unit/test_security_parsing.py` | XML parsing with entity expansion protection |
| `tests/unit/test_security_scan_api.py` | FastAPI endpoint tests |
| `tests/unit/test_bash_generate_hash.sh` | Bash hash generation tests |

### 2.3 Dependencies
- Python 3.10+
- `fastapi` (optional, for API mode)
- `uvicorn` (optional, ASGI server)
- `pytest` (dev dependency)
- `ruff` (linting)
- No third-party dependencies for core audit logic

### 2.4 Architecture Patterns
- **Dataclass model**: `ServerConfig` and `UserInfo` dataclasses for configuration state
- **Strategy pattern**: Version-specific compliance rules in `VERSION_COMPLIANCE` dict
- **Defensive parsing**: XML entity expansion protection, error handling throughout
- **Defensive defaults**: Missing config files degrade gracefully with logger warnings

## 3. Step-by-Step Implementation Roadmap

### Phase 1: Stabilize & Verify (Week 1)
**Goal**: Ensure all existing tests pass and coverage remains >= 80%

| Step | Action | File(s) | Risk |
|------|--------|---------|------|
| 1.1 | Run full test suite | `pytest tests/unit --cov=src/unix/Audit/python --cov=src/api` | Low |
| 1.2 | Review uncovered lines from coverage report | `TEST-COVERAGE-RESULT.md` | Low |
| 1.3 | Fix any flaky or failing tests | As identified | Medium |
| 1.4 | Verify mypy type checking passes | `mypy src/` | Medium |

### Phase 2: Password Detection Enhancements (Week 2)
**Goal**: Improve `detect_password_type()` edge case handling and add tests

| Step | Action | File(s) | Dependencies |
|------|--------|---------|--------------|
| 2.1 | Add test for hash length boundary cases (31/32/33 chars) | `tests/unit/test_password_detection.py` | None |
| 2.2 | Add test for colon positioning edge cases | `tests/unit/test_password_detection.py` | None |
| 2.3 | Review `detect_password_type()` for uncovered branches (lines 248→251, 27→35) | `src/unix/Audit/python/CheckTomcatConfigUnix.py` | Low |
| 2.4 | Add documentation for password format detection | `README.md` | Low |

### Phase 3: Compliance Checking Improvements (Week 3)
**Goal**: Enhance `check_config_compliance()` and `check_user_compliance()` coverage

| Step | Action | File(s) | Dependencies |
|------|--------|---------|--------------|
| 3.1 | Add tests for unknown Tomcat versions (e.g., 11.0, 12.0) | `tests/unit/test_compliance.py` | None |
| 3.2 | Add tests for boundary iteration values (9999, 10001) | `tests/unit/test_compliance.py` | None |
| 3.3 | Add tests for boundary salt lengths (15, 16, 17) | `tests/unit/test_compliance.py` | None |
| 3.4 | Review `check_user_compliance()` for version 7.0/8.0/8.5/9.0+/PBKDF2 edge cases | `src/unix/Audit/python/CheckTomcatConfigUnix.py` | None |
| 3.5 | Add comprehensive compliance test data provider | `tests/unit/test_compliance.py` | None |

### Phase 4: Account Hygiene Enhancements (Week 4)
**Goal**: Improve duplicate detection and default account flagging

| Step | Action | File(s) | Dependencies |
|------|--------|---------|--------------|
| 4.1 | Add tests for case-insensitive duplicate detection variations | `tests/unit/test_account_hygiene.py` | None |
| 4.2 | Add tests for empty username edge cases | `tests/unit/test_account_hygiene.py` | None |
| 4.3 | Review `find_duplicate_usernames()` for performance with large user lists | `src/unix/Audit/python/CheckTomcatConfigUnix.py` | Low |
| 4.4 | Enhance `find_default_accounts()` to support pattern-based detection | `src/unix/Audit/python/CheckTomcatConfigUnix.py` | Low |
| 4.5 | Add tests for default account with special characters in username | `tests/unit/test_account_hygiene.py` | None |

### Phase 5: API Enhancements (Week 5)
**Goal**: Improve FastAPI endpoint robustness and response format

| Step | Action | File(s) | Dependencies |
|------|--------|---------|--------------|
| 5.1 | Add response model validation for edge cases | `src/api/security_scan.py` | FastAPI |
| 5.2 | Add error handling for malformed XML config files | `src/api/security_scan.py` | None |
| 5.3 | Add pagination or limit to user results if large lists expected | `src/api/security_scan.py` | None |
| 5.4 | Add OpenAPI documentation improvements | `src/api/security_scan.py` | None |
| 5.5 | Add API endpoint integration tests | `tests/unit/test_security_scan_api.py` | pytest, FastAPI |

### Phase 6: ECC Integration (Week 6)
**Goal**: Prepare project for OpenCode/FreeLLMAPI integration

| Step | Action | File(s) | Dependencies |
|------|--------|---------|--------------|
| 6.1 | Create skills directory structure per ECC template | `skills/` | ECC guidelines |
| 6.2 | Create TDD skill with project-specific examples | `skills/tdd/SKILL.md` | ECC skill template |
| 6.3 | Create security-review skill for Tomcat password compliance | `skills/security-review/SKILL.md` | Project knowledge |
| 6.4 | Create python-patterns skill documenting project idioms | `skills/python-patterns/SKILL.md` | Project code |
| 6.5 | Create commands for `tomcat-audit` and API usage | `commands/` | ECC command template |
| 6.6 | Create code-reviewer agent for Tomcat security code | `agents/` | ECC agent template |
| 6.7 | Create hooks for pre/post tool use validation | `hooks/hooks.json` | ECC hook template |

### Phase 7: Testing & Coverage (Weeks 7-8)
**Goal**: Achieve 100% branch coverage on critical paths

| Step | Action | File(s) | Dependencies |
|------|--------|---------|--------------|
| 7.1 | Add tests for all uncovered branches in `detect_password_type()` | `tests/unit/test_password_detection.py` | None |
| 7.2 | Add tests for all `check_config_compliance()` branches | `tests/unit/test_compliance.py` | None |
| 7.3 | Add tests for all `check_user_compliance()` branches | `tests/unit/test_compliance.py` | None |
| 7.4 | Add E2E integration tests using `audit_tomcat_config()` | `tests/unit/test_main_audit.py` | None |
| 7.5 | Run coverage and verify >= 90% | `pytest --cov=` | pytest, coverage |
| 7.6 | Fix any remaining uncovered lines | Source files as needed | Medium |

### Phase 8: Documentation & Release (Week 9)
**Goal**: Finalize documentation and prepare for release

| Step | Action | File(s) | Dependencies |
|------|--------|---------|--------------|
| 8.1 | Update `IMPLEMENTATION_PLAN.md` with actual progress | Root directory | None |
| 8.2 | Update `PLAN.md` with completed phases | Root directory | None |
| 8.3 | Update `SECURITY.md` with any new findings | Root directory | None |
| 8.4 | Generate changelog entries | `CHANGELOG.md` | None |
| 8.5 | Tag release version 1.0.1 (if applicable) | Git tags | None |

## 4. Testing Requirements (80%+ Coverage Minimum)

### 4.1 Test Coverage Goals

| Coverage Type | Target | Current | Gap |
|--------------|--------|---------|-----|
| Statement coverage | >= 80% | 94% | ✅ Already met |
| Branch coverage | >= 80% | ~75%* | ⚠️ Needs improvement |
| E2E integration tests | 100% of critical flows | Partial | 📋 Plan |
| Edge case tests | 50+ new tests | 287 existing | 📋 Plan |

*\*Branch coverage estimated based on uncovered conditional branches*

### 4.2 Required Test Categories

1. **Unit Tests** (already extensive - 287 tests)
   - `detect_password_type()` - all password format variations
   - `check_config_compliance()` - all version/handler/algorithm/salt/iteration combinations
   - `check_user_compliance()` - all password type/version combinations
   - `find_duplicate_usernames()` - case sensitivity, multiple duplicates
   - `find_default_accounts()` - case-insensitive matching, all default accounts

2. **Integration Tests**
   - `audit_tomcat_config()` end-to-end with synthetic Tomcat trees
   - API `run_security_scan()` with various config paths
   - CLI `tomcat-audit` with real/emulated Tomcat installations

3. **E2E Tests** (planned)
   - Complete audit flow: config detection → version detection → password analysis → compliance checking
   - API integration: POST/GET `/security-scan` with various parameters
   - CLI integration: `tomcat-audit -p /path/to/conf`

### 4.3 Test Data Strategy

- **Synthetic data**: Use temporary directories with inline XML (already in `test_account_hygiene.py`)
- **Version families**: Test all 6 supported Tomcat version families (7.0, 8.0, 8.5, 9.0, 10.0, 10.1)
- **Password types**: Test all supported formats (plaintext, Hashed_MD5, Hashed_SHA1, Hashed_SHA256, Hashed_SHA512, Salted_MD5, Salted_PBKDF2)
- **Compliance scenarios**: Compliant, non-compliant, boundary conditions for each version

### 4.4 Uncovered Lines Priority (from coverage report)

| Module | Lines | Priority | Reason |
|--------|-------|----------|--------|
| `src/api/security_scan.py` | 164→183, 235→326 | High | User compliance checking branches |
| `src/api/security_scan.py` | 239, 284-285, 308-309, 332-342 | Medium | Exception handling paths |
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | 27→35 | Low | `map_full_version` branch |
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | 164→161, 175→179, 193→188, 195-196 | Medium | `detect_tomcat_version` exception paths |
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | 248→251 | Medium | Password type detection edge case |
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | 604→600, 632, 640 | Low | `find_tomcat_config` branches |
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | 687-688 | High | CSV logging security (O_NOFOLLOW) |
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | 803→807 | Medium | `main()` CLI argument handling |

## 5. Security Considerations

### 5.1 Input Validation & Sanitization

| Area | Risk | Mitigation |
|------|------|------------|
| XML parsing | XXE attacks, entity expansion | `_parse_xml_file()` uses expat EntityDeclHandler to reject entity declarations (lines 313-330) |
| File path traversal | Path injection via user-provided paths | `find_tomcat_config()` validates paths exist and contain required files (lines 580-646) |
| Password classification | Misclassification leading to false compliance | `detect_password_type()` has comprehensive regex-based classification (lines 202-267) |
| Version detection | Unsupported version returns None | `detect_tomcat_version()` returns None for unrecognized versions, handled gracefully (lines 154-199) |

### 5.2 Hardcoded Values & Configuration

| Value | Location | Risk | Recommendation |
|-------|----------|------|----------------|
| `RECOMMENDED_ITERATIONS = 10000` | Line 36 | May become outdated | Document as minimum requirement, consider making configurable |
| `RECOMMENDED_SALT_LENGTH = 16` | Line 37 | May become outdated | Document as minimum requirement, consider making configurable |
| `DEFAULT_TOMCAT_USERNAMES` | Lines 43-45 | Hardcoded stock accounts | Keep as-is (CIS Benchmark requirement) |
| `VERSION_COMPLIANCE` dict | Lines 62-105 | Version-specific rules | Easy to extend, consider loading from config file for future flexibility |

### 5.3 Error Handling & Safe Failures

| Scenario | Current Behavior | Security Implication |
|----------|-----------------|---------------------|
| Missing `server.xml` | Returns empty `ServerConfig` with logger.error (line 344-345) | Safe - degrades gracefully |
| Missing `tomcat-users.xml` | Returns empty user list with logger.error (line 391-393) | Safe - degrades gracefully |
| Malformed XML | Raises `ET.ParseError`, caught and logged (lines 375-377) | Safe - prevents crash, potential tampering detected |
| Unreadable files | Raises `ET.ParseError` with OS error context (line 311) | Safe - prevents crash, logs context |
| Symlink in log file path | `O_NOFOLLOW` flag prevents following symlinks (line 658) | ✅ Secure - prevents symlink attacks |
| Root check | Warning logged if not running as root (line 802-803) | Informative - some checks limited without root |

### 5.4 Sensitivity & Data Exposure

| Data Type | Exposure Risk | Protection |
|-----------|--------------|------------|
| Passwords in `tomcat-users.xml` | Read-only audit exposure | Never returned in API response (redacted via `include_details` flag) |
| CSV log file (`/tmp/TomcatManager.csv`) | Contains usernames and password types | File mode 0600, O_NOFOLLOW protection |
| API error messages | Could leak config details | Generic error messages, detailed errors only in development |
| Keyboard interrupt | Potential partial file writes | `write_csv_log()` uses `os.fdopen()` with append mode |

### 5.5 Dependencies & Supply Chain

| Dependency | Version | Status | Action |
|------------|---------|--------|--------|
| Python | 3.10+ | ✅ Locked | Maintain compatibility |
| FastAPI | >=0.100.0 (optional) | ⚠️ Install if needed | Document optional dependency |
| uvicorn | >=0.22.0 (optional) | ⚠️ Install if needed | Document optional dependency |
| pytest | >=7.4 (dev) | ✅ Available | Run test suite |
| ruff | >=0.1.0 | ✅ Available | Linting |

## 6. Next Steps & Recommendations

### Immediate Actions (Next 48 Hours)

1. **Run full test suite** to verify current state:
   ```bash
   pytest tests/unit --cov=src/unix/Audit/python --cov=src/api
   ```

2. **Review coverage report** and identify top 5 uncovered lines to address:
   - Check `src/api/security_scan.py` lines 239, 284-285, 308-309, 332-342
   - Check `src/unix/Audit/python/CheckTomcatConfigUnix.py` lines 687-688 (O_NOFOLLOW handling)

3. **Verify mypy type checking**:
   ```bash
   mypy src/unix/Audit/python/CheckTomcatConfigUnix.py src/api/security_scan.py
   ```

### Short-Term (Next 2 Weeks)

1. **Add comprehensive password detection tests** covering all edge cases:
   - 31/32/33 hex character boundaries
   - Colon positioning edge cases
   - Non-hex characters with colons
   - Empty and single-character passwords

2. **Enhance compliance test coverage** for all 6 Tomcat versions:
   - Boundary iteration values (9999, 10001)
   - Boundary salt lengths (15, 16, 17)
   - Unknown version handling (11.0, 12.0)
   - Mixed handler/algorithm/salt scenarios

3. **Begin ECC integration** by creating the first skill:
   - Create `skills/tdd/SKILL.md` with project-specific TDD examples
   - Follow ECC skill template format

### Medium-Term (Next Month)

1. **Achieve 100% branch coverage** on critical functions:
   - `detect_password_type()` - all conditional branches
   - `check_config_compliance()` - all version/handler combinations
   - `check_user_compliance()` - all password type/version combinations

2. **Create API integration tests** for both POST and GET endpoints:
   - Valid and invalid config paths
   - Various include_details settings
   - Error response formats

3. **Document the project for ECC** integration:
   - Skills for TDD, security review, Python patterns
   - Commands for `tomcat-audit` and API usage
   - Agents for code review

### Long-Term (Next Quarter)

1. **Consider plugin architecture** for extensibility:
   - Allow custom compliance rules per organization
   - Support additional Tomcat version families beyond 10.1
   - Add integration with secret management tools

2. **Explore additional security checks**:
   - TLS configuration in `server.xml`
   - Manager app enabled/disabled status
   - Session timeout configuration
   - SSL certificate validation

3. **Prepare for version 2.0.0** with major enhancements:
   - Configurable compliance thresholds
   - Integration with external audit databases
   - Multi-Tomcat instance auditing
   - Historical trend tracking

## 7. Success Criteria Checklist

- [ ] All 287 existing tests pass with no failures
- [ ] Test coverage >= 80% (current: 94% statement coverage)
- [ ] Branch coverage >= 80% on all critical functions
- [ ] Mypy type checking passes with `disallow_untyped_defs=true`
- [ ] No new security vulnerabilities introduced
- [ ] All edge cases handled gracefully (missing files, malformed XML, unsupported versions)
- [ ] API endpoints return consistent response format
- [ ] CSV log file has proper security protections (O_NOFOLLOW, 0600 permissions)
- [ ] ECC skills/commands/agents created per template guidelines
- [ ] Documentation updated and accurate
- [ ] Release ready (version bump if needed)

---
*Plan generated for Apache-Tomcat-Password-Security-Audit project*
*Current version: 1.0.0*
*Python version requirement: >=3.10*
*Minimum test coverage: 80%*
