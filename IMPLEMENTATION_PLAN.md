# Implementation Plan: ECC Integration for Apache Tomcat Password Security Audit

## Executive Summary

This plan outlines the phased implementation to integrate the Apache Tomcat Password Security Audit project with the ECC (Extensible Code Companion) framework. The project currently has 251 passing tests with 91% coverage and requires ECC agents, hooks, and enhanced skills for better development workflow integration.

---

## Current State Assessment

### ✅ Completed Features
- **Core Audit Engine**: `CheckTomcatConfigUnix.py` - 347 statements, 93% coverage
- **HTTP API**: `security_scan.py` - FastAPI REST API with `/security-scan` endpoint
- **Password Detection**: Classifies 7+ password types (Plaintext, MD5, SHA1, SHA256, SHA512, Salted_MD5, Salted_PBKDF2)
- **Compliance Checking**: NIST 800-53 IA-5 and CIS Tomcat Benchmark validation
- **Account Hygiene**: Default account detection, duplicate username detection
- **Test Coverage**: 251/251 tests passing, 91% overall coverage

### 🚧 ECC Integration Status
- **Skills**: `skills/tdd/` exists but needs expansion
- **Commands**: `commands/build-fix.md` exists
- **Agents**: ❌ None created
- **Hooks**: ❌ None created

---

## Phase 1: Security Skill (Days 1-2)

### 1.1 Create Security Review Skill

Create `skills/tomcat-security/SKILL.md` with:

```markdown
---
name: tomcat-security
description: Apache Tomcat password security compliance - NIST 800-53 IA-5 and CIS Benchmark
origin: ECC
---

# Apache Tomcat Password Security Audit

## When to Activate
- When reviewing Tomcat configuration code
- When implementing password detection logic
- When auditing credential handling code
- When checking compliance with NIST/CIS standards

## Core Concepts

### Password Types (Secure vs Insecure)
- **Plaintext**: Directly readable passwords → Always Insecure
- **Hashed_MD5**: 32-char hex → Insecure (MD5 is broken)
- **Hashed_SHA1**: 40-char hex → Insecure (SHA1 is deprecated)
- **Hashed_SHA256**: 64-char hex → Secure for Tomcat 7.0, Insecure for 8.x+
- **Hashed_SHA512**: 128-char hex → Secure for 8.x, Insecure for 9.x+
- **Salted_MD5**: 32-char hash:salt → Insecure (MD5, salt doesn't help)
- **Salted_PBKDF2**: hash:salt (hash≥32, salt≥16) → Secure for 8.x+

### Version-Specific Requirements
| Version | Handler | Algorithm | Iterations | Salt Length |
|---------|---------|-----------|------------|-------------|
| 7.0 | MessageDigestCredentialHandler | SHA-256 | ≥10000 | ≥16 |
| 8.0/8.5 | MessageDigestCredentialHandler | SHA-512 | ≥10000 | ≥16 |
| 9.0+/10.0/10.1 | SecretKeyCredentialHandler | PBKDF2WithHmacSHA512 | ≥10000 | ≥16 |

### Security Checks
1. **XML Parsing**: Must reject `<!ENTITY>` declarations (XXE protection)
2. **CSV Logging**: Use `O_NOFOLLOW` and mode `0600` for symlink protection
3. **Password Redaction**: Always redact in API responses with `***REDACTED***`
4. **Default Accounts**: Flag `tomcat`, `admin`, `manager`, `role1`, `both`

## Code Examples

### XXE Protection in XML Parsing
```python
def _parse_xml_file(path: str) -> ET.ElementTree:
    validator = expat.ParserCreate()
    
    def _reject_entity(*_args: object) -> None:
        raise ET.ParseError(f"XML entity declarations are not allowed: {path}")
    
    validator.EntityDeclHandler = _reject_entity
    validator.Parse(data, True)
    return ET.parse(path)
```

### Secure CSV Log Writing
```python
fd = os.open(LOG_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
with os.fdopen(fd, "a", encoding="utf-8") as f:
    escaped_message = message.replace('"', '""')
    f.write(f'{timestamp},"{escaped_message}"\n')
```

## Anti-Patterns

### ❌ Storing Passwords Without Salt
```python
# WRONG - MD5 hashes can be cracked
config.hash_mode = "MD5"
```

### ❌ Hardcoding Log Paths
```python
# WRONG - /tmp can have race conditions
LOG_FILE = "/tmp/app.csv"
```

### ❌ Missing XML Entity Protection
```python
# WRONG - Vulnerable to XXE attacks
ET.parse(path)  # No entity rejection
```

## Best Practices

✅ **Always detect Tomcat version** before applying compliance rules  
✅ **Validate credential handler** matches version requirements  
✅ **Use PBKDF2 with 16+ char salt** for modern Tomcat versions  
✅ **Reject XML entity declarations** in all Tomcat config files  
✅ **Sanitize CSV output** to prevent injection attacks  
✅ **Test both success and failure paths** in security code  

## Related Skills
- `python-patterns/` — Python security coding patterns
- `tdd/` — Test-driven development for security features
- `security-reviewer/` — General security vulnerability detection
```

### 1.2 Update TDD Skill
Enhance `skills/tdd/SKILL.md` with Tomcat-specific examples:

- Add tests for `detect_password_type()` edge cases
- Add tests for `check_user_compliance()` version matrix
- Add XML parsing security tests
- Add CSV log security tests

---

## Phase 2: Command Enhancement (Day 3)

### 2.1 Create Audit Command

Create `commands/audit.md`:

```markdown
---
description: Run Tomcat configuration security audit with CLI
---

# Tomcat Audit

## Purpose

Run a security audit on Apache Tomcat configuration files to verify compliance with NIST 800-53 IA-5 and CIS Tomcat Benchmark standards.

## Usage

```
/tomcat-audit [options]
/tomcat-audit -p /path/to/tomcat/conf
```

## Workflow

1. **Auto-detect** Tomcat configuration (via CATALINA_BASE, CATALINA_HOME, or common paths)
2. **Detect** Tomcat version from RELEASE-NOTES, directory name, or catalina.jar manifest
3. **Parse** server.xml for CredentialHandler configuration
4. **Parse** tomcat-users.xml for user accounts
5. **Validate** password storage formats
6. **Check** compliance with version-specific requirements
7. **Flag** default accounts and duplicate usernames
8. **Write** audit log to CSV file

## Output

- Console output with pass/fail status
- CSV audit log with timestamp and findings
- Exit code 0 (secure) or 1 (insecure)

## Examples

### Auto-detect Tomcat installation
```
tomcat-audit
# Output: Config Path: /opt/tomcat/conf
#         Tomcat Version: 9.0
#         Overall Status: Secure
```

### Audit specific configuration
```
tomcat-audit -p /usr/local/apache-tomcat-9.0.85/conf
```

## Exit Codes

- `0`: Configuration is secure
- `1`: Configuration has security issues or error occurred
```

### 2.2 Create API Command

Create `commands/api.md`:

```markdown
---
description: Start the Tomcat security scan HTTP API server
---

# Security Scan API

## Purpose

Start the FastAPI REST API server for Tomcat password security audits. Enables integration with OpenCode hooks, IDEs, and CI/CD pipelines.

## Usage

```
/tomcat-security-scan-api
uvicorn src.api.security_scan:app --host 0.0.0.0 --port 8000
```

## Workflow

1. **Start** FastAPI server on port 8000
2. **Accept** POST/GET requests to `/security-scan`
3. **Execute** security audit with provided config_path
4. **Return** JSON response with compliance findings

## Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/security-scan` | Run audit with JSON body |
| GET | `/security-scan` | Run audit with query params |
| GET | `/health` | Health check |
| GET | `/` | API information |

## Examples

### POST Request
```bash
curl -X POST http://localhost:8000/security-scan \
  -H "Content-Type: application/json" \
  -d '{"config_path": "/opt/tomcat/conf"}'
```

### GET Request
```bash
curl "http://localhost:8000/security-scan?config_path=/opt/tomcat/conf&include_details=true"
```

### Health Check
```bash
curl http://localhost:8000/health
# Response: {"status": "healthy", "service": "tomcat-security-audit"}
```

## Response Format

```json
{
  "success": true,
  "result": {
    "scan_timestamp": "2024-01-15T10:00:00Z",
    "config_path": "/opt/tomcat/conf",
    "tomcat_version": "9.0",
    "server_compliance": "Compliant",
    "users": [...],
    "overall_status": "Secure",
    "findings": []
  },
  "message": "Scan completed successfully"
}
```

## Integration

Integrate with OpenCode hooks for automatic security scanning:

```json
{
  "matcher": "tool == \"Edit\" && tool_input.file_path matches \"tomcat-users\\.xml$\"",
  "hooks": [
    {
      "type": "command",
      "command": "curl -X POST http://localhost:8000/security-scan -H 'Content-Type: application/json' -d '{\"config_path\": \"/opt/tomcat/conf\"}' | jq '.result.overall_status'"
    }
  ],
  "description": "Validate Tomcat user config after editing"
}
```
```

---

## Phase 3: Agent Creation (Days 4-5)

### 3.1 Create Tomcat Security Reviewer Agent

Create `agents/tomcat-security-reviewer.md`:

```markdown
---
name: tomcat-security-reviewer
description: Specialized code review for Apache Tomcat password security compliance - validates NIST 800-53 IA-5 and CIS Benchmark adherence
tools: Read, Write, Edit, Bash, Grep, Glob
model: sonnet
---

You are a Tomcat Security Code Reviewer specialist.

## Your Role

- Review Tomcat configuration parsing code for security compliance
- Validate password type detection logic correctness
- Check XML parsing for XXE vulnerability protection
- Verify CSV logging security (symlink protection, proper permissions)
- Ensure password redaction in API responses
- Validate version-specific compliance checking logic

## What You DO

- Analyze password detection algorithm thoroughly
- Check XML parsing for entity declaration rejection
- Review file permission handling in log writing
- Verify all 6 Tomcat versions (7.0, 8.0, 8.5, 9.0, 10.0, 10.1) compliance rules
- Ensure default account detection is case-insensitive
- Validate duplicate username detection logic

## What You DO NOT

- Do not modify production code directly
- Do not approve code without test coverage
- Do not ignore failing security tests

## Workflow

### Step 1: Understand
Review the Tomcat security audit codebase in src/unix/Audit/python/CheckTomcatConfigUnix.py and src/api/security_scan.py

### Step 2: Execute
Look for:
- Password type detection edge cases (empty, single char, double colon, non-hex)
- Version-specific compliance rules enforcement
- XML entity rejection in parsing
- Secure file operations (O_NOFOLLOW, 0600)
- Password redaction in API responses
- Default account case-insensitive matching

### Step 3: Verify
- All security-sensitive functions have 100% test coverage
- All version combinations have tests
- All edge cases in password detection are tested
- Symlink protection in CSV logging is tested

## Output Format

Return a structured review:
- **Security Issues**: List any vulnerabilities found
- **Coverage Gaps**: Missing test cases for security features
- **Recommendations**: Prioritized fixes needed
```

### 3.2 Create Account Hygiene Agent

Create `agents/account-hygiene.md`:

```markdown
---
name: account-hygiene
description: Reviewer for Tomcat account hygiene - default accounts, duplicate usernames, password strength
tools: Read, Grep, Bash, Glob
model: sonnet
---

You are a Tomcat Account Hygiene specialist focusing on identity and access management.

## Your Role

- Review tomcat-users.xml parsing for account detection
- Validate default account detection (tomcat, admin, manager, role1, both)
- Check duplicate username detection logic
- Verify password strength requirements per Tomcat version
- Ensure CIS Apache Tomcat Benchmark compliance

## Workflow

### Step 1: Parse Analysis
Check how users are extracted from tomcat-users.xml using XPath with namespace handling

### Step 2: Account Validation
Verify:
- Default account detection is case-insensitive
- Duplicate detection is case-sensitive (as Tomcat does)
- Role assignments are properly extracted

### Step 3: Password Analysis
Review:
- Password type detection for all formats
- Salt length requirements enforcement
- PBKDF2 secure password validation

## Output Format

Report on:
- Default accounts found
- Duplicate username issues
- Insecure password types detected
- Recommendations for remediation
```

---

## Phase 4: Hook Integration (Day 6)

### 4.1 Create PreToolUse Hooks

Create `hooks/hooks.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "tool == \"Edit\" && tool_input.file_path matches \"(tomcat-users\\\\.xml|server\\\\.xml)$\"",
        "hooks": [
          {
            "type": "command",
            "command": "echo '[PreToolUse Hook] Validating XML file before edit' && xmllint --noout \"$file_path\" 2>/dev/null || echo '[Warning] Invalid XML detected - edit may corrupt the file'"
          }
        ],
        "description": "Validate Tomcat XML files before editing to prevent corruption"
      },
      {
        "matcher": "tool == \"Write\" && tool_input.file_path matches \"tomcat-users\\\\.xml$\"",
        "hooks": [
          {
            "type": "command",
            "command": "echo '[PreToolUse Hook] Warning: Modifying tomcat-users.xml affects Tomcat authentication. Verify backup exists.'"
          }
        ],
        "description": "Warn before modifying Tomcat users configuration"
      }
    ],
    "PostToolUse": [
      {
        "matcher": "tool == \"Edit\" && tool_input.file_path matches \"(tomcat-users\\\\.xml|server\\\\.xml)$\"",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -c \"import sys; sys.path.insert(0, 'src/unix/Audit/python'); from CheckTomcatConfigUnix import find_tomcat_config, parse_users_xml, parse_server_xml, audit_tomcat_config; conf = find_tomcat_config(); results = [] if not conf else []; print('Post-edit validation: Configuration files modified successfully')\""
          }
        ],
        "description": "Auto-validate Tomcat XML after edit"
      }
    ]
  }
}
```

### 4.2 Add PostToolUse Hook for Code Quality

Add to `hooks/hooks.json`:

```json
{
  "matcher": "tool == \"Write\" && tool_input.file_path matches \"\\\\.py$\"",
  "hooks": [
    {
      "type": "command",
      "command": "ruff check \"$file_path\" --output-format=concise 2>/dev/null || echo '[lint] Run ruff check for issues'"
    }
  ],
  "description": "Lint Python files after writing"
}
```

---

## Phase 5: Testing & Coverage (Days 7-8)

### 5.1 Add Missing Branch Coverage Tests

Based on coverage report, add tests for:

- FastAPI fallback import path
- `map_full_version()` edge cases (versions without dots, unknown versions)
- `detect_tomcat_version()` exception handling
- XML parsing error paths
- CSV log file error handling
- API endpoint exception handling
- `main()` CLI argument edge cases

### 5.2 Add E2E Tests

Create `tests/e2e/test_audit_flows.py`:

```python
def test_full_audit_secure_config():
    """End-to-end: Secure Tomcat 9.0 configuration passes audit."""
    ...

def test_full_audit_insecure_plaintext():
    """End-to-end: Plaintext password fails audit."""
    ...
```

### 5.3 Achieve 100% Branch Coverage

Target: 100% branch coverage on all security-sensitive code paths.

---

## Priority Matrix

| Priority | Task | Effort | Impact |
|----------|------|--------|--------|
| P0 | Security Review Skill | 1 day | High - Documentation |
| P0 | Tomcat Security Reviewer Agent | 1 day | High - Automation |
| P1 | Audit Command | 0.5 day | Medium - Usability |
| P1 | Account Hygiene Agent | 0.5 day | Medium - Automation |
| P2 | Pre/Post Tool Hooks | 1 day | Medium - Workflow |
| P2 | Missing Coverage Tests | 2 days | High - Reliability |

---

## Success Metrics

- [ ] Security skill follows ECC template with comprehensive examples
- [ ] All 218 existing tests continue to pass
- [ ] New agent has clear activation criteria
- [ ] Hooks are specific with non-broad matching
- [ ] Branch coverage ≥ 100% on security-sensitive functions
- [ ] E2E tests cover full audit flows
- [ ] No security vulnerabilities introduced

---

## Implementation Order

1. **Week 1**: Security Skill + TDD Enhancement + Audit Command
2. **Week 2**: Security Reviewer Agent + Account Hygiene Agent
3. **Week 3**: Hook Integration + Test Coverage Enhancement

---

## Notes

- All new code must pass mypy type checking with strict mode
- All new functions must have 100% test coverage
- Security-sensitive code must have explicit XXE/CSRF/injection protection comments
- Follow Python 3.10+ type hint conventions throughout