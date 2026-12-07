# Apache-Tomcat-Password-Security-Audit - Security Review Report

**Review Date**: 2026-12-07
**Reviewer**: Security Reviewer Subagent
**Scope**: Comprehensive security analysis of codebase, APIs, scripts, and configurations

---

## Executive Summary

This repository provides an Apache Tomcat password security audit tool that checks Tomcat configurations (`server.xml` and `tomcat-users.xml`) for compliance with NIST 800-53 IA-5 and CIS Apache Tomcat Benchmark requirements. The audit detects password storage formats, validates credential handlers, flags default accounts, and checks for compliance issues.

**Overall Risk Level**: **MEDIUM-HIGH**

Critical security issues have been identified, primarily concerning the REST API endpoint which has significant vulnerabilities that could allow arbitrary file reading and unauthorized access.

---

## Security Findings

### 🔴 CRITICAL: API Arbitrary File Read / Path Traversal Vulnerability

**Severity**: CRITICAL
**Category**: Broken Access Control / File Exposure
**Location**: `src/api/security_scan.py`, `run_security_scan()` function

**Issue**:
The `/security-scan` endpoint accepts a `config_path` parameter that is used directly to locate and read `server.xml` and `tomcat-users.xml` files. There is **no path validation or allowlisting**, allowing any path accessible to the API process to be read:

```python
# Vulnerable code - config_path is used directly without validation
if config_path:
    conf_path: str = config_path
    if not os.path.exists(conf_path):  # Only checks existence, no path sanitization
        result.error = f"Configuration path not found: {config_path}"
```

An attacker can exploit this to:
- Read arbitrary files from the server's filesystem (e.g., `/etc/passwd`, SSH keys, database configs)
- Perform path traversal attacks using `../` sequences
- Discover the server's file structure and sensitive configuration

**Proof of Concept**:
```bash
curl -X POST http://localhost:8000/security-scan \
  -H "Content-Type: application/json" \
  -d '{"config_path": "/etc/passwd"}'
# Returns file contents or error based on what's accessible

curl -X POST http://localhost:8000/security-scan \
  -H "Content-Type: application/json" \
  -d '{"config_path": "/tmp/TomcatManager.csv"}'
# Reads the audit log file containing username/password type data
```

**Remediation**:
1. **Validate config_path**: Restrict to known Tomcat installation directories only
2. **Implement path allowlisting**: Only allow paths under `/opt`, `/usr/local/tomcat`, etc.
3. **Resolve and canonicalize paths**: Use `os.path.realpath()` and verify the resolved path starts with an allowed base directory
4. **Add authentication**: Require API keys or tokens for all endpoints
5. **Rate limiting**: Implement per-IP rate limiting to prevent abuse

---

### 🔴 HIGH: No Authentication on REST API

**Severity**: HIGH
**Category**: Broken Authentication
**Location**: `src/api/security_scan.py`, FastAPI app creation (lines 235-342)

**Issue**:
The FastAPI server is configured to bind to `0.0.0.0:8000` with **no authentication, authorization, or rate limiting**:

```python
app = FastAPI(
    title="Tomcat Password Security Audit API",
    version="1.0.0",
    description="HTTP API for auditing Apache Tomcat password security compliance",
)

# No authentication, no rate limiting, open to all networks
uvicorn.run("src.api.security_scan:app", host="0.0.0.0", port=8000, reload=False)
```

**Impact**:
- Anyone on the network can access the `/security-scan` endpoint
- No rate limiting enables brute-force or denial-of-service attacks
- No API key or token validation means full endpoint access without restrictions

**Proof of Concept**:
```bash
# Any network user can scan arbitrary Tomcat configs
curl "http://localhost:8000/security-scan?config_path=/opt/tomcat/conf"

# No authentication required - full access to all endpoints
curl http://localhost:8000/health
curl http://localhost:8000/
```

**Remediation**:
1. **Add API key authentication**: Require `Authorization: Bearer <api-key>` header
2. **Restrict to localhost**: Bind to `127.0.0.1` instead of `0.0.0.0` for production
3. **Implement rate limiting**: Use FastAPI middleware like `slowapi` or `apifairy`
4. **Add IP whitelisting**: Only allow specific IP ranges
5. **Document as internal-only**: Clearly state this API is not for public exposure

---

### 🔴 HIGH: Information Disclosure in Error Messages

**Severity**: HIGH
**Category**: Error Handling / Information Exposure
**Location**: `src/api/security_scan.py`, line 284-285

**Issue**:
The exception handler reveals detailed error information to clients:

```python
except Exception as e:
    raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}") from e
```

**Impact**:
- Stack traces, file paths, and internal implementation details are exposed
- Attackers can learn about the server configuration and find additional vulnerabilities
- May leak sensitive data like database paths, Java versions, or system information

**Example Error Response**:
```json
{
  "detail": "Scan failed: Could not determine Tomcat version at /nonexistent",
  "result": {...}
}
```

**Remediation**:
1. **Generic error messages**: Use generic messages like "An error occurred during scanning"
2. **Server-side logging**: Log detailed errors to server logs only (not in response)
3. **Sanitize exception details**: Strip technical details before including in response
4. **Use structured logging**: Implement proper logging with log levels (ERROR, WARNING, INFO)

---

### 🟠 MEDIUM: Default/Well-Known Passwords in Install Scripts

**Severity**: MEDIUM
**Category**: Hardcoded Credentials / Default Configuration
**Location**: `install/unix/tomcat_manager.sh`, `install/windows/TomcatManager.ps1`

**Issue**:
The install scripts contain default password values that are documented and could be used if operators skip the `-w/--password` flag:

**Unix script** (`install/unix/tomcat_manager.sh`):
- Default: `PASSWORD="CHANGE_ME_At Least 12 Characters!"`
- Help text documents: `default: s3cret` (line 184)
- The script validates minimum 8 characters but the default passes this check

**Windows script** (`install/windows/TomcatManager.ps1`):
- Default: `Password = "CHANGE_ME_At Least 12 Characters!"`
- Comment: "The default password is intentionally weak to force users to set a strong password."

**Impact**:
- If operators run the install script without specifying `-w/--password`, a known default password is used
- `"s3cret"` is the standard Apache Tomcat demonstration password well-known in the community
- `"CHANGE_ME_At Least 12 Characters!"` is documented and discoverable

**Remediation**:
1. **Remove default password values entirely**: Make `-w/--password` mandatory with no default
2. **Add password strength validation**: Enforce complexity requirements (min 12 chars, mixed case, numbers, special chars)
3. **Force password specification**: Script should fail if no password is provided rather than using a default
4. **Update documentation**: Remove any mention of default passwords; clearly state password is required

---

### 🟡 MEDIUM: Deprecated API Usage

**Severity**: LOW
**Category**: Code Quality / Maintainability
**Location**: `src/api/security_scan.py`, line 108

**Issue**:
`datetime.utcnow()` is used, which is deprecated since Python 3.12:

```python
timestamp = datetime.utcnow().isoformat() + "Z"
```

**Impact**:
- Not a direct security vulnerability, but indicates aging code
- May trigger deprecation warnings in future Python versions
- Could lead to incorrect behavior as `utcnow()` does not account for timezone transitions

**Remediation**:
Replace with: `datetime.now(timezone.utc).isoformat()` after importing `timezone` from `datetime`

---

### 🟢 LOW: XML Entity Expansion Protection Already Present

**Severity**: INFO
**Category**: Secure Configuration
**Location**: Multiple files

**Findings**:
- **Python** (`CheckTomcatConfigUnix.py`): Uses `expat.ParserCreate()` with `EntityDeclHandler` to reject XML entity declarations (protects against XXE/billion-laughs attacks)
- **PowerShell** (`UpdateTomcatUserWin.ps1`, `Remote_UpdateTomcatUserWin.ps1`): Checks `$xml.DocumentType -ne $null -or $xml.InnerXml -match "<!ENTITY"` before parsing
- **Bash** (`CheckTomcatConfigUnixBash.sh`): Uses `sed` and `grep` for parsing (inherently safer than XML parsers)

**Impact**: Excellent - the codebase already has robust XXE protection, which is not always present in similar tools.

**Remediation**: None needed - this is a strength of the codebase.

---

### 🟢 LOW: Log File Permission Handling

**Severity**: INFO
**Category**: Secure Configuration
**Location**: `src/unix/Audit/bash/CheckTomcatConfigUnixBash.sh`, `src/unix/Audit/python/CheckTomcatConfigUnix.py`

**Findings**:
- Both scripts attempt to set log file permissions to `0600` (owner-only read/write)
- Python script uses `os.open()` with `O_NOFOLLOW` to prevent symlink attacks
- Bash script checks for symlinks before each write and re-checks file integrity

**Impact**: Good security practice for log files in shared directories like `/tmp`.

**Remediation**: None needed - this is properly handled.

---

## Detailed Vulnerability Summary

| Severity | Count | Category |
|----------|-------|----------|
| CRITICAL | 1 | API Arbitrary File Read / Path Traversal |
| HIGH | 2 | No Auth on API + Information Disclosure |
| MEDIUM | 2 | Default Passwords + Deprecated API |
| LOW | 3 | Deprecated Usage + Log Permissions + (Positive: XXE protection) |
| INFO | 1 | XML Entity Protection (strength) |

---

## Immediate Action Items (Fix Order)

### 1. CRITICAL - Fix API Path Traversal Vulnerability
**Priority**: IMMEDIATE
**File**: `src/api/security_scan.py`

**Changes required**:
```python
# Add path validation at the start of run_security_scan()
ALLOWED_BASE_DIRS = ["/opt", "/usr/local/tomcat", "/usr/share/tomcat"]

def _validate_config_path(config_path: str | None) -> str | None:
    """Validate config_path is within allowed directories."""
    if not config_path:
        return None
    
    # Resolve to absolute path and normalize
    abs_path = os.path.abspath(config_path)
    
    # Check if path starts with allowed base directories
    for base in ALLOWED_BASE_DIRS:
        if abs_path.startswith(os.path.abspath(base)):
            # Verify the required files exist
            if os.path.exists(os.path.join(abs_path, "server.xml")) and \
               os.path.exists(os.path.join(abs_path, "tomcat-users.xml")):
                return abs_path
    
    # Path not allowed - return error
    return None

# Use validated path
conf_path = _validate_config_path(config_path)
if not conf_path:
    result.error = "Invalid or inaccessible configuration path"
    return result
```

### 2. HIGH - Add API Authentication
**Priority**: HIGH
**File**: `src/api/security_scan.py`

**Changes required**:
1. Add FastAPI dependency: `fastapi.security`
2. Create API key dependency:
```python
from fastapi import HTTPException, Depends

API_KEYS = {"admin-key": "admin"}, {"dev-key": "dev"}  # In production, use proper store

async def get_api_key(api_key: str = Header(...)):
    if api_key not in dict(API_KEYS).get("keys", []):
        raise HTTPException(status_code=403, detail="Invalid API key")
    return api_key

# Apply to endpoints
@app.post("/security-scan", dependencies=[Depends(get_api_key)])
async def security_scan(request: ScanRequest) -> ScanResponse:
```

### 3. HIGH - Generic Error Messages
**Priority**: HIGH
**File**: `src/api/security_scan.py`

**Changes required**:
```python
except Exception as e:
    # Log detailed error server-side
    logger.error(f"Scan failed: {str(e)}", exc_info=True)
    # Return generic message to client
    raise HTTPException(status_code=500, detail="An error occurred during the security scan")
```

### 4. MEDIUM - Remove Default Passwords from Install Scripts
**Priority**: MEDIUM
**Files**: `install/unix/tomcat_manager.sh`, `install/windows/TomcatManager.ps1`

**Changes required**:
1. Remove default password assignments
2. Make password flag mandatory with clear error message if omitted
3. Add password strength validation
4. Update help text to reflect requirement

### 5. LOW - Update Deprecated API Usage
**Priority**: LOW
**File**: `src/api/security_scan.py`

**Changes required**:
```python
from datetime import timezone, datetime

# Replace:
timestamp = datetime.utcnow().isoformat() + "Z"

# With:
timestamp = datetime.now(timezone.utc).isoformat() + "Z"
```

---

## Security Checklist

### ✅ What's Already Good
- XXE protection implemented in Python (expat parser with entity decl handling)
- XXE protection implemented in PowerShell (entity declaration checks)
- Log file permissions set to 0600
- Password type detection with proper compliance checking
- Default Tomcat account detection (tomcat, admin, manager, role1, both)
- Duplicate username detection
- Salted PBKDF2 detection with minimum salt length validation
- Credential handler version-specific compliance checking
- Password format detection (MD5, SHA1, SHA256, SHA512, PBKDF2)

### ❌ What Needs Fixing
- [ ] API path traversal vulnerability - arbitrary file read
- [ ] No authentication on REST API endpoint
- [ ] Information disclosure in error messages
- [ ] Default passwords in install scripts
- [ ] Deprecated `datetime.utcnow()` usage

---

## Additional Recommendations

1. **Add a security middleware layer** to the FastAPI app that handles authentication, rate limiting, and logging centrally

2. **Implement a security headers middleware** for the API response:
   - `X-Content-Type-Options: nosniff`
   - `X-Frame-Options: DENY`
   - `Strict-Transport-Security` (if served over HTTPS)

3. **Add OpenAPI security scheme** definition:
   ```python
   app = FastAPI(
       security=[{"ApiKeyAuth": []}],  # Define security scheme
   )
   ```

4. **Add CORS configuration** if the API needs to be accessed from web frontends:
   ```python
   from fastapi.middleware.cors import CORSMiddleware
   app.add_middleware(
       CORSMiddleware,
       allow_origins=["https://yourdomain.com"],
       allow_credentials=True,
       allow_methods=["POST"],
       allow_headers=["Content-Type", "Authorization"],
   )
   ```

5. **Add health check with dependency validation**:
   - Verify FastAPI and uvicorn are available before starting
   - Check database/file system connectivity

6. **Consider adding API versioning** for future compatibility

7. **Implement request validation** beyond Pydantic models (e.g., validate config_path format, size limits)

---

## Conclusion

The Apache-Tomcat-Password-Security-Audit project provides valuable functionality for auditing Tomcat password security compliance. However, the identified vulnerabilities—particularly the **critical API path traversal issue** and **lack of authentication**—pose significant risks if the API is deployed as-is.

**Priority fix order**:
1. **Fix API path traversal** (CRITICAL - could lead to full server compromise)
2. **Add API authentication** (HIGH - prevents unauthorized access)
3. **Fix error message disclosure** (HIGH - reduces information leakage)
4. **Remove default passwords from install scripts** (MEDIUM - prevents weak default credentials)
5. **Update deprecated code** (LOW - code quality improvement)

**Risk if unfixed**: 
- Arbitrary file read via API could expose SSH keys, database credentials, and other sensitive files
- Unauthorized access to the API could enable configuration tampering or information gathering
- Default passwords could be used in production if operators skip the password flag

The codebase's core audit functionality is well-designed and secure, but the API layer requires immediate security hardening before any production deployment.