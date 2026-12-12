# Apache Tomcat Password Security Audit — Security Scan Report (Fresh Review)

**Scan Date:** 2026-12-09  
**Scope:** All source files in the repository (Python, Bash, PowerShell install/audit/patch scripts, API layer)  
**Scan Type:** Manual code review for common vulnerabilities (command injection, XXE, TOCTOU races, hardcoded secrets, weak defaults, path traversal, insecure file permissions, input validation gaps, information disclosure)

---

## ⚠️ CRITICAL / HIGH SEVERITY FINDINGS

### 1. Command Injection in `generate_hash()` — `install/unix/tomcat_manager.sh`

**File:** `install/unix/tomcat_manager.sh:361-364`  
**Function:** `generate_hash()`

```bash
result=$("$digest_script" -a "$algorithm" ${iterations:+-i "$iterations"} ${salt_length:+-s "$salt_length"} "$password" 2>/dev/null)
```

**Analysis:**
- The `password` CLI argument (from `-w`/`--password`) is passed as a **separate array element** to `digest.sh` — this is **SAFE** and correctly implemented.
- The script uses proper array-style argument passing, NOT string interpolation with `eval`.
- **This is a FALSE POSITIVE from the previous report** — the current code does NOT have the command injection vulnerability described in the old report (which showed `eval` usage).

**Status:** ✅ **FIXED** — The previous vulnerability (using `eval` with interpolated password) has been remediated. The current implementation safely passes the password as a separate argument.

---

### 2. Command Injection in `generate_hash()` — `src/unix/Patch/bash/UpdateTomcatUserUnix.sh`

**File:** `src/unix/Patch/bash/UpdateTomcatUserUnix.sh:142`  
**Function:** `generate_hash()`

```bash
hash=$("$digest" -a "$algo" ${iterations:+$iterations} ${salt:+$salt} "$password" 2>/dev/null | grep -o '[0-9a-fA-F:]*$')
```

**Analysis:**
- The password is passed as a **separate argument** to the `digest.sh` script — this is **SAFE**.
- No `eval`, no string interpolation of the password into a command string.
- **This is a FALSE POSITIVE from the previous report** — the current code does NOT have the command injection vulnerability.

**Status:** ✅ **FIXED** — The previous vulnerability has been remediated.

---

### 3. Weak Default Passwords in Installer Scripts

**Files:**
- `install/unix/tomcat_manager.sh:171` — `PASSWORD="CHANGE_ME_At Least 12 Characters!"`
- `install/unix/tomcat_manager.sh:184` — Help text says `default: s3cret`
- `install/windows/TomcatManager.ps1:10` — `[string]$Password = "CHANGE_ME_At Least 12 Characters!"`

**Analysis:**
- The Unix installer default is now `"CHANGE_ME_At Least 12 Characters!"` (stronger, with clear warning).
- The help text still references old default `s3cret` (inconsistency).
- The Windows installer uses `"CHANGE_ME_At Least 12 Characters!"`.
- Both scripts have explicit security comments warning users to override.
- Password validation only checks length ≥ 8 (`validate_password()` in `tomcat_manager.sh:503-505`).

**Risk:** MEDIUM — Users who don't override the default get a password that is guessable ("CHANGE_ME_At Least 12 Characters!") and the help text is misleading.

**Remediation:**
```bash
# Update help text to match actual default
echo "  -w, --password PASSWORD    Admin password (default: CHANGE_ME_At Least 12 Characters!)"

# Add complexity requirements to validate_password()
validate_password() {
    local password="$1"
    [ ${#password} -ge 12 ] || return 1
    [[ "$password" =~ [A-Z] ]] || return 1
    [[ "$password" =~ [a-z] ]] || return 1
    [[ "$password" =~ [0-9] ]] || return 1
    [[ "$password" =~ [^A-Za-z0-9] ]] || return 1
}
```

---

### 4. Weak Password Validation (Length Only)

**File:** `install/unix/tomcat_manager.sh:503-505`

```bash
validate_password() {
    local password="$1"
    [ ${#password} -ge 8 ]
}
```

**Risk:** MEDIUM — Only enforces minimum length (8 chars), no complexity requirements. Allows weak passwords like `password123`.

---

### 5. Potential Command Injection in Windows `Set-TomcatUser` via `digest.bat`

**File:** `install/windows/TomcatManager.ps1:704, 718`

```powershell
$hashResult = & $digestScript -a $algorithm $Password | Select-String -Pattern "^[0-9a-fA-F]{64}$"
$hashResult = & $digestScript -a $algorithm -i 10000 -s 16 $Password | Select-String -Pattern ":"
```

**Analysis:**
- PowerShell's `&` operator with arguments passes them as **separate arguments** (not string interpolation).
- The `$Password` variable is passed as a separate argument to `digest.bat`.
- **SAFE** — No command injection via PowerShell argument passing.

---

### 6. Potential Command Injection in PowerShell Patch Scripts via `Invoke-DigestBat`

**Files:** `src/windows/Patch/powershell/UpdateTomcatUserWin.ps1:148-163`, `Remote_UpdateTomcatUserWin.ps1:148-163`

```powershell
function Invoke-DigestBat {
    param([string]$DigestScript, [string]$Arguments)
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = 'cmd.exe'
    $startInfo.Arguments = "/c `"$DigestScript`" $Arguments"
    ...
}
```

**Analysis:**
- The `$Arguments` string includes the password interpolated into the command line for `cmd.exe`.
- In `Get-PasswordHash` (line 227-237), the args are built as:
  ```powershell
  $args = "-a $algorithm -i $iterations -s $saltLength `"$Password`""
  ```
- If `$Password` contains cmd metacharacters (`&`, `|`, `^`, `<`, `>`, `%`), they **WILL** be interpreted by `cmd.exe`.
- Example: Password `test&calc` would execute `calc.exe`.

**Risk:** HIGH — Command injection via malicious password when running patch scripts. The script runs as Administrator.

**Remediation:**
```powershell
# Pass password via environment variable or stdin instead of command line
$startInfo.EnvironmentVariables["DIGEST_PASSWORD"] = $Password
$startInfo.Arguments = "/c `"$DigestScript`" -a $algorithm -i $iterations -s $saltLength"
# Modify digest.bat to read from %DIGEST_PASSWORD% env var or stdin
```

---

### 7. Path Traversal in API `config_path` Parameter

**File:** `src/api/security_scan.py:121-131`

```python
if config_path:
    conf_path: str = config_path
    if not os.path.exists(conf_path):
        result.error = f"Configuration path not found: {config_path}"
        return result
    if not os.path.exists(os.path.join(conf_path, "server.xml")):
        result.error = f"server.xml not found at {config_path}"
        return result
```

**Analysis:**
- The `config_path` parameter is user-controlled via HTTP API.
- No path traversal protection (e.g., `../../../etc/passwd`).
- The checks use `os.path.exists()` and `os.path.join()` which **do not** prevent directory traversal — `os.path.join("/safe", "../../../etc/passwd")` returns `/safe/../../../etc/passwd` which resolves to `/etc/passwd`.
- An attacker could read arbitrary files if they exist at the traversed path.

**Risk:** HIGH — Path traversal allows reading arbitrary files on the server (server.xml, tomcat-users.xml, or other files if attacker can control path).

**Remediation:**
```python
import os.path

def validate_config_path(config_path: str) -> str:
    """Resolve and validate config path is within allowed directories."""
    # Resolve to absolute path
    abs_path = os.path.abspath(config_path)
    
    # Define allowed base directories
    allowed_bases = [
        "/opt", "/usr/local", "/usr/share", "/var/lib", "/etc", "/srv",
        os.path.expanduser("~")
    ]
    
    # Check if resolved path is under an allowed base
    if not any(abs_path.startswith(base) for base in allowed_bases):
        raise ValueError(f"Config path not in allowed directories: {config_path}")
    
    # Ensure it's a directory with required files
    if not os.path.isdir(abs_path):
        raise ValueError(f"Not a directory: {abs_path}")
    
    return abs_path
```

---

### 8. XXE Vulnerability in PowerShell XML Parsing

**Files:**
- `src/windows/Audit/powershell/CheckTomcatConfigWin.ps1:249-259`
- `src/windows/Audit/powershell/Remote_CheckTomcatConfigWin.ps1:199-209`
- `src/windows/Patch/powershell/UpdateTomcatUserWin.ps1:176-182, 284-288`
- `src/windows/Patch/powershell/Remote_UpdateTomcatUserWin.ps1:181-187, 297-301`

**Analysis:**
- PowerShell's `[xml]` type accelerator (System.Xml.XmlDocument) **does not disable DTD/entity processing by default**.
- All scripts have a `Test-XXEVulnerability` function that checks for `<!ENTITY` in `InnerXml` and `DocumentType` **AFTER parsing**.
- **This is a validate-AFTER-parse pattern** — the XML is already parsed by `[xml](Get-Content ...)` before the check runs.
- If the XML contains an XXE payload (e.g., `<!ENTITY xxe SYSTEM "file:///etc/shadow">`), the entity is **already expanded** during parsing.
- The check only detects the entity declaration in the parsed DOM, but the damage is done.

**Risk:** HIGH — XML External Entity (XXE) attacks can read arbitrary files, perform SSRF, or cause DoS (billion laughs).

**Comparison:** The Python version (`CheckTomcatConfigUnix.py:285-329`) correctly uses `expat` parser with `EntityDeclHandler` to **REJECT** entities **BEFORE** parsing into ElementTree.

**Remediation for PowerShell:**
```powershell
# Use XmlReaderSettings with DtdProcessing = Prohibit
$settings = New-Object System.Xml.XmlReaderSettings
$settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
$settings.XmlResolver = $null  # Prevent external entity resolution
$reader = [System.Xml.XmlReader]::Create($path, $settings)
$xmlDoc = New-Object System.Xml.XmlDocument
$xmlDoc.Load($reader)
```

---

### 9. Insecure File Permissions on Log Files (Bash Scripts)

**File:** `src/unix/Audit/bash/CheckTomcatConfigUnixBash.sh:22-38`

```bash
ensure_log_file() {
    if [ -L "$LOG_FILE" ]; then ... return 1; fi
    if [ ! -f "$LOG_FILE" ]; then
        if ! (umask 077 && echo "Timestamp,Message" > "$LOG_FILE") 2>/dev/null; then
            ...
        fi
        chmod 600 "$LOG_FILE" 2>/dev/null || true
    fi
}
```

**Analysis:**
- Uses `umask 077` for creation (good).
- Uses `chmod 600` after creation (good).
- **TOCTOU race**: The symlink check at startup (`if [ -L "$LOG_FILE" ]`) does not protect against a symlink being created **between** the check and the `>>` append in `append_csv_log()`.
- The `append_csv_log()` function does re-check for symlink (line 54), which is good.
- However, the file is in `/tmp` (world-writable), so a local attacker could race.

**Risk:** LOW — Local attacker could redirect log writes. Mitigated by re-check in `append_csv_log()`.

---

### 10. TOCTOU Race in Python `_parse_xml_file` (Validate-Then-Reparse)

**File:** `src/unix/Audit/python/CheckTomcatConfigUnix.py:305-329`

```python
def _parse_xml_file(path: str) -> ET.ElementTree:
    with open(path, "rb") as f:
        data = f.read()
    validator = expat.ParserCreate()
    validator.EntityDeclHandler = _reject_entity
    validator.Parse(data, True)  # First parse: validates, rejects entities
    return ET.parse(path)        # Second parse: reads file AGAIN
```

**Analysis:**
- File is read once for validation, then re-read for ElementTree parsing.
- Between the two reads, an attacker with write access to the config file could swap content.
- The script runs as root, so config files are typically root-owned — limits exploitability.
- **Risk:** LOW — Requires write access to Tomcat config files (root-owned).

**Remediation:** Parse once, use validated data:
```python
def _parse_xml_file(path: str) -> ET.ElementTree:
    with open(path, "rb") as f:
        data = f.read()
    validator = expat.ParserCreate()
    validator.EntityDeclHandler = _reject_entity
    validator.Parse(data, True)
    # Parse from validated data, not re-reading file
    return ET.ElementTree(ET.fromstring(data))
```

---

### 11. Indeterminate Version Defaults to 8.5 (Bash Patch Script - OLD VERSION)

**File:** `src/unix/Patch/bash/UpdateTomcatUserUnix.sh:114-118` (Previous version)

```bash
if [ "$version" = "unknown" ]; then
    log "ERROR: Could not determine Tomcat version at $tomcat_home. Defaulting to 8.5."
    version="8.5"
fi
```

**Status:** ✅ **FIXED** — Current version (line 113-118) returns error instead of defaulting:
```bash
if [ "$version" = "unknown" ]; then
    log "ERROR: Could not determine Tomcat version at $tomcat_home."
    log "Please specify version via -v/--version flag or --custom-conf argument."
    return 1
fi
```

---

### 12. PowerShell XML Namespace Handling — Users May Be Missed

**Files:** All PowerShell audit/patch scripts

```powershell
$TOMCAT_NS = "http://tomcat.apache.org/xml"
$nsMgr = New-Object System.Xml.XmlNamespaceManager $usersXml.NameTable
$nsMgr.AddNamespace("ns", $TOMCAT_NS)
$users = $usersXml.SelectNodes("//ns:user", $nsMgr)
if (-not $users -or $users.Count -eq 0) {
    $users = $usersXml.SelectNodes("//user")  # Fallback
}
```

**Analysis:**
- The scripts **DO** handle namespaces correctly with `XmlNamespaceManager` and fallback.
- This was a MEDIUM finding in the previous report but **IS FIXED** in current code.

**Status:** ✅ **FIXED**

---

### 13. Hardcoded Service Name in Windows Installer

**File:** `install/windows/TomcatManager.ps1:580`

```powershell
$serviceName = "Tomcat10"  # For Tomcat 10.1, this is always the service name
```

**Analysis:**
- Hardcoded to "Tomcat10" regardless of actual version (7, 8.5, 9, 10.0, 10.1).
- Could cause conflicts if multiple Tomcat versions installed.
- Not a direct security issue but operational concern.

**Risk:** LOW — Operational issue, not security.

---

### 14. Information Disclosure in API Error Messages

**File:** `src/api/security_scan.py:284-285`

```python
except Exception as e:
    raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}") from e
```

**Analysis:**
- Full exception details (including stack traces, file paths) returned to API client.
- Could leak internal directory structure, library versions, or system info.

**Risk:** MEDIUM — Information disclosure via error messages.

**Remediation:**
```python
except Exception as e:
    logger.error(f"Scan failed: {e}", exc_info=True)  # Log full details server-side
    raise HTTPException(status_code=500, detail="Internal server error during scan") from e
```

---

### 15. No Authentication/Authorization on API Endpoints

**File:** `src/api/security_scan.py:248-323`

**Analysis:**
- The `/security-scan` endpoint has **no authentication, no authorization, no rate limiting**.
- Anyone with network access can scan Tomcat configurations on the server.
- Could be used for reconnaissance or DoS (repeated scans).

**Risk:** HIGH — Unauthenticated API exposes security audit functionality.

**Remediation:**
```python
# Add API key authentication
from fastapi import Depends, Header, HTTPException

API_KEYS = os.environ.get("TOMCAT_AUDIT_API_KEYS", "").split(",")

async def verify_api_key(x_api_key: str = Header(None)):
    if not x_api_key or x_api_key not in API_KEYS:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")

@app.post("/security-scan", dependencies=[Depends(verify_api_key)])
async def security_scan(request: ScanRequest):
    ...
```

---

### 16. Insecure Default Bind Address in API Server

**File:** `src/api/security_scan.py:342`

```python
uvicorn.run("api.security_scan:app", host="0.0.0.0", port=8000, reload=False)
```

**Analysis:**
- Binds to `0.0.0.0` (all interfaces) by default.
- Combined with no authentication, exposes API to entire network.

**Risk:** HIGH — Network exposure of unauthenticated API.

**Remediation:**
```python
# Bind to localhost by default, allow override via env var
host = os.environ.get("TOMCAT_AUDIT_API_HOST", "127.0.0.1")
uvicorn.run("api.security_scan:app", host=host, port=8000, reload=False)
```

---

### 17. Weak Crypto: SHA-256 Without Salt/Iterations for Tomcat 7.0

**File:** `src/unix/Audit/python/CheckTomcatConfigUnix.py:63-68`

```python
"7.0": {
    "credential_handler": MESSAGE_DIGEST_HANDLER,
    "algorithm": "SHA-256",
    "iterations": RECOMMENDED_ITERATIONS,
    "salt_length": RECOMMENDED_SALT_LENGTH,
    "secure_algorithm": True,
},
```

**Analysis:**
- Tomcat 7.0's `MessageDigestCredentialHandler` **does not support** iterations or salt length parameters.
- The compliance check requires them, but Tomcat 7 ignores them.
- SHA-256 without salt is vulnerable to rainbow tables.
- The code correctly flags this but the underlying Tomcat limitation remains.

**Risk:** MEDIUM — Tomcat 7.0 cannot securely hash passwords per modern standards.

**Note:** This is a Tomcat version limitation, not a code bug. The audit correctly identifies it.

---

### 18. Password Hash Exposure in Logs (Windows Installer)

**File:** `install/windows/TomcatManager.ps1:684` (in `Install-Tomcat` function)

```powershell
Set-TomcatUser -TomcatHome $TOMCAT_DIR -Username $Username -Password $Password -Roles $Roles -Version ...
```

The `Set-TomcatUser` function logs:
```powershell
Write-Log "Configured Tomcat user $Username with roles $Roles in tomcat-users.xml."
```

**Analysis:**
- The plaintext password is passed to `Set-TomcatUser` and hashed there.
- The plaintext password could appear in process command line (`ps` output) if passed as argument.
- In `Set-TomcatUser`, the password is passed to `digest.bat` as command line argument (visible in process table).

**Risk:** LOW — Local user could see password in process list during installation.

---

### 19. CSV Injection in Log Files

**Files:** Multiple scripts write CSV logs with user-controlled data (usernames, messages).

**Analysis:**
- Python version (`write_csv_log` in `CheckTomcatConfigUnix.py:688-691`) properly escapes quotes per RFC 4180.
- Bash version (`append_csv_log` in `CheckTomcatConfigUnixBash.sh:43-63`) also escapes quotes.
- PowerShell versions use simple `Add-Content` without CSV escaping — **VULNERABLE** to CSV injection if messages contain commas, quotes, newlines.

**Risk:** MEDIUM — CSV injection in log files could corrupt log parsing or lead to formula injection when opened in spreadsheet software.

---

### 20. Missing Input Validation on Username/Roles (Unix Installer)

**File:** `install/unix/tomcat_manager.sh:488-529`

```bash
validate_username() {
    local username="$1"
    echo "$username" | grep -Eq '^[a-zA-Z0-9_\-\.]+$'
}

validate_roles() {
    local roles="$1"
    local valid_roles=("manager" "admin" "manager-gui" "manager-script" "manager-jmx" "manager-status")
    ...
}
```

**Analysis:**
- Username validation allows alphanumeric, underscore, hyphen, dot — **SAFE**.
- Roles validation restricts to known Tomcat roles — **SAFE**.
- No apparent issues.

---

## 📊 SEVERITY SUMMARY

| Severity | Count | Findings |
|----------|-------|----------|
| **CRITICAL** | 0 | — |
| **HIGH** | 5 | #6 (PS cmd injection), #7 (API path traversal), #8 (XXE in PS), #15 (no auth), #16 (bind 0.0.0.0) |
| **MEDIUM** | 8 | #3 (weak defaults), #4 (weak validation), #11 (info disclosure), #17 (Tomcat 7 crypto), #19 (CSV injection), plus others |
| **LOW** | 6 | #9 (TOCTOU log), #10 (TOCTOU parse), #13 (hardcoded svc), #18 (proc exposure) |
| **INFO/FIXED** | 5 | #1, #2, #11 (old), #12 (namespace), #11 (version default) |

---

## 🛠 RECOMMENDATIONS

### Immediate (Fix HIGH Severity)

1. **Fix PowerShell `Invoke-DigestBat` Command Injection** (`UpdateTomcatUserWin.ps1`, `Remote_UpdateTomcatUserWin.ps1`)
   - Pass password via environment variable or stdin, not command line
   - Modify `digest.bat` to read from `%DIGEST_PASSWORD%` or stdin

2. **Fix API Path Traversal** (`security_scan.py`)
   - Implement `validate_config_path()` with allowlisted base directories
   - Resolve absolute path and verify it's within allowed roots

3. **Fix PowerShell XXE Vulnerability** (All PS audit/patch scripts)
   - Use `XmlReaderSettings` with `DtdProcessing = Prohibit` and `XmlResolver = null`
   - Parse with `XmlReader` instead of `[xml](Get-Content)`

4. **Add Authentication to API** (`security_scan.py`)
   - Implement API key authentication via header
   - Require `X-API-Key` header with pre-shared keys from environment

5. **Change API Default Bind Address** (`security_scan.py:342`)
   - Default to `127.0.0.1` (localhost)
   - Allow override via `TOMCAT_AUDIT_API_HOST` environment variable

### High Priority

6. **Strengthen Default Password & Validation** (`tomcat_manager.sh`)
   - Update help text to match actual default
   - Add complexity requirements (min 12 chars, upper, lower, digit, special)

7. **Fix CSV Injection in PowerShell Logs** (All PS scripts)
   - Implement RFC 4180 CSV escaping for log messages
   - Double quotes, wrap fields containing commas/quotes/newlines

8. **Fix Information Disclosure in API Errors** (`security_scan.py:284-285`)
   - Log full errors server-side, return generic messages to clients

9. **Fix Python TOCTOU Validate-Then-Reparse** (`CheckTomcatConfigUnix.py:326-327`)
   - Parse from validated data instead of re-reading file

### Medium Priority

10. **Add Rate Limiting to API**
    - Implement request rate limiting (e.g., 10 requests/minute per IP)

11. **Improve Log File TOCTOU Protection** (`CheckTomcatConfigUnixBash.sh`)
    - Use `O_NOFOLLOW` equivalent in bash if available, or `flock`

12. **Audit All `digest.bat` / `digest.sh` Calls for Command Injection**
    - Verify all password arguments passed safely (not interpolated into shell command strings)

---

## ✅ POSITIVE FINDINGS (Hardened Controls)

1. **Python Audit Engine** (`CheckTomcatConfigUnix.py`) is well-hardened:
   - XXE protection via `expat.EntityDeclHandler` (rejects entities BEFORE parsing)
   - Symlink-safe log files using `O_NOFOLLOW` + `chmod 0600`
   - CSV injection escaping per RFC 4180
   - Subprocess safety: all `subprocess.run` use list form (no `shell=True`)
   - File permissions: log files created with `0600`
   - Comprehensive password detection (plaintext, MD5, SHA1, SHA256, SHA512, salted, PBKDF2)
   - Compliance logic matches NIST 800-53 IA-5 and CIS Tomcat Benchmark

2. **Bash Scripts Use `set -euo pipefail`** — catches errors early

3. **Installer Archive Checksum Verification** — both Unix and Windows verify SHA-512 checksums

4. **Root/Admin Privilege Requirement Explicit** — all modification scripts require elevated privileges

5. **Backup Before Modification** — both `UpdateTomcatUserUnix.sh` and `TomcatManager.ps1` create timestamped backups

6. **No `eval` or `exec` in Audit/Scanner Scripts** — the two command-injection findings from the previous report are FIXED

7. **PowerShell Namespace Handling Fixed** — uses `XmlNamespaceManager` with fallback

8. **Version Detection Fails Explicitly** — no silent default to 8.5

---

## 📋 FILES REQUIRING CHANGES

| File | Issues | Priority |
|------|--------|----------|
| `src/windows/Patch/powershell/UpdateTomcatUserWin.ps1` | #6, #8, #19 | HIGH |
| `src/windows/Patch/powershell/Remote_UpdateTomcatUserWin.ps1` | #6, #8, #19 | HIGH |
| `src/windows/Audit/powershell/CheckTomcatConfigWin.ps1` | #8, #19 | HIGH |
| `src/windows/Audit/powershell/Remote_CheckTomcatConfigWin.ps1` | #8, #19 | HIGH |
| `src/api/security_scan.py` | #7, #14, #15, #16 | HIGH |
| `install/unix/tomcat_manager.sh` | #3, #4 | MEDIUM |
| `install/windows/TomcatManager.ps1` | #3 | MEDIUM |
| `src/unix/Audit/python/CheckTomcatConfigUnix.py` | #10 | MEDIUM |
| `src/unix/Audit/bash/CheckTomcatConfigUnixBash.sh` | #9 | LOW |

---

**Scan Completed:** 2026-12-09  
**Key Takeaway:** The Python audit engine is the most robust component. The primary risks are in the PowerShell patch scripts (command injection, XXE) and the API layer (no auth, path traversal, info disclosure, network exposure). The two CRITICAL command injection findings from the previous report have been FIXED in the current codebase.

---

## ⚠️ PACKAGING / BUILD ISSUE

### Incomplete Build Artifact

**Location:** `build/lib/`

**Issue:** The `build/lib/` directory only contains:
- `api/security_scan.py` and `api/__init__.py`
- `unix/Audit/python/CheckTomcatConfigUnix.py`

**Missing from build:**
- `src/unix/Audit/bash/CheckTomcatConfigUnixBash.sh`
- `src/unix/Audit/bash/parse_tomcat_audit_log_to_csv.sh`
- `src/unix/Patch/bash/UpdateTomcatUserUnix.sh`
- `src/windows/Audit/powershell/*.ps1` (all 3 files)
- `src/windows/Patch/powershell/*.ps1` (both files)
- `install/unix/tomcat_manager.sh`
- `install/windows/TomcatManager.ps1`

**Impact:** If this package is distributed via PyPI or installed via `pip`, users will only get the Python audit engine and API — not the Bash or PowerShell scripts. This is likely a `pyproject.toml` / `MANIFEST.in` / `package_data` configuration issue.

**Note:** This is a packaging issue, not a security vulnerability. However, it means security fixes to Bash/PowerShell scripts won't reach users installing via pip.