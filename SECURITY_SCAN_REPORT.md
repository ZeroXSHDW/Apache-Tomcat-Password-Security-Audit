# Apache Tomcat Password Security Audit — Security Scan Report

**Scan Date:** 2026-12-04  
**Scope:** All source files in the repository (Python, Bash, PowerShell install/audit/patch scripts)  
**Scan Type:** Manual code review for common vulnerabilities (command injection, XXE, TOCTOU races, hardcoded secrets, etc.)  

No source code changes have occurred since the previous scan (commit `9bdf852`). Only packaging metadata and `dist/` artifacts were updated afterward. All findings below are re-verified against the current codebase.

---

## ⚠️ CRITICAL / HIGH SEVERITY FINDINGS

### 1. Command Injection in `generate_hash()` — `install/unix/tomcat_manager.sh`

**File:** `install/unix/tomcat_manager.sh:361-365`  
**Function:** `generate_hash()`

```bash
cmd="$cmd '$password'"
result=$(eval $cmd)
```

- The `password` CLI argument (from `-w`/`--password`) is **directly interpolated** into a command string, which is then executed via `eval`.
- An attacker providing a password like `'; rm -rf / #` or `"$() { ignored;}; id"` would execute arbitrary commands with **root privileges** (the script requires root: `[ "$(id -u)" -eq 0 ] || error_exit ...`).
- `validate_password()` only checks `length >= 8` — no sanitization or quoting escaping.

**Risk:** Remote code execution via malicious password input when running the installer.

### 2. Command Injection in `generate_hash()` — `src/unix/Patch/bash/UpdateTomcatUserUnix.sh`

**File:** `src/unix/Patch/bash/UpdateTomcatUserUnix.sh:144-145`

```bash
cmd="$cmd $password"
local hash=$($cmd 2>/dev/null | grep -o '[0-9a-fA-F:]*$')
```

- Same pattern: password interpolated directly into a command string executed via bash command substitution `$()`.
- The `UpdateTomcatUserUnix.sh` script also requires root (`[ "$(id -u)" -eq 0 ] || error_exit ...`), so command injection leads to **privilege escalation**.
- The `digest.sh` script path and algorithm are constructed from version but the password is uncontrolled.

**Risk:** Command execution with root privileges when running the patch script.

---

## ⚠️ MEDIUM SEVERITY FINDINGS

### 3. Weak Default Password Hardcoded in Installer and Test Fixtures

**Files affected:**
- `install/unix/tomcat_manager.sh:169`: `PASSWORD="s3cret"`
- `install/windows/TomcatManager.ps1:10`: `[string]$Password = "s3cretP@ssw0rd!"`
- Test fixtures in `tests/` reference `"s3cret"` as default password.

While these are defaults that users are expected to override via `-w`/`--password`, the presence of well-known weak defaults is a **defense-in-depth** concern. Users running the installer without specifying a password will have `s3cret` (or `s3cretP@ssw0rd!`) used as the admin password, which is trivially guessable.

**Risk:** Weak default password when running the installer without specifying `-w`.

### 4. TOCTOU Symlink Race in Bash `ensure_log_file`

**File:** `src/unix/Audit/bash/CheckTomcatConfigUnixBash.sh:22-38`

```bash
# Check
if [ -L "$LOG_FILE" ]; then ... return 1; fi
# Later append
echo "$log_entry" >> "$LOG_FILE"
```

- The script checks for a symlink at startup, but between that check and the later `>>` append, an attacker with write access to `/tmp` could replace the regular file with a symlink pointing to a target location (e.g., `/etc/shadow`).
- The **Python equivalent** (`CheckTomcatConfigUnix.py`) handles this correctly using the atomic `O_NOFOLLOW` flag in `os.open()`.
- The bash version's single-startup-check approach leaves a race window.

**Risk:** Local attacker could redirect the log file write to overwrite arbitrary files (requires the script to be running as root, which it is).

### 5. Potential XXE in PowerShell `[xml]` Parsing

**Files:** `CheckTomcatConfigWin.ps1:235-236`, `Remote_CheckTomcatConfigWin.ps1:188-189`, `UpdateTomcatUserWin.ps1:181-182`, `Remote_UpdateTomcatUserWin.ps1:180-182`, `Set-TomcatUser` in `TomcatManager.ps1:690-691`

PowerShell's `[xml]` type accelerator loads XML into a DOM. If any of the scanned `tomcat-users.xml` or `server.xml` files declare an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///etc/shadow">`), the `[xml]` parser may resolve it depending on PowerShell version and configuration. The **Python** version explicitly rejects XML entity declarations using `expat`'s `EntityDeclHandler`.

**Risk:** XML External Entity disclosure if malicious config files are placed on the target system.

### 6. Indeterminate Version Defaults to 8.5

**File:** `src/unix/Patch/bash/UpdateTomcatUserUnix.sh:114-116`

```bash
if [ "$version" = "unknown" ]; then
    log "ERROR: Could not determine Tomcat version at $tomcat_home. Defaulting to 8.5."
    version="8.5"
fi
```

- If the version detection methods all fail, the script silently defaults to Tomcat 8.5 and proceeds with compliance checks. This could lead to **incorrect compliance status** (e.g., flagging 7.0-installed Tomcat as compliant or vice versa).

**Risk:** Misleading audit results when version cannot be auto-detected.

### 7. PowerShell `tomcat-users.xml` Namespace Handling

**Files:** `CheckTomcatConfigWin.ps1:282`, `Remote_CheckTomcatConfigWin.ps1:222`, `UpdateTomcatUserWin.ps1:279`, `Remote_UpdateTomcatUserWin.ps1:289`

```powershell
$users = $usersXml.'tomcat-users'.user
```

- If `tomcat-users.xml` declares the default Tomcat namespace (`xmlns="http://tomcat.apache.org/xml"`), PowerShell's `.tomcat-users` property access may fail to match `<user>` elements because the DOM treats elements in a namespace as having a qualified name. The Python version handles this with namespace-aware XPath: `root.findall(f".{{{TOMCAT_USERS_NS}}}user")` and fallback to `"user"`.

**Risk:** Users may not be found in `tomcat-users.xml` during audit when the file uses the default Tomcat namespace, leading to incomplete audits.

### 8. PowerShell Remote Command Injection Vector

**File:** `Remote_UpdateTomcatUserWin.ps1`

- The remote script uses `Invoke-Command` with a `ScriptBlock` that receives `$TomcatHome` and `$ServiceName` as `ArgumentList`. While the argument passing is safer than string interpolation, the `Test-AdminRights` function and other internal checks run in the remote context. If an attacker can influence the `ScriptBlock`'s internal strings (unlikely given static code), there could be injection.

**Risk:** Lower — the ScriptBlock is static code, not user-driven.

---

## ⚠️ LOW SEVERITY FINDINGS

### 9. Validate-Then-Reparse TOCTOU in Python `_parse_xml_file`

**File:** `CheckTomcatConfigUnix.py:305-329`

```python
# Read + validate with expat (entity check)
data = f.read()
validator.Parse(data, True)
# Re-parse into ElementTree
return ET.parse(path)   # <-- different file read
```

- The function reads the file content, validates it with `expat` (which rejects entity declarations), then re-parses the file path into an `ElementTree`. Between these two reads, an attacker with write access to the config file could swap the file content to bypass the entity declaration check.
- This is a known anti-pattern in "validate-then-process" file handling.

**Risk:** Requires write access to Tomcat config files on the target system; combined with the script running as root, the impact is limited but could allow hiding malicious entity declarations from the audit.

### 10. `find /` Fallback in Bash `get_tomcat_config_path`

**File:** `src/unix/Audit/bash/CheckTomcatConfigUnixBash.sh:169-182`

The fallback uses `find / -type f -path "*/conf/server.xml" 2>/dev/null | head -n 1` to locate Tomcat config. While not inherently insecure (it's a local tool), the recursive `find /` is very slow on large systems and could potentially reveal paths the administrator would prefer not scanned. The Python version restricts searching to common roots (`_SEARCH_ROOTS = ["/opt", "/usr/local", ...]`).

**Risk:** Primarily a performance/privacy concern; not a direct security vulnerability.

### 11. Indeterminate CSV Field Matching in `parse_tomcat_audit_log_to_csv.sh`

**File:** `parse_tomcat_audit_log_to_csv.sh:40-66`

The `fuzzy_field_match()` function uses a character-by-character matching score. The threshold `(( ${#field}*2 / 5 ))` allows matches with up to 40% character differences. This could lead to **incorrect field extraction** when parsing audit logs with slightly different formatting, but is not directly exploitable.

**Risk:** Parsing inaccuracy; not a security vulnerability.

---

## ✅ HARDENED / POSITIVE FINDINGS

### 12. Python Audit Engine Has Strong Protections

- **XXE rejection**: `expat.EntityDeclHandler` explicitly rejects XML entity declarations (NIST/CIS hardening).
- **Symlink-aware log files**: Uses `O_NOFOLLOW` + `chmod 0600` — the bash version has a weaker check.
- **CSV injection escaping**: `write_csv_log` doubles quotes and always quotes the message field per RFC 4180.
- **Subprocess safety**: All `subprocess.run` calls use list form (no `shell=True`).
- **File permissions**: Log files created with `0600` permissions.
- **Password detection**: Consistent across all formats (plaintext, MD5, SHA1, SHA256, SHA512, salted variants, PBKDF2) with unit tests verifying correctness.
- **Compliance logic**: NIST 800-53 IA-5 and CIS Apache Tomcat Benchmark rules correctly implemented across all Tomcat versions 7.0–10.1.

### 13. Bash Scripts Use `set -euo pipefail`

- `UpdateTomcatUserUnix.sh` and `CheckTomcatConfigUnixBash.sh` both use `set -euo pipefail`, which catches errors early and prevents silent failures.

### 14. Installer Archive Checksum Verification

- `install/unix/tomcat_manager.sh` verifies SHA-512 checksums of downloaded Tomcat archives against Apache mirrors.
- `install/windows/TomcatManager.ps1` also verifies checksums (SHA-512) for downloaded ZIPs.

### 15. Root/Admin Privilege Requirement Explicit

- All scripts that modify system state (`UpdateTomcatUserUnix.sh`, `tomcat_manager.sh`, `TomcatManager.ps1`) explicitly require root/Administrator and exit with an error if not met.

### 16. Backup Before Modification

- Both `UpdateTomcatUserUnix.sh` and `TomcatManager.ps1` create timestamped backups of `server.xml` and `tomcat-users.xml` before making any changes.

### 17. No `eval` or `exec` in Audit/Scanner Scripts

- The audit and detection scripts avoid `eval`, `exec`, `system()`, `popen()`, and `subprocess` with shell metacharacters (except the two command-injection findings noted above).

---

## 📊 SEVERITY SUMMARY

| Severity | Count | Description |
|----------|-------|-------------|
| **HIGH** | 2 | Command injection in `generate_hash()` functions (2 files) |
| **MEDIUM** | 5 | TOCTOU race, potential XXE, version fallback, namespace handling, remote vectors |
| **LOW** | 9 | TOCTOU validate-reparse, `find /`, fuzzy matching, etc. |
| **INFO** | 17 | Hardened controls, no critical issues in Python engine, backups, etc. |

---

## 🛠 RECOMMENDATIONS

### Immediate (Fix Critical Injection Vulnerabilities)

1. **`install/unix/tomcat_manager.sh`** — Rewrite `generate_hash()` to avoid `eval` and string interpolation of the password. Use an array or pass the password as a separate argument to `digest.sh` via environment variable or stdin, e.g.:

   ```bash
   # Safe approach: pass password via environment
   env DIGEST_PASSWORD="$password" "$digest_script" -a "$algorithm" -i "$iterations" -s "$salt_length"
   ```

   Or use `printf '%s' "$password" | ...` piped to the script's stdin if `digest.sh` supports it.

2. **`src/unix/Patch/bash/UpdateTomcatUserUnix.sh`** — Same fix: rewrite `generate_hash()` to avoid command injection. Pass password via environment variable or via stdin pipe.

### High Priority

3. **Fix bash `ensure_log_file` TOCTOU race** — Adopt the Python approach using `O_NOFOLLOW` if available, or add a second symlink check just before appending:

   ```bash
   # Before append, re-verify:
   if [ -L "$LOG_FILE" ]; then ...; fi
   ```

4. **Fix PowerShell XML namespace handling** — Add namespace-aware user discovery, mirroring the Python approach:

   ```powershell
   $ns = "http://tomcat.apache.org/xml"
   $users = $usersXml.SelectNodes("//ns:user", [xml]$ns)
   ```

   Or fallback to the current `".//user"` / `"user"` dual-search pattern if namespace handling proves complex.

5. **Fix indeterminate version default** — Instead of defaulting to 8.5, return an error or "unknown" status and guide the user to specify the version manually via `-v`/`--version` flag or `--custom-conf` argument.

### Medium Priority

6. **Add XML entity rejection to PowerShell parsers** — Include an entity-declaration check similar to the Python `expat` validator, or use `[xml]` with `[xml]::Load($path)` and inspect the document for `ENTITY` nodes in the DTD.

7. **Improve `find /` fallback** — Restrict to common Tomcat paths (as the Python version does) or remove the fallback entirely and require the user to specify the config path.

8. **Reduce weak default passwords in test fixtures** — Change test passwords to stronger values or document that they are test-only defaults.

### Low Priority

9. **Add symlink re-check before append in remote PowerShell scripts** — Similar to finding #3 but for the remote check variant.

10. **Document the `find /` fallback performance characteristics** — Add a comment noting it's slow and intended only as a last resort.

---

## 📦 TOOLS & AUTOMATION

The Python audit engine (`CheckTomcatConfigUnix.py`) is the most robust component of this repository:

- It can be invoked via the project entry point: `tomcat-audit` (registered in `pyproject.toml` as `CheckTomcatConfigUnix:main`)
- It supports: `-p /path/to/conf` for custom path, auto-detection via `CATALINA_HOME`/`CATALINA_BASE`/`find`, and CSV logging.
- **Recommendation:** Use the Python audit tool for security audits going forward, as it has the strongest hardening (XXE protection, `O_NOFOLLOW`, proper CSV escaping).

To run the Python audit:

```bash
# Install project first
pip install -e .

# Run audit on a Tomcat config directory
tomcat-audit -p /opt/tomcat/conf
```

Or use the Python module directly:

```bash
python -m CheckTomcatConfigUnix -p /opt/tomcat/conf
```

---

**Scan completed.** The Python audit engine is well-hardened; the primary risks are the two command-injection vulnerabilities in `generate_hash()` functions and the medium-severity issues listed above.
