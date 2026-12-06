---
name: tomcat-security
description: Apache Tomcat password security compliance - NIST 800-53 IA-5 and CIS Benchmark
origin: ECC
---

# Apache Tomcat Password Security Audit

## When to Activate

Use this skill when:

- Reviewing Tomcat configuration parsing code for security compliance
- Implementing password type detection logic
- Auditing credential handling code
- Checking compliance with NIST 800-53 IA-5 and CIS Apache Tomcat Benchmark
- Validating XML parsing for XXE vulnerability protection
- Reviewing password storage format detection algorithms
- Checking account hygiene (default accounts, duplicates)

## Core Concepts

### Password Types (Secure vs Insecure)

| Type | Format | Secure | Notes |
|------|--------|--------|-------|
| `Plaintext` | Any non-hex string | ❌ No | Human-readable passwords |
| `Hashed_MD5` | 32-char hex | ❌ No | MD5 is cryptographically broken |
| `Hashed_SHA1` | 40-char hex | ❌ No | SHA1 is deprecated |
| `Hashed_SHA256` | 64-char hex | ✅ 7.0, ❌ 8.x+ | Secure for Tomcat 7.0 only |
| `Hashed_SHA512` | 128-char hex | ✅ 8.x, ❌ 9.x+ | Secure for Tomcat 8.x only |
| `Salted_MD5` | 32-char hash:salt | ❌ No | MD5 is broken regardless of salt |
| `Salted_PBKDF2` | hash≥32:salt≥16 | ✅ 8.x+ | Recommended for modern Tomcat |

### Tomcat Version-Specific Requirements

| Version | Required Handler | Algorithm | Min Iterations | Min Salt Length |
|---------|------------------|-----------|----------------|-----------------|
| 7.0 | `MessageDigestCredentialHandler` | `SHA-256` | 10,000 | 16 |
| 8.0 | `MessageDigestCredentialHandler` | `SHA-512` | 10,000 | 16 |
| 8.5 | `MessageDigestCredentialHandler` | `SHA-512` | 10,000 | 16 |
| 9.0 | `SecretKeyCredentialHandler` | `PBKDF2WithHmacSHA512` | 10,000 | 16 |
| 10.0 | `SecretKeyCredentialHandler` | `PBKDF2WithHmacSHA512` | 10,000 | 16 |
| 10.1 | `SecretKeyCredentialHandler` | `PBKDF2WithHmacSHA512` | 10,000 | 16 |

### Security Checks Performed

1. **Password Storage Format Detection**
   - Plaintext passwords flagged as insecure
   - MD5/SHA1 flagged as insecure (algorithm weaknesses)
   - SHA256/SHA512 evaluated based on Tomcat version
   - Salted hashes evaluated for salt length (≥16 required)

2. **Credential Handler Validation**
   - Validates handler class matches version requirements
   - Checks algorithm parameter matches requirements
   - Verifies iterations ≥ 10,000
   - Validates salt length ≥ 16

3. **Account Hygiene**
   - Default accounts detected (tomcat, admin, manager, role1, both)
   - Default account detection is case-insensitive
   - Duplicate username detection (case-sensitive, matching Tomcat's behavior)

4. **Security Hardening**
   - XML entity declarations rejected (XXE protection)
   - CSV log files use `O_NOFOLLOW` flag
   - Log file permissions set to `0600` (owner-only)
   - Password redaction in API responses

## Code Examples

### Password Type Detection

```python
def detect_password_type(password: str) -> tuple[str, bool]:
    """Detect password type and security status.
    
    Returns (password_type, is_secure) tuple.
    """
    if not password:
        return "Plaintext", False
    
    # Reject non-hex, non-colon characters
    if not re.match(r"^[0-9a-fA-F:]+$", password):
        return "Plaintext", False
    
    # Check for salted format: hash:salt
    if ":" in password:
        parts = password.split(":")
        hash_part, salt_part = parts[0], parts[1] if len(parts) > 1 else ""
        
        if len(hash_part) == 32:
            return "Salted_MD5", False  # 32-char hash = MD5
        elif len(hash_part) >= 32:
            # PBKDF2 format: hash length determines type
            is_secure = len(salt_part) >= 16
            return "Salted_PBKDF2", is_secure
        return "Plaintext", False
    
    # Check for known hash lengths
    length = len(password)
    if length == 32:
        return "Hashed_MD5", False
    elif length == 40:
        return "Hashed_SHA1", False
    elif length == 64:
        return "Hashed_SHA256", False
    elif length == 128:
        return "Hashed_SHA512", False
    
    return "Plaintext", False
```

### XXE Protection in XML Parsing

```python
def _parse_xml_file(path: str) -> ET.ElementTree:
    """Parse XML with entity expansion disabled."""
    with open(path, "rb") as f:
        data = f.read()
    
    validator = expat.ParserCreate()
    
    def _reject_entity(*_args: object) -> None:
        raise ET.ParseError(f"XML entity declarations are not allowed: {path}")
    
    validator.EntityDeclHandler = _reject_entity
    validator.Parse(data, True)
    return ET.parse(path)
```

### Secure CSV Log Writing

```python
def _open_log_file() -> int | None:
    """Open log file with symlink protection."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(LOG_FILE, flags, 0o600)
    os.fchmod(fd, 0o600)
    return fd

def write_csv_log(message: str) -> None:
    """Write to CSV log with proper escaping."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fd = _open_log_file()
    if fd is None:
        return
    
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        escaped_message = message.replace('"', '""')
        f.write(f'{timestamp},"{escaped_message}"\n')
```

### Server Configuration Compliance Check

```python
VERSION_COMPLIANCE = {
    "7.0": {
        "credential_handler": "org.apache.catalina.realm.MessageDigestCredentialHandler",
        "algorithm": "SHA-256",
        "iterations": 10000,
        "salt_length": 16,
    },
    "8.0": {
        "credential_handler": "org.apache.catalina.realm.MessageDigestCredentialHandler",
        "algorithm": "SHA-512",
        "iterations": 10000,
        "salt_length": 16,
    },
    "8.5": {
        "credential_handler": "org.apache.catalina.realm.MessageDigestCredentialHandler",
        "algorithm": "SHA-512",
        "iterations": 10000,
        "salt_length": 16,
    },
    "9.0": {
        "credential_handler": "org.apache.catalina.realm.SecretKeyCredentialHandler",
        "algorithm": "PBKDF2WithHmacSHA512",
        "iterations": 10000,
        "salt_length": 16,
    },
}

def check_config_compliance(tomcat_version: str, config: ServerConfig, user: UserInfo) -> str:
    """Check if server.xml configuration is compliant."""
    if tomcat_version not in VERSION_COMPLIANCE:
        return "Non-compliant"
    
    req = VERSION_COMPLIANCE[tomcat_version]
    
    if config.credential_handler != req["credential_handler"]:
        return "Non-compliant"
    if config.algorithm != req["algorithm"]:
        return "Non-compliant"
    if config.iterations < req["iterations"]:
        return "Non-compliant"
    if config.salt_length < req["salt_length"]:
        return "Non-compliant"
    
    return "Compliant"
```

### Default Account Detection

```python
DEFAULT_TOMCAT_USERNAMES: frozenset[str] = frozenset({
    "tomcat", "admin", "manager", "role1", "both"
})

def find_default_accounts(users: list[UserInfo]) -> list[str]:
    """Find stock Tomcat accounts that must be removed."""
    flagged = {
        user.username
        for user in users
        if user.username.lower() in DEFAULT_TOMCAT_USERNAMES
    }
    return sorted(flagged)  # Case-insensitive match, return as found
```

## Anti-Patterns

### ❌ Storing Passwords Without Salt

```python
# WRONG - MD5 hashes can be cracked via rainbow tables
<CredentialHandler className="..." algorithm="MD5"/>
<password>5ebe2294ecd0e0f08eab7690d2a6ee69</password>
```

### ❌ Weak PBKDF2 Configuration

```python
# WRONG - Insufficient iterations and salt
<CredentialHandler className="..." algorithm="PBKDF2WithHmacSHA512"
                   iterations="100" saltLength="4"/>
```

### ❌ Missing XML Namespace Handling

```python
# WRONG - Fails to find users in namespaced tomcat-users.xml
root.findall(".//user")  # Doesn't match {http://tomcat.apache.org/xml}user
```

### ❌ Hardcoding Log Paths

```python
# WRONG - Race condition with shared /tmp
LOG_FILE = "/tmp/TomcatManager.csv"
```

### ❌ Not Redacting Passwords in API Responses

```python
# WRONG - Exposes password details
user_info["password"] = user.password
```

## Best Practices

✅ **Keep tests independent** - Each test should run in isolation  
✅ **Test all 6 Tomcat versions** (7.0, 8.0, 8.5, 9.0, 10.0, 10.1)  
✅ **Test password edge cases** - empty, single char, double colon, non-hex  
✅ **Test XML namespace handling** - Tomcat's `xmlns` attribute  
✅ **Test security paths** - symlink protection, error handling  
✅ **Use case-insensitive matching** for default accounts  
✅ **Use case-sensitive matching** for duplicate detection  
✅ **Always redact passwords** in API responses  
✅ **Validate input paths** before file operations  
✅ **Document compliance rules** per version in code comments  

## Password Type Decision Tree

```
Password String
│
├─ Empty/None → Plaintext (Insecure)
├─ Contains non-hex/non-colon → Plaintext (Insecure)
│
├─ Contains colon (:)
│  ├─ Hash part = 32 chars → Salted_MD5 (Insecure)
│  ├─ Hash part ≥ 32 chars
│  │  ├─ Salt ≥ 16 chars → Salted_PBKDF2 (Secure)
│  │  └─ Salt < 16 chars → Salted_PBKDF2 (Insecure)
│  └─ Hash part < 32 chars → Plaintext (Insecure)
│
└─ No colon
   ├─ 32 chars → Hashed_MD5 (Insecure)
   ├─ 40 chars → Hashed_SHA1 (Insecure)
   ├─ 64 chars → Hashed_SHA256
   │   ├─ Tomcat 7.0 → Secure
   │   └─ Tomcat 8.x+ → Insecure
   ├─ 128 chars → Hashed_SHA512
   │   ├─ Tomcat 7.0 → Insecure
   │   ├─ Tomcat 8.x → Secure
   │   └─ Tomcat 9.x+ → Insecure
   └─ Other → Plaintext (Insecure)
```

## Related Skills

- `tdd/` — Test-driven development for security features
- `python-patterns/` — Python idioms and best practices
- `security-reviewer/` — General security vulnerability detection
- `code-reviewer/` — Code review for test quality and coverage

## Quick Reference Checklist

### Before Code Review
- [ ] All password detection cases tested (7+ types)
- [ ] All 6 Tomcat versions have compliance tests
- [ ] XML namespace handling verified
- [ ] Symlink protection in CSV logging
- [ ] Password redaction in API responses
- [ ] Default account detection is case-insensitive
- [ ] Duplicate detection is case-sensitive
- [ ] Test coverage maintained at 80%+

### Security Checklist
- [ ] XXE protection in XML parsing
- [ ] No hardcoded secrets
- [ ] Secure file permissions (0600)
- [ ] O_NOFOLLOW flag for log files
- [ ] Input validation on paths
- [ ] Error messages don't leak sensitive data