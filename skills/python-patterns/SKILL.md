---
name: python-patterns
description: Python idioms and best practices for Tomcat password security audit project
origin: ECC
---

# Python Patterns for Tomcat Security Audit

This skill covers Python coding patterns, best practices, and conventions specifically for the Apache Tomcat Password Security Audit project.

## When to Activate

Use this skill when:

- Writing new password detection or compliance checking functions
- Refactoring existing security audit code
- Parsing XML configuration files (server.xml, tomcat-users.xml)
- Building FastAPI endpoints for security scans
- Working with dataclasses for structured data (UserInfo, ServerConfig)
- Handling file I/O for configuration parsing
- Processing password hash strings and format detection
- Implementing security-sensitive code requiring immutability
- Working with optional dependencies (FastAPI, uvicorn)
- Writing tests for security audit functions

## Core Concepts

### Immutable Data Structures

The project uses dataclasses with frozen=True for security-critical data:

```python
from dataclasses import dataclass

@dataclass(frozen=True)
class UserInfo:
    """Immutable user information for security audit."""
    username: str
    password: str
    roles: str
    
    @property
    def password_type(self) -> str:
        """Detected password type (computed, not stored)."""
        return detect_password_type(self.password)
```

### Type Hints & Type Safety

All public functions must have complete type annotations:

```python
from typing import Optional, Any

def detect_password_type(password: str) -> tuple[str, bool]:
    """Detect password type and security status.
    
    Returns:
        Tuple of (password_type, is_secure)
    """
    if not password:
        return "Plaintext", False
    
    # Implementation...
    return password_type, is_secure
```

### Error Handling

Never silently swallow errors. Always propagate or handle explicitly:

```python
def parse_server_xml(path: str) -> ServerConfig:
    """Parse server.xml with proper error handling."""
    try:
        tree = ET.parse(path)
        # Parse logic...
    except ET.ParseError as e:
        raise ValueError(f"Invalid XML in {path}: {e}") from e
    except FileNotFoundError as e:
        raise FileNotFoundError(f"Configuration not found: {path}") from e
```

### Optional Dependencies Pattern

Handle optional imports gracefully:

```python
try:
    from fastapi import FastAPI
    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False

# Module-level conditional creation
if FASTAPI_AVAILABLE:
    app = FastAPI(title="Tomcat Security Audit API")
```

### Input Validation at Boundaries

Always validate inputs at system boundaries:

```python
def run_security_scan(config_path: str | None = None) -> SecurityScanResult:
    """Execute security audit with input validation."""
    if config_path is not None:
        if not isinstance(config_path, str):
            raise TypeError("config_path must be a string")
        if not config_path:
            raise ValueError("config_path cannot be empty")
        
        if not os.path.exists(config_path):
            return SecurityScanResult(error=f"Path not found: {config_path}")
    
    # Continue with scan...
```

## Code Examples

### Password Type Detection

```python
import re
from typing import Literal

PasswordType = Literal[
    "Plaintext", 
    "Hashed_MD5", 
    "Hashed_SHA1",
    "Hashed_SHA256", 
    "Hashed_SHA512",
    "Salted_MD5",
    "Salted_PBKDF2"
]

def detect_password_type(password: str) -> tuple[PasswordType, bool]:
    """Detect password storage type and security status.
    
    Args:
        password: The password string from tomcat-users.xml
        
    Returns:
        Tuple of (type, is_secure) where is_secure indicates
        if the password uses cryptographically secure storage.
        
    Security Rules:
        - Empty password → Plaintext (insecure)
        - Non-hex, non-colon chars → Plaintext (insecure)
        - Only MD5/SHA1 hashes → Insecure (deprecated algorithms)
        - SHA256/SHA512 → Secure for specific Tomcat versions only
        - Salted PBKDF2 with salt≥16 → Secure
    """
    if not password:
        return "Plaintext", False
    
    # Reject any password that isn't hex or colon
    # This catches plaintext passwords with special characters
    if not re.match(r"^[0-9a-fA-F:]+$", password):
        return "Plaintext", False
    
    # Handle salted format: hash:salt
    if ":" in password:
        parts = password.split(":")
        hash_part, salt_part = parts[0], parts[1] if len(parts) > 1 else ""
        
        if len(hash_part) == 32:
            return "Salted_MD5", False  # 32-char hash = MD5
        elif len(hash_part) >= 32:
            # PBKDF2 format: hash length determines algorithm
            is_secure = len(salt_part) >= 16
            return "Salted_PBKDF2", is_secure
        return "Plaintext", False
    
    # Handle non-salted hashes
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

### XML Parsing with XXE Protection

```python
import xml.etree.ElementTree as XMLParser
import expat

def parse_server_xml(path: str) -> ServerConfig:
    """Parse server.xml with XXE protection."""
    def reject_entity(*_args: object) -> None:
        raise XMLParser.ParseError(
            f"XML entity declarations are not allowed: {path}"
        )
    
    with open(path, "rb") as f:
        data = f.read()
    
    # Create parser and disable entity declarations
    validator = expat.ParserCreate()
    validator.EntityDeclHandler = reject_entity
    validator.Parse(data, True)
    
    # Parse with ElementTree for convenience
    tree = XMLParser.parse(path)
    return _extract_server_config(tree)
```

### Version-Specific Constants

```python
# Use frozenset for immutable security constants
DEFAULT_TOMCAT_USERNAMES: frozenset[str] = frozenset({
    "tomcat", "admin", "manager", "role1", "both"
})

# Use dict for version-specific requirements
VERSION_COMPLIANCE: dict[str, dict[str, Any]] = {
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
    # ... more versions
}
```

### Dataclass for Structured Results

```python
from dataclasses import dataclass, field
from typing import Any

@dataclass
class SecurityScanResult:
    """Result of a Tomcat security scan.
    
    Uses dataclass for automatic __init__, __repr__, etc.
    Field defaults use factory for mutable defaults.
    """
    scan_timestamp: str
    config_path: str | None
    tomcat_version: str | None
    server_config: dict[str, Any] = field(default_factory=dict)
    server_compliance: str = "Unknown"
    users: list[dict[str, Any]] = field(default_factory=list)
    overall_status: str = "Unknown"
    findings: list[str] = field(default_factory=list)
    error: str | None = None
    
    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "scan_timestamp": self.scan_timestamp,
            "config_path": self.config_path,
            "tomcat_version": self.tomcat_version,
            "server_config": self.server_config,
            "server_compliance": self.server_compliance,
            "users": self.users,
            "overall_status": self.overall_status,
            "findings": self.findings,
            "error": self.error,
        }
```

### Secure File Operations

```python
import os
from datetime import datetime

# Use O_NOFOLLOW for symlink attack protection
LOG_FILE = "/tmp/TomcatManager.csv"

def _open_log_file() -> int | None:
    """Open log file with symlink protection."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(LOG_FILE, flags, 0o600)
    os.fchmod(fd, 0o600)  # Ensure proper permissions
    return fd

def write_csv_log(message: str) -> None:
    """Write to CSV log with proper escaping and permissions."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fd = _open_log_file()
    if fd is None:
        return
    
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        # Escape quotes for CSV format
        escaped_message = message.replace('"', '""')
        f.write(f'{timestamp},"{escaped_message}"\n')
```

## Anti-Patterns

### ❌ Mutable Default Arguments

```python
# WRONG - Mutable default argument causes shared state
def check_users(users: list = []):  # DON'T do this!
    users.append("default")
    return users
```

```python
# RIGHT - Use None or field(default_factory)
def check_users(users: list | None = None):
    if users is None:
        users = []
    users.append("default")
    return users
```

Or with dataclass:

```python
@dataclass
class ScanResult:
    findings: list[str] = field(default_factory=list)  # Correct
```

### ❌ String Concatenation in Loops

```python
# WRONG - O(n²) complexity for large strings
result = ""
for item in items:
    result = result + str(item) + "\n"
```

```python
# RIGHT - Use join or list comprehension
result = "\n".join(str(item) for item in items)
```

### ❌ Catching Broad Exceptions

```python
# WRONG - Catches too much, hides real errors
try:
    risky_operation()
except Exception:
    pass  # Silently swallows all errors
```

```python
# RIGHT - Catch specific exceptions
try:
    risky_operation()
except FileNotFoundError as e:
    log_error(f"File not found: {e}")
except ValueError as e:
    log_error(f"Invalid value: {e}")
```

### ❌ Hardcoding Paths

```python
# WRONG - Hardcoded paths not portable
with open("/etc/tomcat/conf/server.xml") as f:
    parse_config(f)
```

```python
# RIGHT - Use environment variables or config
config_path = os.environ.get("CATALINA_BASE", "/opt/tomcat")
server_xml = os.path.join(config_path, "conf", "server.xml")
```

### ❌ Not Redacting Passwords

```python
# WRONG - Exposes sensitive data in API responses
user_info["password"] = user.password
```

```python
# RIGHT - Always redact in output
user_info["password"] = "***REDACTED***" if include_details else None
```

## Best Practices

✅ **Use dataclasses for structured data** - They provide type safety, immutability options, and cleaner code

✅ **Type hints on all public functions** - Enables static analysis and IDE completion

✅ **Validate at boundaries** - Check input types and values at function entry

✅ **Use specific exception handling** - Don't catch `Exception` unless re-raising

✅ **Immutable where possible** - Use `frozen=True` for dataclasses when data shouldn't change

✅ **Fail fast on security violations** - Reject invalid input immediately

✅ **Redact sensitive data in API responses** - Never expose passwords

✅ **Use O_NOFOLLOW for log files** - Prevent symlink attacks

✅ **Use 0o600 for file permissions** - Owner-only access for security files

✅ **Test all password type edge cases** - Empty, single char, double colon, non-hex

✅ **Test version-specific compliance** - Different Tomcat versions have different requirements

✅ **Use case-insensitive matching for default accounts** - Tomcat is case-insensitive

✅ **Use case-sensitive matching for duplicates** - Matches Tomcat's behavior

## Related Skills

- `tdd/` - Test-driven development for security features
- `tomcat-security/` - Apache Tomcat password security compliance rules
- `security-reviewer/` - General security vulnerability detection
- `code-reviewer/` - Code review for Python quality and security

## Quick Reference Checklist

### Security Code Review
- [ ] All password detection cases tested (7+ types)
- [ ] XML namespace handling implemented
- [ ] Symlink protection in file operations
- [ ] O_NOFOLLOW flag used for log files
- [ ] File permissions set to 0o600
- [ ] Password redaction in API responses
- [ ] XXE protection in XML parsing
- [ ] No hardcoded secrets or paths
- [ ] Input validation at function boundaries

### Type Safety
- [ ] All public functions have type hints
- [ ] Union types used for Optional values
- [ ] Literal types for enumerated values
- [ ] Typed exceptions and return values

### Error Handling
- [ ] Specific exceptions caught
- [ ] Error messages don't leak sensitive data
- [ ] Errors propagate to caller
- [ ] Context included in error messages