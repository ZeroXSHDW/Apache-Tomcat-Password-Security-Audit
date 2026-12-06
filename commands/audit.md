---
description: Run Tomcat configuration security audit with CLI
---

# Tomcat Audit

## Purpose

Run a security audit on Apache Tomcat configuration files to verify compliance with NIST 800-53 IA-5 and CIS Apache Tomcat Benchmark standards.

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
5. **Validate** password storage formats against security standards
6. **Check** compliance with version-specific requirements
7. **Flag** default accounts and duplicate usernames
8. **Write** audit log to CSV file at `/tmp/TomcatManager.csv`
9. **Exit** with code 0 (secure) or 1 (insecure)

## Output

- Console output with pass/fail status
- Detailed logging of server configuration
- User audit results with password types
- CSV audit log with timestamp and findings
- Exit code 0 (secure) or 1 (insecure)

## Examples

### Auto-detect Tomcat installation

```bash
$ tomcat-audit
INFO: Config Path: /opt/tomcat/conf
INFO: Tomcat Version: 9.0.85
INFO: Server Configuration:
INFO:   Credential Handler: org.apache.catalina.realm.SecretKeyCredentialHandler
INFO:   Algorithm: PBKDF2WithHmacSHA512
INFO:   Iterations: 10000
INFO:   Salt Length: 16
INFO:   Status: Compliant
INFO: No users found in tomcat-users.xml
INFO: Overall Status: Secure
INFO: Audit completed
```

### Audit specific configuration

```bash
$ tomcat-audit -p /usr/local/apache-tomcat-9.0.85/conf
INFO: Config Path: /usr/local/apache-tomcat-9.0.85/conf
INFO: Tomcat Version: 9.0.85
INFO: Server Configuration:
INFO:   Credential Handler: org.apache.catalina.realm.SecretKeyCredentialHandler
INFO:   Algorithm: PBKDF2WithHmacSHA512
INFO:   Iterations: 10000
INFO:   Salt Length: 16
INFO:   Status: Compliant
INFO: User Audit Results:
INFO: Username | Password Type | Compliance
INFO: ---------|---------------|-----------
INFO: admin | Plaintext | Non-compliant
INFO: manager | Salted_PBKDF2 | Compliant
INFO: Overall Status: Insecure
WARNING: Default Tomcat accounts must be removed: admin
```

### Exit code verification

```bash
$ tomcat-audit && echo "Secure" || echo "Insecure"
WARNING: Not running as root. Some checks may be limited.
Insecure

# After fixing issues:
$ tomcat-audit && echo "Secure" || echo "Insecure"
$ tomcat-audit
INFO: Overall Status: Secure
Secure
```

## Options

| Option | Description |
|--------|-------------|
| `-p, --path` | Custom Tomcat configuration path (conf directory) |
| `-h, --help` | Show help message and exit |

## Supported Tomcat Versions

- 7.0, 8.0, 8.5, 9.0, 10.0, 10.1

## Security Checks

### Password Storage

| Type | Status |
|------|--------|
| Plaintext | ❌ Insecure |
| Hashed MD5 | ❌ Insecure |
| Hashed SHA1 | ❌ Insecure |
| Hashed SHA256 | ✅ 7.0 only |
| Hashed SHA512 | ✅ 8.x only |
| Salted PBKDF2 (salt≥16) | ✅ 8.x+ |
| Salted PBKDF2 (salt<16) | ⚠️ Insecure |

### Configuration Requirements

| Version | Handler | Algorithm | Iterations | Salt |
|---------|---------|-----------|------------|------|
| 7.0 | MessageDigestCredentialHandler | SHA-256 | ≥10000 | ≥16 |
| 8.0 | MessageDigestCredentialHandler | SHA-512 | ≥10000 | ≥16 |
| 8.5 | MessageDigestCredentialHandler | SHA-512 | ≥10000 | ≥16 |
| 9.0+ | SecretKeyCredentialHandler | PBKDF2WithHmacSHA512 | ≥10000 | ≥16 |

### Account Hygiene

- Default accounts (tomcat, admin, manager, role1, both) must be removed
- Duplicate usernames are not allowed
- All passwords must use secure storage format

## Environment Variables

| Variable | Purpose |
|------------|---------|
| `CATALINA_BASE` | Base path for Tomcat configuration |
| `CATALINA_HOME` | Home path for Tomcat installation |

## Auto-Detection Paths

The tool searches these paths automatically:
- `/opt/tomcat/conf`
- `/usr/local/tomcat/conf`
- `/usr/share/tomcat/conf`
- `/var/lib/tomcat/conf`
- `/etc/tomcat/conf`

## CSV Log Format

The audit log is written to `/tmp/TomcatManager.csv` in RFC 4180 format:

```
Timestamp,Message
2024-01-15 10:00:00,"Tomcat 9.0 configuration audit completed; overall status: Secure"
```