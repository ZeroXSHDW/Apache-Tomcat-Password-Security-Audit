---
description: Run Tomcat configuration security scan with JSON output
---

# Security Scan

## Purpose

Execute a security audit on Apache Tomcat configuration files and return detailed JSON-formatted results. Ideal for CI/CD pipelines, automated security monitoring, and integration with IDEs or other development tools.

## Usage

```
/security-scan [options]
/security-scan -p /path/to/tomcat/conf
```

## Workflow

1. **Auto-detect** Tomcat configuration (via CATALINA_BASE, CATALINA_HOME, or common paths)
2. **Detect** Tomcat version from RELEASE-NOTES, directory name, or catalina.jar manifest
3. **Parse** server.xml for CredentialHandler configuration
4. **Parse** tomcat-users.xml for user accounts
5. **Validate** password storage formats against security standards
6. **Check** compliance with version-specific requirements (NIST 800-53 IA-5, CIS Apache Tomcat Benchmark)
7. **Flag** default accounts and duplicate usernames
8. **Return** JSON response with all findings

## Output

JSON object containing:
- `scan_timestamp`: ISO 8601 timestamp of the scan
- `config_path`: Path to the Tomcat configuration directory
- `tomcat_version`: Detected Tomcat version family (e.g., "9.0")
- `server_config`: Credential handler settings (algorithm, iterations, salt_length)
- `server_compliance`: "Compliant" or "Non-compliant"
- `users`: Array of user objects with password type and compliance status
- `overall_status`: "Secure" or "Insecure"
- `findings`: Array of security issues identified
- `error`: Error message if scan failed

## Examples

### Auto-detect Tomcat installation

```bash
$ /security-scan
{
  "scan_timestamp": "2024-01-15T10:00:00Z",
  "config_path": "/opt/tomcat/conf",
  "tomcat_version": "9.0",
  "server_config": {
    "credential_handler": "org.apache.catalina.realm.SecretKeyCredentialHandler",
    "algorithm": "PBKDF2WithHmacSHA512",
    "iterations": 10000,
    "salt_length": 16
  },
  "server_compliance": "Compliant",
  "users": [],
  "overall_status": "Secure",
  "findings": [],
  "error": null
}
```

### Scan specific configuration path

```bash
$ /security-scan -p /usr/local/apache-tomcat-9.0.85/conf
{
  "scan_timestamp": "2024-01-15T10:05:00Z",
  "config_path": "/usr/local/apache-tomcat-9.0.85/conf",
  "tomcat_version": "9.0",
  "server_config": {
    "credential_handler": "org.apache.catalina.realm.SecretKeyCredentialHandler",
    "algorithm": "PBKDF2WithHmacSHA512",
    "iterations": 10000,
    "salt_length": 16
  },
  "server_compliance": "Compliant",
  "users": [
    {
      "username": "admin",
      "password_type": "Plaintext",
      "is_secure": false,
      "compliance_status": "Non-compliant",
      "roles": "manager-gui"
    }
  ],
  "overall_status": "Insecure",
  "findings": [
    "User 'admin': Plaintext password is non-compliant",
    "Default Tomcat account must be removed: admin"
  ],
  "error": null
}
```

### Include detailed password information (redacted)

```bash
$ /security-scan -p /opt/tomcat/conf -d
{
  "users": [
    {
      "username": "appuser",
      "password_type": "Salted_PBKDF2",
      "is_secure": true,
      "compliance_status": "Compliant",
      "roles": "tomcat",
      "password": "***REDACTED***"
    }
  ]
}
```

### Use with jq for CI/CD integration

```bash
# Check if scan reports issues
status=$(/security-scan -p /opt/tomcat/conf | jq -r '.result.overall_status')
if [ "$status" != "Secure" ]; then
  echo "Security issues found:"
  /security-scan -p /opt/tomcat/conf | jq -r '.result.findings[]'
  exit 1
fi

# List all users and their compliance
/security-scan | jq -r '.result.users[] | "\(.username): \(.password_type) (\(.compliance_status))"'
```

## Options

| Option | Description |
|--------|-------------|
| `-p, --path` | Custom Tomcat configuration path (conf directory) |
| `-d, --details` | Include password details (redacted) in output |
| `-h, --help` | Show help message and exit |
| `-q, --quiet` | Suppress logging output (JSON only) |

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
|----------|---------|
| `CATALINA_BASE` | Base path for Tomcat configuration |
| `CATALINA_HOME` | Home path for Tomcat installation |

## Auto-Detection Paths

The tool searches these paths automatically when no path is specified:
- `/opt/tomcat/conf`
- `/usr/local/tomcat/conf`
- `/usr/share/tomcat/conf`
- `/var/lib/tomcat/conf`
- `/etc/tomcat/conf`

## Integration Examples

### GitHub Actions

```yaml
- name: Tomcat Security Scan
  run: |
    status=$(/security-scan -p ./conf | jq -r '.result.overall_status')
    if [ "$status" != "Secure" ]; then
      /security-scan -p ./conf | jq -r '.result.findings[]'
      exit 1
    fi
```

### Pre-commit Hook

```json
{
  "matcher": "tool == \"Bash\" && tool_input.command matches \"git commit\"",
  "hooks": [
    {
      "type": "command",
      "command": "status=$(/security-scan 2>/dev/null | jq -r '.result.overall_status'); [ \"$status\" = \"Secure\" ] || exit 1"
    }
  ],
  "description": "Verify Tomcat security before committing"
}
```

### IDE Integration

```json
// .vscode/settings.json
{
  "python.envFile": "${workspaceFolder}/.env",
  "terminal.integrated.env.linux": {
    "PYTHONPATH": "src/api:src/unix/Audit/python"
  }
}
```

## Exit Codes

| Code | Description |
|------|-------------|
| 0 | Configuration is secure |
| 1 | Configuration has security issues or error occurred |

## Related Commands

- `/audit` — Run security audit with console output (for human reading)
- `/api` — Start the HTTP API server for programmatic access