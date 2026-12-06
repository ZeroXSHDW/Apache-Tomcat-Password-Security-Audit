---
description: Start the Tomcat security scan HTTP API server
---

# Security Scan API

## Purpose

Start the FastAPI REST API server for Tomcat password security audits. Enables integration with OpenCode hooks, IDEs, and CI/CD pipelines.

## Usage

```
# Install with API dependencies
pip install -e ".[api]"

# Start the API server
uvicorn src.api.security_scan:app --host 0.0.0.0 --port 8000

# Or use the command
tomcat-security-scan-api
```

## Workflow

1. **Start** FastAPI server on port 8000
2. **Accept** POST/GET requests to `/security-scan`
3. **Execute** security audit with provided config_path
4. **Return** JSON response with compliance findings

## Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/security-scan` | Run audit with JSON request body |
| GET | `/security-scan` | Run audit with query parameters |
| GET | `/health` | Health check endpoint |
| GET | `/` | API information |

## Examples

### POST Request with JSON Body

```bash
curl -X POST http://localhost:8000/security-scan \
  -H "Content-Type: application/json" \
  -d '{"config_path": "/opt/tomcat/conf"}'
```

### GET Request with Query Parameters

```bash
curl "http://localhost:8000/security-scan?config_path=/opt/tomcat/conf"
```

### Include Detailed User Passwords (Redacted)

```bash
curl "http://localhost:8000/security-scan?config_path=/opt/tomcat/conf&include_details=true"
```

### Health Check

```bash
curl http://localhost:8000/health
# Response: {"status": "healthy", "service": "tomcat-security-audit"}
```

### Get API Information

```bash
curl http://localhost:8000/
# Response:
# {
#   "service": "Tomcat Password Security Audit API",
#   "version": "1.0.0",
#   "endpoints": ["/security-scan", "/health"]
# }
```

## Request Format

### POST Request Body

```json
{
  "config_path": "/opt/tomcat/conf",
  "include_details": false
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `config_path` | string | No | Path to Tomcat config directory. Uses auto-detection if omitted. |
| `include_details` | boolean | No | Include password details (redacted) in response |

### GET Query Parameters

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `config_path` | string | No | Path to Tomcat config directory |
| `include_details` | boolean | No | Include password details in response |

## Response Format

### Success Response (200 OK)

```json
{
  "success": true,
  "result": {
    "scan_timestamp": "2024-01-15T10:00:00Z",
    "config_path": "/opt/tomcat/conf",
    "tomcat_version": "9.0.85",
    "server_config": {
      "credential_handler": "org.apache.catalina.realm.SecretKeyCredentialHandler",
      "algorithm": "PBKDF2WithHmacSHA512",
      "iterations": 10000,
      "salt_length": 16,
      "key_length": 256
    },
    "server_compliance": "Compliant",
    "users": [
      {
        "username": "admin",
        "password_type": "Plaintext",
        "is_secure": false,
        "compliance_status": "Non-compliant",
        "roles": "manager-gui"
      },
      {
        "username": "appuser",
        "password_type": "Salted_PBKDF2",
        "is_secure": true,
        "compliance_status": "Compliant",
        "roles": "tomcat"
      }
    ],
    "overall_status": "Insecure",
    "findings": [
      "User 'admin': Plaintext password is non-compliant",
      "Default Tomcat account must be removed: admin"
    ],
    "error": null
  },
  "message": "Scan completed with errors"
}
```

### Error Response

```json
{
  "success": false,
  "result": {
    "scan_timestamp": "2024-01-15T10:00:00Z",
    "config_path": "/nonexistent",
    "tomcat_version": null,
    "server_config": {},
    "server_compliance": "Unknown",
    "users": [],
    "overall_status": "Unknown",
    "findings": [],
    "error": "Configuration path not found: /nonexistent"
  },
  "message": "Scan completed with errors: Configuration path not found: /nonexistent"
}
```

### Health Check Response (200 OK)

```json
{
  "status": "healthy",
  "service": "tomcat-security-audit"
}
```

## Integration with OpenCode Hooks

### Pre-commit Hook Example

```json
{
  "matcher": "tool == \"Bash\" && tool_input.command matches \"git commit\"",
  "hooks": [
    {
      "type": "command",
      "command": "curl -s http://localhost:8000/security-scan | jq -r '.result.overall_status'"
    }
  ],
  "description": "Verify Tomcat security before committing"
}
```

### Edit Validation Hook

```json
{
  "matcher": "tool == \"Edit\" && tool_input.file_path matches \"tomcat-users\\\\.xml$\"",
  "hooks": [
    {
      "type": "command",
      "command": "python3 -c \"import sys; sys.path.insert(0, 'src/api'); from security_scan import run_security_scan; result = run_security_scan('/opt/tomcat/conf'); print(result.overall_status) if result.error else exit(0)\""
    }
  ],
  "description": "Validate Tomcat user config after editing"
}
```

### IDE Integration

```python
# .vscode/settings.json or .idea/codeStyles/Project/
{
  "python.envFile": "${workspaceFolder}/.env",
  "terminal.integrated.env.linux": {
    "PYTHONPATH": "src/api:src/unix/Audit/python"
  }
}
```

## Security Features

### Password Redaction

When `include_details=true`, passwords are always redacted:

```python
user_info["password"] = "***REDACTED***"
```

### Input Validation

- Config paths are validated for existence
- XML parsing rejects entity declarations (XXE protection)
- Error messages don't expose sensitive data

### Secure Defaults

- Auto-detection uses multiple fallback paths
- Server returns 400 for invalid paths
- Exception details are truncated in error responses

## Running the Server

### Development Mode

```bash
uvicorn src.api.security_scan:app --reload --port 8000
```

### Production Mode

```bash
uvicorn src.api.security_scan:app --host 0.0.0.0 --port 8000 --workers 4
```

### With HTTPS (Recommended for Production)

```bash
uvicorn src.api.security_scan:app --ssl-keyfile /path/to/key.pem --ssl-certfile /path/to/cert.pem
```

## Error Codes

| Code | Description |
|------|-------------|
| 200 | Success - scan completed |
| 400 | Bad Request - invalid parameters |
| 500 | Internal Server Error - scan failed |

## Related Commands

- `/audit` — Run security audit via CLI
- `/build-fix` — Fix build errors