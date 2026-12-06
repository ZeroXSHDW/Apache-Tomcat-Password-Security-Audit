# Apache Tomcat Password Security Audit

![Version](https://img.shields.io/badge/version-1.0.0-blue) ![License](https://img.shields.io/badge/license-MIT-green)

<p align="center"><img src="https://raw.githubusercontent.com/ZeroXSHDW/ZeroXSHDW/main/assets/zerodev-banner.svg" alt="ZeroDevLLC 3D cyber theme" width="100%"/></p>

## Overview

Apache Tomcat Password Security Audit is a ZeroDevLLC project managed and upgraded via OpenCode + FreeLLMAPI.

## Features

- Automated engineering upgrades via OpenCode
- FreeLLMAPI model routing (auto / auto:smart / auto:fast)
- Stable versioning and MIT licensing
- Continuous bug fixes and feature improvements

## Installation

```bash
git clone https://github.com/ZeroXSHDW/Apache-Tomcat-Password-Security-Audit.git
cd Apache-Tomcat-Password-Security-Audit
```

## Usage

### Command Line

Run the security audit directly:

```bash
# Install the package
pip install -e .

# Run audit on auto-detected Tomcat installation
tomcat-audit

# Run audit on a specific configuration path
tomcat-audit -p /path/to/tomcat/conf
```

### HTTP API

Start the REST API server for integration with OpenCode hooks, IDEs, and other tools:

```bash
# Install with API dependencies
pip install -e ".[api]"

# Start the API server
uvicorn src.api.security_scan:app --host 0.0.0.0 --port 8000
```

#### Available Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/security-scan` | POST | Run security audit with JSON request body |
| `/security-scan` | GET | Run security audit with query parameter `config_path` |
| `/health` | GET | Health check endpoint |
| `/` | GET | API information |

#### Example Requests

**POST /security-scan**
```bash
curl -X POST http://localhost:8000/security-scan \
  -H "Content-Type: application/json" \
  -d '{"config_path": "/opt/tomcat/conf"}'
```

**GET /security-scan**
```bash
curl "http://localhost:8000/security-scan?config_path=/opt/tomcat/conf"
```

#### Response Format

```json
{
  "success": true,
  "result": {
    "scan_timestamp": "2024-01-15T10:00:00Z",
    "config_path": "/opt/tomcat/conf",
    "tomcat_version": "9.0",
    "server_config": {
      "credential_handler": "SecretKeyCredentialHandler",
      "algorithm": "PBKDF2WithHmacSHA512",
      "iterations": 10000,
      "salt_length": 16,
      "key_length": 256
    },
    "server_compliance": "Compliant",
    "users": [
      {
        "username": "appuser",
        "password_type": "Salted_PBKDF2",
        "is_secure": true,
        "compliance_status": "Compliant",
        "roles": "manager-gui"
      }
    ],
    "overall_status": "Secure",
    "findings": [],
    "error": null
  },
  "message": "Scan completed successfully"
}
```

## Security Checks

The audit tool checks for:

- **Password storage format**: Detects plaintext, MD5, SHA1, SHA-256, SHA-512, PBKDF2, and salted variants
- **Credential handler configuration**: Validates algorithm, iterations, and salt length per Tomcat version
- **Default Tomcat accounts**: Flags stock accounts (tomcat, admin, manager, role1, both)
- **Duplicate usernames**: Detects ambiguous user entries
- **Compliance standards**: NIST 800-53 IA-5 and CIS Apache Tomcat Benchmark

## Version

Current stable release: `1.0.0`

## License

This project is licensed under the MIT License.

---

Upgraded continuously by **OpenCode** + **FreeLLMAPI** — zero-downtime automated refactoring, bug fixes, and feature upgrades.
