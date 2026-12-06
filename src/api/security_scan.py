#!/usr/bin/env python3
"""Security Scan API Module.

Provides a FastAPI HTTP interface for Tomcat password security audits.
This enables integration with OpenCode hooks, IDEs, and other tools via
the /security-scan endpoint.
"""

from __future__ import annotations

import os
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any  # TYPE_CHECKING removed - unused import

# FastAPI is optional - only available when installed
try:
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import JSONResponse
    from pydantic import BaseModel, Field
    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False
    # Create stub classes for when FastAPI is not installed
    # mycryptography-stub classes - these are only used when fastapi is not available
    class FastAPI:  # type: ignore[no-redef]
        """Stub for FastAPI when not installed."""

        def __init__(self, **kwargs: Any) -> None: ...
        def post(self, path: str, **kwargs: Any) -> None: ...
        def get(self, path: str, **kwargs: Any) -> None: ...

    class BaseModel:  # type: ignore[no-redef]
        """Stub for Pydantic BaseModel when not installed."""

        def model_post_init(self, __context: Any) -> None: ...

    class Field:  # type: ignore[no-redef]
        """Stub for Pydantic Field when not installed."""

        def __init__(self, default: Any = ..., description: str = "", **kwargs: Any) -> None: ...

    class JSONResponse:  # type: ignore[no-redef]
        """Stub for JSONResponse when not installed."""

        def __init__(self, content: Any, status_code: int = 200) -> None: ...

    class HTTPException(Exception):  # type: ignore[no-redef]
        """Stub for HTTPException when not installed."""

        def __init__(self, status_code: int, detail: str = "") -> None: ...

# Add parent directory to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Audit", "python"))

from CheckTomcatConfigUnix import (
    UserInfo,
    check_config_compliance,
    check_user_compliance,
    detect_tomcat_version,
    find_default_accounts,
    find_duplicate_usernames,
    find_tomcat_config,
    parse_server_xml,
    parse_users_xml,
)


@dataclass
class SecurityScanResult:
    """Result of a Tomcat security scan.

    Contains detailed audit findings including compliance status
    for the server configuration and all user accounts.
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
        """Convert result to dictionary for JSON serialization."""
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


class ScanRequest(BaseModel):
    """Request model for security scan endpoint."""

    config_path: str | None = Field(
        default=None,
        description="Path to Tomcat configuration directory (conf). If not provided, auto-detection is used."
    )
    include_details: bool = Field(
        default=False,
        description="Include detailed password type analysis for each user."
    )


class ScanResponse(BaseModel):
    """Response model for security scan endpoint."""

    success: bool
    result: SecurityScanResult
    message: str = ""


def run_security_scan(
    config_path: str | None = None,
    include_details: bool = False,
) -> SecurityScanResult:
    """Execute a security audit on Tomcat configuration.

    Args:
        config_path: Optional path to Tomcat configuration directory.
                    If None, auto-detection is used.
        include_details: Whether to include password details in output.

    Returns:
        SecurityScanResult with all audit findings.
    """
    timestamp = datetime.utcnow().isoformat() + "Z"

    result = SecurityScanResult(
        scan_timestamp=timestamp,
        config_path=None,
        tomcat_version=None,
    )

    # Initialize tracking variables
    duplicates: list[str] = []
    default_accounts: list[str] = []

    # Find Tomcat configuration
    if config_path:
        conf_path: str = config_path
        if not os.path.exists(conf_path):
            result.error = f"Configuration path not found: {config_path}"
            return result
        if not os.path.exists(os.path.join(conf_path, "server.xml")):
            result.error = f"server.xml not found at {config_path}"
            return result
        if not os.path.exists(os.path.join(conf_path, "tomcat-users.xml")):
            result.error = f"tomcat-users.xml not found at {config_path}"
            return result
    else:
        conf_path = find_tomcat_config() or ""

    if not conf_path:
        result.error = "Could not locate Tomcat configuration directory. " \
                      "Ensure Tomcat is installed and server.xml/tomcat-users.xml exist."
        return result

    result.config_path = conf_path

    # Detect Tomcat version
    tomcat_home = os.path.dirname(conf_path)
    tomcat_version = detect_tomcat_version(tomcat_home)

    if not tomcat_version:
        result.error = f"Could not determine Tomcat version at {tomcat_home}"
        return result

    result.tomcat_version = tomcat_version

    # Parse server.xml
    server_xml_path = os.path.join(conf_path, "server.xml")
    config = parse_server_xml(server_xml_path)

    result.server_config = {
        "credential_handler": config.credential_handler,
        "algorithm": config.algorithm,
        "iterations": config.iterations,
        "salt_length": config.salt_length,
        "key_length": config.key_length,
    }

    # Parse tomcat-users.xml
    users_xml_path = os.path.join(conf_path, "tomcat-users.xml")
    users = parse_users_xml(users_xml_path)

    # Check server.xml compliance - this is always done regardless of users
    result.server_compliance = check_config_compliance(
        tomcat_version, config, UserInfo(username="", password="", roles="")
    )

    if result.server_compliance != "Compliant":
        result.findings.append(
            f"Server configuration non-compliant: {config.credential_handler} with "
            f"{config.algorithm}, iterations={config.iterations}, salt_length={config.salt_length}"
        )

    if not users:
        result.findings.append("No users found in tomcat-users.xml")
    else:
        # Check each user
        for user in users:
            user_compliance = check_user_compliance(tomcat_version, user, config)
            user_info: dict[str, Any] = {
                "username": user.username,
                "password_type": user.password_type,
                "is_secure": user.is_secure,
                "compliance_status": user_compliance,
                "roles": user.roles,
            }

            if include_details:
                user_info["password"] = "***REDACTED***"

            result.users.append(user_info)

            if user_compliance != "Compliant":
                result.findings.append(
                    f"User '{user.username}': {user.password_type} password is non-compliant"
                )

        # Check for duplicate usernames
        duplicates = find_duplicate_usernames(users)
        if duplicates:
            result.findings.extend(
                f"Duplicate username found: {username}" for username in duplicates
            )

        # Check for default accounts
        default_accounts = find_default_accounts(users)
        if default_accounts:
            result.findings.extend(
                f"Default Tomcat account must be removed: {username}" for username in default_accounts
            )

    # Determine overall status
    all_users_compliant = all(u["compliance_status"] == "Compliant" for u in result.users) if result.users else True
    no_duplicates = len(duplicates) == 0
    no_defaults = len(default_accounts) == 0

    result.overall_status = (
        "Secure" if (
            result.server_compliance == "Compliant" and
            all_users_compliant and
            no_duplicates and
            no_defaults
        ) else "Insecure"
    )

    return result


# Create FastAPI app if available
if FASTAPI_AVAILABLE:
    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> Any:
        """Lifespan context manager for FastAPI app."""
        yield

    app = FastAPI(
        title="Tomcat Password Security Audit API",
        version="1.0.0",
        description="HTTP API for auditing Apache Tomcat password security compliance",
        lifespan=lifespan,
    )

    @app.post("/security-scan", response_model=ScanResponse, tags=["Security"])
    async def security_scan(request: ScanRequest) -> ScanResponse:
        """Execute a security audit on Tomcat configuration.

        This endpoint scans the Tomcat configuration files (server.xml and
        tomcat-users.xml) and returns detailed compliance information based
        on NIST 800-53 IA-5 and CIS Apache Tomcat Benchmark requirements.

        - **server.xml**: Checks credential handler configuration (algorithms, iterations, salt length)
        - **tomcat-users.xml**: Analyzes password storage format (plaintext, MD5, SHA1, SHA256, SHA512, PBKDF2, etc.)

        ## Security Checks

        - Detects plaintext, weak hashed, and secure password formats
        - Validates credential handler configuration per Tomcat version
        - Flags default Tomcat accounts (tomcat, admin, manager, role1, both)
        - Checks for duplicate usernames
        - Validates algorithm requirements (SHA-256 for 7.0, SHA-512 for 8.x, PBKDF2 for 9.x+)

        ## Response Codes

        - `200 OK`: Scan completed successfully
        - `400 Bad Request`: Invalid configuration path provided
        """
        try:
            result = run_security_scan(request.config_path)

            message = "Scan completed successfully"
            if result.error:
                message = f"Scan completed with errors: {result.error}"

            return ScanResponse(
                success=result.error is None,
                result=result,
                message=message,
            )
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}") from e

    @app.get("/security-scan", response_model=ScanResponse, tags=["Security"])
    async def security_scan_get(config_path: str | None = None) -> ScanResponse:
        """Execute a security audit using GET parameters.

        Alternative endpoint using query parameters instead of request body.
        """
        try:
            result = run_security_scan(config_path)

            message = "Scan completed successfully"
            if result.error:
                message = f"Scan completed with errors: {result.error}"

            return ScanResponse(
                success=result.error is None,
                result=result,
                message=message,
            )
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}") from e

    @app.get("/health", tags=["Health"])
    async def health_check() -> dict[str, str]:
        """Health check endpoint."""
        return {"status": "healthy", "service": "tomcat-security-audit"}

    @app.get("/", tags=["Root"])
    async def root() -> dict[str, str | list[str]]:
        """Root endpoint."""
        return {
            "service": "Tomcat Password Security Audit API",
            "version": "1.0.0",
            "endpoints": ["/security-scan", "/health"],
        }


def main() -> None:
    """Command-line entry point for the API server."""
    if not FASTAPI_AVAILABLE:
        print("FastAPI is not installed. Install it with: pip install fastapi uvicorn")
        sys.exit(1)

    import uvicorn

    print("Starting Tomcat Security Scan API server...")
    print("Available endpoints:")
    print("  POST /security-scan - Run security audit")
    print("  GET  /security-scan - Run security audit (query params)")
    print("  GET  /health - Health check")
    print("")
    print("Start the server with: uvicorn src.api.security_scan:app --reload")

    uvicorn.run("src.api.security_scan:app", host="0.0.0.0", port=8000, reload=False)


if __name__ == "__main__":
    main()
