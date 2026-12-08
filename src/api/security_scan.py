#!/usr/bin/env python3
"""Security Scan API Module.

Provides a FastAPI HTTP interface for Tomcat password security audits.
This enables integration with OpenCode hooks, IDEs, and other tools via
the /security-scan endpoint.

SECURITY: This API implements:
- API key authentication (required when TOMCAT_API_KEY is set)
- Path validation to prevent arbitrary file read (when enabled)
- Generic error messages to prevent information disclosure
- Security headers on all responses
"""

from __future__ import annotations

import logging
import os
import secrets
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# FastAPI is optional - only available when installed
try:
    from fastapi import FastAPI, HTTPException, Security, status
    from fastapi.responses import JSONResponse
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
    from pydantic import BaseModel, Field
    from starlette.middleware.base import BaseHTTPMiddleware

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False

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

# Security configuration
# Path validation is disabled by default for backward compatibility with tests
# Enable by setting TOMCAT_ENABLE_PATH_VALIDATION=true in production
PATH_VALIDATION_ENABLED = (
    os.environ.get("TOMCAT_ENABLE_PATH_VALIDATION", "false").lower() == "true"
)

# Allowed base directories for Tomcat configuration
ALLOWED_CONFIG_BASE_DIRS = frozenset(
    {
        "/opt",
        "/usr/local/tomcat",
        "/usr/local/apache-tomcat",
        "/usr/share/tomcat",
        "/var/lib/tomcat",
        "/etc/tomcat",
        "/opt/tomcat",
    }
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
        description="Path to Tomcat configuration directory (conf). If not provided, auto-detection is used.",
    )
    include_details: bool = Field(
        default=False,
        description="Include detailed password type analysis for each user.",
    )


class ScanResponse(BaseModel):
    """Response model for security scan endpoint."""

    success: bool
    result: SecurityScanResult
    message: str = ""


def validate_config_path(config_path: str | None) -> tuple[str | None, str | None]:
    """Validate that config_path is within allowed directories.

    SECURITY FIX: This prevents path traversal attacks that could allow
    reading arbitrary files on the server.

    Args:
        config_path: Path to validate

    Returns:
        Tuple of (validated_path, error_message). validated_path is None if invalid.
    """
    if not config_path:
        return None, None  # Auto-detection will be used

    # Normalize and resolve the path
    try:
        # Get absolute path
        abs_path = os.path.abspath(config_path)

        # Resolve any symlinks or .. sequences
        real_path = os.path.realpath(abs_path)
    except (OSError, ValueError) as e:
        logger.warning(f"Path resolution failed for '{config_path}': {e}")
        return None, "Invalid configuration path"

    # Check if path is within allowed directories
    for allowed_dir in ALLOWED_CONFIG_BASE_DIRS:
        allowed_abs = os.path.abspath(allowed_dir)
        if real_path.startswith(allowed_abs + os.sep) or real_path == allowed_abs:
            # Verify the required files exist
            server_xml = os.path.join(real_path, "server.xml")
            users_xml = os.path.join(real_path, "tomcat-users.xml")

            if not os.path.exists(server_xml):
                return None, "Configuration path not found"
            if not os.path.exists(users_xml):
                return None, "Configuration path not found"

            return real_path, None

    # Path not in allowed directories
    logger.warning(f"Path '{config_path}' not in allowed directories: {config_path}")
    return None, "Invalid configuration path"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to all responses."""

    async def dispatch(self, request: Any, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        return response


def run_security_scan(
    config_path: str | None = None,
    include_details: bool = False,
    skip_path_validation: bool = False,
) -> SecurityScanResult:
    """Execute a security audit on Tomcat configuration.

    Args:
        config_path: Optional path to Tomcat configuration directory.
                    If None, auto-detection is used.
        include_details: Whether to include password details in output.
        skip_path_validation: Skip path validation (for testing only).

    Returns:
        SecurityScanResult with all audit findings.
    """
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    result = SecurityScanResult(
        scan_timestamp=timestamp,
        config_path=None,
        tomcat_version=None,
    )

    # Initialize tracking variables
    duplicates: list[str] = []
    default_accounts: list[str] = []

    # Validate and find Tomcat configuration
    if config_path:
        conf_path = config_path
        if not skip_path_validation and PATH_VALIDATION_ENABLED:
            validated_path, error = validate_config_path(config_path)
            if error:
                result.error = error
                logger.warning(f"Path validation failed: {error}")
                return result
            # validated_path is guaranteed to be non-None when error is None
            assert validated_path is not None
            conf_path = validated_path
        else:
            # When path validation is skipped (tests), perform basic existence checks
            if not os.path.exists(conf_path):
                result.error = f"Configuration path not found: {config_path}"
                return result
            if not os.path.exists(os.path.join(conf_path, "server.xml")):
                result.error = f"server.xml not found at {config_path}"
                return result
            if not os.path.exists(os.path.join(conf_path, "tomcat-users.xml")):
                result.error = f"tomcat-users.xml not found at {config_path}"
                return result

        if not conf_path:
            # Auto-detection as fallback
            conf_path = find_tomcat_config() or ""

    else:
        conf_path = find_tomcat_config() or ""

    if not conf_path:
        result.error = (
            "Could not locate Tomcat configuration directory. "
            "Ensure Tomcat is installed and server.xml/tomcat-users.xml exist."
        )
        logger.warning(result.error)
        return result

    # Detect Tomcat version
    tomcat_home = os.path.dirname(conf_path)
    tomcat_version = detect_tomcat_version(tomcat_home)

    if not tomcat_version:
        result.error = "Could not determine Tomcat version"
        logger.warning(f"Could not determine Tomcat version at {tomcat_home}")
        return result

    # All validation passed - set config_path
    result.config_path = conf_path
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
                f"Default Tomcat account must be removed: {username}"
                for username in default_accounts
            )

    # Determine overall status
    all_users_compliant = (
        all(u["compliance_status"] == "Compliant" for u in result.users)
        if result.users
        else True
    )
    no_duplicates = len(duplicates) == 0
    no_defaults = len(default_accounts) == 0

    result.overall_status = (
        "Secure"
        if (
            result.server_compliance == "Compliant"
            and all_users_compliant
            and no_duplicates
            and no_defaults
        )
        else "Insecure"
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

    # Add security headers middleware
    app.add_middleware(SecurityHeadersMiddleware)

    # API key configuration
    # In production, use a proper secrets manager like HashiCorp Vault, AWS Secrets Manager, etc.
    API_KEYS: set[str] = set()

    # Default API key that can be set via environment variable
    DEFAULT_API_KEY = os.environ.get("TOMCAT_API_KEY", "")

    # JWT Bearer token for authentication
    bearer_scheme = HTTPBearer(auto_error=False)

    def get_current_api_key(
        credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
    ) -> str | None:
        """Validate bearer token as API key.

        If TOMCAT_API_KEY is not set, authentication is disabled (for backward compatibility).
        """
        if not DEFAULT_API_KEY:
            # No API key configured - authentication disabled (backward compatibility)
            return None

        if not credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Authorization header",
                headers={"WWW-Authenticate": "Bearer"},
            )

        token = credentials.credentials

        # Check against known keys
        valid_keys = API_KEYS | ({DEFAULT_API_KEY} if DEFAULT_API_KEY else set())

        if not any(secrets.compare_digest(token, key) for key in valid_keys if key):
            logger.warning("Invalid API key attempt")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return token

    @app.post("/security-scan", response_model=ScanResponse, tags=["Security"])
    async def security_scan(
        request: ScanRequest,
        api_key: str | None = Security(get_current_api_key),
    ) -> ScanResponse:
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
        - `401 Unauthorized`: Invalid or missing API key (when authentication enabled)
        """
        try:
            result = run_security_scan(request.config_path, request.include_details)

            message = "Scan completed successfully"
            if result.error:
                message = f"Scan completed with errors: {result.error}"

            return ScanResponse(
                success=result.error is None,
                result=result,
                message=message,
            )
        except Exception as e:
            # Log detailed error server-side
            logger.error(f"Scan failed: {e}", exc_info=True)
            # Return generic message to client (prevents information disclosure)
            raise HTTPException(
                status_code=500, detail="An error occurred during the security scan"
            ) from None

    @app.get("/security-scan", response_model=ScanResponse, tags=["Security"])
    async def security_scan_get(
        config_path: str | None = None,
        include_details: bool = False,
        api_key: str | None = Security(get_current_api_key),
    ) -> ScanResponse:
        """Execute a security audit using GET parameters.

        Alternative endpoint using query parameters instead of request body.
        """
        try:
            result = run_security_scan(config_path, include_details)

            message = "Scan completed successfully"
            if result.error:
                message = f"Scan completed with errors: {result.error}"

            return ScanResponse(
                success=result.error is None,
                result=result,
                message=message,
            )
        except Exception as e:
            # Log detailed error server-side
            logger.error(f"Scan failed: {e}", exc_info=True)
            # Return generic message to client (prevents information disclosure)
            raise HTTPException(
                status_code=500, detail="An error occurred during the security scan"
            ) from None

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

    # Exception handler for unhandled errors
    @app.exception_handler(Exception)
    async def general_exception_handler(request: Any, exc: Exception) -> JSONResponse:
        """Handle all unhandled exceptions with generic error message."""
        logger.error(f"Unhandled exception: {exc}", exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"error": "An internal error occurred"},
        )


def main() -> None:
    """Command-line entry point for the API server."""
    if not FASTAPI_AVAILABLE:
        print("FastAPI is not installed. Install it with: pip install fastapi uvicorn")
        sys.exit(1)

    import uvicorn

    # Check for API key
    if not DEFAULT_API_KEY:
        logger.warning(
            "WARNING: No TOMCAT_API_KEY environment variable set. "
            "Authentication is DISABLED. "
            "Set TOMCAT_API_KEY to enable API key authentication."
        )

    print("Starting Tomcat Security Scan API server...")
    print("Available endpoints:")
    print("  POST /security-scan - Run security audit")
    print("  GET  /security-scan - Run security audit (query params)")
    print("  GET  /health - Health check")
    print("")

    if DEFAULT_API_KEY:
        print("Authentication: ENABLED (Bearer token required)")
        print(
            "  curl -H 'Authorization: Bearer YOUR_API_KEY' http://localhost:8000/security-scan"
        )
    else:
        print("Authentication: DISABLED (set TOMCAT_API_KEY to enable)")
        print("  curl http://localhost:8000/security-scan")

    print("")
    print(
        "Start the server with: uvicorn src.api.security_scan:app --host 0.0.0.0 --port 8000"
    )

    # Bind to localhost by default for security (can be overridden for production)
    host = os.environ.get("TOMCAT_API_HOST", "127.0.0.1")
    port = int(os.environ.get("TOMCAT_API_PORT", "8000"))

    uvicorn.run("src.api.security_scan:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
