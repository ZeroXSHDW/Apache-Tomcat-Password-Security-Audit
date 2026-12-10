#!/usr/bin/env python3
"""CLI Security Scan Module.

Provides a command-line interface for Tomcat password security audits
with JSON output format, suitable for CI/CD pipelines and automated tools.
"""

from __future__ import annotations

import argparse
import json
import sys

# When running as a module, import from the local package
# The run_security_scan function is in security_scan.py in the same directory
from security_scan import run_security_scan  # type: ignore[import-not-found]


def main() -> None:
    """Main entry point for the security-scan CLI."""
    parser = argparse.ArgumentParser(
        description="Run Tomcat configuration security scan with JSON output",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Output Format:
  Returns JSON object with scan results including:
  - success: true if scan completed without errors
  - result: Object containing:
    - scan_timestamp: ISO 8601 timestamp
    - config_path: Path to Tomcat configuration
    - tomcat_version: Detected version
    - server_config: Credential handler details
    - server_compliance: Compliant or Non-compliant
    - users: List of user accounts and their compliance status
    - overall_status: Secure or Insecure
    - findings: Array of security issues
    - error: Error message if any
  - message: Human-readable status message

Examples:
  /security-scan                    # Auto-detect and scan
  /security-scan -p /opt/tomcat/conf  # Scan specific path
  /security-scan -d               # Include password details (redacted)

Exit Codes:
  0: Configuration is secure
  1: Configuration has security issues or error occurred
        """,
    )
    parser.add_argument(
        "-p",
        "--path",
        help="Custom Tomcat configuration path (conf directory)",
        default=None,
    )
    parser.add_argument(
        "-d",
        "--details",
        help="Include password details (redacted) in output",
        action="store_true",
    )
    parser.add_argument(
        "-q", "--quiet", help="Suppress logging output (JSON only)", action="store_true"
    )

    args = parser.parse_args()

    # Run the security scan
    result = run_security_scan(config_path=args.path, include_details=args.details)

    # Build message
    message = "Scan completed successfully"
    if result.error:
        message = f"Scan completed with errors: {result.error}"

    # Output JSON result matching API format
    output = {
        "success": result.error is None,
        "result": {
            "scan_timestamp": result.scan_timestamp,
            "config_path": result.config_path,
            "tomcat_version": result.tomcat_version,
            "server_config": result.server_config,
            "server_compliance": result.server_compliance,
            "users": result.users,
            "overall_status": result.overall_status,
            "findings": result.findings,
            "error": result.error,
        },
        "message": message,
    }

    print(json.dumps(output, indent=2))

    # Exit with appropriate code
    # Return 0 if secure, 1 if insecure or error
    if result.error:
        sys.exit(1)
    if result.overall_status == "Secure":
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
