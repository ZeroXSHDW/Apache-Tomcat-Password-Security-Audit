"""Python implementation of Tomcat configuration security audit.

This module provides the main audit functionality for checking
Apache Tomcat password security compliance with NIST 800-53 IA-5
and CIS Apache Tomcat Benchmark requirements.
"""

from unix.Audit.python.CheckTomcatConfigUnix import (
    ServerConfig,
    UserInfo,
    audit_tomcat_config,
    check_config_compliance,
    check_user_compliance,
    detect_password_type,
    detect_tomcat_version,
    find_default_accounts,
    find_duplicate_usernames,
    find_tomcat_config,
    map_full_version,
    parse_server_xml,
    parse_users_xml,
)

__all__ = [
    "UserInfo",
    "ServerConfig",
    "audit_tomcat_config",
    "check_config_compliance",
    "check_user_compliance",
    "detect_password_type",
    "detect_tomcat_version",
    "find_default_accounts",
    "find_duplicate_usernames",
    "find_tomcat_config",
    "map_full_version",
    "parse_server_xml",
    "parse_users_xml",
]
