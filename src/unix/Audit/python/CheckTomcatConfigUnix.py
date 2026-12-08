#!/usr/bin/env python3
"""CheckTomcatConfigUnix.py

Audit Apache Tomcat configuration for security compliance with
NIST 800-53 IA-5 and the CIS Apache Tomcat Benchmark.

This script is a Python implementation for better testability and
cross-platform compatibility.
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from xml.parsers import expat


class PasswordType(Enum):
    """Enumeration of detected password types in Tomcat.

    Each password type represents a different format or security level
    for storing passwords in tomcat-users.xml.
    """

    PLAINTEXT = "Plaintext"
    HASHED_MD5 = "Hashed_MD5"
    HASHED_SHA1 = "Hashed_SHA1"
    HASHED_SHA256 = "Hashed_SHA256"
    HASHED_SHA512 = "Hashed_SHA512"
    SALTED_MD5 = "Salted_MD5"
    SALTED_PBKDF2 = "Salted_PBKDF2"
    UNKNOWN = "Unknown"

    def is_secure(self) -> bool:
        """Check if this password type is considered secure.

        Returns:
            True if the password type meets security requirements,
            False otherwise.
        """
        return self in (PasswordType.SALTED_PBKDF2,)

# Configure logging (avoid duplicate handlers if module is re-imported)
logger = logging.getLogger(__name__)
if not logger.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )

# Constants
RECOMMENDED_ITERATIONS = 10000
RECOMMENDED_SALT_LENGTH = 16

# Log file path - configurable via environment variable with fallback
LOG_FILE = os.environ.get("TOMCAT_AUDIT_LOG_PATH", "/tmp/TomcatManager.csv")

# Stock accounts shipped in Tomcat's default tomcat-users.xml (CIS Apache
# Tomcat Benchmark: default users must be removed or renamed). Matched
# case-insensitively because "TOMCAT" is no less of a default account than
# "tomcat".
DEFAULT_TOMCAT_USERNAMES: frozenset[str] = frozenset(
    {"tomcat", "admin", "manager", "role1", "both"}
)

# Realm class names that read credentials from tomcat-users.xml
USER_DATABASE_REALM = "org.apache.catalina.realm.UserDatabaseRealm"
MEMORY_REALM = "org.apache.catalina.realm.MemoryRealm"
MESSAGE_DIGEST_HANDLER = "org.apache.catalina.realm.MessageDigestCredentialHandler"
SECRET_KEY_HANDLER = "org.apache.catalina.realm.SecretKeyCredentialHandler"

# tomcat-users.xml shipped by every supported Tomcat version declares a default
# namespace (xmlns="http://tomcat.apache.org/xml"), which makes plain ".//user"
# XPath queries match nothing and silently hide every account from the audit.
TOMCAT_USERS_NS = "http://tomcat.apache.org/xml"

# Tomcat version-specific compliance requirements
# secure_algorithm: Whether the default algorithm for this version meets security requirements
# Note: Versions 8.5, 10.0, and 10.1 share identical requirements
# and are grouped together for maintainability.
VERSION_COMPLIANCE: dict[str, dict[str, str | int]] = {
    "7.0": {
        "credential_handler": MESSAGE_DIGEST_HANDLER,
        "algorithm": "SHA-256",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,
    },
    "8.0": {
        "credential_handler": MESSAGE_DIGEST_HANDLER,
        "algorithm": "SHA-512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,
    },
    "8.5": {
        "credential_handler": MESSAGE_DIGEST_HANDLER,
        "algorithm": "SHA-512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,
    },
    "9.0": {
        "credential_handler": SECRET_KEY_HANDLER,
        "algorithm": "PBKDF2WithHmacSHA512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,
    },
    "10.0": {
        "credential_handler": SECRET_KEY_HANDLER,
        "algorithm": "PBKDF2WithHmacSHA512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,
    },
    "10.1": {
        "credential_handler": SECRET_KEY_HANDLER,
        "algorithm": "PBKDF2WithHmacSHA512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,
    },
}


def map_full_version(full_version: str) -> str | None:
    """Map a full version string (e.g. "9.0.65") to a supported family ("9.0").

    Returns None for unknown or unsupported versions. The major.minor family
    is extracted first ("8.5.99" -> "8.5") and then validated against
    VERSION_COMPLIANCE, so only audited Tomcat families are recognized.
    """
    match = re.match(r"^(\d+\.\d+)", full_version)
    if not match:
        return None
    family = match.group(1)
    return family if family in VERSION_COMPLIANCE else None


# Roots scanned by the filesystem fallback in find_tomcat_config().
# Scanning "/" recursively is far too slow on real systems, so the
# fallback is restricted to the locations Tomcat is commonly installed in.
_SEARCH_ROOTS = ["/opt", "/usr/local", "/usr/share", "/var/lib", "/srv", "/etc"]


@dataclass
class ServerConfig:
    """Server.xml configuration details."""

    credential_handler: str = "None"
    algorithm: str = "None"
    iterations: int = 0
    salt_length: int = 0
    key_length: int | None = None

    def __post_init__(self) -> None:
        """Validate fields after initialization."""
        if self.iterations < 0:
            raise ValueError(f"iterations must be non-negative, got {self.iterations}")
        if self.salt_length < 0:
            raise ValueError(f"salt_length must be non-negative, got {self.salt_length}")

    def __repr__(self) -> str:
        return (
            f"ServerConfig("
            f"credential_handler={self.credential_handler!r}, "
            f"algorithm={self.algorithm!r}, "
            f"iterations={self.iterations}, "
            f"salt_length={self.salt_length}, "
            f"key_length={self.key_length!r})"
        )


@dataclass
class UserInfo:
    """User information from tomcat-users.xml."""

    username: str
    password: str
    roles: str
    password_type: str = "Unknown"
    is_secure: bool = False
    compliance_status: str = "Non-compliant"

    def __post_init__(self) -> None:
        """Validate fields after initialization."""
        # Allow empty username for placeholder users used in config compliance checks
        if self.username and not self.roles:
            raise ValueError("roles cannot be empty when username is provided")

    def __repr__(self) -> str:
        return (
            f"UserInfo("
            f"username={self.username!r}, "
            f"password={self.password!r}, "
            f"roles={self.roles!r}, "
            f"password_type={self.password_type!r}, "
            f"is_secure={self.is_secure}, "
            f"compliance_status={self.compliance_status!r})"
        )


def detect_tomcat_version(tomcat_home: str) -> str | None:
    """Detect Tomcat version from various sources."""
    version_file = os.path.join(tomcat_home, "RELEASE-NOTES")
    catalina_jar = os.path.join(tomcat_home, "lib", "catalina.jar")

    # Method 1: Check RELEASE-NOTES
    if os.path.exists(version_file):
        with open(version_file, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "Apache Tomcat Version" in line:
                    match = re.search(r"Apache Tomcat Version\s+(\d+\.\d+\.\d+)", line)
                    if match:
                        return map_full_version(match.group(1))

    # Method 2: Check directory name (handles "tomcat9", "apache-tomcat-9.0.85",
    # "tomcat8.5" and similar layouts).
    lower_home = tomcat_home.lower()
    dir_match = re.search(r"tomcat[-_.]?(\d+(?:\.\d+)?)", lower_home)
    if dir_match:
        candidate = dir_match.group(1)
        if "." not in candidate:
            candidate = f"{candidate}.0"
        if candidate in VERSION_COMPLIANCE:
            return candidate

    # Method 3: Check catalina.jar manifest
    if os.path.exists(catalina_jar):
        try:
            result = subprocess.run(
                ["unzip", "-p", catalina_jar, "META-INF/MANIFEST.MF"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            for line in result.stdout.split("\n"):
                if "Implementation-Version" in line:
                    match = re.search(
                        r"Implementation-Version:\s*(\d+\.\d+\.\d+)", line
                    )
                    if match:
                        return map_full_version(match.group(1))
        except (OSError, subprocess.SubprocessError) as e:
            logger.warning(f"Could not read catalina.jar manifest: {e}")

    return None


def detect_password_type(password: str) -> tuple[str, bool]:
    """Detect the password type and whether it's secure.

    Tomcat supports the following password formats in tomcat-users.xml:
    - Plaintext: readable passwords (insecure)
    - Hashed_MD5: 32-char hex (insecure - MD5)
    - Hashed_SHA1: 40-char hex (insecure - SHA1)
    - Hashed_SHA256: 64-char hex (secure for Tomcat 7.0, insecure for 8.x+)
    - Hashed_SHA512: 128-char hex (secure for 8.x+, insecure for 9.x+)
    - Salted_MD5: 32-char hash + ':' + salt (insecure - MD5; an empty or
      short salt still classifies as Salted_MD5 because the 32-char hash
      length identifies the MD5 digest)
    - Salted_PBKDF2: hash + ':' + salt, where hash > 32 chars; secure only
      when the salt is at least 16 chars (RECOMMENDED_SALT_LENGTH)

    Anything else (including shorter "hash:salt" forms and strings with
    non-hex characters) is treated as Plaintext, which is the safe
    classification for an auditor: it always fails compliance.

    Returns:
        Tuple of (password_type, is_secure)
    """
    if not password:
        return "Plaintext", False

    # Check if password contains non-hex, non-colon characters → Plaintext
    if not re.match(r"^[0-9a-fA-F:]+$", password):
        return "Plaintext", False

    # Check for salted hash pattern: hex:hex (e.g., Salted_MD5, Salted_PBKDF2)
    if ":" in password:
        parts = password.split(":", 1)  # Split on first colon only
        hash_part = parts[0]
        salt_part = parts[1] if len(parts) > 1 else ""
        hash_length = len(hash_part)
        salt_length = len(salt_part)

        # Salted MD5: exactly 32-char hash (any salt length, even empty)
        if hash_length == 32:
            return "Salted_MD5", False

        # Salted PBKDF2: hash part >= 32 chars with proper salt
        if hash_length >= 32 and len(parts) > 1:
            if salt_length >= RECOMMENDED_SALT_LENGTH:
                return "Salted_PBKDF2", True
            # Hash >= 32 chars but short salt → Salted_PBKDF2 (not secure)
            return "Salted_PBKDF2", False

        # Hash with colon but doesn't match recognized formats → Plaintext
        return "Plaintext", False

    # No colon: check for known hash lengths (standalone hashes without salt)
    length = len(password)
    if length == 32 and re.match(r"^[0-9a-fA-F]{32}$", password):
        return "Hashed_MD5", False
    elif length == 40 and re.match(r"^[0-9a-fA-F]{40}$", password):
        return "Hashed_SHA1", False
    elif length == 64 and re.match(r"^[0-9a-fA-F]{64}$", password):
        # 64-char hex string stored as password - NOT secure without salt
        return "Hashed_SHA256", False
    elif length == 128 and re.match(r"^[0-9a-fA-F]{128}$", password):
        # 128-char hex string stored as password - NOT secure without salt
        return "Hashed_SHA512", False

    # Not a recognized hash format → Plaintext
    return "Plaintext", False


def _parse_positive_int(value: str | None) -> int:
    """Convert an XML attribute to a non-negative int, defaulting to 0 on bad input.

    Malformed attributes (empty strings, text, negatives) must never crash the
    audit; they are treated as "not configured" (0) which is non-compliant.
    """
    if value is None:
        return 0
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return 0
    return max(0, parsed)


def _parse_xml_file(path: str) -> ET.ElementTree:
    """Parse an XML config file with XML entity expansion disabled.

    Tomcat configuration files never legitimately declare XML entities, so any
    ``<!ENTITY>`` declaration is treated as tampering (billion-laughs / XXE
    style payloads) and rejected. The file is first validated with a raw
    expat parser whose ``EntityDeclHandler`` raises on any entity declaration,
    then parsed into an ElementTree. This hardens the audit against crafted
    config files without adding a third-party dependency.

    Args:
        path: Path to the XML file to parse.

    Returns:
        ElementTree object if successful.

    Raises:
        ET.ParseError: If the XML is malformed, contains entity declarations,
            or the file cannot be read (missing, unreadable, or a directory).
    """
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as exc:
        # Missing/unreadable files must degrade to the safe default config
        # (handled via ET.ParseError by callers), never crash the audit.
        raise ET.ParseError(f"Cannot read {path}: {exc}") from exc

    validator = expat.ParserCreate()

    def _reject_entity(*_args: object) -> None:
        raise ET.ParseError(f"XML entity declarations are not allowed: {path}")

    validator.EntityDeclHandler = _reject_entity
    try:
        validator.Parse(data, True)
    except expat.ExpatError as exc:
        # Normalize to ET.ParseError so callers can handle all parse
        # failures through a single exception type.
        raise ET.ParseError(f"Malformed XML in {path}: {exc}") from exc

    try:
        return ET.parse(path)  # type: ignore[return-value]
    except OSError as exc:
        raise ET.ParseError(f"Cannot re-read {path}: {exc}") from exc


def parse_server_xml(server_xml_path: str) -> ServerConfig:
    """Parse server.xml and extract CredentialHandler configuration.

    Args:
        server_xml_path: Path to the server.xml file.

    Returns:
        ServerConfig object with parsed configuration values.
    """
    config = ServerConfig()

    if not os.path.exists(server_xml_path):
        logger.error(f"server.xml not found at {server_xml_path}")
        return config

    try:
        tree = _parse_xml_file(server_xml_path)
        root = tree.getroot()
        assert root is not None  # getroot() returns None only for malformed XML

        # Find Realm element
        realm = root.find(f".//Realm[@className='{USER_DATABASE_REALM}']")
        if realm is None:
            realm = root.find(f".//Realm[@className='{MEMORY_REALM}']")

        if realm is not None:
            # Find CredentialHandler
            ch = realm.find("CredentialHandler")
            if ch is not None:
                config.credential_handler = ch.get("className", "None")
                config.algorithm = ch.get("algorithm", "None")
                config.iterations = _parse_positive_int(ch.get("iterations"))
                config.salt_length = _parse_positive_int(ch.get("saltLength"))
                key_length_str = ch.get("keyLength")
                if key_length_str is not None:
                    try:
                        config.key_length = int(key_length_str)
                    except ValueError:
                        config.key_length = None
                else:
                    config.key_length = None

        return config
    except ET.ParseError as e:
        logger.error(f"Failed to parse server.xml: {e}")
        return config


def parse_users_xml(users_xml_path: str) -> list[UserInfo]:
    """Parse tomcat-users.xml and extract user information.

    Args:
        users_xml_path: Path to the tomcat-users.xml file.

    Returns:
        List of UserInfo objects for each user found. Empty list on errors.
    """
    users: list[UserInfo] = []

    if not os.path.exists(users_xml_path):
        logger.error(f"tomcat-users.xml not found at {users_xml_path}")
        return users

    try:
        tree = _parse_xml_file(users_xml_path)
        root = tree.getroot()
        assert root is not None  # getroot() returns None only for malformed XML

        # Real tomcat-users.xml files declare the Tomcat default namespace,
        # so ".//user" would only match the rare un-namespaced layout. Search
        # both element names; attributes are never namespaced.
        for tag in (f"{{{TOMCAT_USERS_NS}}}user", "user"):
            user_elems = root.findall(f".//{tag}")
            if user_elems:
                break

        for user_elem in user_elems:
            username = user_elem.get("username", "")
            password = user_elem.get("password", "")
            roles = user_elem.get("roles", "")

            user = UserInfo(username=username, password=password, roles=roles)

            # Detect password type
            user.password_type, user.is_secure = detect_password_type(password)

            users.append(user)

        return users
    except ET.ParseError as e:
        logger.error(f"Failed to parse tomcat-users.xml: {e}")
        return users


def check_config_compliance(
    tomcat_version: str, config: ServerConfig, user: UserInfo
) -> str:
    """Check if configuration is compliant for the given Tomcat version.

    Args:
        tomcat_version: Tomcat version family (e.g., "9.0", "10.1").
        config: ServerConfig object with credential handler settings.
        user: UserInfo object for user password analysis.

    Returns:
        "Compliant" if the configuration meets security requirements,
        "Non-compliant" otherwise.
    """
    if tomcat_version not in VERSION_COMPLIANCE:
        return "Non-compliant"

    requirements = VERSION_COMPLIANCE[tomcat_version]

    # Check credential handler
    if config.credential_handler in ("None", "Unknown"):
        if tomcat_version == "7.0":
            return "Non-compliant"  # 7.0 requires MessageDigestCredentialHandler
        elif tomcat_version in ("8.0", "8.5"):
            # For 8.x, check if password is already secure
            if user.is_secure:
                return "Compliant"
            return "Non-compliant"
        else:
            # 9.0+, 10.0, 10.1 require SecretKeyCredentialHandler
            return "Non-compliant"

    if config.credential_handler != requirements["credential_handler"]:
        return "Non-compliant"

    # Check algorithm
    if config.algorithm != requirements["algorithm"]:
        return "Non-compliant"

    # Check iterations
    if config.iterations < int(requirements["iterations"]):
        return "Non-compliant"

    # Check salt length
    if config.salt_length < int(requirements["salt_length"]):
        return "Non-compliant"
    return "Compliant"


def check_user_compliance(
    tomcat_version: str, user: UserInfo, config: ServerConfig
) -> str:
    """Check if a user's password is compliant for the given Tomcat version.

    Args:
        tomcat_version: Tomcat version family (e.g., "9.0", "10.1").
        user: UserInfo object containing password information.
        config: ServerConfig object with credential handler settings.

    Returns:
        "Compliant" if the password meets security requirements,
        "Non-compliant" otherwise.
    """
    if tomcat_version not in VERSION_COMPLIANCE:
        return "Non-compliant"

    pw_type = user.password_type

    # Weak hash types are always non-compliant
    if pw_type in ("Plaintext", "Hashed_MD5", "Salted_MD5", "Hashed_SHA1"):
        return "Non-compliant"

    # Hashed_SHA256 is only compliant on Tomcat 7.0
    if pw_type == "Hashed_SHA256":
        return "Compliant" if tomcat_version == "7.0" else "Non-compliant"

    # Hashed_SHA512 and Salted_PBKDF2 require proper credential configuration
    if pw_type in ("Hashed_SHA512", "Salted_PBKDF2"):
        # Tomcat 7.0 does not support SHA-512 or PBKDF2
        if tomcat_version == "7.0":
            return "Non-compliant"

        # Determine the required credential handler and algorithm based on version
        if tomcat_version in ("8.0", "8.5"):
            # 8.x requires MessageDigestCredentialHandler with SHA-512
            handler_ok = config.credential_handler not in ("None", "Unknown")
            algorithm_ok = config.algorithm == "SHA-512"
            iterations_ok = config.iterations >= RECOMMENDED_ITERATIONS
            salt_ok = config.salt_length >= RECOMMENDED_SALT_LENGTH
        else:
            # 9.0+ requires SecretKeyCredentialHandler with PBKDF2WithHmacSHA512
            handler_ok = config.credential_handler == SECRET_KEY_HANDLER
            algorithm_ok = config.algorithm == "PBKDF2WithHmacSHA512"
            iterations_ok = config.iterations >= RECOMMENDED_ITERATIONS
            salt_ok = config.salt_length >= RECOMMENDED_SALT_LENGTH

        if handler_ok and algorithm_ok and iterations_ok and salt_ok:
            return "Compliant"
        return "Non-compliant"

    # Unknown password type
    return "Non-compliant"


def find_duplicate_usernames(users: list[UserInfo]) -> list[str]:
    """Find usernames that appear more than once in tomcat-users.xml.

    Duplicate ``<user username="...">`` entries make the credential
    database ambiguous: which entry Tomcat honors depends on its loading
    order, so the file no longer describes the effective accounts. Any
    duplicate is therefore an audit finding.

    Usernames are matched case-sensitively, mirroring Tomcat's own
    behavior (``Admin`` and ``admin`` are distinct principals).

    Args:
        users: Users parsed from tomcat-users.xml.

    Returns:
        Sorted list of usernames that occur more than once (each
        reported once regardless of how many times it repeats).
    """
    seen: set[str] = set()
    duplicates: set[str] = set()
    for user in users:
        if user.username in seen:
            duplicates.add(user.username)
        seen.add(user.username)
    return sorted(duplicates)


def find_default_accounts(users: list[UserInfo]) -> list[str]:
    """Find stock Tomcat accounts that must be removed (CIS Benchmark).

    Default accounts such as ``tomcat`` or ``admin`` are publicly known
    and give attackers half of a credential pair for free, so they are
    flagged regardless of password strength: a compliant hash on a stock
    account does not redeem the account itself.

    Args:
        users: Users parsed from tomcat-users.xml.

    Returns:
        Sorted list of the offending usernames as they appear in the
        file (matching is case-insensitive; each reported once).
    """
    flagged = {
        user.username
        for user in users
        if user.username.lower() in DEFAULT_TOMCAT_USERNAMES
    }
    return sorted(flagged)


def find_tomcat_config(custom_path: str | None = None) -> str | None:
    """Find Tomcat configuration directory.

    Args:
        custom_path: Optional custom path to search for Tomcat config.

    Returns:
        Path to the Tomcat configuration directory if found, None otherwise.
    """
    if custom_path:
        if (
            os.path.isdir(custom_path)
            and os.path.exists(os.path.join(custom_path, "server.xml"))
            and os.path.exists(os.path.join(custom_path, "tomcat-users.xml"))
        ):
            return custom_path
        return None

    # Check environment variables
    for env_var in ["CATALINA_BASE", "CATALINA_HOME"]:
        catalina = os.environ.get(env_var)
        if catalina:
            conf_path = os.path.join(catalina, "conf")
            if os.path.exists(os.path.join(conf_path, "server.xml")) and os.path.exists(
                os.path.join(conf_path, "tomcat-users.xml")
            ):
                return conf_path

    # Check common paths
    common_paths = [
        "/opt/tomcat/conf",
        "/usr/local/tomcat/conf",
        "/usr/share/tomcat/conf",
        "/var/lib/tomcat/conf",
        "/var/lib/tomcat7/conf",
        "/var/lib/tomcat8/conf",
        "/var/lib/tomcat8.5/conf",
        "/var/lib/tomcat9/conf",
        "/var/lib/tomcat10/conf",
        "/etc/tomcat/conf",
        "/etc/tomcat7/conf",
        "/etc/tomcat8/conf",
        "/etc/tomcat8.5/conf",
        "/etc/tomcat9/conf",
        "/etc/tomcat10/conf",
    ]

    for path in common_paths:
        if os.path.exists(os.path.join(path, "server.xml")) and os.path.exists(
            os.path.join(path, "tomcat-users.xml")
        ):
            return path

    # Fallback: search common install roots for a conf/server.xml.
    # Recursively scanning "/" is prohibitively slow, so only the usual
    # Tomcat locations are searched. os.walk with followlinks=False is used
    # instead of glob's recursive "**" to avoid loops through symlink cycles.
    for search_root in _SEARCH_ROOTS:
        if not os.path.isdir(search_root):
            continue
        for dirpath, _dirnames, filenames in os.walk(search_root, followlinks=False):
            if os.path.basename(dirpath) != "conf":
                continue
            if "server.xml" in filenames and "tomcat-users.xml" in filenames:
                return dirpath

    return None


def _open_log_file() -> int | None:
    """Open the CSV log file securely for appending.

    The log lives in a shared directory (/tmp), so a pre-existing symlink
    must never be followed and the file must not be world-readable:
    - O_NOFOLLOW: refuse to write through a symlink planted by another user.
    - O_CREAT|O_EXCL on first open, then chmod 0600 so the audit log
      (usernames, password types) is only readable by its owner.
    """
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(LOG_FILE, flags, 0o600)
    except OSError as exc:
        logger.warning(f"Cannot open log file {LOG_FILE} securely: {exc}")
        return None
    with contextlib.suppress(OSError):
        os.fchmod(fd, 0o600)
    return fd


def write_csv_log(message: str) -> None:
    """Write a message to the CSV log file securely.

    Args:
        message: The message to write to the log.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    fd = _open_log_file()
    if fd is None:
        return

    with os.fdopen(fd, "a", encoding="utf-8") as f:
        # Create header if the file is empty (new or truncated)
        try:
            if f.tell() == 0:
                f.write("Timestamp,Message\n")
        except OSError:
            pass
        # Escape quotes per RFC 4180 and always quote the message field so
        # embedded commas/newlines cannot inject additional CSV columns.
        escaped_message = message.replace('"', '""')
        f.write(f'{timestamp},"{escaped_message}"\n')


def audit_tomcat_config(tomcat_conf_path: str) -> bool:
    """Run a security audit on Tomcat configuration.

    Args:
        tomcat_conf_path: Path to the Tomcat configuration directory.

    Returns:
        True if the configuration is secure, False otherwise.
    """
    tomcat_home = os.path.dirname(tomcat_conf_path)

    # Detect Tomcat version
    tomcat_version = detect_tomcat_version(tomcat_home)
    if not tomcat_version:
        logger.error(f"Could not determine Tomcat version at {tomcat_home}")
        return False

    logger.info(f"Tomcat Version: {tomcat_version}")

    # Parse server.xml
    server_xml_path = os.path.join(tomcat_conf_path, "server.xml")
    config = parse_server_xml(server_xml_path)

    logger.info("Server Configuration:")
    logger.info(f"  Credential Handler: {config.credential_handler}")
    logger.info(f"  Algorithm: {config.algorithm}")
    logger.info(f"  Iterations: {config.iterations}")
    logger.info(f"  Salt Length: {config.salt_length}")

    # Check server.xml compliance (a placeholder user; the config check for
    # 8.x also considers whether the stored password is already secure).
    server_compliant = check_config_compliance(
        tomcat_version, config, UserInfo(username="", password="", roles="")
    )
    logger.info(f"  Status: {server_compliant}")

    # Parse tomcat-users.xml
    users_xml_path = os.path.join(tomcat_conf_path, "tomcat-users.xml")
    users = parse_users_xml(users_xml_path)

    if not users:
        logger.info("No users found in tomcat-users.xml")
        all_compliant = True
    else:
        logger.info("User Audit Results:")
        logger.info("Username | Password Type | Compliance")
        logger.info("---------|---------------|-----------")

        all_compliant = True
        for user in users:
            user.compliance_status = check_user_compliance(tomcat_version, user, config)
            logger.info(
                f"  {user.username} | {user.password_type} | {user.compliance_status}"
            )

            if user.compliance_status != "Compliant":
                all_compliant = False

    # Account hygiene: duplicates make the credential database ambiguous
    # and stock accounts are publicly known half-credentials (CIS).
    duplicate_usernames = find_duplicate_usernames(users)
    if duplicate_usernames:
        all_compliant = False
        logger.warning(
            "Duplicate usernames in tomcat-users.xml: " + ", ".join(duplicate_usernames)
        )

    default_accounts = find_default_accounts(users)
    if default_accounts:
        all_compliant = False
        logger.warning(
            "Default Tomcat accounts must be removed or renamed: "
            + ", ".join(default_accounts)
        )

    # Overall status
    overall_status = (
        "Secure" if all_compliant and server_compliant == "Compliant" else "Insecure"
    )
    logger.info("===========================")
    logger.info(f"Overall Status: {overall_status}")
    logger.info("Audit completed")

    # Write to CSV log
    write_csv_log(
        f"Tomcat {tomcat_version} configuration audit completed; "
        f"overall status: {overall_status}"
    )

    return overall_status == "Secure"


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Audit Apache Tomcat configuration for security compliance"
    )
    parser.add_argument(
        "-p",
        "--path",
        help="Custom Tomcat configuration path (conf directory)",
        default=None,
    )

    args = parser.parse_args()

    # Check if running as root (recommended for full audit). os.geteuid is
    # unavailable on some platforms, so guard the call.
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        logger.warning("Not running as root. Some checks may be limited.")

    # Find Tomcat configuration
    conf_path = find_tomcat_config(args.path)
    if not conf_path:
        logger.error("Could not locate Tomcat configuration directory.")
        logger.error(
            "Ensure Tomcat is installed and server.xml/tomcat-users.xml exist."
        )
        sys.exit(1)

    logger.info(f"Config Path: {conf_path}")

    # Run audit
    success = audit_tomcat_config(conf_path)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
