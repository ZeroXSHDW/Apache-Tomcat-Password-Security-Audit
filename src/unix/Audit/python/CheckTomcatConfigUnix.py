#!/usr/bin/env python3
# CheckTomcatConfigUnix.py
# Audit Apache Tomcat configuration for security compliance with NIST 800-53 IA-5 and CIS Tomcat Benchmark
#
# This script is a Python implementation for better testability and cross-platform compatibility.

import argparse
import glob
import logging
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Optional, Tuple, List

# Configure logging (avoid duplicate handlers if module is re-imported)
logger = logging.getLogger(__name__)
if not logger.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout)
        ]
    )

# Constants
LOG_FILE = "/tmp/TomcatManager.csv"
RECOMMENDED_ITERATIONS = 10000
RECOMMENDED_SALT_LENGTH = 16

# Tomcat version-specific compliance requirements
# secure_algorithm: Whether the default algorithm for this version meets security requirements
VERSION_COMPLIANCE = {
    "7.0": {
        "credential_handler": "org.apache.catalina.realm.MessageDigestCredentialHandler",
        "algorithm": "SHA-256",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,  # SHA-256 is secure for 7.0 with proper iterations and salt
    },
    "8.0": {
        "credential_handler": "org.apache.catalina.realm.MessageDigestCredentialHandler",
        "algorithm": "SHA-512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,  # SHA-512 is secure for 8.0 with proper iterations and salt
    },
    "8.5": {
        "credential_handler": "org.apache.catalina.realm.MessageDigestCredentialHandler",
        "algorithm": "SHA-512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,  # SHA-512 is secure for 8.5 with proper iterations and salt
    },
    "9.0": {
        "credential_handler": "org.apache.catalina.realm.SecretKeyCredentialHandler",
        "algorithm": "PBKDF2WithHmacSHA512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,  # PBKDF2WithHmacSHA512 is secure for 9.0+
    },
    "10.0": {
        "credential_handler": "org.apache.catalina.realm.SecretKeyCredentialHandler",
        "algorithm": "PBKDF2WithHmacSHA512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,  # PBKDF2WithHmacSHA512 is secure for 10.0+
    },
    "10.1": {
        "credential_handler": "org.apache.catalina.realm.SecretKeyCredentialHandler",
        "algorithm": "PBKDF2WithHmacSHA512",
        "iterations": RECOMMENDED_ITERATIONS,
        "salt_length": RECOMMENDED_SALT_LENGTH,
        "secure_algorithm": True,  # PBKDF2WithHmacSHA512 is secure for 10.1+
    },
}

# Supported versions
SUPPORTED_VERSIONS = ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]


@dataclass
class ServerConfig:
    """Server.xml configuration details."""
    credential_handler: str = "None"
    algorithm: str = "None"
    iterations: int = 0
    salt_length: int = 0
    key_length: Optional[int] = None


@dataclass
class UserInfo:
    """User information from tomcat-users.xml."""
    username: str
    password: str
    roles: str
    password_type: str = "Unknown"
    is_secure: bool = False
    compliance_status: str = "Non-compliant"


def detect_tomcat_version(tomcat_home: str) -> Optional[str]:
    """Detect Tomcat version from various sources."""
    version_file = os.path.join(tomcat_home, "RELEASE-NOTES")
    catalina_jar = os.path.join(tomcat_home, "lib", "catalina.jar")
    
    # Method 1: Check RELEASE-NOTES
    if os.path.exists(version_file):
        with open(version_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                if "Apache Tomcat Version" in line:
                    match = re.search(r'Apache Tomcat Version\s+(\d+\.\d+\.\d+)', line)
                    if match:
                        version = match.group(1)
                        if version.startswith("7.0"):
                            return "7.0"
                        elif version.startswith("8.5"):
                            return "8.5"
                        elif version.startswith("8."):
                            return "8.0"
                        elif version.startswith("9."):
                            return "9.0"
                        elif version.startswith("10.1"):
                            return "10.1"
                        elif version.startswith("10."):
                            return "10.0"
    
    # Method 2: Check directory name
    if "tomcat7" in tomcat_home.lower():
        return "7.0"
    elif "tomcat10.1" in tomcat_home.lower():
        return "10.1"
    elif "tomcat10" in tomcat_home.lower():
        return "10.0"
    elif "tomcat9" in tomcat_home.lower():
        return "9.0"
    elif "tomcat8.5" in tomcat_home.lower():
        return "8.5"
    elif "tomcat8" in tomcat_home.lower():
        return "8.0"
    
    # Method 3: Check catalina.jar manifest
    if os.path.exists(catalina_jar):
        try:
            result = subprocess.run(
                ['unzip', '-p', catalina_jar, 'META-INF/MANIFEST.MF'],
                capture_output=True, text=True, timeout=10
            )
            for line in result.stdout.split('\n'):
                if 'Implementation-Version' in line:
                    match = re.search(r'Implementation-Version:\s*(\d+\.\d+\.\d+)', line)
                    if match:
                        version = match.group(1)
                        if version.startswith("7.0"):
                            return "7.0"
                        elif version.startswith("8.5"):
                            return "8.5"
                        elif version.startswith("8."):
                            return "8.0"
                        elif version.startswith("9."):
                            return "9.0"
                        elif version.startswith("10.1"):
                            return "10.1"
                        elif version.startswith("10."):
                            return "10.0"
        except Exception as e:
            logger.warning(f"Could not read catalina.jar manifest: {e}")
    
    return None


def detect_password_type(password: str) -> Tuple[str, bool]:
    """Detect the password type and whether it's secure.
    
    Tomcat supports the following password formats in tomcat-users.xml:
    - Plaintext: readable passwords (insecure)
    - Hashed_MD5: 32-char hex (insecure - MD5)
    - Hashed_SHA1: 40-char hex (insecure - SHA1)
    - Hashed_SHA256: 64-char hex (secure for Tomcat 7.0, insecure for 8.x+)
    - Hashed_SHA512: 128-char hex (secure for 8.x+, insecure for 9.x+)
    - Salted_MD5: 32-char hash + ':' + salt (insecure - MD5)
    - Salted_PBKDF2: hash + ':' + salt, where hash >= 32 chars and salt >= 16 chars
    
    Returns:
        Tuple of (password_type, is_secure)
    """
    if not password:
        return "Plaintext", False
    
    # Check if password contains non-hex, non-colon characters → Plaintext
    if not re.match(r'^[0-9a-fA-F:]+$', password):
        return "Plaintext", False
    
    # Check for salted hash pattern: hex:hex (e.g., Salted_MD5, Salted_PBKDF2)
    if ':' in password:
        parts = password.split(':')
        hash_part = parts[0]
        salt_part = parts[1] if len(parts) > 1 else ""
        hash_length = len(hash_part)
        salt_length = len(salt_part)
        
        if hash_length == 32:
            # Salted MD5 format (hash:salt) - 32-char hex hash
            # Empty salt still counts as Salted_MD5
            return "Salted_MD5", False
        elif hash_length >= 32:
            # Salted PBKDF2 format - generic salted hash
            # For security, salt should be at least 16 chars
            # Only consider it Salted_PBKDF2 if there's at least a second part
            if len(parts) > 1 and salt_length >= 16:
                return "Salted_PBKDF2", True
            if len(parts) > 1:
                return "Salted_PBKDF2", False
        # hash_length < 32 with colon - not a recognized salted format
        return "Plaintext", False
    
    # No colon: check for known hash lengths
    length = len(password)
    if length == 32 and re.match(r'^[0-9a-fA-F]{32}$', password):
        return "Hashed_MD5", False
    elif length == 40 and re.match(r'^[0-9a-fA-F]{40}$', password):
        return "Hashed_SHA1", False
    elif length == 64 and re.match(r'^[0-9a-fA-F]{64}$', password):
        # 64-char hex string stored as password - NOT secure without salt
        # Users could have password = "94f9b6c8..." which is just stored as-is
        return "Hashed_SHA256", False
    elif length == 128 and re.match(r'^[0-9a-fA-F]{128}$', password):
        # 128-char hex string stored as password - NOT secure without salt
        return "Hashed_SHA512", False
    
    # Not a recognized hash format → Plaintext
    return "Plaintext", False


def parse_server_xml(server_xml_path: str) -> ServerConfig:
    """Parse server.xml and extract CredentialHandler configuration."""
    config = ServerConfig()
    
    if not os.path.exists(server_xml_path):
        logger.error(f"server.xml not found at {server_xml_path}")
        return config
    
    try:
        tree = ET.parse(server_xml_path)
        root = tree.getroot()
        
        # Find Realm element
        realm = root.find(".//Realm[@className='org.apache.catalina.realm.UserDatabaseRealm']")
        if realm is None:
            realm = root.find(".//Realm[@className='org.apache.catalina.realm.MemoryRealm']")
        
        if realm is not None:
            # Find CredentialHandler
            ch = realm.find("CredentialHandler")
            if ch is not None:
                config.credential_handler = ch.get("className", "None")
                config.algorithm = ch.get("algorithm", "None")
                config.iterations = int(ch.get("iterations", "0"))
                config.salt_length = int(ch.get("saltLength", "0"))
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


def parse_users_xml(users_xml_path: str) -> List[UserInfo]:
    """Parse tomcat-users.xml and extract user information."""
    users = []
    
    if not os.path.exists(users_xml_path):
        logger.error(f"tomcat-users.xml not found at {users_xml_path}")
        return users
    
    try:
        tree = ET.parse(users_xml_path)
        root = tree.getroot()
        
        for user_elem in root.findall(".//user"):
            username = user_elem.get("username", "")
            password = user_elem.get("password", "")
            roles = user_elem.get("roles", "")
            
            user = UserInfo(
                username=username,
                password=password,
                roles=roles
            )
            
            # Detect password type
            user.password_type, user.is_secure = detect_password_type(password)
            
            users.append(user)
        
        return users
    except ET.ParseError as e:
        logger.error(f"Failed to parse tomcat-users.xml: {e}")
        return users


def check_config_compliance(
    tomcat_version: str,
    config: ServerConfig,
    user: UserInfo
) -> str:
    """Check if configuration is compliant for the given Tomcat version."""
    if tomcat_version not in VERSION_COMPLIANCE:
        return "Non-compliant"
    
    requirements = VERSION_COMPLIANCE[tomcat_version]
    
    # Check credential handler
    if config.credential_handler == "None" or config.credential_handler == "Unknown":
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
    if config.iterations < requirements["iterations"]:
        return "Non-compliant"
    
    # Check salt length
    if config.salt_length < requirements["salt_length"]:
        return "Non-compliant"
    
    return "Compliant"


def check_user_compliance(
    tomcat_version: str,
    user: UserInfo,
    config: ServerConfig
) -> str:
    """Check if a user's password is compliant for the given Tomcat version."""
    if tomcat_version not in VERSION_COMPLIANCE:
        return "Non-compliant"
    
    requirements = VERSION_COMPLIANCE[tomcat_version]
    
    if user.password_type == "Plaintext":
        return "Non-compliant"
    
    if user.password_type in ("Hashed_MD5", "Salted_MD5"):
        return "Non-compliant"  # MD5 is weak
    
    if user.password_type == "Hashed_SHA1":
        return "Non-compliant"  # SHA1 is weak
    
    if user.password_type == "Hashed_SHA256":
        if tomcat_version == "7.0":
            # SHA-256 is secure for 7.0
            return "Compliant"
        elif tomcat_version in ("8.0", "8.5"):
            # SHA-256 is not recommended for 8.x; SHA-512 is the required algorithm
            return "Non-compliant"
        else:
            # 9.0+ requires PBKDF2WithHmacSHA512
            return "Non-compliant"
    
    if user.password_type == "Hashed_SHA512":
        if tomcat_version == "7.0":
            return "Non-compliant"  # SHA-512 not supported in 7.0
        elif tomcat_version in ("8.0", "8.5"):
            # Check credential handler first - no handler means non-compliant
            if config.credential_handler == "None" or config.credential_handler == "Unknown":
                return "Non-compliant"
            if (config.algorithm == "SHA-512" and
                    config.iterations >= 10000 and
                    config.salt_length >= 16):
                return "Compliant"
            return "Non-compliant"
        else:
            # 9.0+ requires PBKDF2WithHmacSHA512 with SecretKeyCredentialHandler
            return "Non-compliant"
    
    if user.password_type == "Salted_PBKDF2":
        if tomcat_version == "7.0":
            return "Non-compliant"  # PBKDF2 not supported in 7.0
        elif tomcat_version in ("8.0", "8.5"):
            # Check credential handler first - no handler means non-compliant
            if config.credential_handler == "None" or config.credential_handler == "Unknown":
                return "Non-compliant"
            # SHA-512 with PBKDF2 in MessageDigestCredentialHandler
            if (config.algorithm in ("SHA-256", "SHA-512") and
                    config.iterations >= 10000 and
                    config.salt_length >= 16):
                return "Compliant"
            return "Non-compliant"
        else:
            # 9.0+ requires SecretKeyCredentialHandler with PBKDF2WithHmacSHA512
            if (config.credential_handler == "org.apache.catalina.realm.SecretKeyCredentialHandler" and
                    config.algorithm == "PBKDF2WithHmacSHA512" and
                    config.iterations >= 10000 and
                    config.salt_length >= 16):
                return "Compliant"
            return "Non-compliant"
    
    return "Non-compliant"


def find_tomcat_config(custom_path: Optional[str] = None) -> Optional[str]:
    """Find Tomcat configuration directory."""
    if custom_path:
        if os.path.isdir(custom_path) and \
           os.path.exists(os.path.join(custom_path, "server.xml")) and \
           os.path.exists(os.path.join(custom_path, "tomcat-users.xml")):
            return custom_path
        return None
    
    # Check environment variables
    for env_var in ["CATALINA_BASE", "CATALINA_HOME"]:
        catalina = os.environ.get(env_var)
        if catalina:
            conf_path = os.path.join(catalina, "conf")
            if os.path.exists(os.path.join(conf_path, "server.xml")) and \
               os.path.exists(os.path.join(conf_path, "tomcat-users.xml")):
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
        if os.path.exists(os.path.join(path, "server.xml")) and \
           os.path.exists(os.path.join(path, "tomcat-users.xml")):
            return path
    
    # Fallback: search for server.xml
    for path in glob.glob("/**/conf/server.xml", recursive=True):
        conf_dir = os.path.dirname(path)
        if os.path.exists(os.path.join(conf_dir, "tomcat-users.xml")):
            return conf_dir
    
    return None


def write_csv_log(message: str) -> None:
    """Write a message to the CSV log file."""
    from datetime import datetime
    
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    # Create header if file doesn't exist or is empty
    if not os.path.exists(LOG_FILE) or os.path.getsize(LOG_FILE) == 0:
        with open(LOG_FILE, 'w') as f:
            f.write("Timestamp,Message\n")
    
    # Escape quotes and write
    escaped_message = message.replace('"', '""')
    with open(LOG_FILE, 'a') as f:
        f.write(f'{timestamp},"{escaped_message}"\n')


def audit_tomcat_config(tomcat_conf_path: str) -> bool:
    """Main audit function."""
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
    
    # Check server.xml compliance
    server_compliant = check_config_compliance(tomcat_version, config, UserInfo(
        username="", password="", roles=""
    ))
    logger.info(f"  Status: {server_compliant}")
    
    # Parse tomcat-users.xml
    users_xml_path = os.path.join(tomcat_conf_path, "tomcat-users.xml")
    users = parse_users_xml(users_xml_path)
    
    if not users:
        logger.info("No users found in tomcat-users.xml")
        return server_compliant == "Compliant"
    
    logger.info("User Audit Results:")
    logger.info("Username | Password Type | Compliance")
    logger.info("---------|---------------|-----------")
    
    all_compliant = True
    for user in users:
        user.compliance_status = check_user_compliance(tomcat_version, user, config)
        logger.info(f"  {user.username} | {user.password_type} | {user.compliance_status}")
        
        if user.compliance_status != "Compliant":
            all_compliant = False
    
    # Overall status
    overall_status = "Secure" if all_compliant and server_compliant == "Compliant" else "Insecure"
    logger.info("===========================")
    logger.info(f"Overall Status: {overall_status}")
    logger.info("Audit completed")
    
    # Write to CSV log
    messages = ["Configuration audit completed"]
    write_csv_log("; ".join(messages))
    
    return overall_status == "Secure"


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Audit Apache Tomcat configuration for security compliance"
    )
    parser.add_argument(
        "-p", "--path",
        help="Custom Tomcat configuration path (conf directory)",
        default=None
    )
    
    args = parser.parse_args()
    
    # Check if running as root (recommended for full audit)
    if os.geteuid() != 0:
        logger.warning("Not running as root. Some checks may be limited.")
    
    # Find Tomcat configuration
    conf_path = find_tomcat_config(args.path)
    if not conf_path:
        logger.error("Could not locate Tomcat configuration directory.")
        logger.error("Ensure Tomcat is installed and server.xml/tomcat-users.xml exist.")
        sys.exit(1)
    
    logger.info(f"Config Path: {conf_path}")
    
    # Run audit
    success = audit_tomcat_config(conf_path)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()