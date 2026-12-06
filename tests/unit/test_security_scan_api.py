"""Unit tests for the Security Scan API module."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "..", "src"),
)

from api.security_scan import (
    run_security_scan,
    SecurityScanResult,
)


class TestSecurityScanResult(unittest.TestCase):
    """Test SecurityScanResult dataclass."""

    def test_to_dict(self):
        """Test conversion to dictionary."""
        result = SecurityScanResult(
            scan_timestamp="2024-01-01T00:00:00Z",
            config_path="/opt/tomcat/conf",
            tomcat_version="9.0",
            server_config={
                "credential_handler": "SecretKeyCredentialHandler",
                "algorithm": "PBKDF2WithHmacSHA512",
                "iterations": 10000,
                "salt_length": 16,
                "key_length": 256,
            },
            server_compliance="Compliant",
            users=[{"username": "admin", "password_type": "Salted_PBKDF2", "is_secure": True}],
            overall_status="Secure",
            findings=[],
        )
        
        result_dict = result.to_dict()
        
        assert result_dict["scan_timestamp"] == "2024-01-01T00:00:00Z"
        assert result_dict["config_path"] == "/opt/tomcat/conf"
        assert result_dict["tomcat_version"] == "9.0"
        assert result_dict["server_compliance"] == "Compliant"
        assert result_dict["overall_status"] == "Secure"


class TestRunSecurityScan(unittest.TestCase):
    """Test the run_security_scan function."""

    def test_scan_not_running_as_root_warning(self):
        """Test that scan works even when not running as root."""
        # Create a temp directory with mock config files
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-9.0.85")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            with open(os.path.join(home, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.85\n")
            
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<Server><Engine>'
                    '<Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '<CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" '
                    'algorithm="PBKDF2WithHmacSHA512" iterations="10000" saltLength="16"/>'
                    '</Realm></Engine></Server>'
                )
            
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">\n'
                    '  <user username="admin" password="s3cret" roles="manager-gui"/>\n'
                    '</tomcat-users>'
                )
            
            result = run_security_scan(conf)
            
            assert result.config_path == conf
            assert result.tomcat_version == "9.0"
            assert result.error is None

    def test_scan_compliant_config(self):
        """Test scan with compliant configuration."""
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-9.0.85")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            with open(os.path.join(home, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.85\n")
            
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<Server><Engine>'
                    '<Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '<CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" '
                    'algorithm="PBKDF2WithHmacSHA512" iterations="10000" saltLength="16"/>'
                    '</Realm></Engine></Server>'
                )
            
            # Salted PBKDF2 password (secure) - use non-default username "appuser"
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">\n'
                    '  <user username="appuser" password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef" roles="manager-gui"/>\n'
                    '</tomcat-users>'
                )
            
            result = run_security_scan(conf)
            
            assert result.error is None
            assert result.tomcat_version == "9.0"
            assert result.server_compliance == "Compliant"
            assert result.overall_status == "Secure"
            assert len(result.findings) == 0
            assert len(result.users) == 1
            assert result.users[0]["username"] == "appuser"
            assert result.users[0]["is_secure"] is True

    def test_scan_non_compliant_plaintext_password(self):
        """Test scan detects plaintext passwords."""
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-9.0.85")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            with open(os.path.join(home, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.85\n")
            
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<Server><Engine>'
                    '<Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '<CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" '
                    'algorithm="PBKDF2WithHmacSHA512" iterations="10000" saltLength="16"/>'
                    '</Realm></Engine></Server>'
                )
            
            # Plaintext password (insecure)
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">\n'
                    '  <user username="admin" password="s3cretP@ssw0rd" roles="manager-gui"/>\n'
                    '</tomcat-users>'
                )
            
            result = run_security_scan(conf)
            
            assert result.error is None
            assert result.overall_status == "Insecure"
            assert "non-compliant" in result.findings[0].lower()

    def test_scan_detects_default_accounts(self):
        """Test scan detects default Tomcat accounts."""
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-9.0.85")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            with open(os.path.join(home, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.85\n")
            
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<Server><Engine>'
                    '<Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '<CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" '
                    'algorithm="PBKDF2WithHmacSHA512" iterations="10000" saltLength="16"/>'
                    '</Realm></Engine></Server>'
                )
            
            # Default account "tomcat"
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">\n'
                    '  <user username="tomcat" password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef" roles="manager-gui"/>\n'
                    '</tomcat-users>'
                )
            
            result = run_security_scan(conf)
            
            assert result.error is None
            assert result.overall_status == "Insecure"
            # Should have finding about default account
            assert any("Default Tomcat account" in f for f in result.findings)

    def test_scan_detects_duplicate_usernames(self):
        """Test scan detects duplicate usernames."""
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-9.0.85")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            with open(os.path.join(home, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.85\n")
            
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<Server><Engine>'
                    '<Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '<CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" '
                    'algorithm="PBKDF2WithHmacSHA512" iterations="10000" saltLength="16"/>'
                    '</Realm></Engine></Server>'
                )
            
            # Duplicate usernames
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">\n'
                    '  <user username="admin" password="hash1:1234567890abcdef" roles="manager-gui"/>\n'
                    '  <user username="admin" password="hash2:1234567890abcdef" roles="admin"/>\n'
                    '</tomcat-users>'
                )
            
            result = run_security_scan(conf)
            
            assert result.error is None
            assert result.overall_status == "Insecure"
            # Should have finding about duplicate username
            assert any("Duplicate" in f for f in result.findings)

    def test_scan_nonexistent_path(self):
        """Test scan handles nonexistent path."""
        result = run_security_scan("/nonexistent/path")
        
        assert result.config_path is None
        assert result.error is not None

    def test_scan_missing_server_xml(self):
        """Test scan handles missing server.xml."""
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-9.0.85")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            # Only tomcat-users.xml, no server.xml
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write('<tomcat-users><user username="admin" password="s3cret"/></tomcat-users>')
            
            result = run_security_scan(conf)
            
            assert result.error is not None
            assert "server.xml not found" in result.error

    def test_scan_missing_tomcat_users_xml(self):
        """Test scan handles missing tomcat-users.xml."""
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-9.0.85")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            # Only server.xml, no tomcat-users.xml
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write('<Server></Server>')
            
            result = run_security_scan(conf)
            
            assert result.error is not None
            assert "tomcat-users.xml not found" in result.error

    def test_scan_70_sha256_compliant(self):
        """Test Tomcat 7.0 SHA-256 is compliant."""
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-7.0.91")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            with open(os.path.join(home, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 7.0.91\n")
            
            # 7.0 uses MessageDigestCredentialHandler with SHA-256
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<Server><Engine>'
                    '<Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '<CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler" '
                    'algorithm="SHA-256" iterations="10000" saltLength="16"/>'
                    '</Realm></Engine></Server>'
                )
            
            # Salted SHA256 password
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users>\n'
                    '  <user username="admin" password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774:1234567890abcdef" roles="manager-gui"/>\n'
                    '</tomcat-users>'
                )
            
            result = run_security_scan(conf)
            
            assert result.tomcat_version == "7.0"
            # SHA256 with salt for 7.0 should be compliant
            assert result.users[0]["is_secure"] is True

    def test_scan_85_sha512_compliant(self):
        """Test Tomcat 8.5 SHA-512 is compliant."""
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-8.5.80")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            with open(os.path.join(home, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 8.5.80\n")
            
            # 8.5 uses MessageDigestCredentialHandler with SHA-512
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<Server><Engine>'
                    '<Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '<CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler" '
                    'algorithm="SHA-512" iterations="10000" saltLength="16"/>'
                    '</Realm></Engine></Server>'
                )
            
            # SHA512 password (without salt = insecure for 8.5)
            sha512_hash = "eede1e3b1840e3a3c2283ff623e3db6b4d8abfad6bded83fd36f9db08e7c3f2c2df0b5b7e6c9c0d1ebfe7e3b3c3d8b0e7f9d0c1f7e6b4c3b2a1f0e9d8c7b6a5f"
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    f'<?xml version="1.0" encoding="UTF-8"?>\n'
                    f'<tomcat-users>\n'
                    f'  <user username="admin" password="{sha512_hash}:1234567890abcdef" roles="manager-gui"/>\n'
                    '</tomcat-users>'
                )
            
            result = run_security_scan(conf)
            
            assert result.tomcat_version == "8.5"
            # Salted SHA512 for 8.5 should be compliant
            assert result.users[0]["is_secure"] is True

    def test_scan_empty_users_file(self):
        """Test scan with empty tomcat-users.xml."""
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "apache-tomcat-9.0.85")
            conf = os.path.join(home, "conf")
            os.makedirs(conf)
            
            with open(os.path.join(home, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.85\n")
            
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<Server><Engine>'
                    '<Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '<CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" '
                    'algorithm="PBKDF2WithHmacSHA512" iterations="10000" saltLength="16"/>'
                    '</Realm></Engine></Server>'
                )
            
            # Empty users file
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">\n'
                    '</tomcat-users>'
                )
            
            result = run_security_scan(conf)
            
            assert result.error is None
            assert len(result.users) == 0
            # Empty users file with compliant server config should be Secure
            assert result.server_compliance == "Compliant"
            assert result.overall_status == "Secure"


if __name__ == "__main__":
    unittest.main()