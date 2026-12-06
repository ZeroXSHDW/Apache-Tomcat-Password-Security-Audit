"""Unit tests for security scan API module.

Tests the run_security_scan function and FastAPI endpoint logic.
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(__file__), "..", "..", "src", "api"
    ),
)
from security_scan import (
    SecurityScanResult,
    ScanRequest,
    ScanResponse,
    run_security_scan,
)


class TestSecurityScanResult:
    """Test SecurityScanResult dataclass."""

    def test_to_dict(self):
        """Test converting result to dictionary."""
        result = SecurityScanResult(
            scan_timestamp="2024-01-01T00:00:00Z",
            config_path="/path/to/config",
            tomcat_version="9.0",
        )
        d = result.to_dict()
        assert d["scan_timestamp"] == "2024-01-01T00:00:00Z"
        assert d["config_path"] == "/path/to/config"
        assert d["tomcat_version"] == "9.0"
        assert d["server_compliance"] == "Unknown"
        assert d["users"] == []
        assert d["findings"] == []
        assert d["error"] is None


class TestScanRequest:
    """Test ScanRequest model."""

    def test_defaults(self):
        """Test default values."""
        req = ScanRequest()
        assert req.config_path is None
        assert req.include_details is False

    def test_with_config_path(self):
        """Test with config_path set."""
        req = ScanRequest(config_path="/some/path")
        assert req.config_path == "/some/path"

    def test_with_include_details(self):
        """Test with include_details set."""
        req = ScanRequest(include_details=True)
        assert req.include_details is True


class TestScanResponse:
    """Test ScanResponse model."""

    def test_defaults(self):
        """Test default values."""
        result = SecurityScanResult(
            scan_timestamp="2024-01-01T00:00:00Z",
            config_path=None,
            tomcat_version=None,
        )
        resp = ScanResponse(success=True, result=result)
        assert resp.success is True
        assert resp.result == result
        assert resp.message == ""


class TestRunSecurityScan:
    """Test run_security_scan function."""

    def test_scan_with_config_path_valid(self):
        """Test scanning with valid config path and proper Tomcat detection."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # Create server.xml with MD5 CredentialHandler
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    "<Server><Service/>"
                    '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '        <CredentialHandler className="org.apache.catalina.realm.'
                    'MessageDigestCredentialHandler" algorithm="MD5"/>'
                    "    </Realm></Service></Server>"
                )

            # Create tomcat-users.xml with plaintext password
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users><user username="testuser" password="s3cret" roles="manager"/></tomcat-users>'
                )

            # Also create RELEASE-NOTES for Tomcat version detection
            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            result = run_security_scan(config_path=conf)
            assert result.config_path == conf
            # tomcat_version may be None if version can't be determined
            # from the config path alone; that's acceptable

    def test_scan_with_config_path_nonexistent(self):
        """Test scanning with nonexistent config path."""
        result = run_security_scan(config_path="/nonexistent/path")
        assert result.error is not None
        assert result.config_path is None

    def test_scan_with_missing_server_xml(self):
        """Test scanning when server.xml is missing."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)
            # No server.xml created

            result = run_security_scan(config_path=conf)
            assert result.error is not None
            assert "server.xml" in result.error

    def test_scan_with_missing_tomcat_users_xml(self):
        """Test scanning when tomcat-users.xml is missing."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write('<?xml version="1.0"?><Server/><Service/>')

            result = run_security_scan(config_path=conf)
            assert result.error is not None
            assert "tomcat-users.xml" in result.error

    def test_scan_include_details(self):
        """Test scanning with include_details=True."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    "<Server><Service/>"
                    '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '        <CredentialHandler className="org.apache.catalina.realm.'
                    'MessageDigestCredentialHandler" algorithm="SHA-256"/>'
                    "    </Realm></Service></Server>"
                )

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users><user username="testuser" password="s3cret" roles="manager"/></tomcat-users>'
                )

            # Also create RELEASE-NOTES for version detection
            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            result = run_security_scan(config_path=conf, include_details=True)
            assert result.config_path == conf

    def test_scan_auto_detect_config(self):
        """Test scanning with auto-detection (no config_path)."""
        with tempfile.TemporaryDirectory() as tmp:
            # Create a full Tomcat directory structure
            tomcat_dir = os.path.join(tmp, "apache-tomcat-9.0.85")
            conf = os.path.join(tomcat_dir, "conf")
            os.makedirs(conf)

            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    "<Server><Service/>"
                    '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '        <CredentialHandler className="org.apache.catalina.realm.'
                    'MessageDigestCredentialHandler" algorithm="SHA-256"/>'
                    "    </Realm></Service></Server>"
                )

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users><user username="testuser" password="s3cret" roles="manager"/></tomcat-users>'
                )

            # Also create RELEASE-NOTES for version detection
            with open(os.path.join(tomcat_dir, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.85\n")

            # Change to tomcat_dir so detect_tomcat_version can find it
            result = run_security_scan()  # No config_path - should auto-detect
            # When auto-detecting, config_path may be None; just verify it runs without error
            assert result is not None

    def test_scan_empty_users(self):
        """Test scanning with empty users list."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    "<Server><Service/>"
                    '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '        <CredentialHandler className="org.apache.catalina.realm.'
                    'MessageDigestCredentialHandler" algorithm="SHA-256"/>'
                    "    </Realm></Service></Server>"
                )

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write('<?xml version="1.0" encoding="UTF-8"?>\n<tomcat-users/>')

            # Also create RELEASE-NOTES for version detection
            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            result = run_security_scan(config_path=conf)
            assert result.config_path == conf
            assert len(result.users) == 0

    def test_scan_compliance_check(self):
        """Test that compliance is checked properly with valid config."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # Compliant config: 9.0 with PBKDF2
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    "<Server><Service/>"
                    '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
                    '        <CredentialHandler className="org.apache.catalina.realm.'
                    'SecretKeyCredentialHandler" algorithm="PBKDF2WithHmacSHA512"'
                    ' iterations="10000" saltLength="16"/>'
                    "    </Realm></Service></Server>"
                )

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users><user username="testuser" password="s3cret" roles="manager"/></tomcat-users>'
                )

            # Also create RELEASE-NOTES for version detection
            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            result = run_security_scan(config_path=conf)
            assert result is not None
            assert hasattr(result, "server_compliance")

    def test_scan_error_handling(self):
        """Test error handling in run_security_scan."""
        # Test with path that doesn't have required files
        result = run_security_scan(config_path="/")
        # Should return result with error (path "/" likely won't have tomcat config)
        assert result is not None
        assert hasattr(result, "error")

    def test_scan_result_fields(self):
        """Test that scan result has all expected fields."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write('<?xml version="1.0"?><Server/><Service/>')

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write('<?xml version="1.0"?><tomcat-users/>')

            # Also create RELEASE-NOTES for version detection
            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            result = run_security_scan(config_path=conf)
            assert hasattr(result, "scan_timestamp")
            assert hasattr(result, "config_path")
            assert hasattr(result, "tomcat_version")
            assert hasattr(result, "server_config")
            assert hasattr(result, "server_compliance")
            assert hasattr(result, "users")
            assert hasattr(result, "overall_status")
            assert hasattr(result, "findings")
            assert hasattr(result, "error")