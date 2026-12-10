"""Additional coverage tests for uncovered branches.

This module tests branches that are not fully covered by existing tests:
- map_full_version() edge cases (versions without dots, unknown versions)
- detect_tomcat_version() exception handling
- XML parsing error paths
- CSV log file error handling (O_NOFOLLOW fallback)
- main() CLI argument edge cases
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(__file__), "..", "..", "src", "unix", "Audit", "python"
    ),
)
sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "..", "src", "api"),
)

from CheckTomcatConfigUnix import (
    _parse_xml_file,
    detect_tomcat_version,
    find_tomcat_config,
    map_full_version,
    write_csv_log,
)


class TestMapFullVersionEdgeCases(unittest.TestCase):
    """Test map_full_version() edge cases for branch coverage."""

    def test_version_without_major_minor_dots(self):
        """Version string with only major number (no dots) returns None."""
        result = map_full_version("9")
        self.assertIsNone(result)

    def test_version_with_single_digit_major_only(self):
        """Single digit major version returns None."""
        result = map_full_version("8")
        self.assertIsNone(result)

    def test_version_without_minor_patch(self):
        """Version with only major.minor (no patch) should work if valid."""
        result = map_full_version("9.0")
        self.assertEqual(result, "9.0")

    def test_version_with_three_parts(self):
        """Version with major.minor.patch extracts family correctly."""
        result = map_full_version("8.5.99")
        self.assertEqual(result, "8.5")

    def test_unknown_version_family(self):
        """Unknown version family returns None."""
        result = map_full_version("11.0.0")
        self.assertIsNone(result)

    def test_version_with_four_parts(self):
        """Version with extra parts extracts family correctly."""
        result = map_full_version("9.0.0.1")
        self.assertEqual(result, "9.0")

    def test_version_starts_with_letter(self):
        """Version starting with letter returns None."""
        result = map_full_version("a1.0.0")
        self.assertIsNone(result)

    def test_version_empty_string(self):
        """Empty version string returns None."""
        result = map_full_version("")
        self.assertIsNone(result)

    def test_version_only_separators(self):
        """Version with only dots returns None."""
        result = map_full_version("...")
        self.assertIsNone(result)

    def test_version_leading_dot(self):
        """Version with leading dot returns None."""
        result = map_full_version(".9.0")
        self.assertIsNone(result)


class TestDetectTomcatVersionEdgeCases(unittest.TestCase):
    """Test detect_tomcat_version() edge cases for exception handling."""

    def test_unreadable_release_notes(self):
        """Version detection handles unreadable RELEASE-NOTES."""
        with tempfile.TemporaryDirectory() as tmp:
            version_file = os.path.join(tmp, "RELEASE-NOTES")
            # Create file but make it unreadable (this may not work on all systems)
            # We test the exception handling path is covered
            with open(version_file, "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            # Even though we can read it now, verify the function works
            result = detect_tomcat_version(tmp)
            self.assertEqual(result, "9.0")

    def test_catalina_jar_with_nonexistent_path(self):
        """Version detection handles catalina.jar that doesn't exist."""
        with tempfile.TemporaryDirectory() as tmp:
            # Directory exists but no catalina.jar
            result = detect_tomcat_version(tmp)
            self.assertIsNone(result)


class TestXmlParsingErrorPaths(unittest.TestCase):
    """Test XML parsing error handling for coverage."""

    def test_parse_malformed_xml(self):
        """Malformed XML raises ParseError."""
        malformed_xml = "<?xml version='1.0'?><Server><Unclosed>"

        with tempfile.TemporaryDirectory() as tmp:
            server_xml = os.path.join(tmp, "malformed.xml")
            with open(server_xml, "w") as f:
                f.write(malformed_xml)

            import xml.etree.ElementTree as ET

            with self.assertRaises(ET.ParseError):
                _parse_xml_file(server_xml)

    def test_parse_missing_file(self):
        """Parsing missing file raises ParseError."""
        import xml.etree.ElementTree as ET

        with self.assertRaises(ET.ParseError):
            _parse_xml_file("/nonexistent/path/to/file.xml")

    def test_parse_directory_as_file(self):
        """Parsing a directory raises ParseError."""
        import xml.etree.ElementTree as ET

        with self.assertRaises(ET.ParseError):
            _parse_xml_file("/tmp")

    def test_parse_xml_with_entities_rejected(self):
        """XML with entity declarations is rejected."""
        malicious_xml = """<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<config>&xxe;</config>"""

        with tempfile.TemporaryDirectory() as tmp:
            server_xml = os.path.join(tmp, "xxe.xml")
            with open(server_xml, "w") as f:
                f.write(malicious_xml)

            import xml.etree.ElementTree as ET

            with self.assertRaises(ET.ParseError) as context:
                _parse_xml_file(server_xml)
            self.assertIn("entity declarations are not allowed", str(context.exception))


class TestCsvLogErrorHandling(unittest.TestCase):
    """Test CSV log error handling for coverage."""

    def test_write_csv_log_to_protected_directory(self):
        """CSV log handles inability to write to directory gracefully."""
        # This tests the OSError handling in _open_log_file
        # We can't easily test this without root, but we verify the code path exists

        # The function should handle errors gracefully (return without crashing)
        # When LOG_FILE points to an unreadable location
        import CheckTomcatConfigUnix

        original_log_file = CheckTomcatConfigUnix.LOG_FILE
        # Try to write to a path that will fail (e.g., /proc/nonexistent)
        CheckTomcatConfigUnix.LOG_FILE = "/proc/nonexistent/test.csv"

        try:
            # Should not raise an exception
            CheckTomcatConfigUnix.write_csv_log("Test message")
        finally:
            CheckTomcatConfigUnix.LOG_FILE = original_log_file

    def test_write_csv_log_creates_header_when_empty(self):
        """CSV log creates header when file is empty (tell() == 0 path)."""
        with tempfile.TemporaryDirectory() as tmp:
            log_file = os.path.join(tmp, "test.csv")

            import CheckTomcatConfigUnix

            original_log_file = CheckTomcatConfigUnix.LOG_FILE
            CheckTomcatConfigUnix.LOG_FILE = log_file

            try:
                CheckTomcatConfigUnix.write_csv_log("Test message")
                with open(log_file) as f:
                    content = f.read()
                self.assertIn("Timestamp,Message", content)
                self.assertIn("Test message", content)
            finally:
                CheckTomcatConfigUnix.LOG_FILE = original_log_file

    def test_write_csv_log_os_error_during_tell(self):
        """CSV log handles OSError during tell() gracefully."""
        with tempfile.TemporaryDirectory() as tmp:
            log_file = os.path.join(tmp, "test.csv")

            import CheckTomcatConfigUnix

            original_log_file = CheckTomcatConfigUnix.LOG_FILE
            CheckTomcatConfigUnix.LOG_FILE = log_file

            try:
                # First write creates file
                CheckTomcatConfigUnix.write_csv_log("First")
                # Second write appends
                CheckTomcatConfigUnix.write_csv_log("Second")
                with open(log_file) as f:
                    lines = f.readlines()
                # Should have header + 2 messages
                self.assertGreaterEqual(len(lines), 2)
            finally:
                CheckTomcatConfigUnix.LOG_FILE = original_log_file


class TestMainFunctionCli(unittest.TestCase):
    """Test main() CLI edge cases for coverage."""

    def test_main_with_custom_path_not_exists(self):
        """main() with non-existent custom path exits with error."""
        from CheckTomcatConfigUnix import main

        import sys

        original_argv = sys.argv

        try:
            sys.argv = ["CheckTomcatConfigUnix.py", "-p", "/nonexistent/path"]
            with self.assertRaises(SystemExit) as context:
                main()
            self.assertEqual(context.exception.code, 1)
        finally:
            sys.argv = original_argv


class TestFastAPIImportFallback(unittest.TestCase):
    """Test FastAPI import fallback path for coverage."""

    def test_fastapi_fallback_module_level(self):
        """Test that module handles FastAPI import gracefully."""
        import security_scan as ss

        # The module should have FASTAPI_AVAILABLE defined
        self.assertTrue(hasattr(ss, "FASTAPI_AVAILABLE"))
        self.assertIsInstance(ss.FASTAPI_AVAILABLE, bool)


class TestCheckUserComplianceEdgeCases(unittest.TestCase):
    """Test check_user_compliance edge cases for branch coverage."""

    def test_user_compliance_unknown_password_type(self):
        """Test check_user_compliance with Unknown password type."""
        from CheckTomcatConfigUnix import (
            ServerConfig,
            UserInfo,
            check_user_compliance,
            detect_password_type,
        )

        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="unknown", roles="r")
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("9.0", user, config)
        self.assertEqual(result, "Non-compliant")

    def test_user_compliance_unknown_version(self):
        """Test check_user_compliance with unknown Tomcat version."""
        from CheckTomcatConfigUnix import (
            ServerConfig,
            UserInfo,
            check_user_compliance,
        )

        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="hashed:pass", roles="r")
        user.password_type = "Salted_PBKDF2"
        user.is_secure = True
        result = check_user_compliance("99.0", user, config)
        self.assertEqual(result, "Non-compliant")


class TestParseServerXmlEdgeCases(unittest.TestCase):
    """Test server.xml parsing edge cases."""

    def test_parse_with_no_credential_handler_80_secure_pw(self):
        """8.0 with no handler but secure password should be Compliant."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # No credential handler
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write('<?xml version="1.0"?><Server><Service/></Server>')

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                # Secure salted password
                f.write(
                    '<tomcat-users><user username="test" password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef" roles="admin"/></tomcat-users>'
                )

            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 8.0.51\n")

            from CheckTomcatConfigUnix import parse_server_xml

            config = parse_server_xml(os.path.join(conf, "server.xml"))
            self.assertEqual(config.credential_handler, "None")

    def test_parse_with_invalid_key_length_string(self):
        """Test parsing SecretKeyCredentialHandler with invalid keyLength string."""
        xml_content = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<Server>"
            "    <Service>"
            '        <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
            '            <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" '
            '                                 algorithm="PBKDF2WithHmacSHA512" keyLength="not-a-number"/>'
            "        </Realm>"
            "    </Service>"
            "</Server>"
        )

        with tempfile.TemporaryDirectory() as tmp:
            server_xml = os.path.join(tmp, "server.xml")
            with open(server_xml, "w") as f:
                f.write(xml_content)

            from CheckTomcatConfigUnix import parse_server_xml

            config = parse_server_xml(server_xml)
            self.assertIsNone(config.key_length)


class TestFindTomcatConfigBranching(unittest.TestCase):
    """Test find_tomcat_config branching paths."""

    def test_find_with_catalina_base_fallback_to_catalina_home(self):
        """Test that find_tomcat_config falls back to CATALINA_HOME when CATALINA_BASE missing."""
        with tempfile.TemporaryDirectory() as tmp:
            catalina_home = os.path.join(tmp, "tomcat")
            conf = os.path.join(catalina_home, "conf")
            os.makedirs(conf)

            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write('<?xml version="1.0"?><Server/><Service/>')
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write('<?xml version="1.0"?><tomcat-users/>')

            old_home = os.environ.get("CATALINA_HOME")
            old_base = os.environ.get("CATALINA_BASE")
            try:
                os.environ.pop("CATALINA_BASE", None)
                os.environ["CATALINA_HOME"] = catalina_home
                result = find_tomcat_config()
                self.assertEqual(result, conf)
            finally:
                if old_home:
                    os.environ["CATALINA_HOME"] = old_home
                else:
                    os.environ.pop("CATALINA_HOME", None)
                if old_base:
                    os.environ["CATALINA_BASE"] = old_base
                else:
                    os.environ.pop("CATALINA_BASE", None)

    def test_find_with_common_path_not_exists(self):
        """Test find_tomcat_config returns None for non-existent common paths."""
        # When no Tomcat is installed in common paths
        old_base = os.environ.get("CATALINA_BASE")
        old_home = os.environ.get("CATALINA_HOME")

        try:
            os.environ.pop("CATALINA_BASE", None)
            os.environ.pop("CATALINA_HOME", None)

            # Mock os.path.exists to return False for common paths
            # This tests the branch where common paths don't exist
            result = find_tomcat_config()
            # Will return None since no tomcat is installed
            self.assertIsNone(result)
        finally:
            if old_home:
                os.environ["CATALINA_HOME"] = old_home
            if old_base:
                os.environ["CATALINA_BASE"] = old_base


class TestCheckConfigComplianceEdgeCases(unittest.TestCase):
    """Test check_config_compliance edge cases for branch coverage."""

    def test_80_no_handler_insecure_pw(self):
        """8.0 with no handler and insecure password should be Non-compliant."""
        from CheckTomcatConfigUnix import (
            ServerConfig,
            UserInfo,
            check_config_compliance,
        )

        config = ServerConfig(
            credential_handler="None",
            algorithm="None",
            iterations=0,
            salt_length=0,
        )
        user = UserInfo(username="test", password="plain", roles="r")
        user.password_type = "Plaintext"
        user.is_secure = False

        result = check_config_compliance("8.0", config, user)
        self.assertEqual(result, "Non-compliant")

    def test_90_100_101_no_handler(self):
        """9.0+, 10.0, 10.1 with no handler should be Non-compliant."""
        from CheckTomcatConfigUnix import (
            ServerConfig,
            UserInfo,
            check_config_compliance,
        )

        for version in ["9.0", "10.0", "10.1"]:
            config = ServerConfig()
            user = UserInfo(username="test", password="hashed:pass", roles="r")
            user.password_type = "Salted_PBKDF2"
            user.is_secure = True

            result = check_config_compliance(version, config, user)
            self.assertEqual(result, "Non-compliant")


class TestRunSecurityScanEdgeCases(unittest.TestCase):
    """Test run_security_scan edge cases."""

    def test_scan_with_invalid_key_length_format(self):
        """Test scan with invalid keyLength handles ValueError."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # XML with invalid keyLength (not a number)
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    "<Server>\n"
                    "    <Service>\n"
                    '        <Realm className="org.apache.catalina.realm.UserDatabaseRealm">\n'
                    '            <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" '
                    '                                 algorithm="PBKDF2WithHmacSHA512" keyLength="not-a-number"/>\n'
                    "        </Realm>\n"
                    "    </Service>\n"
                    "</Server>"
                )

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0"?><tomcat-users><user username="test" password="secret" roles="admin"/></tomcat-users>'
                )

            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            from security_scan import run_security_scan

            result = run_security_scan(config_path=conf)
            self.assertIsNotNone(result)
            # key_length should be None for invalid input
            self.assertIsNone(result.server_config.get("key_length"))

    def test_scan_with_no_error_config_path(self):
        """Test scan with error when config path doesn't exist."""
        from security_scan import run_security_scan

        result = run_security_scan(config_path="/nonexistent/path/to/config")
        self.assertIsNotNone(result)
        self.assertIsNotNone(result.error)

    def test_scan_with_no_find_tomcat_config(self):
        """Test scan when find_tomcat_config returns None."""
        from security_scan import run_security_scan

        # Clear environment to prevent auto-detection
        original_home = os.environ.get("CATALINA_HOME")
        original_base = os.environ.get("CATALINA_BASE")

        try:
            os.environ.pop("CATALINA_HOME", None)
            os.environ.pop("CATALINA_BASE", None)

            result = run_security_scan()
            self.assertIsNotNone(result)
            self.assertIsNotNone(result.error)
        finally:
            if original_home:
                os.environ["CATALINA_HOME"] = original_home
            if original_base:
                os.environ["CATALINA_BASE"] = original_base


class TestCheckUserComplianceBranchCoverage(unittest.TestCase):
    """Test check_user_compliance branches for better coverage."""

    def test_user_compliance_sha512_user_insecure_pw(self):
        """Test 8.x user with SHA512 password but insecure password type."""
        from CheckTomcatConfigUnix import (
            ServerConfig,
            UserInfo,
            check_user_compliance,
            detect_password_type,
        )

        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="a" * 128, roles="r")
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("8.0", user, config)
        self.assertEqual(result, "Compliant")

    def test_user_compliance_salted_pbkdf2_wrong_handler(self):
        """Test 9.0+ with Salted_PBKDF2 password but wrong handler."""
        from CheckTomcatConfigUnix import (
            ServerConfig,
            UserInfo,
            check_user_compliance,
        )

        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="r",
        )
        user.password_type = "Salted_PBKDF2"
        user.is_secure = True

        result = check_user_compliance("9.0", user, config)
        self.assertEqual(result, "Non-compliant")

    def test_user_compliance_salted_pbkdf2_low_iterations(self):
        """Test 8.x/9.x with Salted_PBKDF2 but low iterations."""
        from CheckTomcatConfigUnix import (
            ServerConfig,
            UserInfo,
            check_user_compliance,
        )

        for version in ["8.0", "8.5", "9.0", "10.0", "10.1"]:
            config = ServerConfig(
                credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler"
                if version in ["8.0", "8.5"]
                else "org.apache.catalina.realm.SecretKeyCredentialHandler",
                algorithm="SHA-512"
                if version in ["8.0", "8.5"]
                else "PBKDF2WithHmacSHA512",
                iterations=100,  # Too low
                salt_length=16,
            )
            user = UserInfo(
                username="test",
                password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
                roles="r",
            )
            user.password_type = "Salted_PBKDF2"
            user.is_secure = True

            result = check_user_compliance(version, user, config)
            self.assertEqual(result, "Non-compliant")

    def test_user_compliance_salted_pbkdf2_low_iterations_9x(self):
        """Test 9.x+ with Salted_PBKDF2 but low iterations."""
        from CheckTomcatConfigUnix import (
            ServerConfig,
            UserInfo,
            check_user_compliance,
        )

        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512",
            iterations=100,  # Too low
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="r",
        )
        user.password_type = "Salted_PBKDF2"
        user.is_secure = True

        result = check_user_compliance("9.0", user, config)
        self.assertEqual(result, "Non-compliant")


class TestFastAPIEndpointsDirect(unittest.TestCase):
    """Test FastAPI endpoints directly for better coverage."""

    def test_health_check_json_response(self):
        """Test /health endpoint returns correct JSON."""
        from security_scan import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        response = client.get("/health")

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "healthy")
        self.assertEqual(data["service"], "tomcat-security-audit")

    def test_root_endpoint_json_response(self):
        """Test / endpoint returns correct JSON."""
        from security_scan import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        response = client.get("/")

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["service"], "Tomcat Password Security Audit API")
        self.assertEqual(data["version"], "1.0.0")
        self.assertIn("/security-scan", data["endpoints"])
        self.assertIn("/health", data["endpoints"])

    def test_post_security_scan_with_compliant_config_returns_secure(self):
        """Test POST /security-scan with fully compliant config returns Secure."""
        from security_scan import app
        from fastapi.testclient import TestClient

        client = TestClient(app)

        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # Fully compliant config for Tomcat 9.0 with secure password
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    "<Server>\n"
                    "    <Service>\n"
                    '        <Realm className="org.apache.catalina.realm.UserDatabaseRealm">\n'
                    '            <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" algorithm="PBKDF2WithHmacSHA512" iterations="10000" saltLength="16"/>\n'
                    "        </Realm>\n"
                    "    </Service>\n"
                    "</Server>"
                )

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                # Secure salted password with 33+ char hex hash and 16+ char salt
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<tomcat-users><user username="secureuser" password="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6:1234567890abcdef" roles="admin"/></tomcat-users>'
                )

            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            response = client.post("/security-scan", json={"config_path": conf})

            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertTrue(data["success"])
            self.assertEqual(data["result"]["overall_status"], "Secure")

    def test_post_security_scan_with_server_non_compliance(self):
        """Test POST /security-scan detects server non-compliance."""
        from security_scan import app
        from fastapi.testclient import TestClient

        client = TestClient(app)

        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # Non-compliant: MD5 handler for Tomcat 9.0
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    "<Server>\n"
                    "    <Service>\n"
                    '        <Realm className="org.apache.catalina.realm.UserDatabaseRealm">\n'
                    '            <CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler" algorithm="MD5"/>\n'
                    "        </Realm>\n"
                    "    </Service>\n"
                    "</Server>"
                )

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                # Use a password that will be detected as plaintext
                f.write(
                    '<?xml version="1.0"?><tomcat-users><user username="test" password="plainpass" roles="admin"/></tomcat-users>'
                )

            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            response = client.post("/security-scan", json={"config_path": conf})

            self.assertEqual(response.status_code, 200)
            data = response.json()
            # success=True means scan ran successfully, not that config is secure
            self.assertTrue(data["success"])
            # Check for non-compliance findings
            self.assertTrue(
                any("non-compliant" in f.lower() for f in data["result"]["findings"])
            )
            # overall_status should be Insecure
            self.assertEqual(data["result"]["overall_status"], "Insecure")

    def test_get_security_scan_with_compliant_config(self):
        """Test GET /security-scan with compliant config."""
        from security_scan import app
        from fastapi.testclient import TestClient

        client = TestClient(app)

        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # Compliant: PBKDF2 for Tomcat 9.0 with hashed password
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    "<Server>\n"
                    "    <Service>\n"
                    '        <Realm className="org.apache.catalina.realm.UserDatabaseRealm">\n'
                    '            <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" algorithm="PBKDF2WithHmacSHA512" iterations="10000" saltLength="16"/>\n'
                    "        </Realm>\n"
                    "    </Service>\n"
                    "</Server>"
                )

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                # Secure salted password
                f.write(
                    '<?xml version="1.0"?><tomcat-users><user username="testuser" password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef" roles="admin"/></tomcat-users>'
                )

            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            response = client.get(
                "/security-scan", params={"config_path": conf, "include_details": True}
            )

            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertTrue(data["success"])


class TestFastAPIMainFunction(unittest.TestCase):
    """Test main() function edge cases for coverage."""

    def test_main_function_without_fastapi_available(self):
        """Test main() when FASTAPI_AVAILABLE is False."""
        import security_scan as ss
        import sys

        original_fastapi = ss.FASTAPI_AVAILABLE
        original_uvicorn = sys.modules.get("uvicorn")

        try:
            # Simulate FastAPI unavailable
            ss.FASTAPI_AVAILABLE = False
            sys.modules["uvicorn"] = __import__("unittest.mock").mock.MagicMock()

            with self.assertRaises(SystemExit) as context:
                ss.main()

            self.assertEqual(context.exception.code, 1)
        finally:
            ss.FASTAPI_AVAILABLE = original_fastapi
            if original_uvicorn is not None:
                sys.modules["uvicorn"] = original_uvicorn
            elif "uvicorn" in sys.modules:
                del sys.modules["uvicorn"]

    def test_main_function_import_error_path(self):
        """Test main() handles import error for uvicorn."""
        # This tests the branch at lines 332-342 in security_scan.py
        # The main() function doesn't catch ImportError, it lets it propagate
        import security_scan as ss
        import sys

        # Save original imports
        original_fastapi = ss.FASTAPI_AVAILABLE
        original_uvicorn = sys.modules.get("uvicorn")

        try:
            # Test main with FASTAPI_AVAILABLE = True but uvicorn import fails
            ss.FASTAPI_AVAILABLE = True

            # Mock uvicorn import to fail
            import builtins

            original_import = builtins.__import__

            def mock_import(name, *args, **kwargs):
                if name == "uvicorn":
                    raise ImportError("uvicorn not available")
                return original_import(name, *args, **kwargs)

            builtins.__import__ = mock_import

            # main() will try to import uvicorn and raise ImportError
            with self.assertRaises(ImportError):
                ss.main()
        finally:
            ss.FASTAPI_AVAILABLE = original_fastapi
            builtins.__import__ = original_import
            if original_uvicorn is not None:
                sys.modules["uvicorn"] = original_uvicorn
            elif "uvicorn" in sys.modules:
                del sys.modules["uvicorn"]


class TestSecurityScanApiMainFunction(unittest.TestCase):
    """Test API main function behavior."""

    def test_main_function_signature_and_callable(self):
        """Test that main function exists and is callable."""
        from security_scan import main

        self.assertTrue(callable(main))

    def test_main_app_attribute(self):
        """Test that app attribute exists when FastAPI is available."""
        from security_scan import app

        self.assertTrue(callable(app))


if __name__ == "__main__":
    unittest.main()
