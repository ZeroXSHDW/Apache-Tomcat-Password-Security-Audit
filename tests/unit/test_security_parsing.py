"""Unit tests for parser hardening and version mapping edge cases.

Covers critical paths that were previously untested:
- map_full_version: full "X.Y.Z" -> supported "X.Y" family mapping
- _parse_positive_int: malformed XML attribute handling
- _parse_xml_file: rejection of XML entity declarations (XXE / billion laughs)
- parse_server_xml / parse_users_xml: malformed and hostile XML inputs
- audit_tomcat_config: end-to-end audit over a synthetic Tomcat tree
"""

from __future__ import annotations

import csv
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

import CheckTomcatConfigUnix as audit

# Import shared helper from conftest.py to avoid duplicate definitions
from conftest import _cleanup_tree  # noqa: F401 - Imported via pytest, added for explicit access


class TestMapFullVersion(unittest.TestCase):
    """Test full-version -> family mapping."""

    def test_common_full_versions(self) -> None:
        cases = {
            "7.0.109": "7.0",
            "8.0.53": "8.0",
            "8.5.99": "8.5",
            "9.0.85": "9.0",
            "10.0.27": "10.0",
            "10.1.42": "10.1",
        }
        for full, expected in cases.items():
            self.assertEqual(audit.map_full_version(full), expected, full)

    def test_two_component_version(self) -> None:
        self.assertEqual(audit.map_full_version("9.0"), "9.0")
        self.assertEqual(audit.map_full_version("10.1"), "10.1")

    def test_unsupported_version_returns_none(self) -> None:
        self.assertIsNone(audit.map_full_version("11.0.0"))
        self.assertIsNone(audit.map_full_version("6.0.53"))

    def test_garbage_returns_none(self) -> None:
        for value in ("", "9", "abc", "9.x.1", "v9.0.1"):
            self.assertIsNone(audit.map_full_version(value), value)


class TestParsePositiveInt(unittest.TestCase):
    """Test malformed XML attribute parsing never crashes."""

    def test_valid_values(self) -> None:
        self.assertEqual(audit._parse_positive_int("10000"), 10000)
        self.assertEqual(audit._parse_positive_int("  16  "), 16)

    def test_invalid_values_default_to_zero(self) -> None:
        for value in (None, "", "abc", "-5", "0", "10.5", "1e4"):
            self.assertEqual(audit._parse_positive_int(value), 0, repr(value))


class TestSecureXmlParsing(unittest.TestCase):
    """Test rejection of XML entity declarations (XXE / billion laughs)."""

    BILLION_LAUGHS = (
        '<?xml version="1.0"?>\n'
        "<!DOCTYPE lolz [\n"
        '  <!ENTITY lol "lol">\n'
        '  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n'
        "]>\n"
        "<Server><Service/></Server>"
    )

    def _write(self, content: str) -> str:
        tmp = tempfile.mkdtemp()
        self.addCleanup(_cleanup_tree, tmp)
        path = os.path.join(tmp, "server.xml")
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def test_entity_declaration_rejected(self) -> None:
        path = self._write(self.BILLION_LAUGHS)
        config = audit.parse_server_xml(path)
        # Malformed/hostile input must fall back to safe defaults, not crash.
        self.assertEqual(config.credential_handler, "None")
        self.assertEqual(config.algorithm, "None")

    def test_users_xml_entity_declaration_rejected(self) -> None:
        path = self._write(
            self.BILLION_LAUGHS.replace("<Server><Service/>", "<tomcat-users/>")
        )
        self.assertEqual(audit.parse_users_xml(path), [])

    def test_plain_doctype_without_entities_is_accepted(self) -> None:
        path = self._write(
            '<?xml version="1.0"?>\n<!DOCTYPE Server>\n<Server><Service/></Server>'
        )
        config = audit.parse_server_xml(path)
        self.assertEqual(config.credential_handler, "None")

    def test_malformed_xml_returns_defaults(self) -> None:
        config = audit.parse_server_xml(self._write("<Server><Service></Server>"))
        self.assertEqual(config.credential_handler, "None")

    def test_users_xml_malformed_returns_empty(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(_cleanup_tree, tmp)
        path = os.path.join(tmp, "tomcat-users.xml")
        with open(path, "w", encoding="utf-8") as f:
            f.write("<tomcat-users><user username='a'></tomcat-users>")
        self.assertEqual(audit.parse_users_xml(path), [])

    def test_missing_files_are_reported_not_fatal(self) -> None:
        self.assertEqual(
            audit.parse_server_xml("/no/such/server.xml").credential_handler, "None"
        )
        self.assertEqual(audit.parse_users_xml("/no/such/tomcat-users.xml"), [])

    def test_unreadable_file_degrades_to_defaults(self) -> None:
        """A directory path or unreadable file must not crash the audit."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(_cleanup_tree, tmp)

        # A directory exists but cannot be parsed as XML: open(path, "rb")
        # raises IsADirectoryError (an OSError subclass).
        dir_path = os.path.join(tmp, "server.xml")
        os.makedirs(dir_path)
        config = audit.parse_server_xml(dir_path)
        self.assertEqual(config.credential_handler, "None")
        self.assertEqual(config.algorithm, "None")

        users_dir = os.path.join(tmp, "tomcat-users.xml")
        os.makedirs(users_dir)
        self.assertEqual(audit.parse_users_xml(users_dir), [])


class TestAuditTomcatConfigEndToEnd(unittest.TestCase):
    """Run the full audit over synthetic Tomcat trees (no install needed)."""

    SERVER_XML_TEMPLATE = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<Server>\n"
        "  <Service>\n"
        '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">\n'
        "      <CredentialHandler\n"
        '        className="{handler}"\n'
        '        algorithm="{algorithm}"\n'
        '        iterations="{iterations}"\n'
        '        saltLength="{salt_length}"/>\n'
        "    </Realm>\n"
        "  </Service>\n"
        "</Server>"
    )

    PBKDF2_PASSWORD = "4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef"

    def _build_tree(
        self, server_xml: str, users_xml: str, home_name: str = "apache-tomcat-9.0.85"
    ) -> str:
        tmp = tempfile.mkdtemp()
        self.addCleanup(_cleanup_tree, tmp)
        home = os.path.join(tmp, home_name)
        conf = os.path.join(home, "conf")
        os.makedirs(conf)
        with open(os.path.join(conf, "server.xml"), "w", encoding="utf-8") as f:
            f.write(server_xml)
        with open(os.path.join(conf, "tomcat-users.xml"), "w", encoding="utf-8") as f:
            f.write(users_xml)
        return conf

    def _compliant_90_tree(self) -> str:
        server_xml = self.SERVER_XML_TEMPLATE.format(
            handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512",
            iterations="10000",
            salt_length="16",
        )
        users_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<tomcat-users xmlns="http://tomcat.apache.org/xml">\n'
            f'  <user username="svc_auditor" password="{self.PBKDF2_PASSWORD}" roles="manager-gui"/>\n'
            "</tomcat-users>"
        )
        return self._build_tree(server_xml, users_xml)

    def test_compliant_90_tree_is_secure(self) -> None:
        conf = self._compliant_90_tree()
        self.assertTrue(audit.audit_tomcat_config(conf))

    def test_plaintext_password_is_insecure(self) -> None:
        server_xml = self.SERVER_XML_TEMPLATE.format(
            handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512",
            iterations="10000",
            salt_length="16",
        )
        users_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<tomcat-users>\n"
            '  <user username="admin" password="changeme" roles="manager-gui"/>\n'
            "</tomcat-users>"
        )
        self.assertFalse(
            audit.audit_tomcat_config(self._build_tree(server_xml, users_xml))
        )

    def test_weak_iterations_is_insecure(self) -> None:
        server_xml = self.SERVER_XML_TEMPLATE.format(
            handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512",
            iterations="100",
            salt_length="16",
        )
        users_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<tomcat-users><user username="admin" password="{self.PBKDF2_PASSWORD}" roles="manager-gui"/></tomcat-users>'
        )
        self.assertFalse(
            audit.audit_tomcat_config(self._build_tree(server_xml, users_xml))
        )

    def test_unknown_version_returns_false(self) -> None:
        conf = self._build_tree(
            self.SERVER_XML_TEMPLATE.format(
                handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
                algorithm="PBKDF2WithHmacSHA512",
                iterations="10000",
                salt_length="16",
            ),
            "<?xml version='1.0'?><tomcat-users/>",
            home_name="some-random-app",
        )
        self.assertFalse(audit.audit_tomcat_config(conf))

    def test_hyphenated_install_dir_version_detected(self) -> None:
        """The most common layout (apache-tomcat-9.0.85) must be detected."""
        conf = self._compliant_90_tree()
        home = os.path.dirname(conf)
        self.assertEqual(audit.detect_tomcat_version(home), "9.0")

    def test_underscored_install_dir_version_detected(self) -> None:
        conf = self._compliant_90_tree()
        home = os.path.dirname(conf)
        renamed = os.path.join(os.path.dirname(home), "tomcat_10.1.0")
        os.rename(home, renamed)
        self.assertEqual(audit.detect_tomcat_version(renamed), "10.1")


class TestCsvLogSecurity(unittest.TestCase):
    """The CSV log lives in /tmp and must not follow symlinks."""

    def test_symlinked_log_file_is_refused(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(_cleanup_tree, tmp)
        target = os.path.join(tmp, "victim.txt")
        with open(target, "w", encoding="utf-8") as f:
            f.write("do not touch\n")

        link = os.path.join(tmp, "TomcatManager.csv")
        os.symlink(target, link)

        original = audit.LOG_FILE
        audit.LOG_FILE = link
        try:
            audit.write_csv_log("should not be written")
            with open(target, encoding="utf-8") as f:
                self.assertEqual(f.read(), "do not touch\n")
        finally:
            audit.LOG_FILE = original

    def test_message_with_commas_stays_single_field(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(_cleanup_tree, tmp)
        log_file = os.path.join(tmp, "TomcatManager.csv")

        original = audit.LOG_FILE
        audit.LOG_FILE = log_file
        try:
            audit.write_csv_log("audit, with, commas")
            with open(log_file, encoding="utf-8") as f:
                lines = f.read().strip().split("\n")
            self.assertEqual(len(lines), 2)  # header + one record
            record = next(csv.reader(lines[1:]))
            # Timestamp is field 0; the message with embedded commas must
            # remain a single quoted field.
            self.assertEqual(len(record), 2)
            self.assertEqual(record[1], "audit, with, commas")
        finally:
            audit.LOG_FILE = original

    def test_unopenable_log_file_is_not_fatal(self) -> None:
        """An OSError while opening the log must be logged, never raised."""
        original = audit.LOG_FILE
        audit.LOG_FILE = "/nonexistent/directory/TomcatManager.csv"
        try:
            # Must not raise even though the directory does not exist.
            audit.write_csv_log("should not crash the audit")
        finally:
            audit.LOG_FILE = original

    def test_fstat_on_empty_file(self) -> None:
        """Test that f.tell() returns 0 for a new empty file and header is written."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(_cleanup_tree, tmp)
        log_file = os.path.join(tmp, "empty_test.csv")

        # Create an empty file that will be opened with "a" mode
        open(log_file, "w").close()

        original = audit.LOG_FILE
        audit.LOG_FILE = log_file
        try:
            audit.write_csv_log("test message")
            with open(log_file, encoding="utf-8") as f:
                content = f.read()
            self.assertIn("Timestamp,Message", content)
            self.assertIn("test message", content)
        finally:
            audit.LOG_FILE = original


if __name__ == "__main__":
    unittest.main()
