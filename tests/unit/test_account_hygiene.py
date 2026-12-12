"""Unit tests for tomcat-users.xml account hygiene checks.

Covers account findings beyond password strength (CIS Apache Tomcat
Benchmark, "default users" guidance):
- find_duplicate_usernames: repeated <user username="..."> entries make
  the credential database ambiguous and must fail the audit
- find_default_accounts: stock Tomcat accounts (tomcat, admin, manager,
  role1, both) must be flagged even when their password is a strong hash
- audit_tomcat_config: end-to-end behavior over synthetic Tomcat trees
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

import CheckTomcatConfigUnix as audit

# Import shared helper from conftest.py to avoid duplicate definitions
from conftest import _cleanup_tree  # noqa: F401 - Imported via pytest, added for explicit access


def _user(username: str, password: str, roles: str = "tomcat") -> audit.UserInfo:
    user = audit.UserInfo(username=username, password=password, roles=roles)
    user.password_type, user.is_secure = audit.detect_password_type(password)
    return user


class TestFindDuplicateUsernames(unittest.TestCase):
    """find_duplicate_usernames reports exact, case-sensitive repeats."""

    def test_no_users(self) -> None:
        self.assertEqual(audit.find_duplicate_usernames([]), [])

    def test_unique_usernames(self) -> None:
        users = [_user("ops", "changeme"), _user("deploy", "changeme")]
        self.assertEqual(audit.find_duplicate_usernames(users), [])

    def test_duplicate_detected(self) -> None:
        users = [_user("ops", "changeme"), _user("ops", "otherpass")]
        self.assertEqual(audit.find_duplicate_usernames(users), ["ops"])

    def test_case_sensitive_usernames_are_distinct(self) -> None:
        # Tomcat usernames are case-sensitive; Admin != admin is not a dup.
        users = [_user("Admin", "changeme"), _user("admin", "otherpass")]
        self.assertEqual(audit.find_duplicate_usernames(users), [])

    def test_multiple_duplicates_sorted(self) -> None:
        users = [
            _user("zeta", "changeme"),
            _user("alpha", "changeme"),
            _user("zeta", "otherpass"),
            _user("alpha", "thirdpass"),
        ]
        self.assertEqual(audit.find_duplicate_usernames(users), ["alpha", "zeta"])

    def test_triple_occurrence_reported_once(self) -> None:
        users = [_user("ops", "a"), _user("ops", "b"), _user("ops", "c")]
        self.assertEqual(audit.find_duplicate_usernames(users), ["ops"])


class TestFindDefaultAccounts(unittest.TestCase):
    """find_default_accounts flags stock Tomcat accounts by username."""

    def test_no_users(self) -> None:
        self.assertEqual(audit.find_default_accounts([]), [])

    def test_default_username_flagged_with_strong_hash(self) -> None:
        # Even a fully compliant PBKDF2 password does not redeem the
        # stock "tomcat" account: the account itself must be removed.
        strong_hash = "4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef"
        users = [_user("tomcat", strong_hash)]
        self.assertEqual(audit.find_default_accounts(users), ["tomcat"])

    def test_every_default_username_flagged(self) -> None:
        strong_hash = "4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef"
        users = [
            _user(name, strong_hash)
            for name in ("admin", "both", "manager", "role1", "tomcat")
        ]
        self.assertEqual(
            audit.find_default_accounts(users),
            ["admin", "both", "manager", "role1", "tomcat"],
        )

    def test_case_insensitive_match(self) -> None:
        users = [_user("TOMCAT", "changeme")]
        self.assertEqual(audit.find_default_accounts(users), ["TOMCAT"])

    def test_renamed_user_not_flagged(self) -> None:
        users = [_user("deploy", "changeme"), _user("svc-tomcat-ops", "changeme")]
        self.assertEqual(audit.find_default_accounts(users), [])

    def test_duplicates_reported_once(self) -> None:
        users = [_user("admin", "a"), _user("admin", "b")]
        self.assertEqual(audit.find_default_accounts(users), ["admin"])


class TestAuditAccountHygieneEndToEnd(unittest.TestCase):
    """Run the full audit over synthetic Tomcat trees (no install needed)."""

    SERVER_XML_TEMPLATE = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<Server>\n"
        "  <Service>\n"
        '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">\n'
        "      <CredentialHandler\n"
        '        className="org.apache.catalina.realm.SecretKeyCredentialHandler"\n'
        '        algorithm="PBKDF2WithHmacSHA512"\n'
        '        iterations="10000"\n'
        '        saltLength="16"/>\n'
        "    </Realm>\n"
        "  </Service>\n"
        "</Server>"
    )

    PBKDF2_PASSWORD = "4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef"

    def _build_tree(self, users_xml: str) -> str:
        tmp = tempfile.mkdtemp()
        self.addCleanup(_cleanup_tree, tmp)
        conf = os.path.join(tmp, "apache-tomcat-9.0.85", "conf")
        os.makedirs(conf)
        with open(os.path.join(conf, "server.xml"), "w", encoding="utf-8") as f:
            f.write(self.SERVER_XML_TEMPLATE)
        with open(os.path.join(conf, "tomcat-users.xml"), "w", encoding="utf-8") as f:
            f.write(users_xml)
        return conf

    def _strong_users_xml(self, *user_lines: str) -> str:
        body = "\n".join(user_lines)
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<tomcat-users>\n"
            f"{body}\n"
            "</tomcat-users>"
        )

    def _strong_user_line(self, username: str) -> str:
        return (
            f'  <user username="{username}" '
            f'password="{self.PBKDF2_PASSWORD}" roles="tomcat"/>'
        )

    def test_duplicate_users_fail_audit(self) -> None:
        conf = self._build_tree(
            self._strong_users_xml(
                self._strong_user_line("ops"), self._strong_user_line("ops")
            )
        )
        self.assertFalse(audit.audit_tomcat_config(conf))

    def test_default_user_fails_audit_despite_strong_hash(self) -> None:
        conf = self._build_tree(
            self._strong_users_xml(self._strong_user_line("tomcat"))
        )
        self.assertFalse(audit.audit_tomcat_config(conf))

    def test_renamed_users_pass_audit(self) -> None:
        conf = self._build_tree(
            self._strong_users_xml(
                self._strong_user_line("deploy"), self._strong_user_line("svc-ops")
            )
        )
        self.assertTrue(audit.audit_tomcat_config(conf))


if __name__ == "__main__":
    unittest.main()
