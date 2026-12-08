"""Unit tests for Tomcat password/config compliance checking.

Tests the check_user_compliance and check_config_compliance functions
from CheckTomcatConfigUnix using the actual Python implementation.
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(__file__), "..", "..", "src", "unix", "Audit", "python"
    ),
)
from CheckTomcatConfigUnix import (
    ServerConfig,
    UserInfo,
    check_config_compliance,
    check_user_compliance,
    detect_password_type,
)


class TestCompliance:
    """Test compliance checking functions."""

    def test_check_config_compliance_no_credential_handler_70(self):
        """7.0 with no credential handler should be Non-compliant."""
        config = ServerConfig(
            credential_handler="None", algorithm="None", iterations=0, salt_length=0
        )
        user = UserInfo(
            username="test",
            password="hash:salt",
            roles="manager",
            password_type="Salted_PBKDF2",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_80_secure_pw(self):
        """8.0 with no credential handler but secure password should be Compliant."""
        config = ServerConfig(
            credential_handler="None", algorithm="None", iterations=0, salt_length=0
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="manager",
            password_type="Salted_PBKDF2",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("8.0", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_80_insecure_pw(self):
        """8.0 with no credential handler and insecure password should be Non-compliant."""
        config = ServerConfig(
            credential_handler="None", algorithm="None", iterations=0, salt_length=0
        )
        user = UserInfo(
            username="test",
            password="plainpass",
            roles="manager",
            password_type="Plaintext",
            is_secure=False,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("8.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_90(self):
        """9.0 with no credential handler should be Non-compliant regardless of password security."""
        config = ServerConfig(
            credential_handler="None", algorithm="None", iterations=0, salt_length=0
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="manager",
            password_type="Salted_PBKDF2",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("9.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_100(self):
        """10.0 with no credential handler should be Non-compliant regardless of password security."""
        config = ServerConfig(
            credential_handler="None", algorithm="None", iterations=0, salt_length=0
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="manager",
            password_type="Salted_PBKDF2",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("10.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_101(self):
        """10.1 with no credential handler should be Non-compliant regardless of password security."""
        config = ServerConfig(
            credential_handler="None", algorithm="None", iterations=0, salt_length=0
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="manager",
            password_type="Salted_PBKDF2",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("10.1", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_message_digest_70_md5(self):
        """7.0 with MessageDigestCredentialHandler using MD5 should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="MD5",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="hash",
            roles="manager",
            password_type="Hashed_MD5",
            is_secure=False,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_message_digest_70_sha256(self):
        """7.0 with MessageDigestCredentialHandler using SHA-256 and proper iterations should be Compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="hash",
            roles="manager",
            password_type="Hashed_SHA256",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("7.0", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_message_digest_70_sha256_low_iterations(self):
        """7.0 with SHA-256 but low iterations should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=100,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="hash",
            roles="manager",
            password_type="Hashed_SHA256",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_message_digest_70_sha256_low_salt(self):
        """7.0 with SHA-256 but low salt length should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=4,
        )
        user = UserInfo(
            username="test",
            password="hash",
            roles="manager",
            password_type="Hashed_SHA256",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_85_compliant_sha512(self):
        """8.5 with MessageDigestCredentialHandler using SHA-512 and proper iterations should be Compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="hash",
            roles="manager",
            password_type="Hashed_SHA512",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("8.5", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_85_non_compliant_sha256(self):
        """8.5 with SHA-256 should be Non-compliant (8.5 requires SHA-512)."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="hash",
            roles="manager",
            password_type="Hashed_SHA256",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("8.5", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_90_secret_key_handler(self):
        """9.0 with MessageDigestCredentialHandler using SHA-256 should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="hash",
            roles="manager",
            password_type="Hashed_SHA256",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("9.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_message_digest_90_sha512(self):
        """9.0 with MessageDigestCredentialHandler using SHA-512 should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="hash",
            roles="manager",
            password_type="Hashed_SHA512",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_config_compliance("9.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_plaintext(self):
        """Plaintext password should be Non-compliant for all versions."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="plainpass",
            roles="manager",
            password_type="Plaintext",
            is_secure=False,
            compliance_status="Non-compliant",
        )
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", (
                f"Version {version}: Expected Non-compliant, got {result}"
            )

    def test_check_user_compliance_hashed_md5(self):
        """Hashed_MD5 password should be Non-compliant for all versions."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="5ebe2294ecd0e0f08eab7690d2a6ee69",
            roles="manager",
            password_type="Hashed_MD5",
            is_secure=False,
            compliance_status="Non-compliant",
        )
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", (
                f"Version {version}: Expected Non-compliant, got {result}"
            )

    def test_check_user_compliance_salted_md5(self):
        """Salted_MD5 password should be Non-compliant for all versions."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="8208b5051cdd2b35cfba7f0b70b57e7f:1234567890abcdef",
            roles="manager",
            password_type="Salted_MD5",
            is_secure=False,
            compliance_status="Non-compliant",
        )
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", (
                f"Version {version}: Expected Non-compliant, got {result}"
            )

    def test_check_user_compliance_hashed_sha1(self):
        """Hashed_SHA1 password should be Non-compliant for all versions."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="e5e9fa1ba31ecd1ae84f75caaa474f3a663f05f4",
            roles="manager",
            password_type="Hashed_SHA1",
            is_secure=False,
            compliance_status="Non-compliant",
        )
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", (
                f"Version {version}: Expected Non-compliant, got {result}"
            )

    def test_check_user_compliance_hashed_sha256_70(self):
        """Hashed_SHA256 password should be Compliant for Tomcat 7.0."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774",
            roles="manager",
            password_type="Hashed_SHA256",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_user_compliance("7.0", user, config)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_user_compliance_hashed_sha256_80_85(self):
        """Hashed_SHA256 password should be Non-compliant for Tomcat 8.0/8.5."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774",
            roles="manager",
            password_type="Hashed_SHA256",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        for version in ["8.0", "8.5"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", (
                f"Version {version}: Expected Non-compliant, got {result}"
            )

    def test_check_user_compliance_hashed_sha256_90_plus(self):
        """Hashed_SHA256 password should be Non-compliant for Tomcat 9.0+."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774",
            roles="manager",
            password_type="Hashed_SHA256",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        for version in ["9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", (
                f"Version {version}: Expected Non-compliant, got {result}"
            )

    def test_check_user_compliance_hashed_sha512_70(self):
        """Hashed_SHA512 password should be Non-compliant for Tomcat 7.0."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="a" * 128,
            roles="manager",
            password_type="Hashed_SHA512",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_user_compliance("7.0", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_hashed_sha512_80_85_with_salt(self):
        """Hashed_SHA512 password with SHA-512 algorithm, proper iterations AND salt should be Compliant for 8.0/8.5."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="a" * 128,
            roles="manager",
            password_type="Hashed_SHA512",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_user_compliance("8.0", user, config)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_user_compliance_hashed_sha512_80_85_insufficient_salt(self):
        """Hashed_SHA512 password with insufficient salt should be Non-compliant for 8.0/8.5."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=4,
        )
        user = UserInfo(
            username="test",
            password="a" * 128,
            roles="manager",
            password_type="Hashed_SHA512",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_user_compliance("8.5", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_salted_pbkdf2_80_85_with_salt(self):
        """Salted_PBKDF2 password with SHA-512 algorithm, proper iterations AND salt should be Compliant for 8.0/8.5."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="manager",
            password_type="Salted_PBKDF2",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_user_compliance("8.5", user, config)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_user_compliance_salted_pbkdf2_80_85_insufficient_salt(self):
        """Salted_PBKDF2 password with insufficient salt should be Non-compliant for 8.0/8.5."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=4,
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234",
            roles="manager",
            password_type="Salted_PBKDF2",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_user_compliance("8.0", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_salted_pbkdf2_80_85_wrong_algorithm(self):
        """Salted_PBKDF2 password with no credential handler should be Non-compliant for 8.0/8.5."""
        config = ServerConfig(
            credential_handler="None",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="manager",
            password_type="Salted_PBKDF2",
            is_secure=True,
            compliance_status="Non-compliant",
        )
        result = check_user_compliance("8.5", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_unknown_password_type(self):
        """Unknown password type should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="unknown_password",
            roles="manager",
            password_type="Unknown",
            is_secure=False,
            compliance_status="Non-compliant",
        )
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", (
                f"Version {version}: Expected Non-compliant, got {result}"
            )

    # New comprehensive compliance tests
    def test_check_config_compliance_70_sha256_proper_salt(self):
        """7.0 with SHA-256, proper iterations and salt should be Compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("7.0", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_70_no_handler(self):
        """7.0 with no credential handler should be Non-compliant."""
        config = ServerConfig()
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_80_sha512_proper(self):
        """8.0 with SHA-512, proper iterations and salt should be Compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("8.0", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_80_sha256_wrong_algorithm(self):
        """8.0 with SHA-256 should be Non-compliant (8.0 requires SHA-512)."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("8.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_90_pbkdf2_proper(self):
        """9.0 with PBKDF2 handler should be Compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("9.0", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_90_wrong_handler(self):
        """9.0 with MessageDigestCredentialHandler should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("9.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_100_pbkdf2_proper(self):
        """10.0 with PBKDF2 handler should be Compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("10.0", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_101_pbkdf2_proper(self):
        """10.1 with PBKDF2 handler should be Compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("10.1", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_unknown_version(self):
        """Unknown Tomcat version should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("11.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_insufficient_iterations(self):
        """Config with insufficient iterations should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=100,
            salt_length=16,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_insufficient_salt(self):
        """Config with insufficient salt length should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=4,
        )
        user = UserInfo(username="test", password="x", roles="r")
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_70_sha256_user_compliant(self):
        """Test 7.0 user with SHA-256 password is compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774",
            roles="r",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("7.0", user, config)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_user_compliance_70_md5_user_non_compliant(self):
        """Test 7.0 user with MD5 password is non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test", password="5ebe2294ecd0e0f08eab7690d2a6ee69", roles="r"
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("7.0", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_80_sha256_user_non_compliant(self):
        """Test 8.0 user with SHA-256 password is non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774",
            roles="r",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("8.0", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_90_pbkdf2_user_compliant(self):
        """Test 9.0 user with PBKDF2 password is compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="r",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("9.0", user, config)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_user_compliance_90_sha256_user_non_compliant(self):
        """Test 9.0 user with SHA-256 password is non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774",
            roles="r",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("9.0", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_85_sha512_user_compliant(self):
        """Test 8.5 user with SHA-512 password is compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="eede1e3b1840e3a3c2283ff623e3db6b4d8abfad6bded83fd36f9db08e7c3f2c2df0b5b7e6c9c0d1ebfe7e3b3c3d8b0e7f9d0c1f7e6b4c3b2a1f0e9d8c7b6a5f",
            roles="r",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("8.5", user, config)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_user_compliance_85_sha512_user_non_compliant_no_handler(self):
        """Test 8.5 user with SHA-512 password but no credential handler."""
        config = ServerConfig()  # No handler configured
        user = UserInfo(
            username="test",
            password="eede1e3b1840e3a3c2283ff623e3db6b4d8abfad6bded83fd36f9db08e7c3f2c2df0b5b7e6c9c0d1ebfe7e3b3c3d8b0e7f9d0c1f7e6b4c3b2a1f0e9d8c7b6a5f",
            roles="r",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("8.5", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_100_sha256_user_non_compliant(self):
        """Test 10.0 user with SHA-256 password is non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774",
            roles="r",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("10.0", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_100_101_pbkdf2_user_compliant(self):
        """Test 10.0/10.1 user with PBKDF2 password is compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef",
            roles="r",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)

        result = check_user_compliance("10.0", user, config)
        assert result == "Compliant", f"Expected Compliant for 10.0, got {result}"

        result = check_user_compliance("10.1", user, config)
        assert result == "Compliant", f"Expected Compliant for 10.1, got {result}"

    def test_check_user_compliance_unknown_tomcat_version(self):
        """Test check_user_compliance with unknown Tomcat version returns Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774",
            roles="manager",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("11.0", user, config)  # Unknown version
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_empty_password(self):
        """Test check_user_compliance with empty password (Plaintext type)."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256",
            iterations=10000,
            salt_length=16,
        )
        user = UserInfo(
            username="test",
            password="",  # Empty password
            roles="manager",
        )
        user.password_type, user.is_secure = detect_password_type(user.password)
        result = check_user_compliance("9.0", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"


if __name__ == "__main__":
    unittest.main()
