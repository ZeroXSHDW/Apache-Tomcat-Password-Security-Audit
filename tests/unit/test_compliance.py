"""Unit tests for Tomcat password/config compliance checking.

Tests the check_user_compliance and check_config_compliance functions
from CheckTomcatConfigUnix using the actual Python implementation.
"""
from __future__ import annotations

import sys
import os

# Import the actual functions from the source module
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src', 'unix', 'Audit', 'python'))
from CheckTomcatConfigUnix import check_user_compliance, check_config_compliance, ServerConfig, UserInfo


class TestCompliance:
    """Test compliance checking functions."""

    def test_check_config_compliance_no_credential_handler_70(self):
        """7.0 with no credential handler should be Non-compliant."""
        config = ServerConfig(credential_handler="None", algorithm="None", iterations=0, salt_length=0)
        user = UserInfo(username="test", password="hash:salt", roles="manager", password_type="Salted_PBKDF2", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_80_secure_pw(self):
        """8.0 with no credential handler but secure password should be Compliant."""
        config = ServerConfig(credential_handler="None", algorithm="None", iterations=0, salt_length=0)
        user = UserInfo(username="test", password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef", roles="manager", password_type="Salted_PBKDF2", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("8.0", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_80_insecure_pw(self):
        """8.0 with no credential handler and insecure password should be Non-compliant."""
        config = ServerConfig(credential_handler="None", algorithm="None", iterations=0, salt_length=0)
        user = UserInfo(username="test", password="plainpass", roles="manager", password_type="Plaintext", is_secure=False, compliance_status="Non-compliant")
        result = check_config_compliance("8.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_90(self):
        """9.0 with no credential handler should be Non-compliant regardless of password security."""
        config = ServerConfig(credential_handler="None", algorithm="None", iterations=0, salt_length=0)
        user = UserInfo(username="test", password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef", roles="manager", password_type="Salted_PBKDF2", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("9.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_100(self):
        """10.0 with no credential handler should be Non-compliant regardless of password security."""
        config = ServerConfig(credential_handler="None", algorithm="None", iterations=0, salt_length=0)
        user = UserInfo(username="test", password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef", roles="manager", password_type="Salted_PBKDF2", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("10.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_no_credential_handler_101(self):
        """10.1 with no credential handler should be Non-compliant regardless of password security."""
        config = ServerConfig(credential_handler="None", algorithm="None", iterations=0, salt_length=0)
        user = UserInfo(username="test", password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef", roles="manager", password_type="Salted_PBKDF2", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("10.1", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_message_digest_70_md5(self):
        """7.0 with MessageDigestCredentialHandler using MD5 should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="MD5", iterations=10000, salt_length=16
        )
        user = UserInfo(username="test", password="hash", roles="manager", password_type="Hashed_MD5", is_secure=False, compliance_status="Non-compliant")
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_message_digest_70_sha256(self):
        """7.0 with MessageDigestCredentialHandler using SHA-256 and proper iterations should be Compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256", iterations=10000, salt_length=16
        )
        user = UserInfo(username="test", password="hash", roles="manager", password_type="Hashed_SHA256", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("7.0", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_message_digest_70_sha256_low_iterations(self):
        """7.0 with SHA-256 but low iterations should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256", iterations=100, salt_length=16
        )
        user = UserInfo(username="test", password="hash", roles="manager", password_type="Hashed_SHA256", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_message_digest_70_sha256_low_salt(self):
        """7.0 with SHA-256 but low salt length should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256", iterations=10000, salt_length=4
        )
        user = UserInfo(username="test", password="hash", roles="manager", password_type="Hashed_SHA256", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("7.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_85_compliant_sha512(self):
        """8.5 with MessageDigestCredentialHandler using SHA-512 and proper iterations should be Compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512", iterations=10000, salt_length=16
        )
        user = UserInfo(username="test", password="hash", roles="manager", password_type="Hashed_SHA512", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("8.5", config, user)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_config_compliance_85_non_compliant_sha256(self):
        """8.5 with SHA-256 should be Non-compliant (8.5 requires SHA-512)."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256", iterations=10000, salt_length=16
        )
        user = UserInfo(username="test", password="hash", roles="manager", password_type="Hashed_SHA256", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("8.5", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_90_secret_key_handler(self):
        """9.0 with MessageDigestCredentialHandler using SHA-256 should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-256", iterations=10000, salt_length=16
        )
        user = UserInfo(username="test", password="hash", roles="manager", password_type="Hashed_SHA256", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("9.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_config_compliance_message_digest_90_sha512(self):
        """9.0 with MessageDigestCredentialHandler using SHA-512 should be Non-compliant."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="SHA-512", iterations=10000, salt_length=16
        )
        user = UserInfo(username="test", password="hash", roles="manager", password_type="Hashed_SHA512", is_secure=True, compliance_status="Non-compliant")
        result = check_config_compliance("9.0", config, user)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_plaintext(self):
        """Plaintext password should be Non-compliant for all versions."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-256", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="plainpass", roles="manager", password_type="Plaintext", is_secure=False, compliance_status="Non-compliant")
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", f"Version {version}: Expected Non-compliant, got {result}"

    def test_check_user_compliance_hashed_md5(self):
        """Hashed_MD5 password should be Non-compliant for all versions."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-256", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="5ebe2294ecd0e0f08eab7690d2a6ee69", roles="manager", password_type="Hashed_MD5", is_secure=False, compliance_status="Non-compliant")
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", f"Version {version}: Expected Non-compliant, got {result}"

    def test_check_user_compliance_salted_md5(self):
        """Salted_MD5 password should be Non-compliant for all versions."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-256", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="8208b5051cdd2b35cfba7f0b70b57e7f:1234567890abcdef", roles="manager", password_type="Salted_MD5", is_secure=False, compliance_status="Non-compliant")
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", f"Version {version}: Expected Non-compliant, got {result}"

    def test_check_user_compliance_hashed_sha1(self):
        """Hashed_SHA1 password should be Non-compliant for all versions."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-256", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="e5e9fa1ba31ecd1ae84f75caaa474f3a663f05f4", roles="manager", password_type="Hashed_SHA1", is_secure=False, compliance_status="Non-compliant")
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", f"Version {version}: Expected Non-compliant, got {result}"

    def test_check_user_compliance_hashed_sha256_70(self):
        """Hashed_SHA256 password should be Compliant for Tomcat 7.0."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-256", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774", roles="manager", password_type="Hashed_SHA256", is_secure=True, compliance_status="Non-compliant")
        result = check_user_compliance("7.0", user, config)
        assert result == "Compliant", f"Expected Compliant, got {result}"

    def test_check_user_compliance_hashed_sha256_80_85(self):
        """Hashed_SHA256 password should be Non-compliant for Tomcat 8.0/8.5."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-256", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774", roles="manager", password_type="Hashed_SHA256", is_secure=True, compliance_status="Non-compliant")
        for version in ["8.0", "8.5"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", f"Version {version}: Expected Non-compliant, got {result}"

    def test_check_user_compliance_hashed_sha256_90_plus(self):
        """Hashed_SHA256 password should be Non-compliant for Tomcat 9.0+."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-256", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774", roles="manager", password_type="Hashed_SHA256", is_secure=True, compliance_status="Non-compliant")
        for version in ["9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", f"Version {version}: Expected Non-compliant, got {result}"

    def test_check_user_compliance_hashed_sha512_70(self):
        """Hashed_SHA512 password should be Non-compliant for Tomcat 7.0."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-512", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="a" * 128, roles="manager", password_type="Hashed_SHA512", is_secure=True, compliance_status="Non-compliant")
        result = check_user_compliance("7.0", user, config)
        assert result == "Non-compliant", f"Expected Non-compliant, got {result}"

    def test_check_user_compliance_hashed_sha512_80_85(self):
        """Hashed_SHA512 password with SHA-512 algorithm and proper iterations should be Compliant for 8.0/8.5."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-512", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="a" * 128, roles="manager", password_type="Hashed_SHA512", is_secure=True, compliance_status="Non-compliant")
        for version in ["8.0", "8.5"]:
            result = check_user_compliance(version, user, config)
            assert result == "Compliant", f"Version {version}: Expected Compliant, got {result}"

    def test_check_user_compliance_hashed_sha512_90_plus(self):
        """Hashed_SHA512 password should be Non-compliant for Tomcat 9.0+."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-512", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="a" * 128, roles="manager", password_type="Hashed_SHA512", is_secure=True, compliance_status="Non-compliant")
        for version in ["9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", f"Version {version}: Expected Non-compliant, got {result}"

    def test_check_user_compliance_salted_pbkdf2_80_85(self):
        """Salted_PBKDF2 password with SHA-512 algorithm and proper iterations should be Compliant for 8.0/8.5."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-512", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef", roles="manager", password_type="Salted_PBKDF2", is_secure=True, compliance_status="Non-compliant")
        for version in ["8.0", "8.5"]:
            result = check_user_compliance(version, user, config)
            assert result == "Compliant", f"Version {version}: Expected Compliant, got {result}"

    def test_check_user_compliance_salted_pbkdf2_90_plus_secret_key(self):
        """Salted_PBKDF2 password with SecretKeyCredentialHandler should be Compliant for 9.0+."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.SecretKeyCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512", iterations=10000, salt_length=16
        )
        user = UserInfo(username="test", password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef", roles="manager", password_type="Salted_PBKDF2", is_secure=True, compliance_status="Non-compliant")
        for version in ["9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Compliant", f"Version {version}: Expected Compliant, got {result}"

    def test_check_user_compliance_salted_pbkdf2_90_plus_wrong_handler(self):
        """Salted_PBKDF2 password with MessageDigestCredentialHandler should be Non-compliant for 9.0+."""
        config = ServerConfig(
            credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler",
            algorithm="PBKDF2WithHmacSHA512", iterations=10000, salt_length=16
        )
        user = UserInfo(username="test", password="4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef", roles="manager", password_type="Salted_PBKDF2", is_secure=True, compliance_status="Non-compliant")
        for version in ["9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", f"Version {version}: Expected Non-compliant, got {result}"

    def test_check_user_compliance_unknown_password_type(self):
        """Unknown password type should be Non-compliant."""
        config = ServerConfig(credential_handler="org.apache.catalina.realm.MessageDigestCredentialHandler", algorithm="SHA-256", iterations=10000, salt_length=16)
        user = UserInfo(username="test", password="unknown_password", roles="manager", password_type="Unknown", is_secure=False, compliance_status="Non-compliant")
        for version in ["7.0", "8.0", "8.5", "9.0", "10.0", "10.1"]:
            result = check_user_compliance(version, user, config)
            assert result == "Non-compliant", f"Version {version}: Expected Non-compliant, got {result}"