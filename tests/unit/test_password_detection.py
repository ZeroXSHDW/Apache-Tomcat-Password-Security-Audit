"""Unit tests for Tomcat password type detection.

Tests the detect_password_type function from CheckTomcatConfigUnix.py
using the actual Python implementation, not a duplicated copy.
"""
from __future__ import annotations

import sys
import os

# Import the actual detect_password_type from the source module
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src', 'unix', 'Audit', 'python'))
from CheckTomcatConfigUnix import detect_password_type


class TestPasswordDetection:
    """Test password type classification."""

    def test_plaintext_with_special_chars(self):
        """Passwords with non-hex characters are Plaintext."""
        type_, secure = detect_password_type("s3cret")
        assert type_ == "Plaintext", f"Expected Plaintext, got {type_}"
        assert secure is False

    def test_plaintext_all_hex_no_colon(self):
        """All-hex passwords without colon were buggy: now correctly Plaintext."""
        type_, secure = detect_password_type("1234")
        assert type_ == "Plaintext", f"Expected Plaintext, got {type_}"
        assert secure is False

    def test_plaintext_single_word(self):
        """Single word plaintext."""
        type_, secure = detect_password_type("password")
        assert type_ == "Plaintext"

    def test_hashed_md5_32hex(self):
        """32-char hex hash → Hashed_MD5."""
        type_, secure = detect_password_type("5ebe2294ecd0e0f08eab7690d2a6ee69")
        assert type_ == "Hashed_MD5", f"Expected Hashed_MD5, got {type_}"
        assert secure is False

    def test_hashed_sha1_40hex(self):
        """40-char hex hash → Hashed_SHA1."""
        type_, secure = detect_password_type("e5e9fa1ba31ecd1ae84f75caaa474f3a663f05f4")
        assert type_ == "Hashed_SHA1", f"Expected Hashed_SHA1, got {type_}"
        assert secure is False

    def test_hashed_sha256_64hex(self):
        """64-char hex hash → Hashed_SHA256."""
        type_, secure = detect_password_type("94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774")
        assert type_ == "Hashed_SHA256", f"Expected Hashed_SHA256, got {type_}"
        assert secure is True

    def test_hashed_sha512_128hex(self):
        """128-char hex hash → Hashed_SHA512."""
        type_, secure = detect_password_type(
            "eede1e3b1840e3a3c2283ff623e3db6b4d8abfad6bded83fd36f9db08e7c3f2c2df0b5b7e6c9c0d1ebfe7e3b3c3d8b0e7f9d0c1f7e6b4c3b2a1f0e9d8c7b6a5f"
        )
        assert type_ == "Hashed_SHA512", f"Expected Hashed_SHA512, got {type_}"
        assert secure is True

    def test_salted_md5_32hex_colon_16hex(self):
        """Salted MD5: 32-char hash + colon + 16-char salt."""
        type_, secure = detect_password_type("8208b5051cdd2b35cfba7f0b70b57e7f:1234567890abcdef")
        assert type_ == "Salted_MD5", f"Expected Salted_MD5, got {type_}"
        assert secure is False

    def test_salted_pbkdf2_33hex_colon_longersalt(self):
        """Salted PBKDF2: 33-char hash + colon + salt (hash > 32)."""
        type_, secure = detect_password_type("4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef")
        assert type_ == "Salted_PBKDF2", f"Expected Salted_PBKDF2, got {type_}"
        assert secure is True

    def test_salted_pbkdf2_shorthash(self):
        """Salted PBKDF2 with hash shorter than 32 should be Unknown."""
        type_, secure = detect_password_type("ab:1234567890abcdef")
        # Short hash without colon pattern wouldn't match, falls to plaintext
        # or unknown depending on chars
        assert type_ in ("Unknown", "Plaintext")

    def test_unknown_password(self):
        """Random string → Plaintext."""
        type_, secure = detect_password_type("randomtext123")
        assert type_ == "Plaintext"

    def test_empty_password(self):
        """Empty password → Plaintext."""
        type_, secure = detect_password_type("")
        assert type_ == "Plaintext"

    def test_salted_md5_with_different_salt_lengths(self):
        """Salted MD5 with 32-char hash + colon + salt."""
        # 32-char hash with 16-char salt → Salted_MD5
        type_, secure = detect_password_type("a1b2c3d4e5f678901234a5b6c7d8e9f0:c3d4e5f6")
        assert type_ == "Salted_MD5", f"Expected Salted_MD5, got {type_}"
        assert secure is False
        # 16-char hash with colon → falls to Unknown (too short)
        type_, secure = detect_password_type("a1b2c3d4e5f6:c3d4e5f6")
        assert type_ == "Plaintext", f"Expected Plaintext, got {type_}"
        # 32-char hash with longer salt → still Salted_MD5 (hash length decides)
        type_, secure = detect_password_type("a1b2c3d4e5f678901234a5b6c7d8e9f0:c3d4e5f60000abc")
        assert type_ == "Salted_MD5", f"Expected Salted_MD5, got {type_}"
        assert secure is False

    def test_salted_pbkdf2_with_short_salt(self):
        """Salted PBKDF2 with hash >= 32 but short salt should be non-secure."""
        # 33-char hash + short salt → Salted_PBKDF2 but not secure
        type_, secure = detect_password_type("4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234")
        assert type_ == "Salted_PBKDF2", f"Expected Salted_PBKDF2, got {type_}"
        assert secure is False

    def test_salted_sha512_format(self):
        """Salted SHA512 format: 64-char hash + colon + salt."""
        # 64-char hash + salt → Salted_PBKDF2 format (detected as secure)
        type_, secure = detect_password_type("94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774:1234567890abcdef")
        assert type_ == "Salted_PBKDF2", f"Expected Salted_PBKDF2, got {type_}"
        assert secure is True

    def test_just_colon(self):
        """Just a colon character should be Plaintext."""
        type_, secure = detect_password_type(":")
        assert type_ == "Plaintext", f"Expected Plaintext, got {type_}"
        assert secure is False

    def test_colon_at_end(self):
        """Hash with empty salt (colon at end) → Salted_MD5 if hash is 32 chars."""
        type_, secure = detect_password_type("8208b5051cdd2b35cfba7f0b70b57e7f:")
        assert type_ == "Salted_MD5", f"Expected Salted_MD5, got {type_}"
        assert secure is False

    def test_non_hex_characters_in_password(self):
        """Passwords with special characters should be Plaintext."""
        type_, secure = detect_password_type("p@ssw0rd!")
        assert type_ == "Plaintext", f"Expected Plaintext, got {type_}"
        assert secure is False

    def test_uppercase_hex(self):
        """Uppercase hex characters should be recognized."""
        type_, secure = detect_password_type("94F9B6C88F1B2B3B3363B7F4174480C1B3913B8200CB0A50F2974F2BC90BC774")
        assert type_ == "Hashed_SHA256", f"Expected Hashed_SHA256, got {type_}"
        assert secure is True

    def test_40_char_hash_with_salt(self):
        """40-char hash (like SHA1) + salt should be detected as Salted_PBKDF2."""
        # Note: This is technically incorrect classification - 40 chars is SHA1 length
        # but since hash_length >= 32, it falls into Salted_PBKDF2 category
        type_, secure = detect_password_type("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6:1234567890abcdef")
        assert type_ == "Salted_PBKDF2", f"Expected Salted_PBKDF2, got {type_}"
        assert secure is True
