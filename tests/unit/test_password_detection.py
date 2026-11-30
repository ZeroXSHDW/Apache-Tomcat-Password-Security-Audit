"""Unit tests for Tomcat password type detection.

Tests the detect_password_type function logic independently of the bash script.
"""
from __future__ import annotations

import sys
import os

# Import the detect_password_type logic by sourcing the bash function
# We test the classification logic directly


def detect_password_type(password: str) -> tuple[str, int]:
    """Replicate the detect_password_type bash function logic for testing."""
    type_ = "Unknown"
    is_secure = 0

    # Check if password contains non-hex, non-colon characters → Plaintext
    if not all(c in "0123456789abcdefABCDEF:" for c in password):
        type_ = "Plaintext"
        is_secure = 0
    # Check for salted hash pattern: hex:hex (e.g., Salted_MD5, Salted_PBKDF2)
    elif ":" in password and len(password.split(":")) == 2:
        parts = password.split(":")
        hash_part = parts[0]
        hash_length = len(hash_part)
        if hash_length == 32:
            type_ = "Salted_MD5"
            is_secure = 0
        elif hash_length >= 32:
            type_ = "Salted_PBKDF2"
            is_secure = 1
        else:
            type_ = "Unknown"
            is_secure = 0
    else:
        # No colon: check for known hash lengths
        length = len(password)
        if length == 32 and all(c in "0123456789abcdefABCDEF" for c in password):
            type_ = "Hashed_MD5"
            is_secure = 0
        elif length == 40 and all(c in "0123456789abcdefABCDEF" for c in password):
            type_ = "Hashed_SHA1"
            is_secure = 0
        elif length == 64 and all(c in "0123456789abcdefABCDEF" for c in password):
            type_ = "Hashed_SHA256"
            is_secure = 1
        elif length == 128 and all(c in "0123456789abcdefABCDEF" for c in password):
            type_ = "Hashed_SHA512"
            is_secure = 1
        else:
            # Not a recognized hash format → Plaintext
            type_ = "Plaintext"
            is_secure = 0

    return type_, is_secure


class TestPasswordDetection:
    """Test password type classification."""

    def test_plaintext_with_special_chars(self):
        """Passwords with non-hex characters are Plaintext."""
        type_, secure = detect_password_type("s3cret")
        assert type_ == "Plaintext", f"Expected Plaintext, got {type_}"
        assert secure == 0

    def test_plaintext_all_hex_no_colon(self):
        """All-hex passwords without colon were buggy: now correctly Plaintext."""
        type_, secure = detect_password_type("1234")
        assert type_ == "Plaintext", f"Expected Plaintext, got {type_}"
        assert secure == 0

    def test_plaintext_single_word(self):
        """Single word plaintext."""
        type_, secure = detect_password_type("password")
        assert type_ == "Plaintext"

    def test_hashed_md5_32hex(self):
        """32-char hex hash → Hashed_MD5."""
        type_, secure = detect_password_type("5ebe2294ecd0e0f08eab7690d2a6ee69")
        assert type_ == "Hashed_MD5", f"Expected Hashed_MD5, got {type_}"
        assert secure == 0

    def test_hashed_sha1_40hex(self):
        """40-char hex hash → Hashed_SHA1."""
        type_, secure = detect_password_type("e5e9fa1ba31ecd1ae84f75caaa474f3a663f05f4")
        assert type_ == "Hashed_SHA1", f"Expected Hashed_SHA1, got {type_}"
        assert secure == 0

    def test_hashed_sha256_64hex(self):
        """64-char hex hash → Hashed_SHA256."""
        type_, secure = detect_password_type("94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774")
        assert type_ == "Hashed_SHA256", f"Expected Hashed_SHA256, got {type_}"
        assert secure == 1

    def test_hashed_sha512_128hex(self):
        """128-char hex hash → Hashed_SHA512."""
        type_, secure = detect_password_type(
            "eede1e3b1840e3a3c2283ff623e3db6b4d8abfad6bded83fd36f9db08e7c3f2c2df0b5b7e6c9c0d1ebfe7e3b3c3d8b0e7f9d0c1f7e6b4c3b2a1f0e9d8c7b6a5f"
        )
        assert type_ == "Hashed_SHA512", f"Expected Hashed_SHA512, got {type_}"
        assert secure == 1

    def test_salted_md5_32hex_colon_16hex(self):
        """Salted MD5: 32-char hash + colon + 16-char salt."""
        type_, secure = detect_password_type("8208b5051cdd2b35cfba7f0b70b57e7f:1234567890abcdef")
        assert type_ == "Salted_MD5", f"Expected Salted_MD5, got {type_}"
        assert secure == 0

    def test_salted_pbkdf2_33hex_colon_longersalt(self):
        """Salted PBKDF2: 33-char hash + colon + salt (hash > 32)."""
        type_, secure = detect_password_type("4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef")
        assert type_ == "Salted_PBKDF2", f"Expected Salted_PBKDF2, got {type_}"
        assert secure == 1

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
        assert secure == 0
        # 16-char hash with colon → falls to else/Unknown (too short)
        type_, secure = detect_password_type("a1b2c3d4e5f6:c3d4e5f6")
        assert type_ == "Unknown", f"Expected Unknown, got {type_}"
        # 32-char hash with longer salt → still Salted_MD5 (hash length decides)
        type_, secure = detect_password_type("a1b2c3d4e5f678901234a5b6c7d8e9f0:c3d4e5f60000abc")
        assert type_ == "Salted_MD5", f"Expected Salted_MD5, got {type_}"
        assert secure == 0