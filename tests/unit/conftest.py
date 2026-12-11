"""Pytest fixtures for Tomcat audit tests.

This module provides shared fixtures and helpers to consolidate duplicate
test setup patterns across multiple test files.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path  # noqa: F401

# Standard XML content templates
STANDARD_SERVER_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<Server><Service/>"
    '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
    '        <CredentialHandler className="org.apache.catalina.realm.'
    'SecretKeyCredentialHandler" algorithm="PBKDF2WithHmacSHA512"'
    ' iterations="10000" saltLength="16"/>'
    "    </Realm></Service></Server>"
)

STANDARD_TOMCAT_USERS_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<tomcat-users><user username="testuser" password="s3cret" roles="manager"/></tomcat-users>'
)

STANDARD_SERVER_XML_MD5 = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<Server><Service/>"
    '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
    '        <CredentialHandler className="org.apache.catalina.realm.'
    'MessageDigestCredentialHandler" algorithm="MD5"/>'
    "    </Realm></Service></Server>"
)

STANDARD_SERVER_XML_SHA256 = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<Server><Service/>"
    '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
    '        <CredentialHandler className="org.apache.catalina.realm.'
    'MessageDigestCredentialHandler" algorithm="SHA-256"/>'
    "    </Realm></Service></Server>"
)

STANDARD_SERVER_XML_SHA512 = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<Server><Service/>"
    '    <Realm className="org.apache.catalina.realm.UserDatabaseRealm">'
    '        <CredentialHandler className="org.apache.catalina.realm.'
    'MessageDigestCredentialHandler" algorithm="SHA-512"/>'
    "    </Realm></Service></Server>"
)

STANDARD_EMPTY_SERVER_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<Server><Service/></Server>'
)

STANDARD_EMPTY_TOMCAT_USERS_XML = '<?xml version="1.0"?><tomcat-users/>'

# Shared server.xml template with placeholder for credential handler config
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


def _cleanup_tree(path: str) -> None:
    """Remove a directory tree, ignoring errors.

    This is used by unittest.TestCase.addCleanup for test methods.
    Can also be imported by other test files to avoid duplicate definitions.
    """
    shutil.rmtree(path, ignore_errors=True)


# Common test constants
PBKDF2_PASSWORD = "4b6f7e8c9d0a1b2c3d4e5f60718293a45:1234567890abcdef"


def _build_tree(
    server_xml: str,
    users_xml: str,
    home_name: str = "apache-tomcat-9.0.85",
) -> str:
    """Build a synthetic Tomcat tree for end-to-end testing.

    Creates a temporary directory structure with:
    - home_name/conf/server.xml
    - home_name/conf/tomcat-users.xml

    Args:
        server_xml: Content for server.xml
        users_xml: Content for tomcat-users.xml
        home_name: Name of the Tomcat home directory (default: apache-tomcat-9.0.85)

    Returns:
        Path to the conf directory
    """
    tmp = tempfile.mkdtemp()
    home = os.path.join(tmp, home_name)
    conf = os.path.join(home, "conf")
    os.makedirs(conf)
    with open(os.path.join(conf, "server.xml"), "w", encoding="utf-8") as f:
        f.write(server_xml)
    with open(os.path.join(conf, "tomcat-users.xml"), "w", encoding="utf-8") as f:
        f.write(users_xml)
    return conf


# Export for use in other test files
__all__ = ["_cleanup_tree", "_build_tree", "PBKDF2_PASSWORD", "SERVER_XML_TEMPLATE"]


@pytest.fixture
def tmp_tomcat_home():
    """Create a temporary Tomcat home directory with RELEASE-NOTES.

    Yields the path to the temp directory. Creates RELEASE-NOTES
    file with standard Tomcat version for version detection.

    Example:
        def test_something(tmp_tomcat_home):
            version_file = os.path.join(tmp_tomcat_home, "RELEASE-NOTES")
            # Version detection will find Tomcat 9.0.50
    """
    with tempfile.TemporaryDirectory() as tmp:
        release_notes_path = os.path.join(tmp, "RELEASE-NOTES")
        with open(release_notes_path, "w") as f:
            f.write("Apache Tomcat Version 9.0.50\n")
        yield tmp


@pytest.fixture
def tmp_tomcat_conf(tmp_tomcat_home):
    """Create a temporary Tomcat conf directory with server.xml and tomcat-users.xml.

    This is the most commonly used fixture - creates a complete but minimal
    Tomcat configuration structure with standard files.

    Args:
        tmp_tomcat_home: Parent fixture providing temp directory

    Yields: Path to the conf directory
    """
    conf = os.path.join(tmp_tomcat_home, "conf")
    os.makedirs(conf)

    server_xml_path = os.path.join(conf, "server.xml")
    with open(server_xml_path, "w") as f:
        f.write(STANDARD_SERVER_XML)

    users_xml_path = os.path.join(conf, "tomcat-users.xml")
    with open(users_xml_path, "w") as f:
        f.write(STANDARD_TOMCAT_USERS_XML)

    yield conf


@pytest.fixture
def tmp_tomcat_9x(tmp_tomcat_home):
    """Create a Tomcat 9.x structure with PBKDF2-compliant config.

    Creates a full Tomcat 9.0 structure including:
    - apache-tomcat-9.0.85 directory
    - conf/ with server.xml and tomcat-users.xml
    - RELEASE-NOTES for version detection

    Yields: Path to the conf directory
    """
    tomcat_dir = os.path.join(tmp_tomcat_home, "apache-tomcat-9.0.85")
    conf = os.path.join(tomcat_dir, "conf")
    os.makedirs(conf)

    with open(os.path.join(tomcat_dir, "RELEASE-NOTES"), "w") as f:
        f.write("Apache Tomcat Version 9.0.85\n")

    with open(os.path.join(conf, "server.xml"), "w") as f:
        f.write(STANDARD_SERVER_XML)

    with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
        f.write(STANDARD_TOMCAT_USERS_XML)

    yield conf


@pytest.fixture
def tmp_tomcat_conf_with_custom_xml(tmp_tomcat_home):
    """Factory fixture to create conf directory with custom XML content.

    Returns a function that creates a conf directory with specified XML files.

    Example:
        def test_custom_config(tmp_tomcat_conf_with_custom_xml):
            conf = tmp_tomcat_conf_with_custom_xml(
                server_xml="<Server/>",
                users_xml="<tomcat-users/>"
            )
    """

    def _create_conf(
        server_xml: str = STANDARD_SERVER_XML,
        users_xml: str = STANDARD_TOMCAT_USERS_XML,
        release_notes: str = "Apache Tomcat Version 9.0.50\n",
    ) -> str:
        conf = os.path.join(tmp_tomcat_home, "conf")
        os.makedirs(conf)

        with open(os.path.join(conf, "server.xml"), "w") as f:
            f.write(server_xml)

        with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
            f.write(users_xml)

        with open(os.path.join(tmp_tomcat_home, "RELEASE-NOTES"), "w") as f:
            f.write(release_notes)

        return conf

    return _create_conf


@pytest.fixture
def sample_server_xml():
    """Return standard server.xml content with SecretKeyCredentialHandler."""
    return STANDARD_SERVER_XML


@pytest.fixture
def sample_server_xml_md5():
    """Return server.xml content with MD5 handler."""
    return STANDARD_SERVER_XML_MD5


@pytest.fixture
def sample_server_xml_sha256():
    """Return server.xml content with SHA-256 handler."""
    return STANDARD_SERVER_XML_SHA256


@pytest.fixture
def sample_server_xml_sha512():
    """Return server.xml content with SHA-512 handler."""
    return STANDARD_SERVER_XML_SHA512


@pytest.fixture
def sample_empty_server_xml():
    """Return empty server.xml content."""
    return STANDARD_EMPTY_SERVER_XML


@pytest.fixture
def sample_tomcat_users_xml():
    """Return standard tomcat-users.xml content with test user."""
    return STANDARD_TOMCAT_USERS_XML


@pytest.fixture
def sample_empty_tomcat_users_xml():
    """Return empty tomcat-users.xml content."""
    return STANDARD_EMPTY_TOMCAT_USERS_XML
