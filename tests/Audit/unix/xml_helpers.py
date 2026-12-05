#!/usr/bin/env python3
# xml_helpers.py - XML helper functions for Tomcat configuration testing
#
# These utilities provide safe XML parsing, validation, and writing operations
# for working with Tomcat configuration files (server.xml, tomcat-users.xml).
#
# Tests for these functions are in tests/unit/test_xml_helpers.py

from __future__ import annotations

import os
import shutil
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path


def write_log(message: str, level: str = "INFO") -> None:
    """Write a log message with timestamp and severity level."""
    import logging

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
    )
    logger = logging.getLogger(__name__)
    if level == "ERROR":
        logger.error(message)
    elif level == "WARNING":
        logger.warning(message)
    else:
        logger.info(message)


def validate_xml_structure(xml_file: str) -> bool:
    """Validate XML file structure and content.

    Args:
        xml_file: Path to the XML file to validate.

    Returns:
        True if the XML is valid, False otherwise.
    """
    try:
        if not os.path.exists(xml_file):
            write_log(f"XML file {xml_file} not found", "ERROR")
            return False

        # Check for XML declaration
        with open(xml_file, encoding="utf-8") as f:
            first_line = f.readline().strip()
            if not first_line.startswith("<?xml"):
                write_log(f"Invalid XML declaration in {xml_file}", "ERROR")
                return False

        # Parse XML to check structure
        ET.parse(xml_file)
        return True
    except Exception as e:
        write_log(f"Error validating XML {xml_file}: {e!s}", "ERROR")
        return False


def secure_parse_xml(xml_file: str) -> ET.ElementTree | None:
    """Securely parse XML file with validation.

    Args:
        xml_file: Path to the XML file to parse.

    Returns:
        ElementTree object if successful, None otherwise.
    """
    try:
        if not os.path.exists(xml_file):
            write_log(f"XML file {xml_file} not found", "ERROR")
            return None

        if not validate_xml_structure(xml_file):
            return None

        return ET.parse(xml_file)
    except Exception as e:
        write_log(f"Error parsing XML {xml_file}: {e!s}", "ERROR")
        return None


def secure_write_xml(xml_file: str, xml_content: ET.ElementTree) -> bool:
    """Securely write XML content to file with backup.

    Creates a backup of the original file before writing, validates the
    temporary file, and sets secure permissions.

    Args:
        xml_file: Path to the XML file to write.
        xml_content: ElementTree object to write.

    Returns:
        True if successful, False otherwise.
    """
    temp_file = None
    try:
        # Create backup
        if os.path.exists(xml_file):
            backup_file = f"{xml_file}.bak.{datetime.now().strftime('%Y%m%d%H%M%S')}"
            shutil.copy2(xml_file, backup_file)
            os.chmod(backup_file, 0o600)  # Secure permissions
            write_log(f"Created backup: {backup_file}")

        # Write to temporary file
        temp_file = f"{xml_file}.tmp"
        xml_content.write(temp_file, encoding="utf-8", xml_declaration=True)

        # Validate temporary file
        if not validate_xml_structure(temp_file):
            os.remove(temp_file)
            return False

        # Move to final location
        shutil.move(temp_file, xml_file)
        os.chmod(xml_file, 0o600)  # Secure permissions
        return True
    except Exception as e:
        write_log(f"Error writing XML {xml_file}: {e!s}", "ERROR")
        if temp_file and os.path.exists(temp_file):
            try:
                os.remove(temp_file)
            except OSError as cleanup_error:
                write_log(
                    f"Could not remove temp file {temp_file}: {cleanup_error}",
                    "WARNING",
                )
        return False


# Module entry point - this is a test helper, not a standalone script.
# Run tests via: python -m pytest tests/unit/test_xml_helpers.py
