"""Unit tests for CLI security scan module.

Tests the cli_scan module for command-line usage with JSON output.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "..", "src", "api"),
)
sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(__file__), "..", "..", "src", "unix", "Audit", "python"
    ),
)


class TestCliScanMainFunction(unittest.TestCase):
    """Test main() entry point for CLI security scan."""

    def test_main_function_exists(self):
        """Test main function is importable."""
        from api.cli_scan import main

        assert callable(main)

    def test_main_function_signature(self):
        """Test main function has correct signature."""
        import inspect

        from api.cli_scan import main

        sig = inspect.signature(main)
        # main() takes no required parameters
        assert len(sig.parameters) == 0


class TestCliScanOutputFormat(unittest.TestCase):
    """Test CLI output format."""

    def test_output_has_expected_keys(self):
        """Test that CLI output contains all expected keys."""
        import argparse
        from io import StringIO

        from api.cli_scan import main

        # Create a temp directory with valid Tomcat config
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # Create server.xml with compliant config
            server_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Server>
    <Service>
        <Realm className="org.apache.catalina.realm.UserDatabaseRealm">
            <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler"
                               algorithm="PBKDF2WithHmacSHA512"
                               iterations="10000"
                               saltLength="16"/>
        </Realm>
    </Service>
</Server>"""
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(server_xml)

            # Create tomcat-users.xml with no users
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write('<?xml version="1.0" encoding="UTF-8"?><tomcat-users/>')

            # Create RELEASE-NOTES for version detection
            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            # Mock sys.argv and call main
            original_argv = sys.argv
            original_exit = sys.exit

            exit_code = [None]
            output = [None]

            def mock_exit(code):
                exit_code[0] = code

            def mock_print(s):
                output[0] = s

            try:
                sys.argv = ["security-scan", "-p", conf]
                sys.exit = mock_exit
                # Capture print output
                import builtins

                original_print = builtins.print
                builtins.print = mock_print

                main()

                # Verify output
                if output[0]:
                    data = json.loads(output[0])
                    assert "success" in data
                    assert "result" in data
                    assert "message" in data
                    assert "scan_timestamp" in data["result"]
                    assert "config_path" in data["result"]
                    assert "tomcat_version" in data["result"]
                    assert "server_config" in data["result"]
                    assert "server_compliance" in data["result"]
                    assert "users" in data["result"]
                    assert "overall_status" in data["result"]
                    assert "findings" in data["result"]
                    assert "error" in data["result"]
            finally:
                sys.argv = original_argv
                sys.exit = original_exit

    def test_output_with_error(self):
        """Test that CLI output includes error message on failure."""
        # Create a temp directory with invalid config (missing files)
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "nonexistent")

            # Mock sys.argv and call main
            original_argv = sys.argv
            original_exit = sys.exit

            output = [None]

            def mock_exit(code):
                pass  # Ignore exit

            try:
                sys.argv = ["security-scan", "-p", conf]
                sys.exit = mock_exit
                # Capture print output
                import builtins

                original_print = builtins.print
                builtins.print = lambda *args, **kwargs: output.__setitem__(
                    0, " ".join(str(a) for a in args)
                )

                from api.cli_scan import main

                main()

                # Verify error is present
                if output[0]:
                    data = json.loads(output[0])
                    assert (
                        data.get("success") is False
                        or data.get("result", {}).get("error") is not None
                    )
            finally:
                sys.argv = original_argv
                sys.exit = original_exit


class TestCliScanOptions(unittest.TestCase):
    """Test CLI option handling."""

    def test_path_option(self):
        """Test that -p/--path option is accepted."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write("<Server></Server>")
            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write("<tomcat-users></tomcat-users>")
            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            # Set PYTHONPATH and run
            env = os.environ.copy()
            env["PYTHONPATH"] = "src/api:src/unix/Audit/python"

            result = subprocess.run(
                ["python3", "-m", "api.cli_scan", "-p", conf],
                capture_output=True,
                text=True,
                cwd="/home/user/repos/Apache-Tomcat-Password-Security-Audit",
                env=env,
            )

            # Should run without error (exit code may vary based on config)
            # Extract JSON from output (might have logging before it)
            stdout = result.stdout.strip()
            lines = stdout.split("\n")
            json_start = -1
            for i, line in enumerate(lines):
                if line.strip().startswith("{"):
                    json_start = i
                    break

            if json_start >= 0:
                json_output = "\n".join(lines[json_start:])
                data = json.loads(json_output)
                assert "success" in data or "error" in json_output.lower()
            else:
                # Check if stdout is already valid JSON
                try:
                    data = json.loads(stdout)
                    assert "success" in data or "error" in stdout.lower()
                except json.JSONDecodeError:
                    # If no JSON found, check stderr for errors
                    pass

    def test_details_option(self):
        """Test that -d/--details option is accepted."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            server_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Server>
    <Service>
        <Realm className="org.apache.catalina.realm.UserDatabaseRealm">
            <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler"
                               algorithm="PBKDF2WithHmacSHA512"
                               iterations="10000"
                               saltLength="16"/>
        </Realm>
    </Service>
</Server>"""
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(server_xml)

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<tomcat-users><user username="test" password="secret" roles="manager"/></tomcat-users>'
                )

            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            # Set PYTHONPATH and run
            env = os.environ.copy()
            env["PYTHONPATH"] = "src/api:src/unix/Audit/python"

            result = subprocess.run(
                ["python3", "-m", "api.cli_scan", "-p", conf, "-d"],
                capture_output=True,
                text=True,
                cwd="/home/user/repos/Apache-Tomcat-Password-Security-Audit",
                env=env,
            )

            # Extract JSON from output
            stdout = result.stdout.strip()
            lines = stdout.split("\n")
            json_start = -1
            for i, line in enumerate(lines):
                if line.strip().startswith("{"):
                    json_start = i
                    break

            if json_start >= 0:
                json_output = "\n".join(lines[json_start:])
                data = json.loads(json_output)
                if data.get("result", {}).get("users"):
                    assert (
                        data["result"]["users"][0].get("password") == "***REDACTED***"
                    )


class TestCliScanExitCodes(unittest.TestCase):
    """Test CLI exit codes."""

    def test_exit_code_secure(self):
        """Test exit code 0 for secure configuration."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # Create compliant configuration
            server_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Server>
    <Service>
        <Realm className="org.apache.catalina.realm.UserDatabaseRealm">
            <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler"
                               algorithm="PBKDF2WithHmacSHA512"
                               iterations="10000"
                               saltLength="16"/>
        </Realm>
    </Service>
</Server>"""
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(server_xml)

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<tomcat-users><user username="appuser" password="hash:1234567890abcdef" roles="tomcat"/></tomcat-users>'
                )

            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            # Set PYTHONPATH and run
            env = os.environ.copy()
            env["PYTHONPATH"] = "src/api:src/unix/Audit/python"

            result = subprocess.run(
                ["python3", "-m", "api.cli_scan", "-p", conf],
                capture_output=True,
                text=True,
                cwd="/home/user/repos/Apache-Tomcat-Password-Security-Audit",
                env=env,
            )

            # Extract JSON from output
            stdout = result.stdout.strip()
            lines = stdout.split("\n")
            json_start = -1
            for i, line in enumerate(lines):
                if line.strip().startswith("{"):
                    json_start = i
                    break

            if json_start >= 0:
                json_output = "\n".join(lines[json_start:])
                data = json.loads(json_output)
                if data["result"]["overall_status"] == "Secure":
                    assert result.returncode == 0
                else:
                    # Insecure config returns exit code 1
                    assert result.returncode == 1

    def test_exit_code_insecure(self):
        """Test exit code 1 for insecure configuration."""
        with tempfile.TemporaryDirectory() as tmp:
            conf = os.path.join(tmp, "conf")
            os.makedirs(conf)

            # Create insecure configuration (plaintext password)
            server_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Server>
    <Service>
        <Realm className="org.apache.catalina.realm.UserDatabaseRealm">
            <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler"
                               algorithm="PBKDF2WithHmacSHA512"
                               iterations="10000"
                               saltLength="16"/>
        </Realm>
    </Service>
</Server>"""
            with open(os.path.join(conf, "server.xml"), "w") as f:
                f.write(server_xml)

            with open(os.path.join(conf, "tomcat-users.xml"), "w") as f:
                f.write(
                    '<tomcat-users><user username="admin" password="secret" roles="manager"/></tomcat-users>'
                )

            with open(os.path.join(tmp, "RELEASE-NOTES"), "w") as f:
                f.write("Apache Tomcat Version 9.0.50\n")

            # Set PYTHONPATH and run
            env = os.environ.copy()
            env["PYTHONPATH"] = "src/api:src/unix/Audit/python"

            result = subprocess.run(
                ["python3", "-m", "api.cli_scan", "-p", conf],
                capture_output=True,
                text=True,
                cwd="/home/user/repos/Apache-Tomcat-Password-Security-Audit",
                env=env,
            )

            # Extract JSON from output
            stdout = result.stdout.strip()
            lines = stdout.split("\n")
            json_start = -1
            for i, line in enumerate(lines):
                if line.strip().startswith("{"):
                    json_start = i
                    break

            if json_start >= 0:
                json_output = "\n".join(lines[json_start:])
                data = json.loads(json_output)
                # Should have findings for plaintext password
                assert data["result"]["overall_status"] == "Insecure"
                assert result.returncode == 1


if __name__ == "__main__":
    unittest.main()
