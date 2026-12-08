---
description: Run Test-Driven Development workflow for Tomcat security audit code
---

# Test-Driven Development

## Purpose

Guide you through the TDD (Red-Green-Refactor) workflow for developing Apache Tomcat password security audit functionality. Follow this process to ensure high-quality, secure code with comprehensive test coverage.

## Usage

```
/tdd [feature-name] [test-scenario]
```

## TDD Workflow for This Project

### Step 1: RED - Write a Failing Test

Before writing any implementation code, write a test that defines the desired behavior:

```bash
# Create or add to a test file
touch tests/unit/test_<feature>.py
```

Follow the test naming convention: `test_<feature>_<condition>_<outcome>`

Example test for password detection:
```python
def test_detect_plaintext_password_returns_plaintext():
    """Passwords that are not valid hashes should be detected as Plaintext."""
    from CheckTomcatConfigUnix import detect_password_type
    type_, secure = detect_password_type("mysecretpassword")
    assert type_ == "Plaintext", f"Expected Plaintext, got {type_}"
    assert secure is False
```

### Step 2: GREEN - Write Minimal Implementation

Run the test to confirm it fails (RED):
```bash
python3 -m pytest tests/unit/test_<feature>.py -v
```

Write the minimal code to make the test pass:
```python
# In CheckTomcatConfigUnix.py
def detect_password_type(password):
    # Minimal implementation to pass the test
    return "Plaintext", False
```

Run the test to confirm it passes (GREEN):
```bash
python3 -m pytest tests/unit/test_<feature>.py -v
```

### Step 3: REFACTOR

Improve the code structure while keeping all tests passing:
```bash
python3 -m pytest tests/unit -v
```

## Password Type Detection TDD Examples

### Plaintext Password Detection
```python
def test_detects_plaintext_password():
    """Plaintext passwords should be identified as insecure."""
    from CheckTomcatConfigUnix import detect_password_type
    type_, secure = detect_password_type("s3cr3t!")
    assert type_ == "Plaintext"
    assert secure is False
```

### Salted PBKDF2 Detection
```python
def test_detects_salted_pbkdf2():
    """64-char SHA256 hash + colon + salt should be Salted_PBKDF2."""
    from CheckTomcatConfigUnix import detect_password_type
    type_, secure = detect_password_type(
        "94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774:1234567890abcdef"
    )
    assert type_ == "Salted_PBKDF2"
    assert secure is True
```

## Running Tests

```bash
# Run all unit tests
python3 -m pytest tests/unit -v

# Run specific test file
python3 -m pytest tests/unit/test_password_detection.py -v

# Run with coverage
python3 -m pytest tests/unit --cov=src/unix/Audit/python --cov-report=term-missing

# Run specific test
python3 -m pytest tests/unit/test_compliance.py::TestCompliance::test_check_config_compliance_70_sha256 -v
```

## Test Coverage Requirements

- **Minimum 80% code coverage** required for all production code
- Focus on edge cases, error paths, and all public functions
- Use `python3 -m pytest --cov=<module>` to check coverage
- Add new tests for each feature before implementation

## Common TDD Patterns for Tomcat Security

### Password Type Detection
1. Test each password format (Plaintext, MD5, SHA1, SHA256, SHA512, PBKDF2, etc.)
2. Test malformed inputs (empty, too short, invalid characters)
3. Test salt validation (length requirements, format)

### Compliance Checking
1. Test version-specific requirements (7.0, 8.0, 8.5, 9.0, 10.x)
2. Test credential handler validation
3. Test algorithm and iteration count requirements

### Account Hygiene
1. Test default account detection (tomcat, admin, manager, role1)
2. Test duplicate username detection
3. Test role-based access controls

## Related Skills

- See `skills/tdd/` for detailed TDD methodology and best practices
- See `skills/tomcat-security/` for Apache Tomcat security compliance requirements

## Best Practices

✅ **Keep tests independent** - Each test should run in isolation
✅ **Write small, focused tests** - One assert per test ideal
✅ **Run tests frequently** - After every code change
✅ **Maintain green test suite** - Never commit broken tests

## Example: Full TDD Cycle for New Feature

```bash
# 1. Write a failing test (RED)
cat > tests/unit/test_new_feature.py << 'EOF'
def test_new_feature_behavior():
    from CheckTomcatConfigUnix import new_function
    result = new_function("test_input")
    assert result == "expected_output"
EOF

# 2. Run test to confirm failure
python3 -m pytest tests/unit/test_new_feature.py -v
# Expected: FAILED

# 3. Write minimal implementation
# Edit CheckTomcatConfigUnix.py

# 4. Run test to confirm success (GREEN)
python3 -m pytest tests/unit/test_new_feature.py -v
# Expected: PASSED

# 5. Refactor if needed, keeping tests passing
python3 -m pytest tests/unit -v

# 6. Commit with clear message
git add .
git commit -m "feat: add new feature with TDD coverage"
```

**Remember**: If you can't write a test for a feature, reconsider whether the feature is well-defined.