---
name: tdd
description: Test-Driven Development methodology for the Apache Tomcat Password Security Audit project
origin: ECC
---

# Test-Driven Development (TDD)

Test-Driven Development is a software development methodology where tests are written **before** the implementation code. The core cycle is **Red → Green → Refactor**.

## When to Activate

Use TDD when:

- Adding new password detection functionality to the Tomcat audit tool
- Refactoring existing password type detection logic
- Ensuring compliance with NIST 800-53 IA-5 and CIS Tomcat Benchmark requirements
- Building new modules that interact with Tomcat password configuration parsing
- Working on security-sensitive code where correctness is critical

## Core Concepts

### The Red-Green-Refactor Cycle

1. **Red**: Write a failing test that defines the desired behavior
2. **Green**: Write minimal implementation code to make the test pass
3. **Refactor**: Improve the code structure while keeping all tests passing

### Test Pyramid

- **Unit Tests**: Individual functions like `detect_password_type()` (most tests in this project)
- **Integration Tests**: API endpoints, database operations
- **E2E Tests**: Critical user flows (Tomcat configuration auditing)

### Test Naming Conventions

- Use descriptive test names: `test_<scenario>_<expected_result>`
- Follow the pattern: `test_<feature>_<condition>_<outcome>`
- Group tests in classes related to the feature under test

## Code Examples

### Writing a TDD Test (Python)

```python
from CheckTomcatConfigUnix import detect_password_type

def test_plaintext_password():
    """Passwords that are not valid hashes should be Plaintext."""
    type_, secure = detect_password_type("mysecretpassword")
    assert type_ == "Plaintext", f"Expected Plaintext, got {type_}"
    assert secure is False
```

### Running the TDD Cycle

```bash
# Step 1: Write a failing test (Red)
# The test will fail because the behavior doesn't exist yet

# Step 2: Implement minimal code to pass (Green)
# Modify CheckTomcatConfigUnix.py to handle the new case

# Step 3: Refactor (IMPROVE)
# Improve code structure while maintaining test coverage
```

### Example: Adding a New Password Type Detection

```python
# Test first (this will initially FAIL)
def test_salted_sha256_64hex_colon_salt():
    """64-char SHA256 hash + colon + salt → Salted_PBKDF2 (secure)."""
    type_, secure = detect_password_type(
        "94f9b6c88f1b2b3b3363b7f4174480c1b3913b8200cb0a50f2974f2bc90bc774:1234567890abcdef"
    )
    assert type_ == "Salted_PBKDF2", f"Expected Salted_PBKDF2, got {type_}"
    assert secure is True  # Salted passwords are considered secure
```

## Anti-Patterns

❌ **Writing implementation code before tests**
- Leads to incomplete test coverage
- Makes it hard to verify correctness

❌ **Skipping the refactor step**
- Code quality degrades over time
- Technical accumulates

❌ **Writing too many tests at once**
- Makes debugging harder
- Increases feedback loop time

❌ **Testing implementation details instead of behavior**
- Tests break when code is refactored
- Loses the value of the test suite

❌ **Hardcoding test data**
- Tests become fragile
- Don't represent real-world scenarios

## Best Practices

✅ **Keep tests independent**
- Each test should be able to run alone
- Avoid shared state between tests
- Use fixtures for common setup

✅ **Write small, focused tests**
- One assert per test is ideal
- Tests should be easy to understand
- Fail fast with clear messages

✅ **Maintain 80%+ test coverage**
- Run `python3 -m pytest --cov=src` regularly
- Focus on covering edge cases and error paths
- Ensure all public functions have tests

✅ **Use descriptive test names**
- Makes it clear what behavior is being tested
- Helps with debugging failed tests
- Serves as documentation

✅ **Run tests frequently**
- `python3 -m pytest -v` after each change
- Fix failures immediately
- Don't let the test suite break

✅ **Refactor safely**
- If tests pass, you can refactor with confidence
- Use the Red-Green-Refactor cycle continuously
- Keep the test suite green before and after changes

✅ **Follow project test conventions**
- Use the existing test structure in `tests/unit/`
- Follow the naming patterns of existing tests
- Maintain the same import patterns

## Related Skills

- `security-review/` — Security vulnerability detection and remediation
- `python-patterns/` — Python idioms and best practices
- `tdd-workflow/` — TDD workflow process (if available in your ECC installation)
- `code-reviewer/` — Code review for test quality and coverage

## TDD Workflow for This Project

```mermaid
flowchart TD
    A[Write failing test] --> B[Run test: RED]
    B -->|Test fails| C[Implement minimal code]
    C --> D[Run test: GREEN]
    D -->|Test passes| E[Refactor code]
    E -->|Tests still pass| F[Commit with confidence]
    F -->|New change| A
```

**Key takeaway**: Always write the test first. If you can't write a test for a feature, the feature may not be well-defined or may need to be rethought.