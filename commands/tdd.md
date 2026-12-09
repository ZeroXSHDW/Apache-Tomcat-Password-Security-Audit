---
description: Enforce TDD workflow with 80%+ test coverage
---
# /tdd - Enforce TDD Workflow

## Purpose

Enforce Test-Driven Development methodology: write tests first (Red), implement minimal code to pass (Green), then refactor (Refactor). Ensures 80%+ test coverage for all new code.

## Workflow

### Step 1: Write a Failing Test (RED)

Before writing any implementation code, write a test that defines the desired behavior. The test should fail because the behavior doesn't exist yet.

**When to use:**
- Adding new password detection functionality to the Tomcat audit tool
- Refactoring existing password type detection logic
- Ensuring compliance with NIST 800-53 IA-5 and CIS Tomcat Benchmark requirements
- Building new modules that interact with Tomcat password configuration parsing
- Working on security-sensitive code where correctness is critical

**How to write a RED test:**
1. Identify the function or behavior to test
2. Write a test using the pattern: `test_<scenario>_<expected_result>`
3. Run the test - it should FAIL
4. Only proceed to Step 2 if the test fails

### Step 2: Implement Minimal Code to Make Test Pass (GREEN)

Write the minimum amount of implementation code necessary to make the failing test pass.

**How to implement (GREEN):**
1. Reference the TDD skill for patterns: `skills/tdd/SKILL.md`
2. Implement the minimal code change
3. Run the test - it should PASS
4. Do not add additional functionality beyond what the test requires

### Step 3: Refactor (IMPROVE)

Improve the code structure while keeping all tests passing.

**Refactor guidelines:**
- Remove code duplication
- Improve variable and function names
- Optimize performance if needed
- Enhance readability
- Maintain all test coverage (80%+)

### Step 4: Verify Coverage

Run the test suite with coverage to ensure 80%+ coverage is maintained.

```bash
# Run all unit tests
python3 -m pytest tests/unit -v

# Run with coverage
python3 -m pytest tests/unit --cov=src/unix/Audit/python --cov=src/api --cov-report=term-missing

# Check coverage threshold
# Must be 80%+ for branches, functions, lines, and statements
```

## Test Types Required

### Unit Tests (Mandatory)
- Test individual functions in isolation
- Follow the pattern: `test_<feature>_<condition>_<outcome>`
- Cover all public functions
- Include edge cases: null, empty, invalid types

### Integration Tests (Mandatory)
- Test API endpoints
- Test database operations
- Test Tomcat configuration parsing

### E2E Tests (For Critical Flows)
- Test complete user journeys
- Critical password detection flows

## Test Naming Conventions

- Use descriptive names: `test_<scenario>_<expected_result>`
- Follow the pattern: `test_<feature>_<condition>_<outcome>`
- Group tests in classes related to the feature under test

## Anti-Patterns (What NOT to Do)

❌ Writing implementation code before tests
❌ Skipping the refactor step
❌ Writing too many tests at once
❌ Testing implementation details instead of behavior
❌ Hardcoding test data
❌ Making tests dependent on each other

## Best Practices

✅ Keep tests independent (no shared state)
✅ Write small, focused tests (one assert per test ideal)
✅ Maintain 80%+ test coverage
✅ Use descriptive test names
✅ Run tests frequently (`python3 -m pytest -v` after each change)
✅ Refactor safely (only when tests pass)
✅ Follow project test conventions in `tests/unit/`
✅ Follow naming patterns of existing tests

## TDD Red-Green-Refactor Cycle

```mermaid
flowchart TD
    A[Write failing test] --> B[Run test: RED]
    B -->|Test fails| C[Implement minimal code]
    C --> D[Run test: GREEN]
    D -->|Test passes| E[Refactor code]
    E -->|Tests still pass| F[Commit with confidence]
    F -->|New change| A
```

## Running Tests

```bash
# Run all tests
python3 -m pytest tests/unit -v

# Run specific test file
python3 -m pytest tests/unit/test_password_detection.py -v

# Run with coverage
python3 -m pytest tests/unit --cov=src/unix/Audit/python --cov=src/api --cov-report=term-missing

# Run specific test
python3 -m pytest tests/unit/test_compliance.py::TestCompliance::test_check_config_compliance_70_sha256 -v
```

## Key Takeaway

**Always write the test first. If you can't write a test for a feature, the feature may not be well-defined or may need to be rethought.**

No code should be committed without corresponding tests. The TDD workflow ensures code correctness, maintains quality, and enables confident refactoring.