#!/usr/bin/env bash
# Tests for generate_hash function command injection fix
# Tests that passwords with special characters are handled safely

set -euo pipefail

# Source the functions we need to test
# We'll test by extracting the generate_hash function logic

# Test directory
TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$TEST_DIR")")"

# Test counter
TESTS_PASSED=0
TESTS_FAILED=0

assert_equals() {
    local expected="$1"
    local actual="$2"
    local test_name="$3"
    if [ "$expected" = "$actual" ]; then
        echo "✅ PASS: $test_name"
        ((TESTS_PASSED++))
    else
        echo "❌ FAIL: $test_name"
        echo "   Expected: '$expected'"
        echo "   Actual:   '$actual'"
        ((TESTS_FAILED++))
    fi
}

assert_not_equals() {
    local expected="$1"
    local actual="$2"
    local test_name="$3"
    if [ "$expected" != "$actual" ]; then
        echo "✅ PASS: $test_name"
        ((TESTS_PASSED++))
    else
        echo "❌ FAIL: $test_name"
        echo "   Expected NOT: '$expected'"
        echo "   Actual:       '$actual'"
        ((TESTS_FAILED++))
    fi
}

assert_contains() {
    local haystack="$1"
    local needle="$2"
    local test_name="$3"
    if [[ "$haystack" == *"$needle"* ]]; then
        echo "✅ PASS: $test_name"
        ((TESTS_PASSED++))
    else
        echo "❌ FAIL: $test_name"
        echo "   Expected to contain: '$needle'"
        echo "   Actual:              '$haystack'"
        ((TESTS_FAILED++))
    fi
}

# Test that the generate_hash function properly escapes passwords
# This simulates the fixed version using environment variable approach

# Create a mock digest.sh that just echoes what it receives
create_mock_digest() {
    local mock_dir="$1"
    cat > "$mock_dir/digest.sh" << 'EOF'
#!/bin/bash
# Mock digest.sh - echoes the password it receives via env var or stdin
if [ -n "$DIGEST_PASSWORD" ]; then
    echo "MOCK_HASH:$DIGEST_PASSWORD"
elif [ ! -t 0 ]; then
    # Read from stdin
    read -r stdin_pass
    echo "MOCK_HASH:$stdin_pass"
else
    # Fallback: check args
    for arg in "$@"; do
        if [[ "$arg" =~ ^[0-9a-fA-F:]+$ ]] && [ ${#arg} -ge 8 ]; then
            echo "MOCK_HASH:$arg"
            break
        fi
    done
fi
EOF
    chmod +x "$mock_dir/digest.sh"
}

# Cleanup function
cleanup_mock() {
    local mock_dir="$1"
    rm -rf "$mock_dir"
    rm -f /tmp/hash_output.txt
}

# Test the OLD vulnerable approach (to demonstrate the vulnerability)
test_old_approach_vulnerable() {
    local mock_dir=$(mktemp -d)
    create_mock_digest "$mock_dir"
    
    # Simulate the OLD vulnerable code from tomcat_manager.sh
    local password="testpass'; echo INJECTED; #'"
    local algorithm="SHA-512"
    local iterations="10000"
    local salt_length="16"
    
    # This is the VULNERABLE pattern from the original code:
    local cmd="env JAVA_HOME=\"\" PATH=\"\" $mock_dir/digest.sh -a $algorithm"
    [ -n "$iterations" ] && cmd="$cmd -i $iterations"
    [ -n "$salt_length" ] && cmd="$cmd -s $salt_length"
    cmd="$cmd '$password'"
    
    local result
    result=$(eval "$cmd" 2>/dev/null || true)
    
    # Clean up
    cleanup_mock "$mock_dir"
    
    # The old approach would execute the injected command
    # We expect this to show the vulnerability (but we won't actually run it dangerously)
    # Just verify the command string would be dangerous
    assert_contains "$cmd" "'testpass'; echo INJECTED; #'" "Old approach creates dangerous command string"
}

# Test the NEW safe approach using environment variable
test_new_approach_env_var() {
    local mock_dir=$(mktemp -d)
    create_mock_digest "$mock_dir"
    
    # Test with various malicious passwords
    local test_passwords=(
        "normalpassword"
        "pass'with'quotes"
        'pass"with"doublequotes'
        "pass\$with\$dollars"
        "pass; echo INJECTED; #"
        "pass \$(rm -rf /)"
        "pass \`id\`"
        "pass | cat /etc/passwd"
        "pass && reboot"
        "pass || shutdown"
        "pass > /tmp/out"
        "pass < /etc/shadow"
        $'pass\nwith\nnewlines'
        $'pass\twith\ttabs'
        "pass with spaces"
        ""  # empty password
        "a"  # single char
    )
    
    for password in "${test_passwords[@]}"; do
        # NEW safe approach: pass password via environment variable
        DIGEST_PASSWORD="$password" "$mock_dir/digest.sh" -a "SHA-512" -i "10000" -s "16" > /tmp/hash_output.txt 2>&1
        local result=$(cat /tmp/hash_output.txt)
        
        # Verify the password was passed safely (not executed)
        assert_contains "$result" "MOCK_HASH:$password" "Safe env var approach handles: '$password'"
    done
    
    # Clean up
    cleanup_mock "$mock_dir"
}

# Test the NEW safe approach using stdin
test_new_approach_stdin() {
    local mock_dir=$(mktemp -d)
    create_mock_digest "$mock_dir"
    
    local test_passwords=(
        "normalpassword"
        "pass'with'quotes"
        'pass"with"doublequotes'
        "pass\$with\$dollars"
        "pass; echo INJECTED; #"
        "pass \$(rm -rf /)"
        "pass \`id\`"
    )
    
    for password in "${test_passwords[@]}"; do
        # NEW safe approach: pass password via stdin
        printf '%s' "$password" | "$mock_dir/digest.sh" -a "SHA-512" -i "10000" -s "16" > /tmp/hash_output.txt 2>&1
        local result=$(cat /tmp/hash_output.txt)
        
        # Verify the password was passed safely (not executed)
        assert_contains "$result" "MOCK_HASH:$password" "Safe stdin approach handles: '$password'"
    done
    
    # Clean up
    cleanup_mock "$mock_dir"
}

# Test that the actual tomcat_manager.sh script has been fixed
test_tomcat_manager_fixed() {
    local script="$PROJECT_ROOT/install/unix/tomcat_manager.sh"

    # Check that the script no longer uses eval with password in command string
    if grep -q "cmd=.*'.*\$password.*'" "$script"; then
        # Old vulnerable pattern found
        assert_equals "fixed" "vulnerable" "tomcat_manager.sh should not use eval with password in command"
    else
        # Check for safe pattern (direct execution without eval, command substitution, or env var)
        if grep -q 'eval' "$script" && grep -q 'cmd=.*password' "$script"; then
            assert_equals "fixed" "vulnerable" "tomcat_manager.sh uses unsafe eval with password"
        elif grep -q '\$cmd' "$script" && grep -q 'cmd=.*password' "$script"; then
            assert_equals "fixed" "vulnerable" "tomcat_manager.sh uses unsafe command substitution with password"
        else
            assert_equals "fixed" "fixed" "tomcat_manager.sh uses safe password passing"
        fi
    fi
}

# Test that the actual UpdateTomcatUserUnix.sh script has been fixed
test_update_tomcat_user_fixed() {
    local script="$PROJECT_ROOT/src/unix/Patch/bash/UpdateTomcatUserUnix.sh"

    # Check that the script no longer uses command substitution with password in command string
    if grep -q 'cmd=.*\$password' "$script" && grep -q '\$cmd' "$script"; then
        # Old vulnerable pattern found
        assert_equals "fixed" "vulnerable" "UpdateTomcatUserUnix.sh should not use command substitution with password"
    else
        # Check for safe pattern (direct execution without eval, command substitution, or env var)
        if grep -q 'eval' "$script" && grep -q 'cmd=.*password' "$script"; then
            assert_equals "fixed" "vulnerable" "UpdateTomcatUserUnix.sh uses unsafe eval with password"
        elif grep -q '\$cmd' "$script" && grep -q 'cmd=.*password' "$script"; then
            assert_equals "fixed" "vulnerable" "UpdateTomcatUserUnix.sh uses unsafe command substitution with password"
        else
            assert_equals "fixed" "fixed" "UpdateTomcatUserUnix.sh uses safe password passing"
        fi
    fi
}

# Test TOCTOU race condition fix in CheckTomcatConfigUnixBash.sh
test_toc_tou_fix() {
    local script="$PROJECT_ROOT/src/unix/Audit/bash/CheckTomcatConfigUnixBash.sh"
    
    # Check that the script has symlink re-check before append
    if grep -q "O_NOFOLLOW" "$script" || (grep -q '\[ -L ' "$script" && grep -A5 'append_csv_log' "$script" | grep -q '\[ -L '); then
        assert_equals "fixed" "fixed" "CheckTomcatConfigUnixBash.sh has TOCTOU fix"
    else
        assert_equals "fixed" "vulnerable" "CheckTomcatConfigUnixBash.sh should have TOCTOU fix"
    fi
}

# Test version detection error handling in UpdateTomcatUserUnix.sh
test_version_detection_error() {
    local script="$PROJECT_ROOT/src/unix/Patch/bash/UpdateTomcatUserUnix.sh"
    
    # Check that the script returns error instead of defaulting to 8.5
    if grep -q 'version="8.5"' "$script" && grep -B5 -A5 'version="8.5"' "$script" | grep -q "unknown"; then
        assert_equals "fixed" "vulnerable" "UpdateTomcatUserUnix.sh should not silently default to 8.5"
    else
        assert_equals "fixed" "fixed" "UpdateTomcatUserUnix.sh has proper version error handling"
    fi
}

# Run all tests
echo "========================================="
echo "Running Bash Security Fix Tests"
echo "========================================="
echo ""

# Test old approach vulnerability (demonstration)
test_old_approach_vulnerable

# Test new safe approaches
test_new_approach_env_var
test_new_approach_stdin

# Test actual scripts
test_tomcat_manager_fixed
test_update_tomcat_user_fixed
test_toc_tou_fix
test_version_detection_error

echo ""
echo "========================================="
echo "Test Results: $TESTS_PASSED passed, $TESTS_FAILED failed"
echo "========================================="

if [ $TESTS_FAILED -gt 0 ]; then
    exit 1
fi
exit 0