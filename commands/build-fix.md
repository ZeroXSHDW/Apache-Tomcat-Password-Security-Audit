---
description: Fix build and type errors with minimal changes
---
# Build Fix

## Purpose

Automatically fix build and type errors in the Apache Tomcat Password Security Audit project. This command invokes the `build-error-resolver` agent to analyze build failures and apply minimal, targeted fixes.

## Usage

```
/build-fix
```

Run without arguments to fix all build errors in the project. The agent will examine the current build failure, identify the root cause, and apply the minimal set of changes needed to resolve it.

## Workflow

1. **Analyze** — The `build-error-resolver` agent examines the build error output (mypy type errors, ruff linting errors, etc.)
2. **Diagnose** — Identifies the root cause of the build failure
3. **Fix** — Applies minimal changes to resolve the error while preserving existing functionality
4. **Verify** — Runs type checking and linting again to confirm the error is resolved
5. **Report** — Summarizes the fixes applied and any remaining issues

## Output

The user receives a detailed report of:
- The build error that was encountered
- The root cause analysis
- The specific fixes applied
- Whether the build now succeeds
- Any remaining issues or recommendations

## Examples

### Fix mypy type errors

```bash
/build-fix
```

### Fix ruff linting errors

```bash
/build-fix
```

## Agent

This command is handled by the **build-error-resolver** agent, which specializes in fixing build and type errors with minimal changes that maintain code integrity and test compatibility.

## Notes

- The agent focuses on minimal changes — only fixing what's necessary to make the build pass
- Existing tests should continue to pass after the fix
- Project uses mypy for strict type checking and ruff for linting
- If the build error is too complex, the agent will report the issue and suggest manual intervention
- This command is intended for development workflow integration, not for production deployments