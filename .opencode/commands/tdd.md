---
description: Test-Driven Development workflow (baseline | red | green | refactor | cycle)
---

Run this project's TDD workflow. Arguments: $ARGUMENTS

## Parse the arguments

- First word is the **phase**: `baseline` (default when empty), `red`, `green`, `refactor`, or `cycle`.
- `--filter=<pattern>` - restrict pytest with `-k <pattern>`.
- `--verbose` - add `-vv` and show full tracebacks.
- Remaining words are the **feature/bug description** (required for `red` and `cycle`).

## How to run tests

Use `python3` (there is no `python` alias in this environment):

- Full unit suite: `python3 -m pytest tests/unit/ -v --tb=short`
- Filtered: `python3 -m pytest tests/unit/ -k <pattern> -v --tb=short`

`tests/Audit/unix/test_config_unix.py` is a lab integration harness that mutates a
real Tomcat tree and is excluded from pytest collection on purpose - never run it
as part of a TDD cycle. `tests/Audit/windows/` is PowerShell-only.

## Phase behavior

- **baseline** - run the full unit suite, report pass/fail counts. Change no code.
- **red** - write a failing test in the matching `tests/unit/test_*.py` file for
  the described behavior, run it, and show it failing for the *expected* reason.
- **green** - implement the minimal change in `src/unix/Audit/python/` to make the
  failing test pass, then rerun until green.
- **refactor** - clean up implementation and tests while keeping the suite green;
  rerun at the end to confirm.
- **cycle** - perform red -> green -> refactor in order for the given description,
  reporting the test result after each phase.

## Workflow rules (enforce strictly)

1. **Red first**: no implementation code before a failing test exists.
2. **Minimal green**: write only enough code to pass the failing test.
3. **Refactor freely** after green, but the suite must stay green.
4. **No skipping**: phases complete in order; stop and report if a phase fails.
