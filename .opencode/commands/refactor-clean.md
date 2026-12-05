---
description: Refactor & Cleanup workflow (baseline | red | green | refactor | cycle)
---

Run this project's refactor & cleanup workflow. Arguments: $ARGUMENTS

## Parse the arguments

- First word is the **phase**: `baseline` (default when empty), `red`, `green`, `refactor`, or `cycle`.
- `--filter=<pattern>` - run pytest with `-k <pattern>`.
- `--verbose` - add `-vv` and show full tracebacks.
- Remaining words are the **feature/description** (required for `red`, `green`, and `cycle`).

## How to run tests

Use `python3`:

- Full unit suite: `python3 -m pytest tests/unit/ -v --tb=short`
- Filtered: `python3 -m pytest tests/unit/ -k "<pattern>" -v --tb=short`

## Phase behavior

- **baseline** - run the full unit suite, report pass/fail counts. Change no code.
- **red** - write a failing test (or detect a code smell / violation) in the matching `tests/unit/test_*.py` file for the described behavior, run it, and show it failing for the *expected* reason.
- **green** - implement the minimal change in `src/unix/Audit/python/` or `src/windows/Audit/powershell/` to make the failing test pass, then rerun until green.
- **refactor** - clean up implementation and tests while keeping the suite green; rerun at the end to confirm.
- **cycle** - perform red -> green -> refactor in order for the given description, reporting the test result after each phase.

## Workflow rules (enforce strictly)

1. **Red first**: no implementation code before a failing test exists (or a code smell is identified).
2. **Minimal green**: write only enough code to pass the failing test.
3. **Refactor freely** after green, but the suite must stay green.
4. **No skipping**: phases complete in order; stop and report if a phase fails.