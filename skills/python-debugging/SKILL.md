---
name: python-debugging
description: Systematic root-cause debugging SOP for Python repositories (reproduce, isolate, minimal patch, verify).
tags: [debugging, python, pytest]
---

# Python Root-Cause Debugging SOP

Follow this disciplined 4-step workflow whenever fixing bugs in a Python codebase:

## 1. Reproduce First
- Run the failing test suite first (`python -m pytest -q`) before reading or editing code.
- Capture the exact failing test names, assertion diffs, and traceback file/line numbers.

## 2. Isolate & Inspect
- If the codebase has multiple files, use `delegate_explore` or `grep_search` to locate the implementation and callers.
- Read the exact implementation with `read_file`, checking edge cases (boundary values, `None`, zero division, off-by-one, mutation vs copy).

## 3. Minimal Surgical Patch
- Use `edit_file` to make the smallest change that fixes the root cause without refactoring unrelated code.
- Preserve existing function signatures and public API contracts unless tests explicitly require a change.

## 4. Verify & Summarize
- Re-run the full test suite (`python -m pytest -q`) to confirm zero regressions.
- Report: (a) Root Cause, (b) Exact Changes, and (c) Verification Command & Result.
