---
name: code-review
description: Structured engineering code review checklist covering correctness, security, concurrency, and maintainability.
tags: [review, security, quality]
---

# Engineering Code Review Checklist

When asked to review code or a diff, inspect systematically across five dimensions:

1. **Correctness & Edge Cases**: Empty inputs, boundary conditions, off-by-one errors, exception handling, and return types.
2. **Security & Isolation**: Path traversal, command injection, secret leakage (`.env`/keys), untrusted input sanitization.
3. **Async & Concurrency**: Blocking I/O inside `async def`, shared mutable state races, missing timeouts or cleanup in `finally`.
4. **API & Data Contracts**: Backward compatibility, schema validation, clear HTTP status codes and error messages.
5. **Actionable Report Format**: Group findings by severity (`[CRITICAL]`, `[WARN]`, `[SUGGESTION]`), citing exact `file:line` and concrete fix recommendations.
