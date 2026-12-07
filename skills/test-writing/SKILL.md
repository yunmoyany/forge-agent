---
name: test-writing
description: Best practices for authoring deterministic, isolated pytest unit and async integration tests.
tags: [testing, pytest, qa]
---

# Pytest Authoring Guidelines

1. **Isolation**: Always use `tmp_path` for filesystem side effects so tests never mutate checked-in fixtures or leak state across runs.
2. **Arrange-Act-Assert**: Keep each test focused on one behavior with descriptive assertions and failure messages.
3. **Edge Cases**: Cover happy path, invalid inputs, boundary conditions, and error/rejection paths.
4. **Async Hygiene**: Use `@pytest.mark.asyncio`, avoid flaky fixed sleeps where polling with timeout works, and cancel background tasks on exit.
5. **Verification**: Run `python -m pytest -v` and confirm every new and existing test passes cleanly.
