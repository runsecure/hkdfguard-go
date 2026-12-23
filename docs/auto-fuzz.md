---
name: auto-fuzz
description: Analyze modified code and perform fuzz testing
---

# Automatic Fuzz Testing

When evaluating newly written or modified code:

1. Identify externally influenced function inputs.
2. Identify parsing, validation, and decoding operations.
3. Determine appropriate fuzzing frameworks.
4. Generate or update fuzz harnesses.
5. Exercise:
   - Boundary conditions
   - Invalid inputs
   - Unexpected data types
   - Malformed structures
   - Oversized inputs
   - Empty and null inputs
6. Execute available fuzz tests within configured limits.
7. Analyze crashes, exceptions, and invariant violations.
8. Report vulnerabilities and recommended corrections.

Never report a fuzz test as successful unless it executed.

Preserve regression tests for discovered failures.