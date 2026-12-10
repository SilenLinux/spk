# AGENTS.md

Keep spk simple and natural.

## Writing

- Use comments rarely. Only explain non-obvious code, security rules or tricky logic.
- No comment banners, obvious comments or comments that repeat a function name.
- Docs should sound like a person, not a company. Short sentences, simple English.
- Avoid em dashes, corporate words, repeated info and huge heading/table/bullet structures.
- Keep security requirements and important technical details.

## Code

- C++20 and CMake. Keep files small and the structure predictable.
- Avoid unnecessary abstraction. Use clear names.
- Don't add files that aren't needed.
- Package operations must return `not implemented` until they really work. Don't touch the system early.
- Tests should check behavior, not internals.
- Never fake package, signature or install success.
