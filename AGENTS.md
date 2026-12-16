# AGENTS.md

Keep spk simple and natural.

## Writing

- Use comments rarely. Only explain non-obvious code, security rules or tricky logic.
- No comment banners, obvious comments or comments that repeat a function name.
- Docs should sound like a person, not a company. Short sentences, simple English.
- Avoid em dashes, corporate words, repeated info and huge heading/table/bullet structures.
- Keep security requirements and important technical details.

## Code

- Go, standard library first. Keep the structure flat and predictable.
- Avoid unnecessary interfaces, packages, abstractions and dependencies.
- Don't add files that aren't needed.
- Package operations must return `not implemented` until they really work. Don't touch the system early.
- Tests should check behavior, not internals.
- Never fake package, signature, index or install success.
- Never source or `eval` a repository index. Parse it as literal data.
- The official rolling repository has main and testing branches. Bind signed metadata and rollback state to their branch.

## Git workflow

- Check Git status and fetch the target branch before committing. Review
  incoming changes before pushing. Preserve unrelated work.
- Commit completed, tested changes with a short message and push directly
  to the existing branch used for the work. Routine pushes need no separate
  confirmation, pull request or new branch.
- External contributors can submit pull requests.
- Force-push only with explicit instructions from the repository owner.
- Keep handoffs, internal reports, generated artifacts and credentials out
  of Git.
