# Contributing to OpenPatch

Thanks for helping. OpenPatch is a security-sensitive, self-hosted tool, so a
small, well-tested change is worth more than a large unverified one.

## Before you start

- Search existing issues and discussions first.
- For a security problem, **do not open a public issue**. Follow
  [SECURITY.md](SECURITY.md).
- For a new feature, describe the operator problem it solves, not only the
  screen you want to add.

## Local check

You need Go 1.26+, Node 22+ and Docker with Compose v2. Cargo is only needed for
the screenshot helper.

```bash
./scripts/bootstrap.sh      # local .env and data folders (safe to re-run)
make check-fast             # dashboard build, Go vet and tests, agent build
./scripts/verify-release.sh # full guard: secrets, builds, tests, Compose
```

To try the stack:

```bash
docker compose up -d --build
curl -s http://localhost:3000/api/v1/health
```

## Rules that keep the project safe

- Never commit `.env`, certificates, databases, cached binaries or generated
  screenshots. The release guard fails on tracked secrets.
- Add a new numbered migration instead of editing one that has already been
  applied.
- New API routes need a permission check (`a.requirePerm`) and, when they change
  fleet state, an audit entry and an event publish.
- Keep the dashboard same-origin. Do not add a second web server or a CORS
  wildcard.
- Do not put secrets in logs, errors returned to the browser, or test fixtures.
- Update the relevant page in `docs/` when behaviour changes.

## Code style

- Go: `gofmt`, explicit errors, no new dependency without a clear reason.
- TypeScript: strict types, no `any` where a real type exists, reuse
  `components/ui.tsx` instead of inventing new styling.
- Commits: one logical change, present tense, e.g.
  `rings: retime queued tasks after a schedule change`.

## Pull requests

Include:

1. what changed and why;
2. how you tested it (command, environment, result);
3. screenshots for visible dashboard changes;
4. any new configuration, migration or known limit.

By contributing you agree that your work is licensed under the MIT License.
