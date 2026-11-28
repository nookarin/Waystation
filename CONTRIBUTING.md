# Contributing

## Workflow

- `main` is always releasable. Work on a feature branch and open a pull request.
- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `chore:`.
- Every feature PR includes tests for the requirement IDs it implements (for example "Implements LCK-3").
- No secrets in the repository. `.env` files are git-ignored.

## Setup

```sh
git config core.hooksPath .githooks   # enables the commit-msg hook
go test ./...
```

Mesh tests that need root (network namespaces and TUN devices) are behind a build tag:

```sh
make integration
```

## Commits carry the author's own identity only

Commit messages, pull requests, release notes and files must not credit an AI assistant as an author or
co-author. All commits use the author's own Git identity. The `commit-msg` hook strips such lines locally,
and CI fails a pull request that contains them.
