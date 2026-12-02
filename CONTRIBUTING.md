# Contributing

## Workflow

- `main` is always releasable. Work on a feature branch and open a pull request.
- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `chore:`.
- Every feature PR includes tests for the requirement IDs it implements (for example "Implements LCK-3").
- No secrets in the repository. `.env` files are git-ignored.

## Setup

```sh
go test ./...
```

Mesh tests that need root (network namespaces and TUN devices) are behind a build tag:

```sh
make integration
```
