# Contributing

## Setup

Go (see `go.mod`), Node 24 with pnpm 10, and for the Maven end-to-end test a JDK 21 and Maven.
Optional: Docker for `compose.yaml`.

```sh
brew install pre-commit changie golangci-lint gitleaks goreleaser cosign   # macOS
pre-commit install --install-hooks && pre-commit install --hook-type pre-push
make web build test
RUN_MAVEN_E2E=1 go test -run Real ./internal/generate/   # real Maven generation
```

Run the UI with hot reload: `go run ./cmd/sbom-hub serve` in one terminal, `make dev` in another.

## Adding a generator

Implement `generate.Generator` (`Name`, `Tool`, `Detect`, `Generate`), register it in
`generate.NewRegistryWith`, and test it with a fake `runner.Func` (see `generate_test.go`). Generators
must return CycloneDX JSON and must not return stale output from a previous run.

## Changelog

Every user-visible change needs an entry. Run `changie new`, pick a kind (Added, Changed, Deprecated,
Removed, Fixed, Security), and commit the file in `.changes/unreleased/`. CI fails PRs without one.

## Releasing

```sh
changie batch auto      # picks major/minor/patch from the entries; writes .changes/vX.Y.Z.md
changie merge           # regenerates CHANGELOG.md
git add -A && git commit -m "Release $(changie latest)"
git tag "$(changie latest)" && git push --follow-tags
```

The `Release` workflow builds the UI and binaries for linux/darwin/windows (amd64, arm64) with GoReleaser,
generates a Syft SBOM per archive, signs `checksums.txt` with keyless cosign, attests build provenance, and
publishes a GitHub release with the changie notes.

Local dry run: `goreleaser release --snapshot --clean --skip=sign,sbom`.
