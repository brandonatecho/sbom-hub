# Contributing

## Setup

Go (see `go.mod`), Node 26 with pnpm 10, and for the Maven end-to-end test a JDK 21 and Maven.
Optional: Docker for `compose.yaml`.

```sh
brew install pre-commit changie golangci-lint gitleaks goreleaser cosign   # macOS
pre-commit install --install-hooks && pre-commit install --hook-type pre-push
make web build test
RUN_MAVEN_E2E=1 go test -run Real ./internal/generate/   # real Maven generation
```

Run the UI with hot reload: `go run ./cmd/sbom-hub serve` in one terminal, `make dev` in another.

## Documentation

User documentation is Markdown: `README.md` and `docs/NN-name.md`. It is embedded in the binary (`embed.go`), shown in the
web UI's **Docs** tab and printed by `sbom-hub docs`, and GitHub renders the same files. Rules:

- A guide's first `# ` heading is its title; the numeric filename prefix sets the order and is not part of its URL.
- Link between guides with relative paths (`[text](02-dependency-track.md#anchor)`); the app turns them into in-app
  navigation. `TestEmbeddedGuidesAreWellFormed` fails on a broken cross-link.
- Raw HTML is ignored in the app (the README's logo block only shows on GitHub), so keep content in plain Markdown.
- After editing, `make web build` and open the Docs tab to check the result.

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
git tag -a "$(changie latest)" -m "$(changie latest)" && git push --follow-tags   # annotated: --follow-tags skips lightweight tags
```

The `Release` workflow builds the UI and binaries for linux/darwin/windows (amd64, arm64) with GoReleaser,
generates a Syft SBOM per archive, signs `checksums.txt` with keyless cosign, attests build provenance, and
publishes a GitHub release with the changie notes.

Local dry run: `goreleaser release --snapshot --clean --skip=sign,sbom`.
