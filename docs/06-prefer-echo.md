# Prefer Echo (optional)

Pass `--prefer-echo` (CLI) or tick **Prefer Echo** on a source (UI, `"preferEcho": true` in the API) to point
dependencies at Echo's libraries wherever Echo has them. It is off by default. It needs two Echo keys, created in the
Echo platform under *Settings → Keys*:

```sh
export SBOMHUB_ECHO_KEY_NAME=...  SBOMHUB_ECHO_KEY=...                       # platform key: catalog lookups
export SBOMHUB_ECHO_LIBRARIES_KEY_NAME=et-1  SBOMHUB_ECHO_LIBRARIES_KEY=...   # Libraries key: build routing
```

## What it does

- **Build routing.** Maven resolves through `maven.echohq.com` using a generated mirror `settings.xml` and an isolated
  local repository (so a cached upstream jar cannot mask Echo). SDK-style .NET projects restore through
  `nuget.echohq.com` with a generated `NuGet.Config` and an isolated package folder. Credentials are read from
  `SBOMHUB_ECHO_LIBRARIES_KEY` at run time and are never written to disk. If resolving through Echo fails, SBOM Hub
  retries against upstream and records a warning, because an SBOM job should not break on one missing artifact. Legacy
  `packages.config` projects are not restored, so routing does not apply to them.
- **Coverage.** Every distinct npm, PyPI, Maven, Go and NuGet package in the SBOM is looked up in Echo's catalog.
  *Covered* means Echo vets or builds it; Echo's index can also pass other packages through from upstream (for example
  `System.*` NuGet packages), which are reported as not covered. Failed lookups are counted as unknown, never as
  uncovered. The project is tagged `echo:full`, `echo:partial` or `echo:none`, and the per-component screen shows each
  package's status and its newest patched build.
- The SBOM keeps the original coordinates: Echo serves its patched build under the same version
  (`jackson-databind 2.18.4` resolves to `2.18.4+echo.1`), so a coordinate diff will not show it. The "latest patched
  build" shown per component is the newest Echo build across all version lines, not necessarily a drop-in for the
  version in use.

## Commands

```sh
sbom-hub generate --prefer-echo ./my-java-app -o bom.json    # routed build + coverage on stderr
sbom-hub echo-coverage bom.json                              # coverage for any CycloneDX SBOM
sbom-hub echo-config maven                                   # settings.xml to adopt in your own builds (also: nuget)
```

For npm, PyPI, Go and Gradle, adopt Echo with the setup guides linked from
<https://docs.echohq.com/api/libraries-repository>; `echo-coverage` still reports their coverage.

## Ask Echo for what it doesn't have

`echo-coverage` tells you which packages Echo doesn't cover. `echo-request` turns that into an Echo artifact
request. It uses the platform key (`SBOMHUB_ECHO_KEY_NAME` / `SBOMHUB_ECHO_KEY`), whose role needs
`repositories.read`, `image_requests.read` and `image_requests.write`.

```sh
sbom-hub echo-request bom.json             # dry run: what Echo has, and what would be requested
sbom-hub echo-request --submit bom.json    # file the requests
```

Each npm, PyPI, Maven, Go and NuGet component is checked at the version the SBOM records. Echo gets a request only
for versions it does not have **and that the ecosystem's public registry publishes**: Echo only builds public packages, so
a private or internal package, or a version that was never published, is reported as "not on the public registry" and not
requested. Maven versions published with a `.RELEASE` suffix (Spring before 5.3) are requested under that spelling, and Go
versions with their `v` prefix. Versions Echo is still reviewing or blocks, lookups that failed, and anything already
requested are left out; values already requested are listed with where they stand, including Echo's reason if it is not
adding them, and the output says who a request is filed for.

The registry confirmation sends the names and versions of packages Echo is missing, private ones included, to npm, PyPI,
Maven Central, NuGet and the Go proxy. Add `--no-registry-check` to skip it; private packages are then not told apart from
public ones. Nothing is filed without `--submit`. The same check is available as
`POST /api/projects/{id}/echo-requests` (body `{"submit": true}` to file; omit it, or send `false`, for a dry run).

The check and the request logic live in the standalone `github.com/brandonatecho/echo-requests` module (the
`echo-requests` tool), which also reads `requirements.txt`, `package.json`, `go.mod`, `pom.xml` and other manifests directly.
