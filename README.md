<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/echo-logo-dark.svg">
    <img alt="Echo" src="docs/brand/echo-logo-light.svg" height="32">
  </picture>
</p>

# SBOM Hub

One SBOM inventory for everything, including what [Echo](https://echohq.com) doesn't serve.

Echo produces SBOMs for the images and libraries it builds. Your own first-party code (C#/.NET, Java,
Angular, apps that never touch a container) is outside that. `sbom-hub` generates SBOMs for those
with open source tools, pulls Echo's SBOMs, and loads all of it into one
[OWASP Dependency-Track](https://dependencytrack.org) inventory, tagged with owner, app ID and risk rating.

```
 Maven / .NET repos ──┐
 GitHub SBOM export ──┼──► sbom-hub (Go API + web UI) ──► Dependency-Track
 Echo image SBOMs ────┘
```

## Source types

| Type | What it does | Needs |
|---|---|---|
| `maven` | CycloneDX Maven plugin (`makeAggregateBom`) on a `pom.xml` project, multi-module aware | `mvn` + JDK |
| `dotnet` | [CycloneDX for .NET](https://github.com/CycloneDX/cyclonedx-dotnet) on `.sln`/`.csproj`; recursive `packages.config` scan for legacy .NET Framework | `dotnet-cyclonedx` |
| `syft` | [Syft](https://github.com/anchore/syft) on a **deployed** folder or archive: an IIS site, `dotnet publish` output, a jar/war. No build or source needed | `syft` |
| `image` | Syft on a container image straight from a registry (private registries use your Docker credentials) | `syft` |
| `github` | GitHub dependency-graph SBOM export (SPDX), converted to CycloneDX because Dependency-Track only ingests CycloneDX | `SBOMHUB_GITHUB_TOKEN` |
| `echo-image` | Echo image SBOM (CycloneDX) by digest | Echo access key |
| `auto` | Detects Maven or .NET from a local directory or git URL; any other directory falls back to Syft | |

### Which generator for what

Syft sees what is deployed; the Maven and .NET generators see what a build resolves. Use both:

| Target | Use | Why |
|---|---|---|
| Published .NET output, IIS site folder, jar/war, container image | `syft` / `image` | Reads `*.deps.json`, assemblies and archives; no source or build |
| .NET source repo (SDK-style or legacy `packages.config`) | `dotnet` | Syft found no packages in .NET source trees or `packages.config` in testing (Syft 1.57.2) |
| Maven source repo | `maven` | Resolves transitive dependencies; Syft only parses `pom.xml` |
| Repo you can only read through GitHub | `github` | Dependency-graph export, converted to CycloneDX |

Local-path and git sources run the generator against the checked-out tree. Maven writes `target/bom.json` in that tree.

## Prefer Echo (optional)

Pass `--prefer-echo` (CLI) or tick **Prefer Echo** on a source (UI, `"preferEcho": true` in the API) to point
dependencies at Echo's libraries wherever Echo has them. It is off by default.

- **Build routing.** Maven resolves through `maven.echohq.com` using a generated mirror `settings.xml` and an
  isolated local repository (so a cached upstream jar cannot mask Echo). SDK-style .NET projects restore through
  `nuget.echohq.com` with a generated `NuGet.Config` and an isolated package folder. Credentials are read from
  `SBOMHUB_ECHO_LIBRARIES_KEY` at run time and are never written to disk. If resolving through Echo fails,
  sbom-hub retries against upstream and records a warning, because an SBOM job should not break on one
  missing artifact. Legacy `packages.config` projects are not restored, so routing does not apply to them.
- **Coverage.** Every distinct npm, PyPI, Maven, Go and NuGet package in the BOM is looked up in Echo's catalog.
  *Covered* means Echo vets or builds it; Echo's index can also pass other packages through from upstream
  (for example `System.*` NuGet packages), which are reported as not covered. Failed lookups are counted as
  unknown, never as uncovered. The project is tagged `echo:full`, `echo:partial` or `echo:none`.
- The BOM keeps the original coordinates: Echo serves its patched build under the same version
  (`jackson-databind 2.18.4` resolves to `2.18.4+echo.1`), so a coordinate diff will not show it.

```sh
export SBOMHUB_ECHO_KEY_NAME=... SBOMHUB_ECHO_KEY=...                 # platform key: catalog lookups
export SBOMHUB_ECHO_LIBRARIES_KEY_NAME=et-1 SBOMHUB_ECHO_LIBRARIES_KEY=...   # Libraries key: routing
sbom-hub generate --prefer-echo ./my-java-app -o bom.json    # routed build + coverage on stderr
sbom-hub echo-coverage bom.json                              # coverage for any CycloneDX BOM
sbom-hub echo-config maven                                   # settings.xml to commit/adopt (also: nuget)
```

For npm, PyPI, Go and Gradle, adopt Echo with the setup guides linked from
<https://docs.echohq.com/api/libraries-repository>; `echo-coverage` still reports their coverage.

## Quick start (Docker)

```sh
cp .env.example .env
docker compose up -d --build        # Dependency-Track + sbom-hub
```

1. Open Dependency-Track at <http://localhost:8081>, sign in as `admin` / `admin`, change the password.
2. *Administration → Access Management → Teams → Automation*: add `PORTFOLIO_MANAGEMENT` and
   `PROJECT_CREATION_UPLOAD`, create an API key, put it in `.env` as `SBOMHUB_DTRACK_API_KEY`.
3. `docker compose up -d`, then open <http://localhost:8088>, add a source and press **Run**.

The container includes Maven and a JDK. For .NET, run `dotnet-cyclonedx` on your build agent and use
`sbom-hub upload`, or run the `sbom-hub` binary where the .NET SDK is installed.

## Binary

Download from [Releases](../../releases) (linux/macOS/Windows, amd64/arm64) or build with `make web build`.

```sh
export SBOMHUB_DTRACK_URL=http://localhost:8080
export SBOMHUB_DTRACK_API_KEY=...
sbom-hub serve                                   # UI + API on http://127.0.0.1:8088

sbom-hub generate ./my-java-app -o bom.json      # no Dependency-Track needed
sbom-hub convert github-export.spdx.json -o bom.json
sbom-hub upload --name payments-web --version 1.4 --parent "Retail" \
  --tag team:payments --tag appid:APP-1042 --tag risk:high bom.json
```

### Configuration

Secrets come from the environment only; the UI and API never return them.

| Variable | Purpose |
|---|---|
| `SBOMHUB_DTRACK_URL`, `SBOMHUB_DTRACK_API_KEY` | Dependency-Track API server and key |
| `SBOMHUB_GITHUB_TOKEN`, `SBOMHUB_GITHUB_API` | GitHub token; API base for GitHub Enterprise Server (`https://HOST/api/v3`) |
| `SBOMHUB_ECHO_KEY_NAME`, `SBOMHUB_ECHO_KEY` | Echo platform access key (name + secret): image SBOMs and coverage lookups |
| `SBOMHUB_ECHO_LIBRARIES_KEY_NAME`, `SBOMHUB_ECHO_LIBRARIES_KEY` | Echo Libraries key (`et-N` username + key): `--prefer-echo` build routing |

## Security model

- The server binds to `127.0.0.1` by default and has **no authentication**. Local-path sources let
  whoever can reach the API read directories the process can read. Put it behind an authenticating
  proxy before exposing it beyond localhost.
- State-changing API calls must be same-origin JSON (CSRF guard).
- Git URLs must be `https://`, `ssh://` or `git@host:path`, without embedded credentials.
- Release checksums are signed with Sigstore keyless signing. Verify a download:

```sh
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/buildecho/sbom-hub/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
```

## Known limits

- Dependency-Track matches vulnerabilities from its own data sources. Its built-in analyzer relies on
  NVD CPE matching, which works poorly for NuGet packages. Enable the OSV data source (covers NuGet,
  npm, Maven, PyPI, Go) or use another finding source such as Dependabot.
- GitHub Enterprise Server's SBOM export does not include license data.
- Packages without a purl in a GitHub export are skipped.
- Not yet supported: Dependency-Track SSO setup, scheduled runs, Echo image lookup by `repo:tag`
  (digest only), build routing for Gradle, npm, PyPI and Go (coverage is reported for them).

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). `make web build test`.

License: [Apache-2.0](LICENSE).

"Echo" and the Echo logo are trademarks of Echo. The Apache-2.0 license covers the code, not the Echo name or
logo (`docs/brand/`, `web/src/assets/echo-logo-*.svg`, `web/public/favicon.svg`); forks should replace them.
