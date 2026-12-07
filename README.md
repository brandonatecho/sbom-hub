<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/echo-logo-dark.svg">
    <img alt="Echo" src="docs/brand/echo-logo-light.svg" height="32">
  </picture>
</p>

# SBOM Hub

One SBOM inventory for everything, including what [Echo](https://echohq.com) doesn't serve.

Echo produces SBOMs for the images and libraries it builds. Your own first-party code (C#/.NET, Java,
Angular, apps that never touch a container) is outside that. SBOM Hub generates SBOMs for those with
open source tools, pulls Echo's SBOMs, and loads all of it into one
[OWASP Dependency-Track](https://dependencytrack.org) inventory, tagged with owner, app ID and risk rating.

```
 Maven / .NET source ─┐
 Deployed folders,    │
 jars, images (Syft) ─┼──► SBOM Hub (Go API + web UI) ──► Dependency-Track
 GitHub SBOM export ──┤
 Echo image SBOMs ────┘
```

**Contents:** [Install](#install) · [Set up Dependency-Track](#set-up-dependency-track) ·
[Run it](#run-it) · [Use it](#use-it) · [Use it in CI](#use-it-in-ci) ·
[Source types](#source-types) · [Prefer Echo](#prefer-echo-optional) · [Troubleshooting](#troubleshooting) ·
[Security](#security-model) · [Known limits](#known-limits)

## Install

You need three things: the `sbom-hub` program, the SBOM generators for the kinds of code you have, and a
Dependency-Track server to hold the inventory. Pick the generators you need from the table.

### 1. The program

**Option A: release binary.** Download the archive for your OS and CPU from
[Releases](../../releases) (linux, macOS and Windows; amd64 and arm64), verify it, and put `sbom-hub`
(`sbom-hub.exe` on Windows) on your `PATH`.

```sh
# macOS / Linux example
tar xzf sbom-hub_<version>_<os>_<arch>.tar.gz
sudo mv sbom-hub /usr/local/bin/
sbom-hub version
```

Verify the download before running it (needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)):

```sh
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/buildecho/sbom-hub/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt        # macOS: shasum -a 256 --ignore-missing -c checksums.txt
```

Windows builds are published but have not been tested on Windows yet. Use PowerShell syntax for the
environment variables below (`$env:SBOMHUB_DTRACK_URL = "..."`).

**Option B: Docker Compose** (runs Dependency-Track and SBOM Hub together; includes Maven, a JDK and Syft,
but not the .NET tool). There is no published image yet, so clone this repository and build it:

```sh
git clone https://github.com/buildecho/sbom-hub && cd sbom-hub
cp .env.example .env
docker compose up -d --build
```

**Option C: from source.** Go (see `go.mod`), Node 24 and pnpm 10: `make web build`, then `./dist/sbom-hub`.

### 2. The generators

Install only what your code needs. `sbom-hub` shows which ones it can find at the top of the UI
(and `GET /api/generators`).

| You have | Install | Tested with |
|---|---|---|
| Maven projects (`pom.xml`) | Maven and a JDK on your `PATH` (`mvn`) | Maven 3.x, JDK 21 |
| .NET source (SDK-style projects or legacy `packages.config`) | the .NET SDK, then `dotnet tool install --global CycloneDX` (the command is `dotnet-cyclonedx`; make sure `~/.dotnet/tools` is on your `PATH`) | CycloneDX 6.3.2 |
| Deployed folders (IIS sites, `dotnet publish` output), jars/wars, container images | [Syft](https://github.com/anchore/syft#installation) (`syft`) | Syft 1.57.2 |
| GitHub repos you only read through the API | nothing; set `SBOMHUB_GITHUB_TOKEN` | |

### 3. Dependency-Track

SBOM Hub uploads to a [Dependency-Track](https://docs.dependencytrack.org/getting-started/deploy-docker/) 5.x
server (tested with 5.2.1). Use your existing one, or run the one in this repo's `compose.yaml`:
`docker compose up -d dtrack-apiserver dtrack-frontend dtrack-postgres`.

## Set up Dependency-Track

Do this once. SBOM Hub needs an API key with permission to create projects and upload SBOMs.

1. Open the Dependency-Track UI (<http://localhost:8081> with the compose stack), sign in as `admin` / `admin`,
   and change the password.
2. Go to *Administration → Access Management → Teams → Automation*. Make sure the team has the permissions
   `BOM_UPLOAD`, `PORTFOLIO_MANAGEMENT`, `PROJECT_CREATION_UPLOAD` and `VIEW_VULNERABILITY` (the last one lets the
   per-component screen show vulnerabilities), then create an API key and copy it.
3. Give SBOM Hub the server URL (the **API server**, port 8080 in the compose stack, not the UI) and the key:

```sh
export SBOMHUB_DTRACK_URL=http://localhost:8080
export SBOMHUB_DTRACK_API_KEY=odt_...
```

With Docker Compose, put the key in `.env` as `SBOMHUB_DTRACK_API_KEY=...` and run `docker compose up -d` again.

## Run it

```sh
sbom-hub serve              # web UI and API on http://127.0.0.1:8088
```

Open <http://127.0.0.1:8088>. The status bar should show *Dependency-Track 5.x* and the generators it found.
Use `--addr` to change the address and `--data DIR` to change where state is kept (default `~/.sbom-hub/state.json`,
mode 0600; in Docker it is the `hub-data` volume).

With Docker, scan local source by mounting it read-only in `compose.yaml` (see the commented `volumes:` line)
and use the container path, for example `/src/payments-web`.

## Use it

### In the web UI

1. **Sources → Add source.** Choose a type, then fill in:
   - **Project name and version**: how the application appears in Dependency-Track (for example `payments-web`, `1.4`).
   - **Location**: a local path or git URL, a GitHub `owner/name`, an image reference, or an Echo image digest,
     depending on the type (see [Source types](#source-types)).
   - **Portfolio** (optional): a parent project to group applications, such as a business line. It is created if missing.
   - **Owning team, App ID, Risk rating** (optional): stored as Dependency-Track tags (`team:`, `appid:`, `risk:`)
     so you can filter the inventory by them. Tags are lower-cased by Dependency-Track.
   - **Prefer Echo** (optional): see [Prefer Echo](#prefer-echo-optional).
2. Press **Run** on the source. The **Runs** tab shows progress, the component count, Echo coverage (if
   enabled) and any warnings or errors.
3. The **Inventory** tab lists the projects now in Dependency-Track with their vulnerability counts by severity.
   **Click a project** (or *View components* on a run) for the per-component screen: every component with its
   version, type, license, vulnerabilities (click a row for the advisories, CVSS score and links) and, if Echo keys
   are configured, whether Echo vets or builds it and its newest patched build. Search, "Only vulnerable" and
   "Only not covered by Echo" filters narrow the list; the worst components sort first.

Running a source again uploads a fresh SBOM to the same project.

### On the command line

```sh
sbom-hub generate ./my-java-app -o bom.json            # SBOM for a source tree (type auto-detected)
sbom-hub generate --type dotnet ./MyApp -o bom.json    # force a generator: maven, dotnet or syft
sbom-hub generate --type syft 'C:\inetpub\mysite' -o bom.json   # a deployed folder (or a .war/.jar/.zip file)
sbom-hub generate --image ghcr.io/org/app:1.2 -o bom.json       # a container image from a registry
sbom-hub convert github-export.spdx.json -o bom.json   # GitHub's SPDX export -> CycloneDX

sbom-hub upload --name payments-web --version 1.4 --parent "Retail" \
  --tag team:payments --tag appid:APP-1042 --tag risk:high bom.json
```

`generate` and `convert` need no Dependency-Track. `upload` needs the two `SBOMHUB_DTRACK_*` variables.
`sbom-hub help` lists everything.

## Use it in CI

The usual pattern is one pipeline step per repository that generates the SBOM where the code is built and
uploads it. A GitHub Actions sketch for a .NET repo (adapt the names; this exact workflow has not been run):

```yaml
jobs:
  sbom:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v5
      - run: dotnet tool install --global CycloneDX
      - name: Get SBOM Hub
        run: gh release download v0.2.1 --repo buildecho/sbom-hub --pattern '*windows_amd64.zip' && 7z x sbom-hub_*_windows_amd64.zip
        env: { GH_TOKEN: "${{ secrets.GITHUB_TOKEN }}" }
      - run: ./sbom-hub.exe generate --type dotnet . -o bom.json
      - run: >
          ./sbom-hub.exe upload --name ${{ github.event.repository.name }} --version ${{ github.ref_name }}
          --parent "Retail" --tag team:payments --tag appid:APP-1042 bom.json
        env:
          SBOMHUB_DTRACK_URL: ${{ secrets.DTRACK_URL }}
          SBOMHUB_DTRACK_API_KEY: ${{ secrets.DTRACK_API_KEY }}
```

The same two commands work in any CI system: generate, then upload. For many repositories without touching
their pipelines, use the `github` source type, which reads GitHub's own dependency-graph export for each repo.

## Vulnerability data for .NET and Java

Dependency-Track only reports what it has advisories for. Out of the box it matches NuGet and Maven packages
poorly, so a project containing `log4j-core 2.14.1` can show "0 vulnerabilities". Enable the
[OSV](https://osv.dev) data source, which covers both (and npm, PyPI and Go):

```sh
DT_ADMIN_PASSWORD=... scripts/dt-enable-osv.sh              # NuGet and Maven; set OSV_ECOSYSTEMS to change which
```

The script enables OSV in Dependency-Track, asks the bundled compose stack's scheduler to run the mirror now,
and waits until the data is present (a couple of minutes). Or do it by hand: *Administration → Vulnerability
Sources → OSV → enable*. Dependency-Track mirrors each source once a day (OSV at 03:00 UTC) and when the API server
starts, so against another Dependency-Track install, restart its API server after enabling, or wait. Then re-run
your sources (or use *Re-analyze* in Dependency-Track) so existing projects pick up the new data.

SBOM Hub checks for two well-known advisories (Newtonsoft.Json and Log4Shell) and shows a banner when either is
missing, so an empty result is never mistaken for a clean one.

## Source types

| Type | What it does | Needs |
|---|---|---|
| `maven` | CycloneDX Maven plugin (`makeAggregateBom`) on a `pom.xml` project, multi-module aware | `mvn` + JDK |
| `dotnet` | [CycloneDX for .NET](https://github.com/CycloneDX/cyclonedx-dotnet) on `.sln`/`.csproj`; recursive `packages.config` scan for legacy .NET Framework | `dotnet-cyclonedx` |
| `syft` | [Syft](https://github.com/anchore/syft) on a **deployed** folder or archive: an IIS site, `dotnet publish` output, a jar/war. No build or source needed | `syft` |
| `image` | Syft on a container image straight from a registry (private registries use your Docker credentials) | `syft` |
| `github` | GitHub dependency-graph SBOM export (SPDX), converted to CycloneDX because Dependency-Track only ingests CycloneDX. Location is `owner/name` | `SBOMHUB_GITHUB_TOKEN` (and `SBOMHUB_GITHUB_API` for GitHub Enterprise Server) |
| `echo-image` | Echo image SBOM (CycloneDX) by digest. Use the `sha256:` digest of the amd64 or arm64 image | Echo access key |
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
A git source is cloned shallowly into a temporary directory and removed afterwards; use SSH keys or a credential
helper for private repositories (credentials in the URL are rejected).

## Prefer Echo (optional)

Pass `--prefer-echo` (CLI) or tick **Prefer Echo** on a source (UI, `"preferEcho": true` in the API) to point
dependencies at Echo's libraries wherever Echo has them. It is off by default. It needs two Echo keys, created in the
Echo platform under *Settings → Keys*:

```sh
export SBOMHUB_ECHO_KEY_NAME=...  SBOMHUB_ECHO_KEY=...                       # platform key: catalog lookups
export SBOMHUB_ECHO_LIBRARIES_KEY_NAME=et-1  SBOMHUB_ECHO_LIBRARIES_KEY=...   # Libraries key: build routing
```

- **Build routing.** Maven resolves through `maven.echohq.com` using a generated mirror `settings.xml` and an
  isolated local repository (so a cached upstream jar cannot mask Echo). SDK-style .NET projects restore through
  `nuget.echohq.com` with a generated `NuGet.Config` and an isolated package folder. Credentials are read from
  `SBOMHUB_ECHO_LIBRARIES_KEY` at run time and are never written to disk. If resolving through Echo fails,
  SBOM Hub retries against upstream and records a warning, because an SBOM job should not break on one
  missing artifact. Legacy `packages.config` projects are not restored, so routing does not apply to them.
- **Coverage.** Every distinct npm, PyPI, Maven, Go and NuGet package in the BOM is looked up in Echo's catalog.
  *Covered* means Echo vets or builds it; Echo's index can also pass other packages through from upstream
  (for example `System.*` NuGet packages), which are reported as not covered. Failed lookups are counted as
  unknown, never as uncovered. The project is tagged `echo:full`, `echo:partial` or `echo:none`.
- The BOM keeps the original coordinates: Echo serves its patched build under the same version
  (`jackson-databind 2.18.4` resolves to `2.18.4+echo.1`), so a coordinate diff will not show it.

```sh
sbom-hub generate --prefer-echo ./my-java-app -o bom.json    # routed build + coverage on stderr
sbom-hub echo-coverage bom.json                              # coverage for any CycloneDX BOM
sbom-hub echo-config maven                                   # settings.xml to adopt in your own builds (also: nuget)
```

For npm, PyPI, Go and Gradle, adopt Echo with the setup guides linked from
<https://docs.echohq.com/api/libraries-repository>; `echo-coverage` still reports their coverage.

## Configuration reference

Secrets come from the environment only; the UI and API never return them.

| Variable | Purpose |
|---|---|
| `SBOMHUB_DTRACK_URL`, `SBOMHUB_DTRACK_API_KEY` | Dependency-Track API server and key |
| `SBOMHUB_GITHUB_TOKEN`, `SBOMHUB_GITHUB_API` | GitHub token; API base for GitHub Enterprise Server (`https://HOST/api/v3`) |
| `SBOMHUB_ECHO_KEY_NAME`, `SBOMHUB_ECHO_KEY` | Echo platform access key (name + secret): image SBOMs and coverage lookups |
| `SBOMHUB_ECHO_LIBRARIES_KEY_NAME`, `SBOMHUB_ECHO_LIBRARIES_KEY` | Echo Libraries key (`et-N` username + key): `--prefer-echo` build routing |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Status bar says *Dependency-Track is not configured* | `SBOMHUB_DTRACK_URL` / `SBOMHUB_DTRACK_API_KEY` were not set in the environment of the `sbom-hub serve` process. Restart it with them set. |
| *Cannot reach Dependency-Track* | The URL must be the API server (port 8080 in the compose stack), reachable from where SBOM Hub runs. Inside Docker use `http://dtrack-apiserver:8080`. |
| Upload fails with HTTP 401 or 403 | The key is wrong, or its team lacks `BOM_UPLOAD`, `PORTFOLIO_MANAGEMENT` or `PROJECT_CREATION_UPLOAD`. |
| The per-component screen says vulnerabilities are hidden | The key's team lacks `VIEW_VULNERABILITY`. Add it in Dependency-Track (Administration → Access Management → Teams). |
| A generator shows *<tool> missing* | Install it (see [The generators](#2-the-generators)) and make sure it is on the `PATH` of the `sbom-hub` process. |
| `dotnet-cyclonedx` fails with a "You must install .NET" message | The tool targets an older .NET runtime than the one installed. Set `DOTNET_ROLL_FORWARD=Major`, and if .NET was installed with a package manager also `DOTNET_ROOT` to the folder that contains `dotnet`. |
| .NET restore fails with `'x' is not a valid version string` (or `RestoreTask returned false`) | An environment variable named `VERSION` (or `Version`) is set in your CI job. MSBuild turns environment variables into build properties, so it overrides the project version. Rename the variable. |
| Maven run fails or finds nothing | Run `mvn -v` as the same user to confirm a JDK is found. Projects that set `maven.deploy.skip` are included. |
| Run succeeds but Dependency-Track shows 0 vulnerabilities | See [Known limits](#known-limits): NuGet vulnerabilities need an OSV or similar data source. |
| Run shows a warning *fell back to upstream* | Echo could not satisfy the build (or the Libraries key was missing). The SBOM was still produced from upstream packages. |

## Security model

- The server binds to `127.0.0.1` by default and has **no authentication**. Local-path sources let
  whoever can reach the API read directories the process can read. Put it behind an authenticating
  proxy before exposing it beyond localhost.
- State-changing API calls must be same-origin JSON (CSRF guard).
- Git URLs must be `https://`, `ssh://` or `git@host:path`, without embedded credentials.
- Release checksums are signed with Sigstore keyless signing and releases carry build provenance
  (`gh attestation verify <archive> --repo buildecho/sbom-hub`).

## Known limits

- **.NET and Java vulnerabilities need the OSV data source.** Dependency-Track's default data (NVD) found nothing
  for NuGet and Maven packages known to be vulnerable in testing, so those projects showed "0 vulnerabilities".
  See [Vulnerability data for .NET and Java](#vulnerability-data-for-net-and-java). SBOM Hub warns in the UI when
  it is missing.
- GitHub Enterprise Server's SBOM export does not include license data.
- Packages without a purl in a GitHub export are skipped.
- Not yet supported: Dependency-Track SSO setup, scheduled runs, Echo image lookup by `repo:tag`
  (digest only), build routing for Gradle, npm, PyPI and Go (coverage is reported for them), published
  container images, Windows testing.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). `make web build test`.

License: [Apache-2.0](LICENSE).

"Echo" and the Echo logo are trademarks of Echo. The Apache-2.0 license covers the code, not the Echo name or
logo (`docs/brand/`, `web/src/assets/echo-logo-*.svg`, `web/public/favicon.svg`); forks should replace them.
