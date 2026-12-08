# Install

You need three things: the `sbom-hub` program, the SBOM generators for the kinds of code you have, and a
Dependency-Track server to hold the inventory. Pick the generators you need from the table below, then continue with
[Set up Dependency-Track](02-dependency-track.md).

## 1. The program

**Option A: release binary.** Download the archive for your OS and CPU from the
[Releases page](https://github.com/brandonatecho/sbom-hub/releases) (linux, macOS and Windows; amd64 and arm64), verify it,
and put `sbom-hub` (`sbom-hub.exe` on Windows) on your `PATH`.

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
  --certificate-identity-regexp 'https://github.com/brandonatecho/sbom-hub/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt        # macOS: shasum -a 256 --ignore-missing -c checksums.txt
```

**macOS: "Apple could not verify "sbom-hub" is free of malware."** Browsers mark downloaded files as quarantined, and the
release binary is not yet signed with an Apple Developer ID or notarized, so Gatekeeper refuses to open it the first time.
You have just verified the download with cosign and the checksum, so you can clear the flag yourself:

```sh
xattr -d com.apple.quarantine sbom-hub
```

Alternatively, try to open it once, then go to *System Settings → Privacy & Security* and choose **Open Anyway**. Click
**Done** on the warning, not *Move to Trash*. Downloading with `curl` or `gh release download` does not add the flag, so it
avoids the warning. If you already got the warning for a file, extract a fresh copy from the archive and clear the flag
before the first run.

Windows builds are tested on GitHub's Windows runners. Use PowerShell syntax for environment variables
(`$env:SBOMHUB_DTRACK_URL = "..."`).

**Option B: Docker Compose.** Runs Dependency-Track and SBOM Hub together, and includes Maven, a JDK and Syft (but not
the .NET tool). There is no published image yet, so clone the repository and build it:

```sh
git clone https://github.com/brandonatecho/sbom-hub && cd sbom-hub
cp .env.example .env
docker compose up -d --build
```

**Option C: from source.** Go (see `go.mod`), Node 26 and pnpm 10: `make web build`, then `./dist/sbom-hub`.

Once it is installed, the web UI tells you when a newer version is out and can install it for you; see
[Updating](09-updating.md).

## 2. The generators

Install only what your code needs. SBOM Hub shows which ones it can find at the top of the web UI.

| You have | Install | Tested with |
|---|---|---|
| Maven projects (`pom.xml`) | Maven and a JDK on your `PATH` (`mvn`) | Maven 3.x, JDK 21 |
| .NET source (SDK-style projects or legacy `packages.config`) | the .NET SDK, then `dotnet tool install --global CycloneDX` (the command is `dotnet-cyclonedx`; make sure `~/.dotnet/tools` is on your `PATH`) | CycloneDX 6.3.2 |
| Deployed folders (IIS sites, `dotnet publish` output), jars/wars, container images | [Syft](https://github.com/anchore/syft#installation) (`syft`) | Syft 1.57.2 |
| GitHub repos you only read through the API | nothing; set `SBOMHUB_GITHUB_TOKEN` | |

Which generator fits which kind of code is explained in [Source types](04-sources.md).

## 3. Dependency-Track

SBOM Hub uploads to a [Dependency-Track](https://docs.dependencytrack.org/getting-started/deploy-docker/) 5.x server
(tested with 5.2.1). Use your existing one, or run the one in the repository's `compose.yaml`:
`docker compose up -d dtrack-apiserver dtrack-frontend dtrack-postgres`.

Next: [Set up Dependency-Track](02-dependency-track.md).
