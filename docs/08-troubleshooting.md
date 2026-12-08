# Troubleshooting and known limits

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| macOS says *"sbom-hub" Not Opened: Apple could not verify it is free of malware* | The download is quarantined and the binary is not notarized. Run `xattr -d com.apple.quarantine sbom-hub`; see [Install](01-install.md). |
| The update panel says SBOM Hub "can't update itself here" | It runs in a container, its folder isn't writable, it came from Homebrew, or you opened the UI from another machine. The panel gives the reason; see [Updating](09-updating.md#when-it-cant-update-itself). |
| "the download does not match its checksum" or "did not pass its self-check" | The download was corrupted or isn't the right build, and nothing was installed. Try again, or install manually as in [Install](01-install.md#1-the-program). |
| The update panel never appears | Checks are off (`--no-update-check`, or `SBOMHUB_NO_UPDATE_CHECK`), this is a development build, you skipped that version, or GitHub couldn't be reached. **Check for updates** in the footer says which. |
| A value saved in Settings is not being used | The environment sets that variable and wins; Settings shows it as *From environment*. Change it where it is set (`.envrc`, shell profile, service config) and restart, or clear the environment variable. See [Configuration](07-configuration.md). |
| Status bar says *Dependency-Track is not configured* | Enter the URL and API key in Settings (the gear, or the banner), or set `SBOMHUB_DTRACK_URL` / `SBOMHUB_DTRACK_API_KEY` in the environment of the `sbom-hub serve` process and restart it. See [Set up Dependency-Track](02-dependency-track.md). |
| *Cannot reach Dependency-Track* | The URL must be the API server (port 8080 in the compose stack), reachable from where SBOM Hub runs. Inside Docker use `http://dtrack-apiserver:8080`. |
| Upload fails with HTTP 401 or 403 | The key is wrong, or its team lacks `BOM_UPLOAD`, `PORTFOLIO_MANAGEMENT` or `PROJECT_CREATION_UPLOAD`. |
| The per-component screen says vulnerabilities are hidden | The key's team lacks `VIEW_VULNERABILITY`. Add it in Dependency-Track (Administration → Access Management → Teams). |
| A banner says vulnerability data is missing for .NET or Java | Dependency-Track has no OSV data yet. See [Vulnerability data](02-dependency-track.md#2-vulnerability-data-for-net-and-java). |
| A generator badge in the status bar says it is *missing* | Install it (see [Install](01-install.md)) and make sure it is on the `PATH` of the `sbom-hub` process. |
| `dotnet-cyclonedx` fails with a "You must install .NET" message | The tool targets an older .NET runtime than the one installed. Set `DOTNET_ROLL_FORWARD=Major`, and if .NET was installed with a package manager also `DOTNET_ROOT` to the folder that contains `dotnet`. |
| .NET restore fails with `'x' is not a valid version string` (or `RestoreTask returned false`) | An environment variable named `VERSION` (or `Version`) is set in your CI job. MSBuild turns environment variables into build properties, so it overrides the project version. Rename the variable. |
| Maven run fails or finds nothing | Run `mvn -v` as the same user to confirm a JDK is found. Projects that set `maven.deploy.skip` are included. |
| A run succeeds but has a warning that the SBOM has no components | The project probably has dependencies that failed to restore. Fix the restore, then run again. |
| A run shows a warning *fell back to upstream* | Echo could not satisfy the build (or the Libraries key was missing). The SBOM was still produced from upstream packages. See [Prefer Echo](06-prefer-echo.md). |

## Known limits

- **.NET and Java vulnerabilities need the OSV data source.** Dependency-Track's default data (NVD) found nothing for
  NuGet and Maven packages known to be vulnerable in testing, so those projects showed "0 vulnerabilities". SBOM Hub
  warns in the UI when it is missing. See [Set up Dependency-Track](02-dependency-track.md).
- GitHub Enterprise Server's SBOM export does not include license data.
- Packages without a purl in a GitHub export are skipped.
- Not yet supported: Dependency-Track SSO setup, scheduled runs, Echo image lookup by `repo:tag` (digest only), build
  routing for Gradle, npm, PyPI and Go (coverage is reported for them), and published container images.
