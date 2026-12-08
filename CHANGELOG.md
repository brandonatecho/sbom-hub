# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Entries are managed with [changie](https://changie.dev): add one with `changie new`.


## [v0.8.0] - 2026-12-07
### Added
- The web UI now tells you when a newer release is available: a prompt on startup with the release notes, where you can update, be reminded later, or skip that version, and an "Update available" button in the header and a "Check for updates" link in the footer to find it again. Updating downloads the release for your platform, checks its SHA-256 against the release's checksums.txt, makes sure the new program starts, replaces the program file and offers a restart; where that is not possible (a container, a read-only folder, Homebrew, another machine) the panel says why and links to the release. The check is one anonymous request to GitHub; serve --no-update-check or SBOMHUB_NO_UPDATE_CHECK turns it off

## [v0.7.0] - 2026-12-07
### Added
- sbom-hub echo-request (and POST /api/projects/{id}/echo-requests) checks a project's libraries against Echo version by version and asks Echo for the ones it does not have; a dry run unless --submit. A version is requested only if the ecosystem's public registry publishes it (Echo only builds public packages), so private packages are reported as not on the public registry instead; --no-registry-check skips that confirmation. Values already requested are listed with where they stand, and the output says who a request is filed for. The Echo client, catalog lookup and coverage logic now come from the standalone echo-requests module
### Changed
- Build and release tooling moved to Node 26 and to current major versions of the GitHub Actions that ran on the deprecated Node 20 runtime (GoReleaser, pnpm, golangci-lint); the Docker image builds the web UI on node:26 and installs pnpm directly, since Node 25+ no longer bundles corepack
### Fixed
- GitHub releases now carry their release notes. The GoReleaser config disabled its changelog step, which also made it ignore the notes file generated from the changelog, so releases were published with an empty description
- The release steps in CONTRIBUTING.md now create an annotated tag, so git push --follow-tags pushes it (it skips lightweight tags)

## [v0.6.0] - 2026-12-07
### Changed
- The project now lives at github.com/brandonatecho/sbom-hub and is public. The Go module path, release signing identity and links changed accordingly. Releases before v0.6.0 were published from a private repository and are not available here.

## [v0.5.0] - 2026-12-07
### Added
- Settings sheet. The Dependency-Track URL and key, GitHub token and Echo keys can now be entered in the web UI (gear button, status pills and banners). A real environment variable - from .envrc, a shell profile, a container or service - always wins; the sheet shows each value as From environment, Saved here or Not set. Saved values are kept in a 0600 settings.json, applied immediately, honored by the command line, and secrets are never sent back to the browser. While listening on loopback the API now also rejects foreign Host headers (DNS-rebinding protection).

## [v0.4.1] - 2026-12-07
### Changed
- The install guide and troubleshooting table now explain the macOS "Apple could not verify" warning (the release binary is not notarized yet) and how to clear it.
### Fixed
- The web UI showed a blank page on a fresh install, or whenever Dependency-Track already had projects but SBOM Hub had no sources yet - the API returned null instead of an empty list. Empty lists are now always arrays, the UI tolerates null, an error boundary shows the problem instead of a blank page, and frontend tests now run in CI.

## [v0.4.0] - 2026-12-07
### Added
- Light, dark and system theme switch (top right, remembered in the browser, no flash on load), and page metadata - description, Open Graph and Twitter/X card tags with an on-brand preview image, theme-color, app icons and an install manifest. The server fills in absolute preview URLs from the address the page is served from.
- Click a tag pill to edit tags in a side sheet (applied to the source and its Dependency-Track project together, keeping automatic echo:* tags), and click a severity pill to see the vulnerabilities behind it, with advisory links, CVSS scores and Echo's newest patched build. Findings load first and the Echo hints fill in after. Status pills have tooltips and open the relevant guide.
### Changed
- Sheets replace every modal. Adding a source and confirming a removal now open side sheets instead of a dialog and the browser's confirm box.
- scripts/dt-enable-osv.sh also waits for npm data when OSV_ECOSYSTEMS includes npm, and the setup guide shows how to add npm.

## [v0.3.0] - 2026-12-07
### Added
- Per-component screen. Click a project in the Inventory tab (or "View components" on a run) to see every component with version, type, license, vulnerabilities by severity with advisory links, and Echo coverage with the newest patched build; with search and "only vulnerable" / "only not covered by Echo" filters. The Inventory tab now shows vulnerability counts by severity.
- .NET and Java vulnerability support. scripts/dt-enable-osv.sh enables Dependency-Track's OSV data source and waits for its data, the UI warns when NuGet or Maven advisories are missing so "0 vulnerabilities" is never mistaken for clean, and the bootstrap script now grants the VIEW_VULNERABILITY permission the component screen needs.
- Built-in documentation. The README is now an overview and eight guides (install, Dependency-Track setup, using the UI, source types, CLI and CI, Prefer Echo, configuration, troubleshooting) live in docs/. They are embedded in the binary, shown in a new Docs tab with in-app navigation, copy buttons and links from the status banners, and printed by `sbom-hub docs`.
### Changed
- Clicking a source's name in the Sources tab opens that source's component inventory. If the source has not been uploaded yet, the UI says to run it first.
- The Inventory tab shows each application's source Type and Location, the Sources tab shows each source's vulnerabilities, and hovering a tab explains what it does.
- Portfolios are now marked in the Inventory tab. A portfolio row shows a "portfolio" badge, how many applications it holds and their combined components and vulnerabilities, with its applications nested underneath; click it to collapse or expand.
- The tabs now span the full width of the page, each taking an equal share.

## [v0.2.1] - 2026-12-07
### Added
- scripts/dt-bootstrap.sh prepares a fresh local Dependency-Track (admin password, Automation permissions, API key), and a manually triggered end-to-end workflow tests a published release on Windows and Linux.
### Changed
- README rewritten as a full install, setup and usage guide - release and Docker install, generator prerequisites, Dependency-Track API key setup, UI and CLI walkthrough, CI example, troubleshooting table.
- README troubleshooting now covers the CI environment variable named VERSION that breaks .NET restores.
### Fixed
- Command-line flags may now appear before or after the path or file (for example `sbom-hub generate ./app -o bom.json`); previously a flag after the first positional argument was rejected with "needs exactly one directory".
- A generated SBOM with no components now produces a warning (CLI and UI). dotnet-cyclonedx exits successfully with an empty SBOM when dependency restore fails, which previously uploaded silently.

## [v0.2.0] - 2026-12-07
### Added
- Optional --prefer-echo flag (and a "Prefer Echo" source option in the UI). It routes Maven and SDK-style .NET dependency resolution through Echo's library indexes, with an upstream fallback and warning, and reports which packages Echo vets or builds. New echo-coverage and echo-config commands.
- Syft support for what is deployed rather than built. New "syft" source type (published .NET output, IIS site folders, jar/war archives) and "image" source type (container images from a registry), `generate --image REF`, auto-detect fallback to Syft for other directories, and Syft bundled in the Docker image.
### Changed
- Web UI now uses Echo branding - official logo (light and dark), icon favicon, brand palette, Inter and Geist fonts, and a dark theme that follows the OS setting.

## [v0.1.0] - 2026-12-05
### Added
- Initial release. Go backend and web UI that generate SBOMs for Maven and .NET projects, convert GitHub SPDX exports to CycloneDX, fetch Echo image SBOMs, and upload everything to OWASP Dependency-Track with owner, app ID and risk tags.
### Fixed
- Maven generation no longer silently skips projects whose root sets maven.deploy.skip (for example google/gson), and the Docker image can now write to its data volume as a non-root user.
