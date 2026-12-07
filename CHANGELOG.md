# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Entries are managed with [changie](https://changie.dev): add one with `changie new`.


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
