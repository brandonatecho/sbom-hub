# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Entries are managed with [changie](https://changie.dev): add one with `changie new`.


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
