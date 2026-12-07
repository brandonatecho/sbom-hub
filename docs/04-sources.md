# Source types

| Type | What it does | Needs |
|---|---|---|
| `maven` | CycloneDX Maven plugin (`makeAggregateBom`) on a `pom.xml` project, multi-module aware | `mvn` + JDK |
| `dotnet` | [CycloneDX for .NET](https://github.com/CycloneDX/cyclonedx-dotnet) on `.sln`/`.csproj`; recursive `packages.config` scan for legacy .NET Framework | `dotnet-cyclonedx` |
| `syft` | [Syft](https://github.com/anchore/syft) on a **deployed** folder or archive: an IIS site, `dotnet publish` output, a jar/war. No build or source needed | `syft` |
| `image` | Syft on a container image straight from a registry (private registries use your Docker credentials) | `syft` |
| `github` | GitHub dependency-graph SBOM export (SPDX), converted to CycloneDX because Dependency-Track only ingests CycloneDX. Location is `owner/name` | `SBOMHUB_GITHUB_TOKEN` (and `SBOMHUB_GITHUB_API` for GitHub Enterprise Server) |
| `echo-image` | Echo image SBOM (CycloneDX) by digest. Use the `sha256:` digest of the amd64 or arm64 image | Echo access key |
| `auto` | Detects Maven or .NET from a local directory or git URL; any other directory falls back to Syft | |

## Which generator for what

Syft sees what is deployed; the Maven and .NET generators see what a build resolves. Use both:

| Target | Use | Why |
|---|---|---|
| Published .NET output, IIS site folder, jar/war, container image | `syft` / `image` | Reads `*.deps.json`, assemblies and archives; no source or build |
| .NET source repo (SDK-style or legacy `packages.config`) | `dotnet` | Syft found no packages in .NET source trees or `packages.config` in testing (Syft 1.57.2) |
| Maven source repo | `maven` | Resolves transitive dependencies; Syft only parses `pom.xml` |
| Repo you can only read through GitHub | `github` | Dependency-graph export, converted to CycloneDX |

## Notes

- To remove a source, press **Remove** in the Sources tab and confirm in the side sheet. Removing a source does not delete
  its project in Dependency-Track.
- Local-path and git sources run the generator against the checked-out tree. Maven writes `target/bom.json` in that
  tree.
- A git source is cloned shallowly into a temporary directory and removed afterwards. Use SSH keys or a credential
  helper for private repositories; credentials in the URL are rejected.
- A generated SBOM with no components produces a warning: some generators (notably `dotnet-cyclonedx`) exit
  successfully with an empty SBOM when dependency restore failed.
- GitHub Enterprise Server's SBOM export does not include license data, and packages without a purl in a GitHub export
  are skipped.

Next: [Command line and CI](05-cli-and-ci.md).
