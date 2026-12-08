<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/echo-logo-dark.svg">
    <img alt="Echo" src="docs/brand/echo-logo-light.svg" height="32">
  </picture>
</p>

# SBOM Hub

One SBOM inventory for everything, including what [Echo](https://echohq.com) doesn't serve.

Echo produces SBOMs for the images and libraries it builds. Your own first-party code (C#/.NET, Java, Angular, apps
that never touch a container) is outside that. SBOM Hub generates SBOMs for those with open source tools, pulls Echo's
SBOMs, and loads all of it into one [OWASP Dependency-Track](https://dependencytrack.org) inventory, tagged with owning
team, app ID and risk rating. A web UI shows every application, every component in it, its vulnerabilities, and how
much of it Echo already covers.

```
 Maven / .NET source ─┐
 Deployed folders,    │
 jars, images (Syft) ─┼──► SBOM Hub (Go API + web UI) ──► Dependency-Track
 GitHub SBOM export ──┤
 Echo image SBOMs ────┘
```

## Quick start

1. **Install** the program and the generators you need: [Install](docs/01-install.md).
2. **Connect Dependency-Track** and turn on vulnerability data for .NET and Java:
   [Set up Dependency-Track](docs/02-dependency-track.md).
3. **Run it** and add your first source:

```sh
export SBOMHUB_DTRACK_URL=http://localhost:8080
export SBOMHUB_DTRACK_API_KEY=odt_...
sbom-hub serve              # open http://127.0.0.1:8088
```

## Documentation

These guides are built into the app: open the **Docs** tab in the web UI, or run `sbom-hub docs` in a terminal.

| Guide | What it covers |
|---|---|
| [Install](docs/01-install.md) | The binary, Docker Compose, and the generators for Maven, .NET and Syft |
| [Set up Dependency-Track](docs/02-dependency-track.md) | The API key and its permissions; vulnerability data for .NET and Java |
| [Using the web UI](docs/03-using-the-ui.md) | Adding sources, running them, the inventory and the per-component screen |
| [Source types](docs/04-sources.md) | Every kind of source, and which generator fits which kind of code |
| [Command line and CI](docs/05-cli-and-ci.md) | `generate`, `convert`, `upload`, and a CI example |
| [Prefer Echo](docs/06-prefer-echo.md) | Building against Echo's libraries and seeing which packages Echo covers |
| [Configuration and security](docs/07-configuration.md) | Environment variables and the security model |
| [Troubleshooting and known limits](docs/08-troubleshooting.md) | Symptoms and fixes |
| [Updating](docs/09-updating.md) | The update prompt, skipping a version, and what installing does |

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). `make web build test`. The guides in `docs/` and this README are embedded in the
binary at build time, so edit them there.

License: [Apache-2.0](LICENSE).

"Echo" and the Echo logo are trademarks of Echo. The Apache-2.0 license covers the code, not the Echo name or logo
(`docs/brand/`, `web/src/assets/echo-logo-*.svg`, `web/public/favicon.svg`); forks should replace them.
