# Using the web UI

```sh
sbom-hub serve              # web UI and API on http://127.0.0.1:8088
```

Open <http://127.0.0.1:8088>. The status bar shows whether Dependency-Track is connected, which Echo keys are set, and
which generators SBOM Hub found. Use `--addr` to change the address and `--data DIR` to change where state is kept
(default `~/.sbom-hub/state.json`, mode 0600; in Docker it is the `hub-data` volume).

With Docker, scan local source by mounting it read-only in `compose.yaml` (see the commented `volumes:` line) and use
the container path, for example `/src/payments-web`.

Hover over a tab, or a status pill at the top, to see what it means. Click a status pill to open the guide for it. Everything that needs more room or a decision (adding a source, editing tags, vulnerability details, confirming a removal) opens in a side sheet, never a pop-up window. The sun / monitor / moon switch in the top right chooses the light theme, the dark
theme, or **System** (follow your operating system, and change with it). The choice is remembered in this browser.

## Settings

The gear button in the top right opens **Settings**: the Dependency-Track URL and API key, a GitHub token, and the Echo keys.
Each field shows where its value comes from: *From environment* (set outside SBOM Hub; it wins and cannot be changed here),
*Saved here*, or *Not set*. Saved secrets are never shown again; type a new value to replace one, or clear it. See
[Configuration and security](07-configuration.md) for the precedence rules and where values are stored. The status pills at the
top open the same sheet.

## 1. Add a source

**Sources → Add source.** A source is anything that can produce an SBOM. Choose a type, then fill in:

- **Project name and version**: how the application appears in Dependency-Track (for example `payments-web`, `1.4`).
- **Location**: a local path or git URL, a GitHub `owner/name`, an image reference, or an Echo image digest, depending
  on the type (see [Source types](04-sources.md)).
- **Portfolio** (optional): a parent project to group applications, such as a business line. It is created if missing.
- **Owning team, App ID, Risk rating** (optional): stored as Dependency-Track tags (`team:`, `appid:`, `risk:`) so you
  can filter the inventory by them. Dependency-Track lower-cases tags.
- **Prefer Echo** (optional): see [Prefer Echo](06-prefer-echo.md).

## 2. Run it

Press **Run** on a source. The **Runs** tab shows progress, the component count, Echo coverage (if enabled) and any
warnings or errors. Running a source again uploads a fresh SBOM to the same project.

The **Sources** tab also shows each source's vulnerabilities by severity once it has been uploaded. Click a source's
name to open its inventory.

## 3. Tags and vulnerabilities

**Edit tags.** Click any tag pill (or *+ tag* / *Edit*) in the Sources tab, the Inventory tab or an application's header to open
the tag editor. Add a tag (start with `team:`, `appid:` or `risk:` by convention), remove one with its ×, and save. The
change is applied to the source and, if it has been uploaded, to its Dependency-Track project immediately, because a
source's tags are re-applied on every run. Tags that start with `echo:` are set automatically from Echo coverage; they are
shown but cannot be edited, and they survive an edit. Dependency-Track stores tags in lower case.

**See the vulnerabilities.** Click a severity pill (for example *3 High*) to open the vulnerability sheet: every
vulnerability behind that severity with its advisory link, CVSS score, the component it affects, and Echo's newest
patched build when there is one. Use the severity chips at the top to switch severity, or *Open all components* for the
full per-component screen. On a portfolio row it lists the vulnerabilities of all of its applications.

## 4. Read the inventory

The **Inventory** tab lists everything now in Dependency-Track, one row per application, with its type, location, tags,
component count and vulnerabilities by severity. Portfolios are marked with a "portfolio" badge and show the combined
totals of their applications; click one to collapse or expand it.

**Click an application** (or *View components* on a run) for the per-component screen:

- every component with its version, type, license and vulnerabilities, with the worst components first;
- click a row for its advisories, with CVSS scores and links;
- if Echo keys are configured, whether Echo vets or builds the component and its newest patched build;
- search, **Only vulnerable** and **Only not covered by Echo** filters narrow the list.

"none found" means Dependency-Track has no advisory for that component. It is only meaningful once vulnerability data
is enabled for that ecosystem; see [Set up Dependency-Track](02-dependency-track.md).

Next: [Source types](04-sources.md) · [Command line and CI](05-cli-and-ci.md).
