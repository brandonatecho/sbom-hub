# Configuration and security

Everything below can be set two ways: as an **environment variable**, or in the web UI's **Settings** (the gear button in the
top right, or any status pill that is "not set").

**The environment always wins.** If a variable is set in the environment that started SBOM Hub (`.envrc` with direnv, your
shell profile, `docker run -e`, a service or CI setting), that value is used and the Settings sheet shows it as *From
environment* and read-only. A value saved in Settings is used only for variables the environment leaves unset. If you save
a value and later set the variable in the environment, the environment value takes over and the sheet says the saved one is
ignored; you can clear it there. Changes made in Settings take effect immediately; changes to the environment need a restart.

**Where saved values live.** In `settings.json` in the data directory (default `~/.sbom-hub`, or `--data`), readable only by
you (mode 0600). They are stored as plain text, like a `.env` file would be, so in a shared or production setup prefer
environment variables fed from a secret manager. The browser and the API never receive a saved secret back: a saved key
shows as "Saved", never as its value. The command line (`generate`, `upload`, `echo-coverage`) also honors values saved in
Settings, from the default data directory `~/.sbom-hub`; if you run `serve --data` with another directory, set the
environment variables for the command line instead.

| Variable | Purpose |
|---|---|
| `SBOMHUB_DTRACK_URL`, `SBOMHUB_DTRACK_API_KEY` | Dependency-Track API server and key |
| `SBOMHUB_NO_UPDATE_CHECK` | Set to any value to stop the web UI looking for a newer release (same as `serve --no-update-check`); see [Updating](09-updating.md) |
| `SBOMHUB_GITHUB_TOKEN`, `SBOMHUB_GITHUB_API` | GitHub token; API base for GitHub Enterprise Server (`https://HOST/api/v3`) |
| `SBOMHUB_ECHO_KEY_NAME`, `SBOMHUB_ECHO_KEY` | Echo platform access key (name + secret): image SBOMs and coverage lookups |
| `SBOMHUB_ECHO_LIBRARIES_KEY_NAME`, `SBOMHUB_ECHO_LIBRARIES_KEY` | Echo Libraries key (`et-N` username + key): `--prefer-echo` build routing |

`sbom-hub serve` also takes `--addr` (default `127.0.0.1:8088`), `--data` (default `~/.sbom-hub`) and `--no-update-check`.

## Security model

- The server binds to `127.0.0.1` by default and has **no authentication**. While it listens on loopback it also refuses API
  requests whose `Host` header is not `localhost`, `127.0.0.1` or `[::1]`, which stops a malicious web page from using DNS
  rebinding to read or change your settings. (Behind a proxy that forwards other host names, bind to a non-loopback address.) Local-path sources let whoever can reach
  the API read directories the process can read. Put it behind an authenticating proxy before exposing it beyond
  localhost.
- State-changing API calls must be same-origin JSON (CSRF guard).
- Installing an update, and restarting into it, are only accepted from the machine the server runs on: a request from
  another host or through a proxy is refused. The update check is one anonymous request to GitHub; see
  [Updating](09-updating.md) for what is sent and how the download is verified.
- Git URLs must be `https://`, `ssh://` or `git@host:path`, without embedded credentials.
- Release checksums are signed with Sigstore keyless signing and releases carry build provenance
  (`gh attestation verify <archive> --repo brandonatecho/sbom-hub`); see [Install](01-install.md).

## Link previews and installing as an app

The page carries Open Graph and Twitter/X card tags, so a shared link shows a preview card (title, description and the
Echo image) in Slack, Teams, Discord, LinkedIn, Facebook, Instagram messages, iMessage, WhatsApp and X. Instagram has no tags
of its own and uses Open Graph. Crawlers need absolute URLs, so the server fills in the preview image and page URL
from the address the page was reached on. Behind a TLS-terminating proxy, forward the original `Host` header and
`X-Forwarded-Proto: https` so the preview URLs are `https://`. A `Host` header that is not a plain host name is ignored.

The page asks search engines not to index it (`noindex`), because it is an internal tool. A web app manifest and icons
let browsers install it to a home screen or dock.
