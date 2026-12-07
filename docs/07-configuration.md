# Configuration and security

Secrets come from the environment only; the UI and API never return them.

| Variable | Purpose |
|---|---|
| `SBOMHUB_DTRACK_URL`, `SBOMHUB_DTRACK_API_KEY` | Dependency-Track API server and key |
| `SBOMHUB_GITHUB_TOKEN`, `SBOMHUB_GITHUB_API` | GitHub token; API base for GitHub Enterprise Server (`https://HOST/api/v3`) |
| `SBOMHUB_ECHO_KEY_NAME`, `SBOMHUB_ECHO_KEY` | Echo platform access key (name + secret): image SBOMs and coverage lookups |
| `SBOMHUB_ECHO_LIBRARIES_KEY_NAME`, `SBOMHUB_ECHO_LIBRARIES_KEY` | Echo Libraries key (`et-N` username + key): `--prefer-echo` build routing |

`sbom-hub serve` also takes `--addr` (default `127.0.0.1:8088`) and `--data` (default `~/.sbom-hub`).

## Security model

- The server binds to `127.0.0.1` by default and has **no authentication**. Local-path sources let whoever can reach
  the API read directories the process can read. Put it behind an authenticating proxy before exposing it beyond
  localhost.
- State-changing API calls must be same-origin JSON (CSRF guard).
- Git URLs must be `https://`, `ssh://` or `git@host:path`, without embedded credentials.
- Release checksums are signed with Sigstore keyless signing and releases carry build provenance
  (`gh attestation verify <archive> --repo buildecho/sbom-hub`); see [Install](01-install.md).

## Link previews and installing as an app

The page carries Open Graph and Twitter/X card tags, so a shared link shows a preview card (title, description and the
Echo image) in Slack, Teams, Discord, LinkedIn, Facebook, Instagram messages, iMessage, WhatsApp and X. Instagram has no tags
of its own and uses Open Graph. Crawlers need absolute URLs, so the server fills in the preview image and page URL
from the address the page was reached on. Behind a TLS-terminating proxy, forward the original `Host` header and
`X-Forwarded-Proto: https` so the preview URLs are `https://`. A `Host` header that is not a plain host name is ignored.

The page asks search engines not to index it (`noindex`), because it is an internal tool. A web app manifest and icons
let browsers install it to a home screen or dock.
