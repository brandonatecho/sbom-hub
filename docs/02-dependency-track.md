# Set up Dependency-Track

Do this once. SBOM Hub needs an API key that can create projects, upload SBOMs and read vulnerabilities, and
Dependency-Track needs vulnerability data for .NET and Java.

## 1. Create an API key

1. Open the Dependency-Track UI (<http://localhost:8081> with the compose stack), sign in as `admin` / `admin`, and
   change the password.
2. Go to *Administration → Access Management → Teams → Automation*. Make sure the team has the permissions
   `BOM_UPLOAD`, `PORTFOLIO_MANAGEMENT`, `PROJECT_CREATION_UPLOAD` and `VIEW_VULNERABILITY` (the last one lets the
   per-component screen show vulnerabilities), then create an API key and copy it.
3. Give SBOM Hub the server URL (the **API server**, port 8080 in the compose stack, not the UI) and the key, either in the
   web UI (**Settings** in the top right, or the banner at the top of the page) or as environment variables:

```sh
export SBOMHUB_DTRACK_URL=http://localhost:8080
export SBOMHUB_DTRACK_API_KEY=odt_...
```

With Docker Compose, put the key in `.env` as `SBOMHUB_DTRACK_API_KEY=...` and run `docker compose up -d` again.

Then start the app: `sbom-hub serve` and open <http://127.0.0.1:8088>. The status bar at the top should show
*Dependency-Track 5.x*.

## 2. Vulnerability data for .NET and Java

Dependency-Track only reports what it has advisories for. Out of the box it matches NuGet and Maven packages poorly,
so a project containing `log4j-core 2.14.1` can show "0 vulnerabilities". Enable the [OSV](https://osv.dev) data
source, which covers both (and npm, PyPI and Go):

```sh
DT_ADMIN_PASSWORD=... scripts/dt-enable-osv.sh                       # NuGet and Maven
DT_ADMIN_PASSWORD=... OSV_ECOSYSTEMS="NuGet Maven npm" scripts/dt-enable-osv.sh   # add npm (also PyPI, Go)
```

The script enables OSV in Dependency-Track, asks the bundled compose stack's scheduler to run the mirror now, and
waits until the data is present (a couple of minutes). Or do it by hand: *Administration → Vulnerability Sources →
OSV → enable*. Dependency-Track mirrors each source once a day (OSV at 03:00 UTC) and when the API server starts, so
against another Dependency-Track install, restart its API server after enabling, or wait. Then re-run your sources
(or use *Re-analyze* in Dependency-Track) so existing projects pick up the new data.

SBOM Hub checks for two well-known advisories (Newtonsoft.Json and Log4Shell) and shows a banner at the top of the app
when either is missing, so an empty result is never mistaken for a clean one.

Next: [Using the web UI](03-using-the-ui.md).
