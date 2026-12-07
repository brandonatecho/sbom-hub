#!/usr/bin/env bash
# Enable the OSV vulnerability data source in Dependency-Track and wait until its data is present.
#
# Why: Dependency-Track's default data (NVD) matches NuGet and Maven packages poorly, so .NET and
# Java projects show "0 vulnerabilities" even when they contain known-vulnerable libraries. OSV
# (https://osv.dev) covers both. Dependency-Track mirrors each data source on a daily schedule
# (03:00 UTC for OSV), so enabling it alone does not fetch anything until then.
#
#   usage: DT_ADMIN_PASSWORD=... scripts/dt-enable-osv.sh [API_URL]     (default http://localhost:8080)
#   env:   DT_ADMIN_USER   admin user name                              (default admin)
#          OSV_ECOSYSTEMS  space-separated OSV ecosystems to mirror     (default "NuGet Maven")
#                          others: npm PyPI Go (npm adds about 80,000 advisories; about a minute extra)
#          DT_COMPOSE_DIR  directory of this repo's compose.yaml        (default: the repo root)
#
# With the compose stack in this repo the script also asks Dependency-Track's scheduler to run the
# mirror immediately. Against any other Dependency-Track, restart the API server after enabling, or
# wait for the next 03:00 UTC run; then re-run this script to confirm the data arrived.
set -euo pipefail

API="${1:-http://localhost:8080}"
USER_NAME="${DT_ADMIN_USER:-admin}"
PASS="${DT_ADMIN_PASSWORD:?set DT_ADMIN_PASSWORD to the Dependency-Track admin password}"
ECOS="${OSV_ECOSYSTEMS:-NuGet Maven}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
COMPOSE_DIR="${DT_COMPOSE_DIR:-$HERE}"
# Well-known advisories that only exist once OSV data for the ecosystem has been mirrored.
CANARIES=""
case " $ECOS " in *" NuGet "*) CANARIES="$CANARIES GHSA-5crp-9r3c-p9vr" ;; esac   # Newtonsoft.Json
case " $ECOS " in *" Maven "*) CANARIES="$CANARIES GHSA-jfh8-c2jp-5v3q" ;; esac   # Log4Shell
case " $ECOS " in *" npm "*) CANARIES="$CANARIES GHSA-35jh-r3h4-6jhm" ;; esac       # lodash command injection

JWT="$(curl -fsS -d "username=$USER_NAME" --data-urlencode "password=$PASS" "$API/api/v1/user/login")"
H="Authorization: Bearer $JWT"

eco_json="$(python3 -c 'import json,sys;print(json.dumps(sys.argv[1].split()))' "$ECOS")"
echo "Enabling OSV for: $ECOS"
curl -fsS -o /dev/null -X PUT -H "$H" -H 'Content-Type: application/json' \
  "$API/api/v2/extension-points/vuln-data-source/extensions/osv/config" \
  -d "{\"config\":{\"dataUrl\":\"https://storage.googleapis.com/osv-vulnerabilities\",\"enabled\":true,\"ecosystems\":$eco_json,\"aliasSyncEnabled\":false,\"incrementalMirroringEnabled\":true}}"

running="$( (cd "$COMPOSE_DIR" 2>/dev/null && docker compose ps --status running --services 2>/dev/null) || true)"
if [ -f "$COMPOSE_DIR/compose.yaml" ] && grep -qx dtrack-postgres <<<"$running"; then
  echo "Asking the scheduler to run the OSV mirror now"
  (cd "$COMPOSE_DIR" && docker compose exec -T dtrack-postgres psql -U dtrack -d dtrack -qAtc \
    "update scheduled_tasks set execution_time = now() where task_name = 'OSV Mirror' and picked = false") >/dev/null
else
  echo "Not the bundled compose stack: restart the Dependency-Track API server (or wait for 03:00 UTC) to start the mirror."
fi

echo "Waiting for OSV data (up to 15 minutes)..."
for _ in $(seq 1 90); do
  missing=""
  for id in $CANARIES; do
    code="$(curl -s -o /dev/null -w '%{http_code}' -H "$H" "$API/api/v1/vulnerability/source/GITHUB/vuln/$id")"
    [ "$code" = 200 ] || missing="$missing $id"
  done
  if [ -z "$missing" ]; then
    echo "OSV data is present. New SBOM uploads will now show .NET/Java vulnerabilities;"
    echo "re-run a source in SBOM Hub (or use Re-analyze in Dependency-Track) to refresh existing projects."
    exit 0
  fi
  sleep 10
done
echo "Timed out waiting for OSV data (still missing:$missing). Check the Dependency-Track API server logs." >&2
exit 1
