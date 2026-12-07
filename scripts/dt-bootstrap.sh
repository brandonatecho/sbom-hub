#!/usr/bin/env bash
# Prepare a fresh local Dependency-Track for SBOM Hub: change the default admin password, grant the
# Automation team the permissions SBOM Hub needs, create an API key and print ONLY the key.
#   usage: scripts/dt-bootstrap.sh [API_URL]   (default http://localhost:8080)
# The admin password is generated; pass DT_ADMIN_PASSWORD to choose it. Meant for new, local instances.
set -euo pipefail
A="${1:-http://localhost:8080}/api/v1"
PW="${DT_ADMIN_PASSWORD:-Dt-$(openssl rand -hex 8)}"
for _ in $(seq 1 60); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "${A%/v1}/version")" = 200 ] && break
  sleep 5
done
curl -fsS -o /dev/null -d username=admin -d password=admin -d newPassword="$PW" -d confirmPassword="$PW" "$A/user/forceChangePassword" \
  || { echo "could not change the default admin password; is this a fresh instance? (set DT_ADMIN_PASSWORD to the current one)" >&2; PW="${DT_ADMIN_PASSWORD:?}"; }
JWT=$(curl -fsS -d username=admin --data-urlencode password="$PW" "$A/user/login")
H="Authorization: Bearer $JWT"
TEAM=$(curl -fsS -H "$H" "$A/team" | python3 -c 'import sys,json;print(next(t["uuid"] for t in json.load(sys.stdin) if t["name"]=="Automation"))')
for p in BOM_UPLOAD PORTFOLIO_MANAGEMENT PROJECT_CREATION_UPLOAD VIEW_VULNERABILITY; do
  curl -sS -o /dev/null -X POST -H "$H" "$A/permission/$p/team/$TEAM" || true   # 304 if already granted
done
curl -fsS -X PUT -H "$H" "$A/team/$TEAM/key" | python3 -c 'import sys,json;print(json.load(sys.stdin)["key"])'
