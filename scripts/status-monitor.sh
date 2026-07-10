#!/usr/bin/env bash
set -euo pipefail

CURL_BIN=${CURL_BIN:-curl}
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
MAX_PROBE_BYTES=262144

required=(SP_KEY SP_PAGE C_API C_WEB C_AUTH C_DB DB_HEALTH_URL DB_ANON_KEY)
for name in "${required[@]}"; do
  if [[ -z ${!name:-} ]]; then
    echo "required monitor configuration is missing: $name" >&2
    exit 2
  fi
done

base="https://api.statuspage.io/v1/pages/$SP_PAGE/components"

set_status() {
  local component=$1
  local status=$2
  "$CURL_BIN" -fsS -o /dev/null --max-time 10 --retry 1 \
    --max-filesize "$MAX_PROBE_BYTES" \
    -X PATCH "$base/$component" \
    -H "Authorization: OAuth $SP_KEY" \
    -H "Content-Type: application/json" \
    -d "{\"component\":{\"status\":\"$status\"}}"
}

if api_body=$("$CURL_BIN" -fsS --max-time 10 --retry 1 \
  --max-filesize "$MAX_PROBE_BYTES" \
  "https://api.verifiable-labs.com/health") \
  && python3 "$SCRIPT_DIR/validate-probe.py" api <<<"$api_body"; then
  api=operational
else
  api=major_outage
fi

web=major_outage
if web_body=$("$CURL_BIN" -fsS --max-time 10 --retry 1 \
  --max-filesize "$MAX_PROBE_BYTES" \
  "https://verifiable-labs.com/") \
  && python3 "$SCRIPT_DIR/validate-probe.py" web <<<"$web_body" \
  && dashboard_body=$("$CURL_BIN" -fsSL --max-time 10 --retry 1 \
    --max-redirs 3 --max-filesize "$MAX_PROBE_BYTES" \
    "https://verifiable-labs.com/dashboard") \
  && python3 "$SCRIPT_DIR/validate-probe.py" dashboard <<<"$dashboard_body"; then
  web=operational
fi
if auth_body=$("$CURL_BIN" -fsS --max-time 10 --retry 1 \
  --max-filesize "$MAX_PROBE_BYTES" \
  "https://clerk.verifiable-labs.com/.well-known/jwks.json") \
  && python3 "$SCRIPT_DIR/validate-probe.py" auth <<<"$auth_body"; then
  auth=operational
else
  auth=major_outage
fi
# This request reaches PostgREST with the public anon credential, forcing a
# real database-backed OpenAPI response. It is independent of API liveness.
if db_body=$("$CURL_BIN" -fsS --max-time 10 --retry 1 \
  --max-filesize "$MAX_PROBE_BYTES" \
  -H "apikey: $DB_ANON_KEY" "$DB_HEALTH_URL") \
  && python3 "$SCRIPT_DIR/validate-probe.py" db "$DB_HEALTH_URL" <<<"$db_body"; then
  db=operational
else
  db=major_outage
fi

echo "probes -> api=$api  web=$web  auth=$auth  db=$db"

updates_failed=0
for pair in "$C_API:$api" "$C_WEB:$web" "$C_AUTH:$auth" "$C_DB:$db"; do
  component=${pair%%:*}
  status=${pair#*:}
  if set_status "$component" "$status"; then
    echo "  $component -> $status"
  else
    echo "Statuspage update failed for component $component" >&2
    updates_failed=1
  fi
done

exit "$updates_failed"
