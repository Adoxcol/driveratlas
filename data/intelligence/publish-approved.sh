#!/bin/sh
# Publish the approved curator export from the review dashboard to the live SQLite volume.
set -eu
service=${1:-driveratlas-intelligence-intelligence-1}
dashboard=${2:-driveratlas-review-dashboard}
umask 077
manifest=$(mktemp)
trap 'rm -f "$manifest"' EXIT

docker exec "$dashboard" python3 -c '
import json
from datetime import date, datetime, timezone
from pathlib import Path
from review import decisions, validate_report
today = datetime.now(timezone.utc).date()
for decision in decisions(Path("/work")).values():
    if decision["status"] != "approved":
        continue
    report = validate_report(decision["candidate"], decision["report"])
    age = (today - date.fromisoformat(report["published_on"])).days
    if age < 0:
        raise ValueError("Publication date is in the future")
    report["report_age_days"] = age
    print(json.dumps(report, separators=(",", ":")))
' > "$manifest"

if [ ! -s "$manifest" ]; then
    echo 'No approved reports to publish.'
    exit 0
fi
image=$(docker inspect --format '{{.Config.Image}}' "$service")
docker run --rm -i --network none --read-only --memory 64m --cpus 0.25 \
    --cap-drop ALL --security-opt no-new-privileges \
    --volumes-from "$service" --entrypoint /bin/sh "$image" -c '
set -eu
export DRIVERATLAS_REPORT_WRITE_TOKEN=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d " \n")
api=http://127.0.0.1:8788
/usr/local/bin/driveratlas-server --bind 127.0.0.1:8788 --db /data/intelligence.db >/dev/null 2>&1 &
pid=$!
trap '\''kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true'\'' EXIT
attempts=0
until wget -q -T 1 -O /dev/null "$api/health" 2>/dev/null; do
    attempts=$((attempts+1))
    [ "$attempts" -lt 15 ] && kill -0 "$pid" || exit 1
    sleep 1
done
while IFS= read -r report; do
    wget -q -T 8 -O - --header "Content-Type: application/json" \
        --header "Authorization: Bearer $DRIVERATLAS_REPORT_WRITE_TOKEN" \
        --post-data "$report" "$api/v1/reports"
    printf "\n"
done
wget -q -T 8 -O - "$api/health"
printf "\n"
' < "$manifest"
