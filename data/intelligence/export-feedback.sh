#!/bin/sh
# Run on the Intelligence Docker host. The live service remains read-only for curator APIs.
set -eu
service=${1:-driveratlas-intelligence-intelligence-1}
output=${2:?Usage: export-feedback.sh CONTAINER PRIVATE_OUTPUT_JSON}
umask 077
temporary=$(mktemp "${output}.XXXXXX")
trap 'rm -f "$temporary"' EXIT
image=$(docker inspect --format '{{.Config.Image}}' "$service")

# The temporary server shares the live SQLite volume but has no external network.
# Its one-time curator credential remains inside the temporary container.
docker run --rm --network none --read-only --memory 64m --cpus 0.25 \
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
wget -q -T 10 -O - --header "Authorization: Bearer $DRIVERATLAS_REPORT_WRITE_TOKEN" "$api/v1/feedback/inbox"
' > "$temporary"
python3 -c 'import json,sys; data=json.load(open(sys.argv[1], encoding="utf-8")); assert isinstance(data,list); print(f"Exported {len(data)} unverified feedback submissions")' "$temporary"
mv -f "$temporary" "$output"
