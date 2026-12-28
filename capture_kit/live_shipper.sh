#!/usr/bin/env bash
# Live auditd log shipper: tails /var/log/audit/audit.log and POSTs lines to POST /api/ingest/live
# Usage: ./live_shipper.sh https://your-app-url/api/ingest/live [iforest|eif]
set -euo pipefail

ENDPOINT="${1:-http://localhost:3000/api/ingest/live}"
DETECTOR="${2:-iforest}"
HOST_NAME="$(hostname)"

echo "[live_shipper] Streaming /var/log/audit/audit.log -> $ENDPOINT (detector=$DETECTOR, host=$HOST_NAME)"

BATCH=()
flush_batch() {
  if [[ "${#BATCH[@]}" -eq 0 ]]; then return; fi
  JSON_LINES="$(printf '%s\n' "${BATCH[@]}" | python3 -c 'import sys, json; print(json.dumps([l.rstrip("\n") for l in sys.stdin]))')"
  curl -sS -X POST "$ENDPOINT" \
    -H "Content-Type: application/json" \
    -d "{\"host\":\"$HOST_NAME\",\"provenance\":\"REAL_AUDITD\",\"detector\":\"$DETECTOR\",\"lines\":$JSON_LINES}" >/dev/null || true
  BATCH=()
}

sudo tail -F -n 0 /var/log/audit/audit.log | while IFS= read -r line; do
  BATCH+=("$line")
  if [[ "${#BATCH[@]}" -ge 12 ]]; then
    flush_batch
  fi
done
