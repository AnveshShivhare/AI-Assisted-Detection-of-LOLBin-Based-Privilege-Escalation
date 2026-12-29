#!/usr/bin/env bash
# Sends new auditd records to the detector as they are written.
#
# Usage: sudo bash 04_live_shipper.sh [http://server:3000]
#
# After start-up it uses shell builtins only, so it adds nothing to the log it is reading.
# It asks for the ingest token, or reads INGEST_TOKEN. Do not put the token on the command line:
# auditd would record it. Plain HTTP only; the README shows how to go through SSH.
set -u
export LC_ALL=C # so ${#text} counts bytes

SERVER=${1:-http://127.0.0.1:3000}
AUDIT_LOG=${AUDIT_LOG:-/var/log/audit/audit.log}
FLUSH_MICROSECONDS=1000000
MAX_BYTES=1000000
RETRY_SECONDS=3
REPLY_SECONDS=120

fail() { echo "$*" >&2; exit 1; }
if ! [[ $SERVER =~ ^http://(\[([0-9A-Fa-f:]+)\]|([^][/:]+))(:([0-9]+))?/?$ ]]; then
  fail "Expected an address like http://192.168.56.1:3000, not '$SERVER'."
fi
ADDRESS=${BASH_REMATCH[2]}${BASH_REMATCH[3]}
PORT=${BASH_REMATCH[5]:-80}
HOST_HEADER=${BASH_REMATCH[1]}:$PORT
[[ -r $AUDIT_LOG ]] || fail "Cannot read $AUDIT_LOG. Run this with sudo."
if [[ -z ${INGEST_TOKEN+set} && -t 0 ]]; then
  read -rsp 'Ingest token (press Enter if the server has none): ' INGEST_TOKEN
  echo
fi
AUTH=${INGEST_TOKEN:+Authorization: Bearer $INGEST_TOKEN$'\r\n'}
TARGET="/api/ingest/live?provenance=REAL_AUDITD&host=${HOSTNAME//[^A-Za-z0-9._-]/-}"

# Sets STATUS and ANSWER. Fails when the server cannot be reached or does not answer.
post() {
  local line
  STATUS='' ANSWER=''
  { exec 3<>"/dev/tcp/$ADDRESS/$PORT"; } 2>/dev/null || return 1
  printf 'POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: text/plain\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "$TARGET" "$HOST_HEADER" "$AUTH" "${#1}" "$1" 2>/dev/null >&3
  if IFS=' ' read -r -t "$REPLY_SECONDS" -u 3 _ STATUS _; then
    while IFS= read -r -t "$REPLY_SECONDS" -u 3 line && [[ $line != $'\r' ]]; do :; done
    IFS= read -r -d '' -t "$REPLY_SECONDS" -u 3 ANSWER || :
  fi
  exec 3>&-
  [[ $STATUS == [1-5][0-9][0-9] ]]
}

# Keeps trying while the server is away. Meanwhile new records wait in the audit log.
send() {
  local waiting='' delay
  until post "$1" && [[ $STATUS == 2* ]]; do
    [[ $STATUS != 4* ]] || fail "The server refused the records ($STATUS): $ANSWER"
    [[ -n $waiting ]] || echo "No answer from $SERVER${STATUS:+ (error $STATUS)}. Retrying every $RETRY_SECONDS seconds."
    waiting=yes
    # A pause without `sleep`, which auditd would record.
    delay=$((SECONDS + RETRY_SECONDS))
    while ((SECONDS < delay)); do read -r -t 1 -u "$IDLE" || :; done
  done
  [[ -z $waiting ]] || echo "Connected again."
}

trap '' PIPE # a dropped connection is handled above
exec {IDLE}<> <(:)
exec {RECORDS}< <(exec tail -n 0 -F -- "$AUDIT_LOG" 2>/dev/null)
TAIL=$!
trap 'kill "$TAIL" 2>/dev/null' EXIT
trap 'exit 0' INT TERM
echo "Sending new records from $AUDIT_LOG to $SERVER. Press Ctrl+C to stop."

batch='' partial='' since=0
while :; do
  if IFS= read -r -t 0.5 -u "$RECORDS" text; then
    if [[ $partial$text == *'msg=audit('* ]]; then
      [[ -n $batch ]] || since=${EPOCHREALTIME/[.,]/}
      batch+=$partial$text$'\n'
    fi
    partial=''
  else
    code=$?
    partial+=$text # half a line: the rest is still being written
    ((code > 128)) || fail "Stopped reading $AUDIT_LOG."
  fi
  if [[ -n $batch ]] && ((${#batch} >= MAX_BYTES || ${EPOCHREALTIME/[.,]/} - since >= FLUSH_MICROSECONDS)); then
    send "$batch"
    batch=''
  fi
done
