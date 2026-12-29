#!/usr/bin/env bash
# Exports raw auditd records for this project.
#
# Usage: bash 03_export_auditd.sh benign    [folder]   benign.log: all activity before the first scenario
#        bash 03_export_auditd.sh scenarios [folder]   attacks.log and manifest.json
#
# SINCE='2026-10-20 09:00'  leaves out older activity from benign.log
# STAGE=PILOT               marks an incomplete attack capture
set -euo pipefail

# Taken first, so this script's own commands stay out of the export.
NOW=${EPOCHREALTIME/,/.}
MODE=${1:-}
OUT=${2:-./export}
LABELS_FILE=${LABELS_FILE:-$HOME/scenario_times.jsonl}
STAGE=${STAGE:-FULL}

fail() { echo "$*" >&2; exit 1; }
[[ $MODE == benign || $MODE == scenarios ]] || fail "Usage: bash $0 benign|scenarios [folder]"
[[ $STAGE == FULL || $STAGE == PILOT ]] || fail 'STAGE must be FULL or PILOT.'

first='' last='' scenarios=''
if [[ -f $LABELS_FILE ]]; then
  while IFS= read -r line; do
    [[ $line =~ \"start\":([0-9]+) ]] || fail "$LABELS_FILE has a line without times: $line"
    start=${BASH_REMATCH[1]}
    [[ $line =~ .*\"end\":([0-9]+) ]] || fail "$LABELS_FILE has a line without times: $line"
    end=${BASH_REMATCH[1]}
    [[ -n $first ]] && ((first <= start)) || first=$start
    [[ -n $last ]] && ((last >= end)) || last=$end
    scenarios+="${scenarios:+,$'\n'}    $line"
  done <"$LABELS_FILE"
fi

if [[ $MODE == benign ]]; then
  log=$OUT/benign.log
  from=0 to=${first:-$NOW}
  [[ -z ${SINCE:-} ]] || from=$(date -d "$SINCE" +%s)
else
  [[ -n $scenarios ]] || fail "No scenarios in $LABELS_FILE. Record them with labels.sh first."
  log=$OUT/attacks.log
  # The minute before gives parent programs their names. The seconds after catch late children.
  from=$((first - 60)) to=$((last + 5))
fi
mkdir -p "$OUT"
for file in "$log" "$OUT/manifest.json"; do
  [[ $MODE == benign && $file != "$log" ]] || [[ ! -e $file ]] ||
    fail "$file already exists. Move it away or name another folder."
done

sudo ausearch --input-logs --raw | awk -v from="$from" -v to="$to" '
  { at = index($0, "msg=audit("); time = substr($0, at + 10) + 0 }
  !at { next }
  !seen++ && from > 0 && time > from {
    print "Warning: the audit log starts after the requested time. Older records were rotated away." > "/dev/stderr"
  }
  time >= from && time < to
' >"$log"
commands=$(grep -c '^type=EXECVE\|^node=[^ ]* type=EXECVE' "$log") || {
  rm -f "$log"
  fail 'No commands found in that period. Is audit.rules loaded? Check with: sudo auditctl -l'
}
echo "$log: $commands commands"

if [[ $MODE == scenarios ]]; then
  os=$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || os=Linux
  cat >"$OUT/manifest.json" <<JSON
{
  "schema": "lolbin_eval_manifest_v1",
  "provenance": "REAL_AUDITD",
  "stage": "$STAGE",
  "attack_log": "attacks.log",
  "notes": ["Captured on $os, kernel $(uname -r), exported $(date -u +%F)"],
  "scenarios": [
$scenarios
  ]
}
JSON
  echo "$OUT/manifest.json: $(grep -c '"steps"' "$OUT/manifest.json") scenarios"
fi
