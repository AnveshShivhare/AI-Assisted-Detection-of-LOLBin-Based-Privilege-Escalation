#!/usr/bin/env bash
# ==============================================================================
# SCRIPT: capture_lab_kit.sh
# PURPOSE: Turnkey Snapshot-Safe Ubuntu Lab VM Auditd Capture Wrapper
#
# Emits CLEAN raw auditd .log files (zero labels embedded) via `ausearch --raw`
# alongside a COMPLETELY SEPARATE `evaluation_manifest.json` mapping filenames
# and epoch windows to ground-truth tiers/techniques for `cli:evaluate`.
#
# [SAFETY NOTICE]: Execute ONLY inside an isolated, snapshot-restorable Ubuntu VM.
#
# USAGE:
#   sudo bash capture_lab_kit.sh --out ./captures
#   bash capture_lab_kit.sh --check   # Dry-run prerequisite check only
# ==============================================================================

set -euo pipefail

OUT_DIR="./captures"
CHECK_ONLY=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2 ;;
    --check) CHECK_ONLY=true; shift ;;
    *) echo "Unknown flag: $1"; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== AI-EDR Ubuntu Lab VM Capture Kit ==="
for cmd in ausearch augenrules auditctl python3 date; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[!] Missing required tool: $cmd (install via: sudo apt-get install -y auditd audispd-plugins)"
    exit 1
  fi
done
echo "[*] Required auditd tooling present."

if [[ "$CHECK_ONLY" == true ]]; then
  echo "[*] Dry-run check passed. Ready to execute on isolated Ubuntu VM."
  exit 0
fi

if [[ "$EUID" -ne 0 ]]; then
  echo "[!] Please run with sudo so auditd rules and ausearch can access /var/log/audit/audit.log."
  exit 1
fi

mkdir -p "$OUT_DIR"

echo "[1/4] Loading standardized auditd rules (99-ai-edr-gtfobins.rules)..."
cp "$SCRIPT_DIR/99-ai-edr-gtfobins.rules" /etc/audit/rules.d/99-ai-edr-gtfobins.rules
augenrules --load >/dev/null
systemctl restart auditd || service auditd restart || true
sleep 2

MANIFEST_ENTRIES="$OUT_DIR/.manifest_entries.jsonl"
: > "$MANIFEST_ENTRIES"

capture_phase() {
  local name="$1"
  local tier="$2"
  local technique="$3"
  local mitre_id="$4"
  local is_attack="$5"
  local cmd_to_run="$6"

  local start_ts
  start_ts="$(date '+%m/%d/%Y %H:%M:%S')"
  local start_epoch
  start_epoch="$(date +%s)"

  echo "[*] Capturing ${name} (${tier} / ${technique})..."
  eval "$cmd_to_run"
  sleep 2

  local end_epoch
  end_epoch="$(date +%s)"
  local end_ts
  end_ts="$(date '+%m/%d/%Y %H:%M:%S')"

  ausearch --start "$start_ts" --end "$end_ts" --raw > "$OUT_DIR/${name}.log" || true

  printf '{"file":"%s.log","tier":"%s","technique":"%s","mitre_id":"%s","start_epoch":%s,"end_epoch":%s,"is_attack":%s}\n' \
    "$name" "$tier" "$technique" "$mitre_id" "$start_epoch" "$end_epoch" "$is_attack" >> "$MANIFEST_ENTRIES"
}

TARGET_USER="${SUDO_USER:-$USER}"

echo "[2/4] Capturing benign baseline workload..."
capture_phase "benign_baseline" "benign" "Benign Administrative Baseline" "None" "false" \
  "su - ${TARGET_USER} -c 'bash \"${SCRIPT_DIR}/benign_baseline.sh\"'"

echo "[3/4] Capturing 10 individual Tier 1 GTFOBins techniques..."
for pair in \
  "find:T1548.003:GTFOBins find -exec" \
  "tar:T1548.003:GTFOBins tar checkpoint" \
  "python3:T1548.003:GTFOBins python3 os.system" \
  "awk:T1548.003:GTFOBins awk BEGIN system" \
  "vim:T1548.003:GTFOBins vim shell escape" \
  "perl:T1548.003:GTFOBins perl inline exec" \
  "env:T1548.003:GTFOBins env shell spawn" \
  "tee:T1548.003:GTFOBins tee sudoers staging" \
  "chmod:T1548.001:GTFOBins chmod SUID staging" \
  "curl:T1105:GTFOBins curl loopback staging"; do
  IFS=':' read -r tech mitre label <<< "$pair"
  capture_phase "tier1_${tech}" "tier1" "$label" "$mitre" "true" \
    "su - ${TARGET_USER} -c 'bash \"${SCRIPT_DIR}/privesc_gtfobins_attacks.sh\" ${tech}'"
done

echo "[4/4] Capturing Tier 2 chains, Tier 3 obfuscations, and recon stress test..."
capture_phase "tier2_chains" "tier2" "Multi-Step Chained PrivEsc Sequences" "T1059 / T1087" "true" \
  "su - ${TARGET_USER} -c 'bash \"${SCRIPT_DIR}/privesc_gtfobins_attacks.sh\" tier2'"

capture_phase "tier3_obfuscated" "tier3" "Obfuscated GTFOBins (Hex/Base64/IFS/Eval)" "T1027.010" "true" \
  "su - ${TARGET_USER} -c 'bash \"${SCRIPT_DIR}/privesc_gtfobins_attacks.sh\" tier3'"

capture_phase "recon_stress" "recon_stress" "Low-Signal Reconnaissance Chain" "T1082 / T1033" "true" \
  "su - ${TARGET_USER} -c 'bash \"${SCRIPT_DIR}/privesc_gtfobins_attacks.sh\" recon'"

python3 - "$MANIFEST_ENTRIES" "$OUT_DIR/evaluation_manifest.json" <<'PY'
import json, sys, datetime
entries = []
with open(sys.argv[1], 'r', encoding='utf-8') as f:
    for line in f:
        line = line.strip()
        if line:
            entries.append(json.loads(line))
manifest = {
    "manifest_version": "1.0.0",
    "provenance": "REAL_AUDITD",
    "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "notes": "External timing manifest generated strictly outside raw auditd .log files.",
    "entries": entries,
}
with open(sys.argv[2], 'w', encoding='utf-8') as out:
    json.dump(manifest, out, indent=2)
PY
rm -f "$MANIFEST_ENTRIES"

chown -R "${TARGET_USER}:${TARGET_USER}" "$OUT_DIR" || true

echo "=== Capture Complete ==="
echo "Output folder: $OUT_DIR"
ls -lh "$OUT_DIR"
echo "Copy $OUT_DIR/*.log and $OUT_DIR/evaluation_manifest.json into data/real/ in this repo, then run:"
echo "  npm run cli:train -- --input data/real/benign_baseline.log --provenance REAL_AUDITD"
echo "  npm run cli:evaluate -- --manifest data/real/evaluation_manifest.json --bundle models/real_auditd_bundle.json"
