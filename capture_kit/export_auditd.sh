#!/usr/bin/env bash
# Exports real Linux auditd logs for offline cli:train and cli:evaluate ingestion.
set -euo pipefail

OUT_DIR="${1:-./exported_logs}"
mkdir -p "$OUT_DIR"

echo "[capture_kit] Exporting /var/log/audit/audit.log -> $OUT_DIR/audit_export.log"
sudo ausearch -i -k exec_log -k priv_change -k perm_mod -k sudoers_mod -k identity_mod > "$OUT_DIR/audit_export_interpreted.log" 2>/dev/null || true
sudo cp /var/log/audit/audit.log "$OUT_DIR/audit_export_raw.log"
sudo chmod 644 "$OUT_DIR/audit_export_raw.log" "$OUT_DIR/audit_export_interpreted.log" 2>/dev/null || true

echo "[capture_kit] Done. Copy these files into your app's data/real/ directory:"
echo "  - data/real/benign_baseline.log"
echo "  - data/real/benign_drift.log"
echo "  - data/real/attacks_gtfobins.log"
