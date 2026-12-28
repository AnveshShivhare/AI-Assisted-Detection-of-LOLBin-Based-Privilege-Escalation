#!/usr/bin/env bash
# Generates legitimate administrative baseline AND benign drift activity for Ubuntu VM capture.
# Run ONLY inside an isolated Ubuntu lab VM with auditd active.
set -euo pipefail

MODE="${1:-baseline}"

run_baseline() {
  echo "[capture_kit] Recording benign administrative baseline..."
  for _ in $(seq 1 12); do
    ls -la /var/log >/dev/null
    df -h >/dev/null
    free -m >/dev/null
    uname -a >/dev/null
    ps aux | head -n 15 >/dev/null
    grep -i "systemd" /var/log/syslog 2>/dev/null | head -n 5 >/dev/null || true
    awk '{print $1}' /etc/passwd | head -n 10 >/dev/null
    find /var/log -maxdepth 2 -name "*.log" 2>/dev/null | head -n 10 >/dev/null || true
    tar -tzf /dev/null >/dev/null 2>&1 || true
    cat /etc/hostname >/dev/null
    sleep 0.2
  done
  echo "[capture_kit] Benign baseline complete."
}

run_drift() {
  echo "[capture_kit] Recording benign administrative drift burst (Stamp 2022 FPR stress)..."
  python3 -c "import json, platform; print(json.dumps({'node': platform.node()}))" >/dev/null
  perl -e 'print "drift_ok\n";' >/dev/null
  find /usr/share/doc -maxdepth 2 -type f 2>/dev/null | head -n 20 >/dev/null || true
  curl -sS --max-time 2 http://127.0.0.1:1/healthcheck >/dev/null 2>&1 || true
  awk -F: '$3 >= 1000 {print $1}' /etc/passwd >/dev/null
  tar -cf /tmp/drift_archive_test.tar /etc/hostname >/dev/null 2>&1 || true
  rm -f /tmp/drift_archive_test.tar
  echo "[capture_kit] Benign drift burst complete."
}

if [[ "$MODE" == "drift" ]]; then
  run_drift
else
  run_baseline
fi
