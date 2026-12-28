# Turnkey Ubuntu Lab VM Capture Kit (`auditd` → Option B EDR/SIEM)

Run these scripts **strictly inside an isolated, snapshot-restorable Ubuntu lab VM**. Never execute `run_gtfobins_tiers.sh` on a production or shared machine.

## 1. Install `auditd` Rules
```bash
sudo apt-get update && sudo apt-get install -y auditd audispd-plugins
sudo cp audit.rules /etc/audit/rules.d/99-edr-gtfobins.rules
sudo augenrules --load
sudo systemctl restart auditd
```

## 2. Capture Benign Baseline & Drift Logs
```bash
bash run_benign_and_drift.sh baseline
sudo cp /var/log/audit/audit.log ~/benign_baseline.log
sudo truncate -s 0 /var/log/audit/audit.log

bash run_benign_and_drift.sh drift
sudo cp /var/log/audit/audit.log ~/benign_drift.log
sudo truncate -s 0 /var/log/audit/audit.log
```

## 3. Capture 10-Technique GTFOBins, Padding, Obfuscation & Prompt-Injection Logs
```bash
bash run_gtfobins_tiers.sh
sudo cp /var/log/audit/audit.log ~/attacks_gtfobins.log
```

## 4. Train, Evaluate & Verify (Zero-Refit, Zero-Leakage)
Copy the three `.log` files into `data/real/` inside this workspace and run:
```bash
npm run cli:train -- --input data/real/benign_baseline.log --out models/real_auditd_bundle.json
npm run cli:evaluate
```
This exports `reports/benchmark_report.json` and `reports/benchmark_report.md` covering Experiments 1–4 with `provenance: "REAL_AUDITD"`.

## 5. Live EDR → SIEM Streaming
Stream live lines directly from the VM to the running console:
```bash
bash live_shipper.sh http://<app-host>:3000/api/ingest/live eif
```
Or replay a saved `.log` file locally:
```bash
npm run cli:replay -- --input data/real/attacks_gtfobins.log --rate 3 --detector eif
```
