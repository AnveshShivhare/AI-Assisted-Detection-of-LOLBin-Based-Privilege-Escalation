# Turnkey Ubuntu Lab VM Capture Kit

> **Safety Notice:** Execute these scripts **only inside an isolated, snapshot-restorable Ubuntu lab VM**. Never run privilege-escalation scripts on host workstations or production systems.

## Why This Workflow Replaces Remote SSH Access

The AI Studio workspace runs inside an outbound-HTTP-only sandbox and cannot SSH into your local VM or cloud host. Instead, this kit produces **clean, unlabeled raw `auditd` `.log` files** and a **separate `evaluation_manifest.json`** so you can capture genuine Linux kernel telemetry locally in ~1–2 hours and feed it directly into the frozen CLI and web console.

## Step-by-Step Capture Checklist

1. **Restore clean Ubuntu VM snapshot** and install `auditd`:
   ```bash
   sudo apt-get update && sudo apt-get install -y auditd audispd-plugins python3 curl vim perl
   ```
2. **Copy `simulators/linux/`** into your VM and run a dry-run prerequisite check:
   ```bash
   chmod +x simulators/linux/*.sh
   bash simulators/linux/capture_lab_kit.sh --check
   ```
3. **Run the full capture kit** (generates clean raw `.log` files for benign baseline, 10 Tier 1 GTFOBins, Tier 2 multi-step chains, Tier 3 executed obfuscations, and the low-signal recon stress test):
   ```bash
   sudo bash simulators/linux/capture_lab_kit.sh --out ./captures
   ```
   *(Optional)* For a richer benign baseline, append normal daily admin/dev/cron activity logs captured with `sudo ausearch --raw` into `captures/benign_baseline.log`.
4. **Copy `./captures/*.log` and `./captures/evaluation_manifest.json`** back into `data/real/` in this project.
5. **Train and freeze the `REAL_AUDITD` Isolation Forest bundle** (strictly 70% chronological split of benign-only events):
   ```bash
   npm run cli:train -- --input data/real/benign_baseline.log --provenance REAL_AUDITD
   ```
6. **Score any unseen capture with zero refitting**:
   ```bash
   npm run cli:predict -- --input data/real/tier2_chains.log --explain
   ```
7. **Run the full 4-experiment academic evaluation suite** (generates `evaluation_summary_real.json` & `benchmark_report_real.md`):
   ```bash
   npm run cli:evaluate -- --manifest data/real/evaluation_manifest.json --bundle models/real_auditd_bundle.json
   ```
8. **Open the SOC Web Console** — it automatically detects `models/real_auditd_bundle.json`, `data/real/*.log`, and `evaluation_summary_real.json` and switches to the `REAL_AUDITD` view.
