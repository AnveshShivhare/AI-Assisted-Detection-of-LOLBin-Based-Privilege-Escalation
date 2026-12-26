# AI-EDR Threat Hunting Console (Linux Batch & Web Pipeline)

> **M.Tech Cyber Security Minor Project — Defensive Endpoint Detection & Response (EDR)**  
> Linux-only, end-to-end batch and interactive web pipeline combining a **Frozen Zero-Refit Isolation Forest**, **Sliding Command Sequence Windows**, **Deterministic TruncatedSVD Embeddings**, and **Zero-Shot MITRE ATT&CK Attribution**.

---

## 1. Architecture Summary

All components share a single pure-TypeScript detection engine (`src/lib/pipeline/`):

- **Linux `auditd` Ingestion (`telemetry.ts`)**: Correlates `SYSCALL`, `EXECVE`, `PATH`, `CWD`, and `PROCTITLE` records by audit message ID, decodes hex-encoded `EXECVE` arguments, resolves `parent_process_name` from observed PID→comm mappings, and sorts chronologically.
- **Feature Extraction (`featureExtractor.ts`)**: Computes 46 features in sliding-window mode (`N=3` default; `N=4, 5` ablated): lineage rarity, ancestral PID-tree depth, Shannon entropy, special-char ratio, untrusted path/scriptlet densities, generalizable `inline_subshell_exec_density` structural cues (no circular binary+flag overrides), deterministic 5D **TruncatedSVD** via deflated power iteration on TF-IDF, and sequence transition deltas (`entropy_delta`, `priv_escalated_in_window`, `token_acceleration`, `binary_changed`, burst frequency).
- **Frozen Zero-Refit Detector (`isolationForest.ts`, `bundle.ts`)**: 150-tree unsupervised Isolation Forest trained strictly on benign baseline events, serialized with a SHA-256 integrity digest. Calling `.fit()` on a reloaded bundle throws a zero-refit error.
- **Supervised Contrast Baselines (`supervised.ts`)**: Pure-TypeScript deterministic SMOTE, Decision Tree, and Random Forest trained strictly on Tier 1 attacks and tested on unseen Tiers 2–3 to reproduce the Stamp (2022) generalization gap.
- **Sanitized Zero-Shot SOC Attribution (`explainer.ts`)**: Strips `label`, `tier`, `technique`, `mitre_technique_id`, and `source_provenance` before running deterministic MITRE ATT&CK attribution (or optional server-side OpenAI/Groq API dispatch).
- **Turnkey Ubuntu VM Capture Kit (`simulators/linux/`)**: Standardized `auditd` rules (`99-ai-edr-gtfobins.rules`), 10-technique GTFOBins runner (`find`, `tar`, `python3`, `awk`, `vim`, `perl`, `env`, `tee`, `chmod`, `curl`), multi-step Tier 2 chains, Tier 3 executed obfuscations, low-signal recon stress test, and a capture wrapper (`capture_lab_kit.sh`) emitting clean unlabeled `.log` files plus a separate `evaluation_manifest.json`.

---

## 2. Batch CLI & Web Commands

```bash
# Install dependencies
npm install

# Run unit & zero-refit verification tests
npm test

# Train and freeze a model bundle on benign baseline telemetry
npm run cli:train -- --input data/real/benign_baseline.log --provenance REAL_AUDITD

# Score unseen telemetry with strictly enforced zero refitting
npm run cli:predict -- --input data/real/tier2_chains.log --explain

# Run full 4-experiment academic evaluation suite (JSON + Markdown reports)
npm run cli:evaluate -- --manifest data/real/evaluation_manifest.json --bundle models/real_auditd_bundle.json

# Start interactive SOC web console on http://0.0.0.0:3000
npm run dev

# Build production frontend bundle & lint
npm run build && npm run lint
```

Optional server-side environment variables (see `.env.example`):
- `OPENAI_API_KEY` or `GROQ_API_KEY`: Enable live LLM SOC attribution (falls back automatically to deterministic offline MITRE ATT&CK rules when unset).

---

## 3. Data Provenance Discipline

- **`REAL_AUDITD`**: Genuine Linux kernel `auditd` captures placed in `data/real/` (with `models/real_auditd_bundle.json` and `evaluation/results/evaluation_summary_real.json`).
- **`SYNTHETIC`**: Legacy synthetic lab JSON datasets retained in `data/` exclusively for regression testing and architectural verification (`models/synthetic_reference_bundle.json`, `evaluation/results/evaluation_summary_synthetic.json`). Synthetic results are permanently tagged and never presented as real-world evidence.
- **Ubuntu VM Capture Instructions**: See [`simulators/linux/README_VM_CAPTURE.md`](simulators/linux/README_VM_CAPTURE.md).

---

## 4. Documented Scope & Honest Limitations

- **Scope**: Linux-only, batch/offline end-to-end completion. Live streaming kernel hooks and new Windows/Sysmon development are out of scope.
- **Known Boundaries**: Low-signal reconnaissance-only chains (`whoami`, `id`, `hostname`, `uname`, `groups`, `ls`, `pwd`) lack privilege transitions and suspicious tokens and represent an expected SLR (2026) boundary of unsupervised Isolation Forest. The prior real-VM `awk 'BEGIN {system(...)}'` miss is investigated via generalizable `inline_subshell_exec_density` cues and evaluated honestly without artificial score overrides.
