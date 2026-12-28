# SYSTEM ARCHITECTURE SPECIFICATION

**Project Title:** AI-Assisted Detection of LOLBin-Based Privilege Escalation (Linux Batch & Web Pipeline)  
**Document Version:** 3.0.0 (Aligned with Node.js/TypeScript Frozen Zero-Refit Implementation)  
**Scope:** Linux-Only, Batch/Offline End-to-End Detection & SOC Explainability

---

## 1. Architecture Overview

The system exposes two synchronized interfaces—a **Batch CLI Pipeline** (`cli/train.ts`, `cli/predict.ts`, `cli/evaluate.ts`) and an **Interactive React SOC Console** (`src/` + `server.ts`)—over a single shared, pure-TypeScript detection engine (`src/lib/pipeline/`).

```text
[Isolated Ubuntu Lab VM — simulators/linux/capture_lab_kit.sh]
   ├── 99-ai-edr-gtfobins.rules (execve, priv_change, perm_mod, sudoers watches)
   ├── Benign admin baseline + 10 GTFOBins techniques (Tiers 1-3) + recon stress test
   └── Clean raw auditd .log files + SEPARATE evaluation_manifest.json (zero labels in logs)
          │
          ▼
[Telemetry Normalization — src/lib/pipeline/telemetry.ts]
   ├── Correlates SYSCALL / EXECVE / PATH / CWD / PROCTITLE by audit message ID
   ├── Decodes hex-encoded EXECVE arguments & sorts chronologically
   └── Resolves parent_process_name via observed PID -> comm mapping
          │
          ▼
[Feature Extraction — src/lib/pipeline/featureExtractor.ts]
   ├── Lineage rarity, ancestral PID-tree depth (1..16), process/pair rarity
   ├── Shannon entropy, special-char ratio, untrusted path & scriptlet density
   ├── inline_subshell_exec_density (generalizable interpreter subshell syntax cues)
   ├── Deterministic TF-IDF + 5D TruncatedSVD (deflated power iteration, seed=42)
   └── Sliding command window (N=3 default; N=4, 5 ablated) & transition deltas
          │
          ▼
[Frozen Unsupervised Detector — src/lib/pipeline/isolationForest.ts & bundle.ts]
   ├── 150-tree Isolation Forest + StandardScaler + Linux threshold calibration
   ├── SHA-256 verified JSON model bundle (fit() throws once frozen)
   └── Supervised contrast baselines (SMOTE + DT / RF) used ONLY in cli:evaluate
          │
          ▼
[Sanitized Zero-Shot SOC Attribution — src/lib/pipeline/explainer.ts]
   ├── buildAnomalyPayload() strips label, tier, technique, mitre_technique_id, source_provenance
   └── Offline deterministic MITRE ATT&CK rules + optional server-side OpenAI/Groq LLM
          │
          ▼
[CLI Reports (evaluation/results/*) & React SOC Console (http://0.0.0.0:3000)]
```

---

## 2. Exact Implemented Feature Vector (46 Features in Window Mode)

- **Isolated features (23)**: `is_windows`, `is_linux`, `lineage_anomaly_score`, `process_tree_depth`, `remote_or_untrusted_path_density`, `inline_scriptlet_protocol_density`, `inline_subshell_exec_density`, `pair_rarity`, `proc_rarity`, `cmd_length`, `entropy`, `special_char_ratio`, `token_hits`, `elevated_priv`, `priv_transition`, `sudo_invoked`, `touched_sensitive`, `is_known_lolbin`, `nlp_emb_0`…`nlp_emb_4` (5D `TruncatedSVD` via deflated power iteration on L2-normalized benign TF-IDF n-grams).
- **Window & sequence-transition features (23)**: `win_avg_entropy`, `win_max_entropy`, `win_avg_length`, `win_max_length`, `win_max_priv_transition`, `win_max_elevated`, `win_cumulative_tokens`, `win_cumulative_sensitive`, `win_max_pair_rarity`, `win_max_lineage_anomaly`, `win_max_untrusted_path_density`, `win_cum_untrusted_path_density`, `win_max_scriptlet_density`, `win_cum_scriptlet_density`, `win_max_inline_exec_density`, `win_cum_inline_exec_density`, `win_size_current`, `entropy_delta`, `priv_escalated_in_window`, `token_acceleration`, `binary_changed`, `inter_event_delta_ms`, `command_burst_frequency`.
- **Ablation-only feature** (disabled by default in production bundles): `win_recon_diversity`, evaluated transparently inside `evaluator.ts` against the low-signal reconnaissance stress test.

---

## 3. Non-Negotiable Integrity Guarantees

1. **Zero Refitting at Inference**: `loadFrozenBundle()` verifies the bundle's SHA-256 integrity digest and locks both `TelemetryFeatureExtractor` and `AnomalyDetector` (`isFrozen = true`). Any call to `fit()` or `fitUnsupervised()` throws immediately.
2. **Zero Ground-Truth Label Leakage**: `stripGroundTruthForInference()` clears labels before scoring, and `buildAnomalyPayload()` emits strictly observable execution fields + Z-score deviations + prior session commands. `cli:evaluate` audits every sampled payload for forbidden keys (`label`, `tier`, `technique`, `mitre_technique_id`, `source_provenance`).
3. **Permanent Provenance Segregation**: Every bundle, score response, benchmark JSON, and Markdown report carries `REAL_AUDITD` or `SYNTHETIC`. The web UI renders them in separate tabs and refuses to present synthetic results as real-world evidence.
4. **Honest Negative Results**: Missed techniques (such as prior real-VM `awk` runs) and low-signal reconnaissance chains (Shoeb et al., 2026; Trizna et al., 2025 boundary) are surfaced explicitly without hardcoded score overrides.

---

## 4. Known Scope Boundaries & Migration Note

- **Legacy Stack Replaced**: The original Python/Streamlit prototype (`pipeline/*.py`, `dashboard/dashboard_app.py`, `evaluation/*.py`, `detector_model.joblib`) was migrated completely to Node.js 22 + Express + TypeScript + React (Vite + Tailwind CSS v4).
- **Out of Scope**: Live kernel-hook streaming EDR deployment and new Windows/Sysmon development are explicitly out of scope for the end-semester Linux deliverable. Legacy `data/sysmon.json` and `data/*.json` files are retained strictly as `SYNTHETIC` reference artifacts.
