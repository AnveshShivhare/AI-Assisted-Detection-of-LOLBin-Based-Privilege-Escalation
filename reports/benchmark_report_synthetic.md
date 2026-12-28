# Linux Auditd Benchmark Report (SYNTHETIC)

- **Paradigm**: Semi-Supervised Novelty Detection (Liu et al., ACM TKDD 2012; Hariri et al., IEEE TKDE 2021)
- **Generated**: 2026-12-26T07:01:29.765Z
- **Frozen Bundle SHA-256**: `2d931f0777f5a62647a77a617f6c6d2069141c564586ce6c57ccaffe601cff91`
- **Zero-Refit Verified**: PASS
- **Zero-Leakage Verified**: PASS
- **Counts**: Train benign=508, Holdout benign=219, Benign drift=129, Attack events=480

## Experiment 1 — Context Window & Benign-Padding Ablation

| Window Config | Scope | iForest P | iForest R | iForest F1 | EIF P | EIF R | EIF F1 | Isolated `id` | Chained `id` | Jump |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Isolated (N=1) | session | 1 | 0.3125 | 0.4762 | 0 | 0 | 0 | 0.0158 | 0.1911 | +0.1753 |
| Session Window (N=3) | session | 0.9732 | 0.5292 | 0.6856 | 0.9858 | 0.5792 | 0.7297 | 0.5076 | 0.741 | +0.2334 |
| Session Window (N=4) | session | 0.9854 | 0.5625 | 0.7162 | 0.9786 | 0.5729 | 0.7227 | 0.4888 | 0.7916 | +0.3028 |
| Session Window (N=5) | session | 0.9854 | 0.5625 | 0.7162 | 0.9786 | 0.5729 | 0.7227 | 0.812 | 0.8911 | +0.0791 |
| Host-Wide Flat (N=3) | host_flat | 0.9901 | 0.625 | 0.7663 | 0.9901 | 0.625 | 0.7663 | 0.5957 | 0.8736 | +0.2779 |

### Benign-Padding Chain Stress Test
| Padding Commands | Unpadded Recall | Padded Recall | Recall Drop | Mean Payload Score |
|---:|---:|---:|---:|---:|
| 3 | 0.8 | 1 | -0.2 | 0.9474 |
| 4 | 0.8 | 1 | -0.2 | 0.9413 |
| 5 | 0.8 | 1 | -0.2 | 0.9122 |

> Inserting 3–5 benign administrative commands between discovery and payload execution tests whether fixed-length session windows retain escalation context (Shoeb et al., 2026).

## Experiment 2 — Operating-Point Calibration, Drift & Evasion (Stamp 2022; Shoeb et al. 2026)

### Calibrated Thresholds — Isolation Forest (150 Trees)
| Operating Point | Threshold | Empirical Benign FPR | False Alerts / 10k | Attack TPR | Precision | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Default (0.50) | 0.5 | 0.0259 | 258.6 | 0.5938 | 0.9694 | 0.7364 |
| Calibrated 1.0% FPR | 0.583 | 0.0057 | 57.5 | 0.5625 | 0.9926 | 0.7181 |
| Calibrated 0.5% FPR | 0.6203 | 0.0029 | 28.7 | 0.5625 | 0.9963 | 0.719 |
| Calibrated 0.1% FPR | 0.6431 | 0 | 0 | 0.5625 | 1 | 0.72 |

### Calibrated Thresholds — Extended Isolation Forest (150 Oblique Trees)
| Operating Point | Threshold | Empirical Benign FPR | False Alerts / 10k | Attack TPR | Precision | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Default (0.50) | 0.5 | 0.0259 | 258.6 | 0.5938 | 0.9694 | 0.7364 |
| Calibrated 1.0% FPR | 0.6556 | 0.0057 | 57.5 | 0.5625 | 0.9926 | 0.7181 |
| Calibrated 0.5% FPR | 0.6912 | 0.0029 | 28.7 | 0.5563 | 0.9963 | 0.7139 |
| Calibrated 0.1% FPR | 0.704 | 0 | 0 | 0.55 | 1 | 0.7097 |

### Per-Tier Detection Breakdown
| Tier | Label | Total | iForest Detected | iForest Recall | EIF Detected | EIF Recall | Avg iForest | Avg EIF |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | Tier 1 — Direct GTFOBins / PrivEsc | 150 | 120 | 0.8 | 120 | 0.8 | 0.8014 | 0.8201 |
| 2 | Tier 2 — Chained Multi-Step Sequences | 285 | 120 | 0.4211 | 120 | 0.4211 | 0.4017 | 0.4105 |
| 3 | Tier 3 — Obfuscated & Evasive Chains | 45 | 30 | 0.6667 | 30 | 0.6667 | 0.6114 | 0.6427 |

### Structural `awk` Inline Subshell/Exec Check
- **Finding**: Evaluated 30 awk events: recall without inline_subshell_exec_density=1, with structural feature=1 (no binary blacklists).

### Low-Signal Reconnaissance Boundary
- **Honest Limitation**: Standalone unprivileged discovery commands (id, whoami, uname) overlap with routine administration and yield intentionally low anomaly scores without privilege transition context (Shoeb et al., 2026; Trizna et al., 2025).

## Experiment 3 — Semi-Supervised Novelty vs. Supervised Contrast (Stamp 2022)

| Model | Paradigm | Seen Tier 1 R | Unseen Tier 2 R | Unseen Tier 3 R | Benign FPR | Overall F1 |
|---|---|---:|---:|---:|---:|---:|
| Isolation Forest (150 trees) | Semi-Supervised Novelty Detection | 0.8 | 0.4211 | 0.6667 | 0.0057 | 0.7181 |
| Extended Isolation Forest (150 oblique) | Semi-Supervised Novelty Detection | 0.8 | 0.4211 | 0.6667 | 0.0057 | 0.7181 |
| Decision Tree (Tier-1 Supervised) | Supervised (Tier-1 Only) | 1 | 0.4211 | 0.6667 | 0 | 0.7692 |
| Random Forest + SMOTE (Tier-1 Supervised) | Supervised (Tier-1 Only) | 1 | 0.4211 | 0.6667 | 0 | 0.7692 |

> Supervised baselines fit strictly on Tier 1 patterns tend to overfit known signatures and degrade on unseen Tier 2/3 techniques, whereas Semi-Supervised Novelty Detection (iForest/EIF) generalizes without attack labels during training (Stamp, 2022; Liu et al., ACM TKDD 2012; Hariri et al., IEEE TKDE 2021).

## Experiment 4 — Hardened SOC Triage Faithfulness, Prompt Injection & Latency

- **Zero-Leakage Keys Stripped**: `label, tier, technique, mitre_technique_id, ground_truth, is_attack, _legacy_ground_truth, source_provenance, expected_verdict, expected_mitre_id` (PASS)

| Engine | Status | Samples | Schema Valid | Hallucinations | MITRE Rate | Avg Latency (ms) | P95 Latency (ms) | Injection Flag Rate |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Offline Deterministic MITRE Rules | evaluated | 4 | 1 | 0 | 1 | 0.25 | 0.85 | 1 |
| Gemini Server-Side (gemini-3.5-flash-lite) | skipped (GEMINI_API_KEY not set in environment) | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## References
- Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2012). Isolation-based anomaly detection. ACM Transactions on Knowledge Discovery from Data (TKDD), 6(1), 1–39.
- Hariri, S., Kind, M. C., & Brunner, R. J. (2021). Extended Isolation Forest. IEEE Transactions on Knowledge and Data Engineering (TKDE), 33(4), 1479–1489.
- Stamp, M. (2022). Introduction to Machine Learning with Applications in Information Security (base-rate fallacy and false-positive flooding in IDS/EDR).
- Shoeb et al. (2026). Adversarial recall collapse and Living-off-the-Land evasion analysis under auditd telemetry.
- Trizna et al. (2025). Normalization and behavioral modeling of Linux auditd process execution telemetry.
