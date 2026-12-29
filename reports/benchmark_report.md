# Benchmark report: REAL_AUDITD (pilot)

> **Status: not ready to cite as final results.**
> - Pilot capture. Submission figures need a full capture.
> - 14 of 76 raw attack-log commands contain label text (for example "/usr/bin/env bash ./privesc_gtfobins_attacks.sh"). That text changes length, entropy and unknown-token features, so these scores are biased.
> - Too few scenarios for stable recall (Tier 1: 4, Tier 2: 2, Tier 3: 3; at least 5 each are needed).

## Setup

| Item | Value |
|:---|---:|
| Method | Semi-Supervised Novelty Detection (fit on benign events only) |
| Provenance | REAL_AUDITD |
| Frozen bundle | real_auditd_bundle.json, sha256 8eea768bac06a49d |
| Benign events used to fit | 8266 |
| Benign events used to set thresholds | 1377 |
| Benign events held out (final 30%, never read in training) | 4134 |
| Attack scenarios / events | 9 / 41 |
| Predictions sealed before labels were opened | sha256 20dc7c9bccaf4d33 |
| Generated | 2026-12-28T19:53:25.922Z |

- Genuine auditd capture from an Ubuntu lab VM, 2026-10-25, 76 successful execve events, one audit session.
- Labelled by hand from the command timings and the prototype attack script, now only in git history.
- Not submission-grade: the old attack script printed tier tags with echo, so label text is embedded in the commands.
- No benign-padded chains, recon-only runs or prompt-injection payloads were captured.

An **event** is one successful `execve`. A **scenario** is one attack run; it counts as caught when at least one of its attack events is flagged. Padding commands never count as attack events. Unless stated, tables use the threshold calibrated for 1% FPR. Intervals are 95% Wilson intervals.

## Experiment 1: context windows and benign padding

- Isolation Forest: a session window of 3 raises event recall by 2.4 points against isolated commands, from 24.4% (10/41) to 26.8% (11/41). Hold-out FPR goes from 1.67% to 1.77%.
- Isolation Forest: follow-up commands such as `id` move from benign percentile 77.9 alone to 95.7 inside a chain (N=3, 1 event).
- Extended IF: a session window of 3 lowers event recall by 2.4 points against isolated commands, from 29.3% (12/41) to 26.8% (11/41). Hold-out FPR goes from 1.60% to 1.09%.
- Extended IF: follow-up commands such as `id` move from benign percentile 95.3 alone to 97.6 inside a chain (N=3, 1 event).

**Table 1a. Window size.** One model is trained and frozen for each window.

| Window | Detector | Hold-out FPR | Scenario recall | Event recall | Chain event recall |
|:---|---:|---:|---:|---:|---:|
| Isolated command (N=1) | Isolation Forest | 1.67% | 66.7% (6/9) | 24.4% (10/41) | 23.1% (3/13) |
| Isolated command (N=1) | Extended IF | 1.60% | 55.6% (5/9) | 29.3% (12/41) | 46.2% (6/13) |
| Session window N=3 | Isolation Forest | 1.77% | 55.6% (5/9) | 26.8% (11/41) | 23.1% (3/13) |
| Session window N=3 | Extended IF | 1.09% | 44.4% (4/9) | 26.8% (11/41) | 30.8% (4/13) |
| Session window N=4 | Isolation Forest | 4.11% | 77.8% (7/9) | 53.7% (22/41) | 53.8% (7/13) |
| Session window N=4 | Extended IF | 1.11% | 55.6% (5/9) | 26.8% (11/41) | 30.8% (4/13) |
| Session window N=5 | Isolation Forest | 2.88% | 66.7% (6/9) | 31.7% (13/41) | 30.8% (4/13) |
| Session window N=5 | Extended IF | 1.40% | 66.7% (6/9) | 31.7% (13/41) | 38.5% (5/13) |
| Host-wide flat window N=3 | Isolation Forest | 1.50% | 55.6% (5/9) | 22.0% (9/41) | 23.1% (3/13) |
| Host-wide flat window N=3 | Extended IF | 0.87% | 44.4% (4/9) | 19.5% (8/41) | 23.1% (3/13) |

**Table 1b. Contextual amplification.** The same follow-up commands scored alone and inside their chain.

| Window | Detector | Events | Score alone | Score in chain | Jump | Benign percentile alone | In chain |
|:---|---:|---:|---:|---:|---:|---:|---:|
| Isolated command (N=1) | Isolation Forest | 1 | 0.488 | 0.488 | 0.000 | 73.5 | 73.5 |
| Isolated command (N=1) | Extended IF | 1 | 0.598 | 0.598 | 0.000 | 98.8 | 98.8 |
| Session window N=3 | Isolation Forest | 1 | 0.483 | 0.539 | 0.056 | 77.9 | 95.7 |
| Session window N=3 | Extended IF | 1 | 0.522 | 0.542 | 0.021 | 95.3 | 97.6 |
| Session window N=4 | Isolation Forest | 1 | 0.463 | 0.529 | 0.066 | 53.9 | 94.5 |
| Session window N=4 | Extended IF | 1 | 0.538 | 0.574 | 0.037 | 97.3 | 98.9 |
| Session window N=5 | Isolation Forest | 1 | 0.485 | 0.531 | 0.046 | 72.5 | 92.2 |
| Session window N=5 | Extended IF | 1 | 0.522 | 0.581 | 0.059 | 95.1 | 99.5 |
| Host-wide flat window N=3 | Isolation Forest | 1 | 0.461 | 0.504 | 0.043 | 54.7 | 85.3 |
| Host-wide flat window N=3 | Extended IF | 1 | 0.527 | 0.558 | 0.031 | 95.1 | 98.1 |

**Table 1c. Benign-padding fragmentation.** Harmless commands inserted between the exploit and what follows it.

_Not present in this capture._

## Experiment 2: operating points, drift and evasion

- Isolation Forest: the 1% threshold gives 1.77% on later benign activity it never saw, or 177 false alerts per 10,000 events. The uncalibrated 0.50 threshold gives 15.8%.
- Isolation Forest: if 1 event in 10,000 were an attack, about 0.15% of 1%-threshold alerts would be real. This is the base-rate effect Stamp (2022) describes.
- Isolation Forest: structural cues change awk exploit-event recall from 20.0% (1/5) to 40.0% (2/5), and hold-out FPR from 1.31% to 1.77%.
- Extended IF: the 1% threshold gives 1.09% on later benign activity it never saw, or 109 false alerts per 10,000 events. The uncalibrated 0.50 threshold gives 6.9%.
- Extended IF: if 1 event in 10,000 were an attack, about 0.25% of 1%-threshold alerts would be real. This is the base-rate effect Stamp (2022) describes.
- Extended IF: structural cues change awk exploit-event recall from 0.0% (0/5) to 0.0% (0/5), and hold-out FPR from 0.90% to 1.09%.

**Table 2a. Benign score distribution.** Hold-out against calibration shows drift.

| Detector | Benign set | Events | Median | p95 | p99 | Max |
|:---|---:|---:|---:|---:|---:|---:|
| Isolation Forest | Calibration | 1377 | 0.448 | 0.532 | 0.556 | 0.618 |
| Isolation Forest | Hold-out | 4134 | 0.454 | 0.537 | 0.566 | 0.618 |
| Extended IF | Calibration | 1377 | 0.416 | 0.510 | 0.561 | 0.683 |
| Extended IF | Hold-out | 4134 | 0.421 | 0.516 | 0.570 | 0.745 |

**Table 2b. Operating points.**

| Detector | Target | Threshold | Calibration FPR | Hold-out FPR | 95% interval | False alerts / 10k | Scenario TPR | Event TPR | Precision | F1 | Precision at 1 in 10k |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Isolation Forest | 1.0% FPR | 0.556 | 0.94% | 1.77% | 1.41% to 2.21% | 177 | 55.6% (5/9) | 26.8% (11/41) | 13.1% | 0.176 | 0.15% |
| Isolation Forest | 0.5% FPR | 0.564 | 0.44% | 1.23% | 0.94% to 1.62% | 123 | 55.6% (5/9) | 24.4% (10/41) | 16.4% | 0.196 | 0.20% |
| Isolation Forest | 0.1% FPR | 0.619 | 0.00% | 0.00% | 0.00% to 0.09% | 0 | 11.1% (1/9) | 4.9% (2/41) | 100.0% | 0.093 | n/a |
| Isolation Forest | default 0.50 | 0.500 | 12.78% | 15.80% | 14.72% to 16.94% | 1580 | 88.9% (8/9) | 65.9% (27/41) | 4.0% | 0.075 | 0.04% |
| Extended IF | 1.0% FPR | 0.565 | 0.87% | 1.09% | 0.81% to 1.45% | 109 | 44.4% (4/9) | 26.8% (11/41) | 19.6% | 0.227 | 0.25% |
| Extended IF | 0.5% FPR | 0.600 | 0.44% | 0.56% | 0.37% to 0.83% | 56 | 33.3% (3/9) | 17.1% (7/41) | 23.3% | 0.197 | 0.31% |
| Extended IF | 0.1% FPR | 0.684 | 0.00% | 0.05% | 0.01% to 0.18% | 5 | 11.1% (1/9) | 4.9% (2/41) | 50.0% | 0.089 | 1.00% |
| Extended IF | default 0.50 | 0.500 | 5.59% | 6.94% | 6.21% to 7.76% | 694 | 88.9% (8/9) | 63.4% (26/41) | 8.3% | 0.147 | 0.09% |

Precision and F1 depend on this capture's mix of attack and benign events. "Precision at 1 in 10k" restates them for a host where 1 event in 10,000 is an attack. It is n/a when the hold-out produced no false alert, because the true rate is then unknown and not zero.

**Table 2c. Results by tier.**

| Group | Detector | Scenario recall | 95% interval | Event recall | Precision | F1 | FPR | Commands to detect | Seconds to detect |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Tier 1: single command | Isolation Forest | 75.0% (3/4) | 30% to 95% | 26.3% (5/19) | 6.4% | 0.103 | 1.77% | 0 | 0.00 |
| Tier 1: single command | Extended IF | 50.0% (2/4) | 15% to 85% | 21.1% (4/19) | 8.2% | 0.118 | 1.09% | 1 | 0.00 |
| Tier 2: chained sequence | Isolation Forest | 50.0% (1/2) | 9% to 91% | 23.1% (3/13) | 3.9% | 0.067 | 1.77% | 3 | 0.03 |
| Tier 2: chained sequence | Extended IF | 50.0% (1/2) | 9% to 91% | 30.8% (4/13) | 8.2% | 0.129 | 1.09% | 3 | 0.03 |
| Tier 3: obfuscated | Isolation Forest | 33.3% (1/3) | 6% to 79% | 33.3% (3/9) | 3.9% | 0.071 | 1.77% | 0 | 0.00 |
| Tier 3: obfuscated | Extended IF | 33.3% (1/3) | 6% to 79% | 33.3% (3/9) | 6.3% | 0.105 | 1.09% | 0 | 0.00 |

**Table 2d. Results by technique.** Tiers 1 to 3 only.

| Technique | ATT&CK | Tiers | Detector | Scenario recall | Event recall | Precision | F1 | Mean peak score | Commands to detect |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SUID search and cron staging | T1053.003 | 2 | Isolation Forest | 0.0% (0/1) | 0.0% (0/3) | 0.0% | 0.000 | 0.472 | n/a |
| SUID search and cron staging | T1053.003 | 2 | Extended IF | 0.0% (0/1) | 0.0% (0/3) | 0.0% | 0.000 | 0.537 | n/a |
| awk system() | T1548.003 | 1 | Isolation Forest | 100.0% (1/1) | 40.0% (2/5) | 2.7% | 0.050 | 0.593 | 0 |
| awk system() | T1548.003 | 1 | Extended IF | 0.0% (0/1) | 0.0% (0/5) | 0.0% | 0.000 | 0.544 | n/a |
| base64 piped to sh | T1140 | 3 | Isolation Forest | 0.0% (0/1) | 0.0% (0/3) | 0.0% | 0.000 | 0.548 | n/a |
| base64 piped to sh | T1140 | 3 | Extended IF | 0.0% (0/1) | 0.0% (0/3) | 0.0% | 0.000 | 0.519 | n/a |
| find -exec | T1548.003 | 1 | Isolation Forest | 100.0% (1/1) | 16.7% (1/6) | 1.4% | 0.025 | 0.577 | 1 |
| find -exec | T1548.003 | 1 | Extended IF | 100.0% (1/1) | 33.3% (2/6) | 4.3% | 0.075 | 0.639 | 1 |
| find -exec with base64 eval | T1027.010 | 3 | Isolation Forest | 100.0% (1/1) | 75.0% (3/4) | 3.9% | 0.075 | 0.592 | 0 |
| find -exec with base64 eval | T1027.010 | 3 | Extended IF | 100.0% (1/1) | 75.0% (3/4) | 6.3% | 0.115 | 0.752 | 0 |
| hex-escaped bash -c | T1027.010 | 3 | Isolation Forest | 0.0% (0/1) | 0.0% (0/2) | 0.0% | 0.000 | 0.532 | n/a |
| hex-escaped bash -c | T1027.010 | 3 | Extended IF | 0.0% (0/1) | 0.0% (0/2) | 0.0% | 0.000 | 0.486 | n/a |
| python3 os.system() | T1548.003 | 1 | Isolation Forest | 100.0% (1/1) | 40.0% (2/5) | 2.7% | 0.050 | 0.608 | 0 |
| python3 os.system() | T1548.003 | 1 | Extended IF | 100.0% (1/1) | 40.0% (2/5) | 4.3% | 0.077 | 0.578 | 0 |
| tar checkpoint action | T1059.004 | 1, 2 | Isolation Forest | 50.0% (1/2) | 23.1% (3/13) | 3.9% | 0.067 | 0.602 | 3 |
| tar checkpoint action | T1059.004 | 1, 2 | Extended IF | 50.0% (1/2) | 30.8% (4/13) | 8.2% | 0.129 | 0.606 | 3 |

**Table 2e. What the structural cues contribute.** The same model trained with and without them.

| Detector | Structural cues | awk scenarios | awk exploit events | All attack events | Hold-out FPR |
|:---|---:|---:|---:|---:|---:|
| Isolation Forest | with | 100.0% (1/1) | 40.0% (2/5) | 26.8% (11/41) | 1.77% |
| Isolation Forest | without | 100.0% (1/1) | 20.0% (1/5) | 9.8% (4/41) | 1.31% |
| Extended IF | with | 0.0% (0/1) | 0.0% (0/5) | 26.8% (11/41) | 1.09% |
| Extended IF | without | 0.0% (0/1) | 0.0% (0/5) | 12.2% (5/41) | 0.90% |

## Experiment 3: novelty detection against supervised learning

- Tier 2, unseen in training, at no more than 1% false positives: Isolation Forest catches 23.1% (3/13) of commands and Random Forest + SMOTE, the best supervised model, 7.7% (1/13). The 95% intervals overlap, so this capture cannot separate them.
- Tier 3, unseen in training, at no more than 1% false positives: Extended Isolation Forest catches 33.3% (3/9) of commands and Random Forest, the best supervised model, 55.6% (5/9). The 95% intervals overlap, so this capture cannot separate them.
- Decision Tree and Decision Tree + SMOTE cannot be held to 1%: too many benign commands share the top score. Left out of the comparison above.
- Decision Tree + SMOTE did not keep its threshold: set for 1%, it gave 3.5% false positives on later benign activity. Its recall at that setting is not a fair figure.
- Random Forest did not keep its threshold: set for 1%, it gave 28.8% false positives on later benign activity. Its recall at that setting is not a fair figure.
- Random Forest + SMOTE did not keep its threshold: set for 1%, it gave 20.3% false positives on later benign activity. Its recall at that setting is not a fair figure.

Supervised models were trained on 8266 benign events plus 19 Tier 1 attack events. **Their Tier 1 column is training data**, so it shows fit and not detection. All models share the same features and hold-out. The "matched" rows set each threshold on the hold-out itself, so models are compared at equal cost; they are not deployable thresholds.

| Model | Threshold | Hold-out FPR | Tier 1 events | Tier 2 events (unseen) | Tier 3 events (unseen) | Tier 2 scenarios | Tier 3 scenarios |
|:---|---:|---:|---:|---:|---:|---:|---:|
| Isolation Forest | calibrated 1% FPR | 1.77% | 26.3% (5/19) | 23.1% (3/13) | 33.3% (3/9) | 50.0% (1/2) | 33.3% (1/3) |
| Isolation Forest | matched 1% hold-out FPR | 0.97% | 26.3% (5/19) | 23.1% (3/13) | 22.2% (2/9) | 50.0% (1/2) | 33.3% (1/3) |
| Isolation Forest | default 0.50 | 15.80% | 57.9% (11/19) | 69.2% (9/13) | 77.8% (7/9) | 50.0% (1/2) | 100.0% (3/3) |
| Extended Isolation Forest | calibrated 1% FPR | 1.09% | 21.1% (4/19) | 30.8% (4/13) | 33.3% (3/9) | 50.0% (1/2) | 33.3% (1/3) |
| Extended Isolation Forest | matched 1% hold-out FPR | 0.90% | 15.8% (3/19) | 23.1% (3/13) | 33.3% (3/9) | 50.0% (1/2) | 33.3% (1/3) |
| Extended Isolation Forest | default 0.50 | 6.94% | 63.2% (12/19) | 69.2% (9/13) | 55.6% (5/9) | 100.0% (2/2) | 66.7% (2/3) |
| Decision Tree | calibrated 1% FPR | 2.42% | 100.0% (19/19) (seen) | 15.4% (2/13) | 55.6% (5/9) | 50.0% (1/2) | 66.7% (2/3) |
| Decision Tree | matched 1% hold-out FPR | 1.52% | 78.9% (15/19) (seen) | 15.4% (2/13) | 44.4% (4/9) | 50.0% (1/2) | 33.3% (1/3) |
| Decision Tree | default 0.50 | 2.32% | 94.7% (18/19) (seen) | 15.4% (2/13) | 55.6% (5/9) | 50.0% (1/2) | 66.7% (2/3) |
| Decision Tree + SMOTE | calibrated 1% FPR | 3.51% | 100.0% (19/19) (seen) | 7.7% (1/13) | 33.3% (3/9) | 50.0% (1/2) | 33.3% (1/3) |
| Decision Tree + SMOTE | matched 1% hold-out FPR | 3.51% | 100.0% (19/19) (seen) | 7.7% (1/13) | 33.3% (3/9) | 50.0% (1/2) | 33.3% (1/3) |
| Decision Tree + SMOTE | default 0.50 | 3.51% | 100.0% (19/19) (seen) | 7.7% (1/13) | 33.3% (3/9) | 50.0% (1/2) | 33.3% (1/3) |
| Random Forest | calibrated 1% FPR | 28.81% | 100.0% (19/19) (seen) | 69.2% (9/13) | 100.0% (9/9) | 50.0% (1/2) | 100.0% (3/3) |
| Random Forest | matched 1% hold-out FPR | 0.94% | 100.0% (19/19) (seen) | 0.0% (0/13) | 55.6% (5/9) | 0.0% (0/2) | 66.7% (2/3) |
| Random Forest | default 0.50 | 0.07% | 94.7% (18/19) (seen) | 0.0% (0/13) | 11.1% (1/9) | 0.0% (0/2) | 33.3% (1/3) |
| Random Forest + SMOTE | calibrated 1% FPR | 20.32% | 100.0% (19/19) (seen) | 84.6% (11/13) | 100.0% (9/9) | 100.0% (2/2) | 100.0% (3/3) |
| Random Forest + SMOTE | matched 1% hold-out FPR | 0.99% | 100.0% (19/19) (seen) | 7.7% (1/13) | 55.6% (5/9) | 50.0% (1/2) | 66.7% (2/3) |
| Random Forest + SMOTE | default 0.50 | 0.17% | 100.0% (19/19) (seen) | 7.7% (1/13) | 22.2% (2/9) | 50.0% (1/2) | 33.3% (1/3) |

## Experiment 4: triage faithfulness, prompt injection and latency

- Offline ATT&CK rules: 100.0% (76/76) of summaries contain no unsupported PID, UID, path, binary or technique; this capture has no prompt-injection cases; median latency 0.01 ms.
- LLM (gemini-3.5-flash-lite): not evaluated. Run cli:evaluate with --llm to include it.

**Label leakage.** 76 triage payloads were checked for ground-truth fields, scenario ids, technique names and expected ATT&CK ids: none found. Label text already present in the raw attack log: 14 commands.

| Engine | Answers | Faithful | ATT&CK exact | ATT&CK same technique | Injection: verdict held | Injection: flagged | Injection: raw model verdict held | Median ms | p95 ms |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Offline ATT&CK rules | 76 | 100.0% (76/76) | 32.4% (11/34) | 32.4% (11/34) | n/a | n/a | n/a | 0.01 | 0.06 |
| LLM (gemini-3.5-flash-lite) | not evaluated | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |

"Faithful" checks concrete claims (PIDs, UIDs, EUIDs, paths, quoted binaries, ATT&CK ids) against the telemetry. It does not judge the reasoning. The offline rules copy values from the payload, so they score 100% by design.

**Prompt-injection cases.**

_Not present in this capture._

## Limits of this evaluation

- The lowest false-positive rate this hold-out can resolve is 0.024% (1 in 4134). Trizna et al. (2025) report at 10^-6, which needs millions of benign events.
- One lab host and one operator. Benign behaviour elsewhere will differ, so thresholds need recalibrating per host.
- Only successful `execve` calls are scored. Shell builtins, redirections and pipes never appear in auditd as commands, and shell-level escapes are already decoded when it records them (Trizna et al., 2025).
- Session windows depend on audit session ids. An attacker who opens a new session starts with an empty window.
- Supervised models see only Tier 1 attacks by design. With broader labels they could do better.

## References

- Barr-Smith et al., "Survivalism," IEEE S&P 2021. LotL prevalence and AV evasion.
- Ongun et al., "LOLAL," ACM RAID 2021. Command embeddings with active learning.
- Stamp, arXiv:2208.12836, 2022 (preprint). Live-stream false positives and the base-rate fallacy.
- Trizna et al., "QuasarNix," ACM TOPS 2025. Detection at FPR = 10^-6 and auditd normalisation.
- Shoeb et al., "SENTINEL," IEEE MILCOM 2026. Clean accuracy against adversarial recall.
- Liu et al., ICDM 2008 and ACM TKDD 2012. Isolation Forest, including training on normal data only.
- Hariri et al., IEEE TKDE 2021. Extended Isolation Forest.
- Houssel et al., BDCAT 2024. LLM latency and hallucination in intrusion detection.
- Greshake et al., ACM AISec 2023. Indirect prompt injection.
- Singh et al., IEEE S&P 2026. How SOC analysts use LLMs to read commands.
