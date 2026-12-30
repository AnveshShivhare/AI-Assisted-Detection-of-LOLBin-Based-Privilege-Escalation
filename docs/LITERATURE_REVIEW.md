# Literature review

Fifteen studies shape this project. Each finding below was checked against the paper. Full references are in the survey's `references.bib`.

## The threat

| Study | What it shows | How this project uses it |
|:--|:--|:--|
| **Barr-Smith et al.**, IEEE S&P 2021. Survivalism: Systematic Analysis of Windows Malware Living-Off-The-Land | 9.41% of samples used LotL techniques on average, and 26.26% of APT samples. Ten popular antivirus products shared a detection gap. | Shows the threat is common and that signatures miss it. The study is on Windows; this project tests Linux. |

## Detecting LotL commands

| Study | What it shows | How this project uses it |
|:--|:--|:--|
| **Ongun et al. (LOLAL)**, ACM RAID 2021. Living-Off-The-Land Command Detection Using Active Learning | Average F1 of 96% across attack classes with few labels, by asking an analyst to label the most useful samples. | Supports representing commands as learned vectors. We use TF-IDF with a 5-dimension SVD and no attack labels. |
| **Stamp**, arXiv 2022 (preprint). Living-off-the-Land Abuse Detection Using Natural Language Processing and Supervised Learning | Points out that on a live stream, even a small false-positive rate floods analysts, because attacks are so rare (Axelsson's base-rate fallacy). | Reason for reporting false alerts per 10,000 commands and precision at 1 attack in 10,000. |
| **Li et al.**, ACM CCS 2019. Effective and Light-Weight Deobfuscation and Semantic-Aware Attack Detection for PowerShell Scripts | Raised similarity between obfuscated and original scripts from 0.5% to about 80%, in under 0.5 seconds on average. | Shows that obfuscation defeats static matching. auditd undoes part of this for us, because it records arguments after the shell expands them. |
| **Trizna et al. (QuasarNix)**, ACM TOPS 2025. Robust Large-Scale Detection of Living-Off-the-Land Reverse Shells via Data Synthesis | Detects about 60% of reverse shells at FPR = 10^-6, and studies which shell manipulations survive in auditd records. | Sets the standard for low-FPR reporting. Our hold-out is far too small for 10^-6, and the report says so. |
| **Zhu et al. (LOTLDetector)**, Cybersecurity 2026. LOTLDetector: Living off the land attacks detection system based on feature fusion | Accuracy of 0.9728 on 27,093 Linux command lines and 0.9598 on 27,448 Windows ones. | Shows that structure adds to text features. We use syntax families and no per-binary rule tags. |
| **Shoeb et al. (SENTINEL)**, IEEE MILCOM 2026. SENTINEL: A Multi-Pathway Architecture for Detecting Living-Off-the-Land APT Attacks on Windows Command Lines | Models above 98% validation accuracy on imbalanced data caught only 44 to 58% of attacks on balanced adversarial sets. | Reason for Experiment 3: test on tiers never seen in training, and never quote accuracy alone. |
| **Wang et al. (ProvDetector)**, NDSS 2020. You Are What You Do: Hunting Stealthy Malware via Data Provenance Analysis | Stealthy malware blends into benign processes but still leaves unusual process relationships. | Supports the parent and child rarity features and the session window. |

## The anomaly detectors

| Study | What it shows | How this project uses it |
|:--|:--|:--|
| **Liu, Ting and Zhou**, IEEE ICDM 2008. Isolation Forest | Anomalies are few and different, so random splits isolate them in fewer steps. Also works when training data has no anomalies. | First detector: 150 trees of 256 samples. |
| **Liu, Ting and Zhou**, ACM TKDD 2012. Isolation-Based Anomaly Detection | Section 5.7 tests training on normal data only. | Basis for calling our setup Semi-Supervised Novelty Detection. |
| **Hariri et al.**, IEEE TKDE 2021. Extended Isolation Forest | Axis-aligned splits leave artefacts in the score map. Oblique splits remove them. | Second detector, compared with the first at every threshold. |

## Explaining alerts safely

| Study | What it shows | How this project uses it |
|:--|:--|:--|
| **Ali et al. (HuntGPT)**, Telecom 2026. HuntGPT: Integrating Machine Learning-Based Anomaly Detection and Explainable AI with LLMs | Pairs a detector with an LLM that explains its alerts. | Closest precedent for our design. We apply it to Linux commands and treat the telemetry as untrusted. |
| **Houssel et al.**, IEEE/ACM BDCAT 2024. Towards Explainable Network Intrusion Detection Using Large Language Models | LLMs were unfit as detectors because of precision, hallucination and speed, but useful for explaining. | The LLM never scores anything. Experiment 4 measures its latency and unsupported claims. |
| **Greshake et al.**, ACM AISec 2023. Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection | Text inside retrieved data can take over an LLM application. | An attacker controls command text, so it is escaped, delimited, checked, and never able to change a score. |
| **Singh et al.**, IEEE S&P 2026. LLMs in the SOC: An Empirical Study of Human-AI Collaboration in Security Operations Centres | Analysts mostly ask LLMs to interpret low-level telemetry such as commands, and keep decisions for themselves. | Reason for short plain summaries and for advice instead of automatic response. |

## Where this project fits

- **Linux and auditd.** Most of these studies use Windows. Only Trizna et al. and Zhu et al. report Linux results.
- **No attack labels for training.** The detectors learn from benign activity only. Supervised models appear only as a comparison.
- **Chains and padding.** Experiment 1 measures whether session context helps, and whether harmless commands placed inside a chain weaken it.
- **Low false-positive rates on later data.** Thresholds are set on one slice of benign activity and checked on a later one.
- **Untrusted telemetry.** The LLM explains alerts, but cannot score, close an injected alert as benign, or act.

## Survey gaps and experiments

The survey behind this project names four open gaps. This table shows what each experiment adds, and what stays open.

| Gap in the survey | Tested by | What the experiment measures | Still open |
|:--|:--|:--|:--|
| **1.** Generalization Under Base-Rate False Positives, Label Diversity, and Drift | Experiments 2 and 3 | False positives on later benign activity at 1%, 0.5% and 0.1% targets, false alerts per 10,000 commands, and precision at 1 attack in 10,000. Supervised models are trained on Tier 1 only and tested on Tiers 2 and 3. | Rates near 10^-6 need millions of commands. Active learning is not tried. Tiers 2 and 3 reuse the Tier 1 programs and payload, so the supervised comparison does not test unseen techniques. |
| **2.** Command-Line Granularity Versus Provenance Overhead and Cross-OS Semantic Divergence | Experiment 1 | Windows of 1, 3, 4 and 5 commands, by session and by host. This tests how much context a short window adds without building a provenance graph. | No provenance graph is built for comparison, and there is no Windows data. |
| **3.** Standardized Problem-Space Evaluation Across Telemetry-Surviving Evasion and Isolation Limits | Experiments 1, 2 and 3 | Obfuscated and chained attacks run on a real host and read back from auditd, both forests side by side, and harmless commands added inside a chain. | One host and one operator: 26 scenarios, one run per technique. Padding was recorded only between recon and the exploit, not after the exploit. |
| **4.** Faithful, Prompt-Injection-Resilient, and Analyst-Validated Host Triage | Experiment 4 | Unsupported claims in explanations, resistance to injected text, latency, and a check that no label reaches the triage step. | No analyst study. Gemini answered a label-blind sample of 40 alerts on one capture, with 4 injection scenarios. The faithfulness check tests concrete claims, not the reasoning. |

## Citing carefully

- Stamp (2022) is a preprint. Cite it for false-positive flooding on live streams. The drop on unseen attacks is SENTINEL's finding.
- Trizna et al. and this project measure different things. Their 60% at 10^-6 is for reverse shells at enterprise scale, so do not compare the figures directly.
- Call our training **Semi-Supervised Novelty Detection**. It uses benign data only, so it is not unsupervised outlier detection.
