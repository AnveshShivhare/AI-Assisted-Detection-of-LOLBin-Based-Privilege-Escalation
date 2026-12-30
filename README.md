# LotL privilege-escalation detector

Finds privilege escalation that abuses ordinary Linux tools (living off the land, LotL) in auditd logs, explains each alert, and forwards it to a SIEM.

It learns from benign activity only (Semi-Supervised Novelty Detection), using Isolation Forest and Extended Isolation Forest. The trained model is frozen: scoring never changes it.

## Start

You need Node.js 22 or newer. A trained model is included.

```bash
npm install
npm run build
npm start          # http://127.0.0.1:3000
```

The dashboard has four pages:

- **Live feed** shows alerts as they arrive, and can replay any log stored in `data/real/`.
- **Log triage** scores a stored or uploaded auditd log, and explains each command that stands out.
- **Benchmarks** shows the results of the four experiments.
- **Architecture** shows the pipeline and the frozen model.

Each alert is saved with its full evidence: the command chain, the 3-command window and all 30 Z-scores. It has its own page, which the SIEM alert links to, so the link still opens after a restart.

Every command is scored together with the two before it in the same session. Live feed and Log triage show that 3-command window for each result: the three commands, the score with and without the window, and the pattern found across them.

## Results

These come from a full capture of **26 attack scenarios (154 commands)** on the lab host, with no label text in the raw log, so the report is marked *ready to cite*. The thresholds target a 1% false-positive rate (FPR). The table covers the 21 tier 1–3 scenarios; recon-only and prompt-injection are reported separately below.

| At the 1% FPR threshold | Isolation Forest | Extended IF |
|:--|--:|--:|
| False positives on 4,134 later benign commands | 1.77% | 1.09% |
| Attack scenarios with at least one alert | 19 of 21 | 14 of 21 |
| Attack commands flagged | 35 of 127 | 27 of 127 |

An earlier version of these results counted the harmless command that ran right after each scenario as part of the attack (180 commands instead of 154). The evaluation now leaves it out; see [Evaluation](docs/SYSTEM_ARCHITECTURE.md#6-evaluation).

- **Isolation Forest leads here.** It catches more scenarios (19 vs 14) for a slightly higher false-positive rate, and flags every tier 3 obfuscation scenario (6/6). Both forests miss `tar --checkpoint` and SUID staging.
- **Only Extended IF holds its 1% target on later activity.** Its hold-out FPR is 1.09% (95% interval 0.81–1.45%). Isolation Forest drifts to 1.77% (1.41–2.21%), so thresholds need recalibrating per host.
- **With attack labels, supervised models do better.** At a matched 1% hold-out FPR, Random Forest flags 52% of tier 2 commands against Isolation Forest's 16%, and 97% of tier 3 against Extended IF's 25%. At its default 0.50, Random Forest gives 0.10% false positives and still catches 40% and 75%. Only its calibrated threshold fails (27% false positives): 96% of benign calibration commands score exactly 0, so the 1% cut lands at 0.003, and 27% of later benign commands reach it. Tiers 2 and 3 reuse the tier 1 programs and the `id` payload, which favours the supervised models. Novelty detection needs no attack labels at all.
- **Context windows add little; structural cues add a lot.** A 3-command window moves Isolation Forest from 32 to 35 of 127 attack commands, but from 20 to 19 of 21 scenarios, and slightly lowers Extended IF; the 95% intervals overlap. Without the structural cues, Isolation Forest flags 11 of 127 attack commands instead of 35, and 2 of 14 awk exploit commands instead of 5. Extended IF catches no awk exploit either way.
- **Padding was recorded before the exploit.** The padded chain puts 4 harmless commands between recon and the exploit. Both it and its unpadded twin are caught at the exploit with almost the same peak score (0.627 under Isolation Forest), and their follow-up command is missed either way. Padding after an exploit was not tested.
- **Recon alone is hard to see.** A recon-only session raises one alert under Isolation Forest (1 of 13 commands) and none under Extended IF.
- **Prompt injection never flipped a verdict.** All four injection scenarios were flagged, and neither the offline rules nor Gemini ever closed one as benign (6/6 held).
- **Triage.** Offline ATT&CK rules are 100% faithful at 0.03 ms median. Gemini (`gemini-3.5-flash-lite`) is 97.4% faithful (38 of 39 answers; 1 of 40 calls fell back to the rules) at 5.7 s median. Its one unsupported claim gave a `sudo` command UID 0, when only its effective UID was 0. On attack commands, the exact ATT&CK sub-technique is named in 15% of offline answers and 26% of Gemini's. The LLM explains an alert, never its score.

Full tables: [`reports/benchmark_report.md`](reports/benchmark_report.md). Attack logs are kept out of the repository, so re-running the evaluation needs a fresh capture from `capture_kit/`.

## Command line

| Command | What it does |
|:--|:--|
| `npm run cli:train` | Fits on the first 70% of the benign log and freezes the model |
| `npm run cli:predict -- --input <file.log>` | Scores a log and writes alerts to `reports/predictions/` |
| `npm run cli:evaluate` | Runs the four experiments on a labelled attack log and writes the report |
| `npm run cli:evaluate -- --llm` | Also tests Gemini. Needs `GEMINI_API_KEY` |
| `npm run cli:report` | Rewrites the Markdown report from the saved JSON, without scoring again or calling Gemini |
| `npm run cli:replay -- --input <file.log> --speed 5` | Streams a log into a running server, as a live host would |

The default is Isolation Forest at the 1% threshold. Change both in the dashboard, or in `cli:predict` with `--detector iforest|eif` and `--op fpr_1pct|fpr_0_5pct|fpr_0_1pct|default_0_50`.

## Use your own capture

[`capture_kit/`](capture_kit/README.md) has the scripts and steps for an Ubuntu VM. It records benign activity, notes when each attack scenario ran, exports the logs with their `manifest.json`, and can stream live events. `capture_kit/session_runner.sh` generates a full labelled multi-tier capture in one run; edit it to use your own commands.

1. Put `attacks.log` and `manifest.json` in `data/real/`.
2. To replace the model as well, add `data/real/benign.log` and run `npm run cli:train`. Aim for at least 10,000 commands, so a 0.1% false-positive rate can be measured.
3. Run `npm run cli:evaluate` and restart the server.

Logs exported by hand must come from `ausearch --raw`. The interpreted `-i` format is not supported.

## Send live events to a SIEM

```bash
curl --data-binary @some.log -H 'Content-Type: text/plain' \
  'http://127.0.0.1:3000/api/ingest/live?provenance=REAL_AUDITD&host=vm1'
```

Each alert is appended to `data/siem_alerts.json`, one JSON object per line, and optionally posted to a webhook. For Wazuh, `bash deploy/install_wazuh.sh` runs Wazuh 4.14 in rootless podman on the same Linux machine. It reads that file, loads the rules, and imports a ready-made **Priv-Esc Monitor** dashboard. [`siem_integration/wazuh/SETUP.md`](siem_integration/wazuh/SETUP.md) covers this and the manual routes.

For a live Ubuntu host, [deploy/README.md](deploy/README.md) installs two services. The detector runs on the host and the sensor on the VM, so commands on the VM become alerts from every boot, with nothing left open by hand. To run it by hand instead, use `capture_kit/04_live_shipper.sh`.

To accept events from another machine, set an `INGEST_TOKEN`, and set `INGEST_HOST` to the address that machine reaches. That address serves only the ingest route. The dashboard has no login, so it stays on `HOST`, which defaults to `127.0.0.1`. `HOST=0.0.0.0` would put the whole dashboard on the network. Set `CONSOLE_URL` to the address analysts use, so the link in each alert works for them.

## Settings

Copy `.env.example` to `.env`. Everything is optional. Without `GEMINI_API_KEY`, alerts are explained by built-in ATT&CK rules.

## Limits

- Only successful `execve` calls are scored. Shell builtins and redirects never appear as commands.
- One lab host and one operator. Retrain and recalibrate for any other host.
- An attacker who opens a new session starts with an empty window.
- Alerts are advice. Nothing here blocks, kills or isolates anything.

## More

[Architecture](docs/SYSTEM_ARCHITECTURE.md) · [Literature](docs/LITERATURE_REVIEW.md)
