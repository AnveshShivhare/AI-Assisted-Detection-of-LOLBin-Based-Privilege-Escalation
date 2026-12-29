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

## Results so far

These come from a **pilot** attack capture of 9 scenarios, so treat them as a check of the method and not as final figures. The thresholds target a 1% false-positive rate (FPR).

| | Isolation Forest | Extended IF |
|:--|--:|--:|
| False positives on 4,134 later benign commands | 1.77% | 1.09% |
| Attack scenarios with at least one alert | 5 of 9 | 4 of 9 |
| Attack commands flagged | 11 of 41 | 11 of 41 |

- **No clear winner against supervised models.** At equal false positives, the pilot is too small to separate them. Random Forest also lost its calibration: set for 1%, it gave 29% false positives on later activity.
- **awk is still weak.** Structural features raised Isolation Forest from 1 to 2 of 5 awk exploit commands. Extended IF caught none.
- **The pilot log contained label text.** The old attack script printed tier names, so 14 of 76 commands carry hints.
- **Not measured yet:** benign padding, recon-only sessions, prompt injection, and the LLM.

Full tables: [`reports/benchmark_report.md`](reports/benchmark_report.md). The pilot log is no longer kept here, so a new attack capture is needed to run the evaluation again.

## Command line

| Command | What it does |
|:--|:--|
| `npm run cli:train` | Fits on the first 70% of the benign log and freezes the model |
| `npm run cli:predict -- --input <file.log>` | Scores a log and writes alerts to `reports/predictions/` |
| `npm run cli:evaluate` | Runs the four experiments on a labelled attack log and writes the report |
| `npm run cli:evaluate -- --llm` | Also tests Gemini. Needs `GEMINI_API_KEY` |
| `npm run cli:replay -- --input <file.log> --speed 5` | Streams a log into a running server, as a live host would |

The default is Isolation Forest at the 1% threshold. Change both in the dashboard, or in `cli:predict` with `--detector iforest|eif` and `--op fpr_1pct|fpr_0_5pct|fpr_0_1pct|default_0_50`.

## Use your own capture

[`capture_kit/`](capture_kit/README.md) has the scripts and steps for an Ubuntu VM. It records benign activity, notes when each attack scenario ran, exports the logs with their `manifest.json`, and can stream live events. You supply the attack commands.

1. Put `attacks.log` and `manifest.json` in `data/real/`.
2. To replace the model as well, add `data/real/benign.log` and run `npm run cli:train`. Aim for at least 10,000 commands, so a 0.1% false-positive rate can be measured.
3. Run `npm run cli:evaluate` and restart the server.

Logs exported by hand must come from `ausearch --raw`. The interpreted `-i` format is not supported.

## Send live events to a SIEM

```bash
curl --data-binary @some.log -H 'Content-Type: text/plain' \
  'http://127.0.0.1:3000/api/ingest/live?provenance=REAL_AUDITD&host=vm1'
```

Each alert is appended to `data/siem_alerts.json`, one JSON object per line, and optionally posted to a webhook. For Wazuh, [`siem_integration/wazuh/SETUP.md`](siem_integration/wazuh/SETUP.md) covers the rules and a ready-made **Priv-Esc Monitor** dashboard.

For a live Ubuntu host, use `capture_kit/04_live_shipper.sh`.

To accept events from another machine, set `HOST=0.0.0.0` and an `INGEST_TOKEN`. The token protects only event ingestion. The dashboard has no login, so keep it on a lab network. Set `CONSOLE_URL` to the address analysts use, so the link in each alert works for them.

## Settings

Copy `.env.example` to `.env`. Everything is optional. Without `GEMINI_API_KEY`, alerts are explained by built-in ATT&CK rules.

## Limits

- Only successful `execve` calls are scored. Shell builtins and redirects never appear as commands.
- One lab host and one operator. Retrain and recalibrate for any other host.
- An attacker who opens a new session starts with an empty window.
- Alerts are advice. Nothing here blocks, kills or isolates anything.

## More

[Architecture](docs/SYSTEM_ARCHITECTURE.md) · [Literature](docs/LITERATURE_REVIEW.md)
