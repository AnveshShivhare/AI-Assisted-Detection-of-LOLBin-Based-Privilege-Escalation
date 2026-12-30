# System architecture

One TypeScript engine serves the command line, the HTTP API and the dashboard.

```text
raw auditd lines
  -> AuditdCorrelator     src/core/auditd.ts      one event per successful execve
  -> WindowTracker        src/core/features.ts    last 3 commands of the same audit session
  -> FrozenDetector       src/core/bundle.ts      Isolation Forest and Extended IF scores
  -> triage               src/triage/             offline ATT&CK rules or Gemini
  -> output               server/runs.ts          stored and uploaded logs: Log triage page
                          src/siem/pipeline.ts    live events: NDJSON file, webhook and Live feed page
                          src/siem/dossiers.ts    full evidence for each alert's own page
```

## 1. Reading auditd

Records with the same `epoch:serial` form one event. Quoted values are literal and unquoted hex is decoded, as auditd writes them.

- **Scored:** successful `execve` and `execveat`. Failed calls are PATH lookups of the same command and are skipped.
- **Not scored:** other syscalls. They only supply process names, so parents can be resolved.
- **Sessions:** the audit `ses` id. Events without one are grouped by parent process.

The same class handles files and live lines, so both give identical events however the lines are split.

## 2. Features

30 features per command: 18 describe the command and 12 describe its window of three.

| Group | Examples |
|:--|:--|
| Text | entropy, length, special characters, encoded blobs, unknown tokens |
| Meaning | 5-dimension truncated SVD of TF-IDF, learned from benign commands |
| Lineage | how rare this binary, and this parent and child pair, were in training |
| Privilege | UID to EUID 0 transition, effective root, sensitive paths, staging folders |
| Structure | syntax that makes one program start another, such as `system(...)` or `-exec` |
| Window | maxima, means and changes across the session window |

Structural features count syntax families. They never name a binary and flag pair. Timing is left out on purpose, because in a scripted capture it would only measure the script's speed.

## 3. Training and freezing

`cli:train` splits the benign log by time:

| Part of the log | Use |
|:--|:--|
| First 60% | fits vocabulary, SVD, scaler and both forests |
| Next 10% | sets the 1%, 0.5% and 0.1% FPR thresholds |
| Last 30% | never read; `cli:evaluate` uses it as the hold-out |

Each forest has 150 trees of 256 samples. Extended IF uses fully extended oblique cuts. The bundle holds six variants: the main model (session, N=3) and five for the ablations (N=1, 4, 5, a host-wide window, and N=3 without structural features).

The JSON bundle carries a SHA-256 over everything that affects a score. Loading checks it, freezes the state, and makes `fit()` throw.

## 4. Triage

Both engines return the same fields: `verdict`, `mitre_id`, `confidence`, `prompt_injection_flagged`, `summary`, `top_z_features`, `latency_ms` and `mode`.

- **Offline rules** are the default. They map observed facts to ATT&CK techniques.
- **Gemini** is optional (`GEMINI_MODEL`, default `gemini-3.5-flash-lite`). Any failure falls back to the offline rules, and the reason is recorded.

Defences against prompt injection:

1. Telemetry sits inside `<untrusted_telemetry>`, with `<`, `>` and `&` escaped so it cannot close the block.
2. Replies must match a strict schema. A reply with extra fields, such as a new score, is discarded.
3. A pattern check flags injected text. A flagged alert can never be closed as Likely Benign.

The pattern check is a heuristic and can be evaded. The first two defences do not depend on it.

## 5. SIEM forwarding

`POST /api/ingest/live` takes raw lines as `text/plain`, or JSON with `line` or `lines`. `provenance=REAL_AUDITD` is required, so a sender must state that its events are real.

- **File:** every alert is appended to `data/siem_alerts.json` as `lolbin_privesc_alert_v1`.
- **Webhook:** optional. Each delivery is recorded as `sent`, `failed` or `disabled` in `data/siem_delivery_log.json`, and never delays detection. Private addresses are refused unless `SIEM_WEBHOOK_ALLOW_PRIVATE=true`.
- **Stream:** `GET /api/siem/stream` feeds the Live feed page.
- **Evidence:** the alert, its session chain, its window and all 30 Z-scores are saved to `data/alert_dossiers.json`. The SIEM gets the short alert with a `console_url`, which opens that evidence at `#alert/<id>`.

After a restart, the last 500 alerts return to the list. **Clear** empties the list but not the files, so links keep working. The files are never trimmed: about 10 KB per alert.

A command whose last record has not arrived is completed after 1.5 quiet seconds.

## 6. Evaluation

`cli:evaluate` scores and triages everything, hashes the results, and only then opens the manifest. It refuses a benign log other than the one the bundle was trained on, and labels that are not tagged `REAL_AUDITD`.

1. **Context and padding:** window sizes, follow-up commands alone and in context, and a chain with harmless commands added, against the same chain without them. The report reads where the padding sits from the order of the steps; the 30 December capture puts it between recon and the exploit.
2. **Operating points:** drift, recall and precision per threshold, tier and technique, and the effect of structural features.
3. **Novelty or supervised:** Decision Tree and Random Forest, with and without SMOTE, trained on Tier 1 only. These are fitted during evaluation and are never part of the detector.
4. **Triage:** faithfulness, injection resistance, latency and a leakage check.

### Manifest

Labels live only in `manifest.json`, beside the attack log. `capture_kit/labels.sh` and `03_export_auditd.sh` write it:

```json
{
  "schema": "lolbin_eval_manifest_v1",
  "provenance": "REAL_AUDITD",
  "stage": "FULL",
  "attack_log": "attacks.log",
  "notes": ["Where and when this was captured"],
  "scenarios": [
    {
      "id": "A01",
      "category": "chain",
      "tier": 2,
      "technique": "Name used in the report tables",
      "binary": "find",
      "mitre_id": "T1548.003",
      "session_id": "audit_ses_12",
      "steps": [
        { "role": "recon", "start": 1792960000.100, "end": 1792960001.000 },
        { "role": "exploit", "start": 1792960001.000, "end": 1792960002.000 }
      ]
    }
  ]
}
```

- `category`: `single`, `chain`, `padded_chain`, `obfuscated`, `recon_only` or `prompt_injection`.
- `role`: `recon`, `stage`, `exploit`, `verify` or `padding`. Padding never counts as an attack.
- `start` and `end` are Unix seconds. Commands are matched by session and time. auditd's clock can lag the shell's by about a millisecond, so a command belongs to the last stamp before it with 2 ms of slack, and a command recorded in the last 2 ms before `end` started after the scenario. Without that end rule, the harmless command a script runs right after `scenario_end` counted as part of the attack; the 30 December capture had one in every scenario.
- Padded chains also need `padding_commands` and `unpadded_scenario`. Injection cases need `injection_marker`, the injected text.

A report is marked ready to cite only with stage `FULL`, no label text in the raw log, at least five scenarios per tier, and at least 1,000 calibration commands.

## 7. What is enforced, and where

| Rule | Enforced in | Tested in |
|:--|:--|:--|
| No refit after training | `FrozenDetector` | `tests/frozen.test.ts` |
| Training never reads the hold-out | `splitBenign` | `tests/frozen.test.ts` |
| Triage never sees labels | `buildTriagePayload` | `tests/triage.test.ts` |
| Labels open after predictions | `runEvaluation` | `tests/evaluate.test.ts` |
| Only `REAL_AUDITD` data is accepted | `FrozenDetector`, `runEvaluation`, server | `tests/server.test.ts`, `tests/evaluate.test.ts` |
| The LLM cannot change a score | `parseLlmAnswer`, `createAlert` | `tests/triage.test.ts`, `tests/server.test.ts` |
| Sessions stay separate | `WindowTracker` | `tests/core.test.ts` |
| Recording labels starts no program, so none can reach the log | `capture_kit/labels.sh` | `tests/capture_kit.test.ts` |

## 8. Known limits

- The hold-out has 4,134 commands, so nothing below about 0.02% FPR can be measured. Rates such as 10^-6 need millions.
- Shell builtins and redirects are invisible to `execve` auditing. `echo x >> /etc/sudoers` leaves no command to score.
- auditd records arguments after the shell expands them, so some obfuscation is already undone and some is lost.
- Isolation Forest splits only inside the range it saw in training, so it cannot tell how far outside a value lies.
- The dashboard has no login. `INGEST_TOKEN` protects event ingestion only. The services in `deploy/` keep the dashboard on `127.0.0.1`, and on the VM's network they serve the ingest route alone (`INGEST_HOST`). So a monitored host cannot read alerts or change settings.
- On 30 December, real alerts from the lab VM reached Wazuh 4.14.12 (podman, `deploy/install_wazuh.sh`). Rule 100501 fired on them, they were indexed, and Priv-Esc Monitor's saved objects imported with all their fields present. In a rehearsal the same day, 3 live Malicious alerts (scenarios C07 and P01, typed on the VM) fired rule 100502 at level 12. Each reached Wazuh 1–5 seconds after the command ran. The dashboard has not yet been looked at in a browser.
- The capture kit recorded the full attack capture on the lab VM on 30 December, with `session_runner.sh` and `labels.sh`. Its tests still use stand-ins for `sudo` and `ausearch`.
