# Capture kit

Records real auditd logs on Ubuntu, for training, for the attack evaluation, and for the live feed. **Use an isolated Ubuntu VM with a snapshot you can restore.**

| File | What it does |
|:--|:--|
| `audit.rules` | Tells auditd to record every program that starts. It records the same system calls as the training log, from which it was worked out, so keep it unchanged |
| `01_run_benign_and_drift.sh` | Runs ordinary admin and developer work: 70% steady tasks, then 30% new but legitimate ones |
| `labels.sh` | Records when each attack scenario and step ran, without leaving a trace in the audit log |
| `03_export_auditd.sh` | Writes `benign.log`, or `attacks.log` with its `manifest.json` |
| `04_live_shipper.sh` | Sends new records to the detector as they are written |
| `05_install_sensor.sh` | Installs the shipper as the `lotl-sensor` service, so it runs from every boot ([deploy/README.md](../deploy/README.md)) |
| `session_runner.sh` | Runs a full labelled attack capture in one go, with harmless payloads. It recorded the 30 December results |
| `run_gtfobins_tiers.sh` | Early attack prototype. **Do not use it for the final results**: it prints tier names into the log and records no labels |

## 1. Set up the VM

Copy this folder to the VM, then run:

```bash
sudo apt-get install -y auditd
sudo cp audit.rules /etc/audit/rules.d/99-exec.rules
sudo augenrules --load
sudo auditctl -l        # should list the execve rules
```

By default auditd keeps only about 40 MB and deletes the oldest records. For a longer capture, set `max_log_file = 50` and `num_logs = 10` in `/etc/audit/auditd.conf`, then restart the VM.

## 2. Benign log (for a new VM, or to retrain)

The project already includes a trained model and its benign log. Skip to step 3 if you record the attacks **on the same VM that log came from** (Ubuntu 26.04 desktop, user `ubuntu`).

On any other VM, record a new benign log there first. The model learns what is normal for one host, so on a different host it could flag commands only because the machine is different, and the results would not be valid.

1. Use the VM normally for a day or two, over several logins.
2. Finish with the script. 600 tasks give about 1,000 commands in 20 minutes:

   ```bash
   sudo -v && bash 01_run_benign_and_drift.sh 600
   ```

3. Export the log **before** running any attack:

   ```bash
   bash 03_export_auditd.sh benign
   ```

Copy `export/benign.log` to `data/real/` in this project and run `npm run cli:train`. Aim for at least 10,000 commands. Scripted commands repeat a lot, so most of them should come from normal use.

## 3. Attack log and labels

You supply the attack commands. The kit records when they ran. Load the helper into the shell that runs them, and mark each scenario and step:

```bash
source labels.sh

scenario_begin A01 chain 2 find T1548.003 "Name for the report tables"
step recon
#   ...commands...
step exploit
#   ...commands...
scenario_end
```

Then export both files:

```bash
bash 03_export_auditd.sh scenarios
```

Copy `export/attacks.log` and `export/manifest.json` to `data/real/`, and run `npm run cli:evaluate`.

- **Log in over SSH or on the console**, so the shell has an audit session id.
- **Keep labels out of commands.** Do not echo scenario names or tiers, and do not put words such as `gtfobins` or `privesc` in script or file names. The evaluation looks for such text and refuses to mark the report ready to cite.
- **Record enough.** The report needs at least five scenarios in each of tiers 1, 2 and 3. Experiments 1 and 4 also need `padded_chain`, `recon_only` and `prompt_injection` scenarios.
- **Injected text must be an argument of a real command.** auditd never sees shell comments.
- If a run goes wrong, use `scenario_drop` instead of `scenario_end`.

All categories, roles and options are listed at the top of `labels.sh`.

## 4. Live feed

**As a service (recommended):** follow [deploy/README.md](../deploy/README.md). The detector runs as a service on the host. On the VM, `sudo bash 05_install_sensor.sh` installs the shipper as a service. From then on, the feed starts at every boot, nothing needs to stay open, and the VM can reach only the ingest route.

**By hand, through SSH:** this needs nothing installed on the host, and the dashboard stays private to your computer. The VM needs an SSH server (`sudo apt-get install -y openssh-server`).

1. On the computer running the detector, start it with `npm start`. In a second terminal, run:

   ```bash
   ssh -N -R 3000:127.0.0.1:3000 <user>@<vm-address>
   ```

2. On the VM, run:

   ```bash
   sudo bash 04_live_shipper.sh
   ```

New commands on the VM appear in the Live feed page about a second later.

**By hand, without SSH:** set an `INGEST_TOKEN` and `INGEST_HOST=<the server's address on the VM's network>` in `.env`, and restart the server. The dashboard stays on `HOST`, and the other address serves only the ingest route. Then run `sudo bash 04_live_shipper.sh http://<that address>:3000`, which asks for the token. The traffic is not encrypted, so use this only on a lab network.

If the server is away, the shipper keeps trying and then catches up. If the connection drops in the middle of a request, that batch can arrive twice.

## What has been tested

The label helper, the export and the shipper are covered by `tests/capture_kit.test.ts`, which uses recorded-style auditd lines and stand-ins for `sudo` and `ausearch`. `session_runner.sh`, `labels.sh` and the export recorded the full capture on the lab VM on 30 December. The live shipper has not yet been used in a rehearsed demo. `tests/deploy.test.ts` checks both installers' units and the sensor's token check against a real detector. The sensor unit's sandboxing was tried with `systemd-run` on Fedora, but the service has not yet been installed on the VM.
