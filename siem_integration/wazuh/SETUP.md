# Send alerts to Wazuh

The detector appends one JSON object per line to `data/siem_alerts.json`. Wazuh reads that file directly.

**You need:** Wazuh **4.x** (4.14 is the last series), and either its manager or a Wazuh agent on the machine running this project.

**Do not use Wazuh 5.** It replaced the rule engine and removed the `wazuh-alerts-*` index, so these rules and the dashboard will not work there as they are.

There are three ways to set it up:

- **On Linux, Wazuh in podman (recommended):** one command, described next.
- **Windows laptop with Wazuh in VirtualBox:** by hand.
- **Linux, by hand:** with your own Wazuh.

## On this Linux machine, in podman (automatic)

From the project folder, as your own user:

```bash
bash deploy/install_wazuh.sh
```

It runs Wazuh 4.14.12, with the indexer, manager and dashboard in rootless podman. They run as systemd user services, so they start at boot. The first start takes about three minutes.

- **Alerts:** the manager reads `data/siem_alerts.json` itself, read-only. No agent is needed.
  - At its first start it reads every alert already in the file.
  - After a restart it goes on from where it stopped, so nothing is lost or read twice.
- **Rules:** it loads `local_rules.xml` and the field mapping in `lotl_alerts_template.json`.
- **Dashboard:** once alerts are in, it imports **Priv-Esc Monitor** and makes the alert links clickable.
- **Network:** only the Wazuh dashboard is reachable, at `https://127.0.0.1:5601`, from this machine. The indexer, the manager and the agent ports are not published.
- **Passwords:** made at random at install time. Wazuh's demo users, whose passwords are public, are left out.
  - Log in as `admin`. Show the password with `grep ^ADMIN_PASSWORD= ~/.local/share/lotl-wazuh/secrets.env`.
  - Your browser warns about the certificate, because this install signs its own.
- **Memory:** about 1.5 GB in all, measured on 30 December: the indexer 1.0 GB, the manager 0.3 GB and the dashboard 0.2 GB. Each container has a hard limit. Set the indexer's Java heap with `LOTL_WAZUH_HEAP` (default `512m`).
- **Its own scans are off.** These are vulnerability detection, file integrity, rootcheck, SCA and inventory, which here would only inspect the manager's container. Do not connect these rules to active response.

| To | Run |
|:--|:--|
| Check that rules fire and alerts are indexed | `bash deploy/install_wazuh.sh --check` |
| Load Priv-Esc Monitor again, for example after the first alert | `bash deploy/install_wazuh.sh --dashboard` |
| Follow the manager's log | `journalctl --user -u lotl-wazuh-manager -f` |
| Use changed rules | `systemctl --user restart lotl-wazuh-manager` |
| Remove the services, keep the data | `bash deploy/install_wazuh.sh --uninstall` |
| Remove everything, data and passwords included | `bash deploy/install_wazuh.sh --purge` |

## Windows laptop with Wazuh in VirtualBox

Wazuh's ready-made VM needs 4 CPU cores, 8 GB of RAM and 50 GB of disk.

1. **Import the VM.** Download `https://packages.wazuh.com/4.x/vm/wazuh-4.14.12.ova` and import it into VirtualBox. In its settings, choose graphics controller **VMSVGA**, turn on **Hardware Clock in UTC Time**, and set network adapter 1 to **Host-only Adapter**.
2. **Find its address.** Start it, log in as `wazuh-user` with password `wazuh`, and run `ip addr`. The address starts with `192.168.56.`. After a few minutes, `https://<address>` opens in your browser (`admin` / `admin`).
3. **Add the rules.** In PowerShell, from this project's folder:

   ```powershell
   scp siem_integration/wazuh/local_rules.xml wazuh-user@<address>:
   ssh -t wazuh-user@<address> "sudo tee -a /var/ossec/etc/rules/local_rules.xml < local_rules.xml && sudo systemctl restart wazuh-manager"
   ```

4. **Install the agent on Windows**, in PowerShell as administrator:

   ```powershell
   Invoke-WebRequest https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi -OutFile wazuh-agent.msi
   msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER="<address>"
   ```

5. **Point it at the alerts.** Open `C:\Program Files (x86)\ossec-agent\ossec.conf` as administrator, and add the `<localfile>` block from this folder's `ossec.conf` just before the last `</ossec_config>`. Set `<location>` to the full Windows path of `data\siem_alerts.json`. Then run `Restart-Service WazuhSvc`.
6. **Map the decimals**, as described in [Before the first alert](#before-the-first-alert).
7. **Check that alerts arrive.** Replay a recording on the Live feed page. In Wazuh, open **Discover** and filter on `rule.groups: lolbin_privesc`. Then import the dashboard, described below.

## Linux, by hand

1. **Read the file.** Copy the `<localfile>` block from `ossec.conf` into `/var/ossec/etc/ossec.conf` on the machine running this project. Set `<location>` to the full path of `data/siem_alerts.json`.
2. **Add the rules.** On the manager, append `local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml`.
3. **Test the rules** before restarting anything. Paste one line from `data/siem_alerts.json` into:

   ```bash
   sudo /var/ossec/bin/wazuh-logtest
   ```

   Expect rule `100501`, or `100502` when the verdict is Malicious.
4. **Restart** the manager and, if you use one, the agent:

   ```bash
   sudo systemctl restart wazuh-manager
   sudo systemctl restart wazuh-agent
   ```

5. **Map the decimals**, as described in [Before the first alert](#before-the-first-alert).
6. **Check that alerts arrive.** Send some events (`npm run cli:replay -- --input <file.log>`). In Wazuh, open **Discover** and filter on `rule.groups: lolbin_privesc`.

## Before the first alert

Wazuh turns each value in a JSON log into text, but passes arrays on as they are. Each alert holds an array, `triage.top_z_features`, whose numbers can be whole (`1`) or decimal (`11.1984`).

If a whole number comes first, the indexer maps the field as an integer. After that it refuses every alert with a decimal there, and filebeat logs `mapper [data.triage.top_z_features.value] cannot be changed from type [long] to [float]`.

The podman install avoids this by itself. With any other Wazuh, open **Indexer management > Dev Tools** in its dashboard and run `PUT _template/lotl-alerts`, followed by the contents of `lotl_alerts_template.json`. It takes effect from the next daily index, `wazuh-alerts-4.x-<date>`.

| Rule | Level | Fires when | ATT&CK |
|:--|:--|:--|:--|
| 100501 | 8 | any alert from this detector | T1548 |
| 100502 | 12 | triage verdict is Malicious | T1548 |

## Priv-Esc Monitor dashboard

The podman install does these steps itself. With any other Wazuh, do them after the first alert has arrived, because Wazuh learns the field names from real alerts. Menu names are from Wazuh 4.9 and can differ in other versions.

1. **Refresh the fields.** Open **Dashboard management > Dashboards Management > Index patterns**, choose `wazuh-alerts-*`, and press the refresh button.
2. **Make the links clickable.** In the same list, edit `data.console_url` and set its format to **Url**.
3. **Import.** Open **Saved objects > Import** and choose `priv_esc_monitor.ndjson` from this folder.
4. **Open** the dashboard named **Priv-Esc Monitor**.

It shows alert totals, alerts over time by verdict, ATT&CK techniques, programs, hosts and sessions, and a table of alerts. Each row links to that alert in this project's own dashboard, with the full command chain and every Z-score.

The link uses `CONSOLE_URL` from `.env`. Set it to an address that analysts can reach. Otherwise the links open only on the machine running this project.

Wazuh stores every single value from a JSON log as text, so scores can be shown and sorted but not averaged. The Z-score details inside `top_z_features` stay numbers.

## If nothing arrives

- By default, Wazuh starts a new file at its end, so alerts written before it first saw the file are not read. The podman install reads the whole file at its first start instead.
- If filebeat logs `Cannot index event`, see [Before the first alert](#before-the-first-alert).
- The `wazuh` user must be able to read the file and enter every folder above it.
- `/var/ossec/logs/ossec.log` names any file it could not open. On Windows it is `C:\Program Files (x86)\ossec-agent\ossec.log`.

## Other SIEMs

Set `SIEM_WEBHOOK_URL` to POST each alert as JSON. For Splunk HEC use the `/services/collector/raw` endpoint and put `Splunk <token>` in `SIEM_WEBHOOK_AUTH`. For a SIEM on a private lab address, also set `SIEM_WEBHOOK_ALLOW_PRIVATE=true`.

Do not connect these rules to Wazuh active response. An anomaly score is a reason to look, not proof.
