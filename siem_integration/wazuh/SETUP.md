# Send alerts to Wazuh

The detector appends one JSON object per line to `data/siem_alerts.json`. Wazuh reads that file directly.

**You need:** Wazuh **4.x** (4.14 is the last series), and either its manager or a Wazuh agent on the machine running this project.

**Do not use Wazuh 5.** It replaced the rule engine and removed the `wazuh-alerts-*` index, so these rules and the dashboard will not work there as they are.

If this project runs on Windows, follow the next section. On Linux, skip to **Linux**.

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
6. **Check that alerts arrive.** Replay a recording on the Live feed page. In Wazuh, open **Discover** and filter on `rule.groups: lolbin_privesc`. Then import the dashboard, described below.

## Linux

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

5. **Check that alerts arrive.** Send some events (`npm run cli:replay -- --input <file.log>`). In Wazuh, open **Discover** and filter on `rule.groups: lolbin_privesc`.

| Rule | Level | Fires when | ATT&CK |
|:--|:--|:--|:--|
| 100501 | 8 | any alert from this detector | T1548 |
| 100502 | 12 | triage verdict is Malicious | T1548 |

## Priv-Esc Monitor dashboard

Do this after the first alert has arrived, because Wazuh learns the field names from real alerts. Menu names are from Wazuh 4.9 and can differ in other versions.

1. **Refresh the fields.** Open **Dashboard management > Dashboards Management > Index patterns**, choose `wazuh-alerts-*`, and press the refresh button.
2. **Make the links clickable.** In the same list, edit `data.console_url` and set its format to **Url**.
3. **Import.** Open **Saved objects > Import** and choose `priv_esc_monitor.ndjson` from this folder.
4. **Open** the dashboard named **Priv-Esc Monitor**.

It shows alert totals, alerts over time by verdict, ATT&CK techniques, programs, hosts and sessions, and a table of alerts. Each row links to that alert in this project's own dashboard, with the full command chain and every Z-score.

The link uses `CONSOLE_URL` from `.env`. Set it to an address that analysts can reach. Otherwise the links open only on the machine running this project.

Wazuh stores every value from a JSON log as text, so scores can be shown and sorted but not averaged.

## If nothing arrives

- Wazuh follows new lines only. Alerts written before the restart are not read.
- The `wazuh` user must be able to read the file and enter every folder above it.
- `/var/ossec/logs/ossec.log` names any file it could not open. On Windows it is `C:\Program Files (x86)\ossec-agent\ossec.log`.

## Other SIEMs

Set `SIEM_WEBHOOK_URL` to POST each alert as JSON. For Splunk HEC use the `/services/collector/raw` endpoint and put `Splunk <token>` in `SIEM_WEBHOOK_AUTH`. For a SIEM on a private lab address, also set `SIEM_WEBHOOK_ALLOW_PRIVATE=true`.

Do not connect these rules to Wazuh active response. An anomaly score is a reason to look, not proof.
