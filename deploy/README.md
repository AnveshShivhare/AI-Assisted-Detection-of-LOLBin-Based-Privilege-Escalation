# Run the live feed as services

Two systemd services make the live feed automatic, and a third installer adds Wazuh (section 4). Once both are installed, every program that starts on the VM reaches the detector about a second later and is scored, and alerts go to `data/siem_alerts.json`. This keeps working after a reboot of either machine, with no terminal or SSH tunnel left open.

| Machine | Service | Installer | Runs as |
|:--|:--|:--|:--|
| Host (libvirt) | `lotl-detector` | `deploy/install_detector_service.sh` | your user (a user service) |
| Ubuntu VM | `lotl-sensor` | `capture_kit/05_install_sensor.sh` | root, with one capability: reading files |

How they connect:

- The dashboard listens on `http://127.0.0.1:3000`, on the host only. It has no login.
- On the libvirt bridge (`192.168.122.1:3000`) the detector serves `POST /api/ingest/live` and nothing else, and only with the ingest token. Every other route answers 404 there. So the VM can send events, but it cannot read alerts, change the detector or operating point, set a webhook or clear the feed, even as root.
- The host's local network reaches neither address.
- The VM keeps the token in `/etc/lotl-sensor/sensor.env`, readable by root only. The token never appears on a command line, so auditd never records it.

## 1. On the host

From the project folder:

```bash
npm run build
bash deploy/install_detector_service.sh
```

The installer:

- creates an `INGEST_TOKEN` in `.env` if there is none, without printing it;
- starts the service, which then starts at every boot;
- turns on lingering, so the service runs before anyone logs in.

If it says the firewall blocks the VM, run the command it prints. On Fedora this is:

```bash
sudo firewall-cmd --zone=libvirt --add-port=3000/tcp --permanent && sudo firewall-cmd --reload
```

To show the token, so you can type it on the VM: `grep '^INGEST_TOKEN=' .env`

## 2. On the VM

auditd must already record program starts ([capture_kit/README.md](../capture_kit/README.md), section 1). Copy the `capture_kit` folder to the VM again, because it now holds `05_install_sensor.sh`. Then, from that folder:

```bash
sudo bash 05_install_sensor.sh
```

It asks for the token and tests it against the detector before it installs anything.

- **Wrong token:** it stops.
- **Detector not reachable yet:** it installs anyway, and the sensor keeps trying until the detector answers.

The default address is `http://192.168.122.1:3000`. Give another one as the first argument.

## 3. Check it

On the VM:

```bash
bash 05_install_sensor.sh --check   # tests the address, the firewall and the token, sends no event
id
```

On the host, open the dashboard at `http://127.0.0.1:3000` and go to the Live feed page. **Commands scored** should go up within a second or two.

## 4. Wazuh on the host

```bash
bash deploy/install_wazuh.sh
```

This runs Wazuh 4.14.12 in rootless podman, as three more user services: `lotl-wazuh-indexer`, `lotl-wazuh-manager` and `lotl-wazuh-dashboard`. They start at boot, like the detector.

- The manager reads `data/siem_alerts.json` read-only.
  - At its first start it reads every alert already in the file.
  - After that it goes on from where it stopped.
- It loads the rules and imports **Priv-Esc Monitor**.
- Only the Wazuh dashboard is reachable: `https://127.0.0.1:5601`, user `admin`. Show the password with `grep ^ADMIN_PASSWORD= ~/.local/share/lotl-wazuh/secrets.env`.

The first start takes about three minutes. [siem_integration/wazuh/SETUP.md](../siem_integration/wazuh/SETUP.md) has the details. Check it with:

```bash
bash deploy/install_wazuh.sh --check
```

## Day to day

| To | On the host | On the VM |
|:--|:--|:--|
| See if it runs | `systemctl --user status lotl-detector` | `systemctl status lotl-sensor` |
| Follow the log | `journalctl --user -u lotl-detector -f` | `journalctl -u lotl-sensor -f` |
| Use new code | `npm run build && systemctl --user restart lotl-detector` | `sudo bash 05_install_sensor.sh` |
| Use a changed `.env` | `systemctl --user restart lotl-detector` | (no change needed) |
| See the unit without installing | `bash deploy/install_detector_service.sh --print` | `bash 05_install_sensor.sh --print` |
| Remove it | `bash deploy/install_detector_service.sh --uninstall` | `sudo bash 05_install_sensor.sh --uninstall` |

For Wazuh, on the host:

| To | Run |
|:--|:--|
| See if it runs, and if alerts arrive | `bash deploy/install_wazuh.sh --check` |
| Follow the manager's log | `journalctl --user -u lotl-wazuh-manager -f` |
| Load Priv-Esc Monitor again | `bash deploy/install_wazuh.sh --dashboard` |
| Remove it, keep its data | `bash deploy/install_wazuh.sh --uninstall` |
| Remove it with its data and passwords | `bash deploy/install_wazuh.sh --purge` |

## Things to know

- `npm run dev` and `npm start` fail while the service runs, because port 3000 is taken. Stop the service first with `systemctl --user stop lotl-detector`, and start it again afterwards.
- If `.env` sets `HOST`, `PORT` or `CONSOLE_URL`, the service ignores those values and uses the ones in its unit. It still reads the token and the Gemini and webhook settings from `.env`.
- The sensor sends records written while it runs. Records written while it is stopped, such as at boot before it starts, are not sent later. While the detector is away, the sensor waits and then sends what it missed.
- Each start of the sensor adds its own two programs (`bash` and `tail`) to the audit log. They are scored like any other command, outside any login session.
- Do not also run `04_live_shipper.sh` by hand while the sensor runs, or each record arrives twice.
- Traffic between the VM and the host is plain HTTP on libvirt's private network. The token keeps out other senders, but it does not encrypt anything. Use this only in the lab.
- After a code change, run `npm run build` before restarting: the service runs `dist/server.mjs`, not the source.
