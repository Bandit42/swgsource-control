# SWG Source Control

A free, open-source control panel for **SWG Source (swg-main)** Star Wars Galaxies servers.

- **Server service** (Linux): a small HTTPS service, Python standard library only. No Apache, PHP or database needed.
- **Desktop app** (Windows; also runs on Linux/macOS with Python): see status, start/stop/restart, edit settings, read logs.

> Version 0.1 (phase 1): status, start/stop/restart, settings, logs. Veteran rewards, chat server, backups and an events & bonuses scheduler are planned.

## Features

- Shows whether the server is up, players online, uptime (counting by the second), process count, memory and disk.
- **Start / Stop / Restart** with live command output. Only the commands written in the config can ever run.
- **Settings editor** for 128 settings in `localOptions.cfg`, `rare_loot.cfg`, `space_gcw.cfg` and `space_rare_loot.cfg`, taken from the stock SWG Source configs (github.com/SWG-Source/configs). Values are range-checked, each file is backed up before every save, and only existing lines are changed.
- **Log viewer** for any log files you list, with auto-refresh.
- Several servers in one app (profiles).

## Security

- HTTPS with a self-signed certificate. On first connect the app shows the certificate fingerprint; after you trust it, the app refuses any other certificate.
- Login uses an **owner key**. From outside your trusted networks (home LAN by default) a **2FA code** from an authenticator app is also required.
- 5 failed logins from one address in 15 minutes locks that address out for 15 minutes.
- Sessions last 12 hours by default. Every login, command and settings change is written to `/var/lib/swgsource-control/audit.log`.
- The service runs as the user that owns swg-main, not as root.

## Install the server part

Requirements: a systemd Linux (Ubuntu, Debian, AlmaLinux, Rocky, RHEL) with python3 3.6+ and openssl.

```bash
git clone https://github.com/<you>/swgsource-control.git
cd swgsource-control/server
sudo ./install.sh                      # finds /home/*/swg-main by itself
# or: sudo ./install.sh --swg-main /path/to/swg-main --open-firewall
```

At the end it prints:

- the address for the app (e.g. `https://192.168.1.10:8790`),
- the certificate fingerprint,
- your **owner key** and **2FA secret** (shown once; keep them safe).

Re-running the installer updates the program and keeps your config, key and certificate. `--new-key` makes a new key and 2FA secret. `--uninstall` removes the service.

Edit `/etc/swgsource-control/config.ini` to change commands, logs, trusted networks or the port, then `sudo systemctl restart swgsource-control`.

### Start/stop commands

Defaults follow stock SWG Source (github.com/SWG-Source/swg-main):

- **Start** runs `./startServer.sh` (which runs `ant start`) in the background, with its output in `swg-main/output.log`. It has to be backgrounded because `ant start` keeps TaskManager in the foreground.
- **Stop** runs `ant stop` (the same `killall` list as swg-main's build.xml).
- **Restart** is stop, wait 10 seconds, then start.

Commands run as the swg-main owner, in the swg-main folder, through a login shell, so `ant` and `JAVA_HOME` work the same as over SSH. If you start your server another way (screen, tmux, your own script), change `[commands]` in the config.

### Settings catalog

`settings_catalog.json` lists the settings the app can edit, with labels, help text and allowed ranges. Only settings already present in your .cfg files are shown. You can add your own entries:

```json
"myKey": {"category": "Misc Gameplay", "label": "My setting", "type": "int",
          "min": 0, "max": 100, "help": "What it does.", "file": "localOptions", "section": "*"}
```

`type` is `int`, `float` or `enum` (with `"options": ["true", "false"]`). `section` is a `[section]` name or `*` for any section.

## Install the app (Windows)

1. Install Python 3 from python.org (tick "Add python.exe to PATH").
2. Run `python swgsource_control.py`, or double-click `build.bat` to make `dist\SWGSourceControl.exe`.
3. Click **Connection**, enter a profile name, the server address and the owner key, and check the fingerprint when asked.

Preview without a server: `python swgsource_control.py --demo`

## Connecting from outside your home

Open the service port (8790 by default) on your router to the server. You will be asked for the 2FA code. Only do this if you need it; keeping the port LAN-only is safer.

## License

MIT. See [LICENSE](LICENSE).
