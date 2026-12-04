# netaudit-lite

Find devices on a local IPv4 network, name the ones you know, and see when a new MAC address appears. It uses the system `ping` and neighbor table. It does not need root access.

## Install

Python 3.11 or newer is required. On Linux, install `ip` and `ping` if they are missing. macOS support uses `arp -an`; pass `--subnet` because automatic subnet detection needs `ip`.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
```

## First scan

```sh
netaudit scan --subnet 192.168.1.0/24
netaudit label 00:00:5e:00:53:01 "Living room TV"
netaudit devices
netaudit diff
```

A scan may look like this:

```text
STATUS     IP               MAC                VENDOR              HOSTNAME             LABEL
known      192.168.1.2      00:00:5e:00:53:01  Example Devices     tv.example           Living room TV
new        192.168.1.3      00:00:5e:00:53:02  unknown
2 devices: 1 new, 0 unlabeled, 1 known
```

The first scan marks each device `new`. Later scans show it as `unlabeled` until you name it. A named device is `known`. `netaudit devices --all` includes devices from older scans. `netaudit forget MAC` removes a name and makes that MAC new on its next scan.

Run `netaudit update-oui` to download the IEEE vendor list. Until then, the scan shows `unknown` for vendors and prints a single reminder in the summary. Randomized MAC addresses show `random`.

Use `--format json` for scripts. The database is stored at `~/.local/share/netaudit-lite/netaudit.db`; `netaudit --db PATH scan` uses a different one. On Linux, `netaudit scan` finds the subnet from the default IPv4 route. A subnet larger than /22 needs `--force`. Add `--nmap` to use `nmap -sn` if nmap is installed.

## Cron

The scan exit code is `1` when it finds a MAC address it has never seen, `0` when there is nothing new, and `2` on error. For example, this cron entry writes a scan every hour:

```cron
0 * * * * /path/to/netaudit scan --subnet 192.168.1.0/24 >> /path/to/netaudit.log 2>&1
```

Scan only networks you own or manage.
