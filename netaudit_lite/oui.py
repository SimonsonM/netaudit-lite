import csv
import urllib.request
from pathlib import Path

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUI_PATH = Path.home() / ".cache/netaudit-lite/oui.csv"


def is_random(mac):
    return bool(int(mac[:2], 16) & 2)


def load_oui(path=OUI_PATH):
    if not path.exists():
        return None
    with path.open(newline="", encoding="utf-8-sig") as file:
        return {row["Assignment"].replace("-", "").upper(): row["Organization Name"]
                for row in csv.DictReader(file)}


def vendor(mac, records):
    if is_random(mac):
        return "random"
    if records is None:
        return "unknown"
    return records.get(mac.replace(":", "")[:6].upper(), "unknown")


def update_oui(path=OUI_PATH):
    path.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(OUI_URL, headers={"User-Agent": "netaudit-lite/0.1"})
    with urllib.request.urlopen(request, timeout=30) as response:
        content = response.read()
    if not content.startswith(b"Registry,Assignment,Organization Name"):
        raise ValueError("The downloaded OUI file has an unexpected format.")
    temporary = path.with_suffix(".tmp")
    temporary.write_bytes(content)
    temporary.replace(path)
