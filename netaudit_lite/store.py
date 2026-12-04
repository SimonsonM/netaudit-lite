import sqlite3
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_DB = Path.home() / ".local/share/netaudit-lite/netaudit.db"


def connect(path=DEFAULT_DB):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY, label TEXT, first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL, known INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, subnet TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sightings (
            scan_id INTEGER NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL,
            hostname TEXT, vendor TEXT, PRIMARY KEY (scan_id, mac)
        );
    """)
    return db


def save_scan(db, subnet, devices):
    now = datetime.now(UTC).isoformat()
    with db:
        scan_id = db.execute("INSERT INTO scans (started_at, subnet) VALUES (?, ?)", (now, str(subnet))).lastrowid
        for device in devices:
            existing = db.execute("SELECT known FROM devices WHERE mac = ?", (device["mac"],)).fetchone()
            device["status"] = "new" if existing is None else "known" if existing["known"] else "unlabeled"
            db.execute("""
                INSERT INTO devices (mac, label, first_seen, last_seen, known)
                VALUES (?, NULL, ?, ?, 0)
                ON CONFLICT(mac) DO UPDATE SET last_seen = excluded.last_seen
            """, (device["mac"], now, now))
            device["label"] = db.execute("SELECT label FROM devices WHERE mac = ?", (device["mac"],)).fetchone()[0] or ""
            db.execute("""
                INSERT INTO sightings (scan_id, mac, ip, hostname, vendor)
                VALUES (?, ?, ?, ?, ?)
            """, (scan_id, device["mac"], device["ip"], device["hostname"], device["vendor"]))
    return now


def list_devices(db, all_devices=False):
    if all_devices:
        return db.execute("SELECT * FROM devices ORDER BY last_seen DESC, mac").fetchall()
    return db.execute("""
        SELECT d.* FROM devices d
        WHERE d.known = 1 OR EXISTS (
            SELECT 1 FROM sightings s WHERE s.mac = d.mac
            AND s.scan_id = (SELECT MAX(id) FROM scans)
        )
        ORDER BY d.last_seen DESC, d.mac
    """).fetchall()


def label_device(db, mac, label):
    with db:
        result = db.execute("UPDATE devices SET label = ?, known = 1 WHERE mac = ?", (label, mac))
    return result.rowcount > 0


def forget_device(db, mac):
    with db:
        result = db.execute("DELETE FROM devices WHERE mac = ?", (mac,))
    return result.rowcount > 0


def latest_scans(db):
    scans = db.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 2").fetchall()
    return [db.execute("SELECT mac, ip, hostname, vendor FROM sightings WHERE scan_id = ?", (scan["id"],)).fetchall()
            for scan in scans]
