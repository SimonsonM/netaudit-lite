from .store import latest_scans


def compare(db):
    scans = latest_scans(db)
    current = {row["mac"]: dict(row) for row in scans[0]} if scans else {}
    previous = {row["mac"]: dict(row) for row in scans[1]} if len(scans) > 1 else {}
    return {
        "appeared": [current[mac] for mac in sorted(current.keys() - previous.keys())],
        "disappeared": [previous[mac] for mac in sorted(previous.keys() - current.keys())],
        "changed_ip": [{"mac": mac, "old_ip": previous[mac]["ip"], "new_ip": current[mac]["ip"]}
                       for mac in sorted(current.keys() & previous.keys())
                       if current[mac]["ip"] != previous[mac]["ip"]],
    }
