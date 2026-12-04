import json
import os
import sys

from . import __version__


def scan_report(devices, scanned_at, subnet, output_format, missing_oui=False):
    summary = {"total": len(devices), "new": sum(d["status"] == "new" for d in devices),
               "known": sum(d["status"] == "known" for d in devices),
               "unlabeled": sum(d["status"] == "unlabeled" for d in devices)}
    if missing_oui:
        summary["vendor_note"] = "Vendor names need the IEEE list. Run: netaudit update-oui"
    if output_format == "json":
        return json.dumps({"version": __version__, "scanned_at": scanned_at, "subnet": str(subnet),
                           "devices": devices, "summary": summary})
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    lines = ["STATUS     IP               MAC                VENDOR              HOSTNAME             LABEL"]
    for device in devices:
        status = f"{device['status']:<10}"
        if color:
            code = {"new": 31, "unlabeled": 33, "known": 32}[device["status"]]
            status = f"\033[{code}m{status}\033[0m"
        lines.append(f"{status} {device['ip']:<16} {device['mac']:<18} "
                     f"{device['vendor']:<19} {device['hostname']:<20} {device['label']}")
    noun = "device" if summary["total"] == 1 else "devices"
    lines.append(f"{summary['total']} {noun}: {summary['new']} new, {summary['unlabeled']} unlabeled, {summary['known']} known")
    if missing_oui:
        lines.append(summary["vendor_note"])
    return "\n".join(lines)


def diff_report(changes):
    lines = []
    for name in ("appeared", "disappeared"):
        for device in changes[name]:
            lines.append(f"{name}: {device['ip']} {device['mac']}")
    for device in changes["changed_ip"]:
        lines.append(f"changed IP: {device['mac']} {device['old_ip']} -> {device['new_ip']}")
    return "\n".join(lines) if lines else "No changes."
