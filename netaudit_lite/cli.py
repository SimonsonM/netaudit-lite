import argparse
import re
import subprocess
import sys
import urllib.error

from . import discover, oui, report, store
from .diff import compare


def mac_address(value):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise argparse.ArgumentTypeError("Enter a MAC address as six pairs of hex digits separated by colons.")
    return value.lower()


def parser():
    command = argparse.ArgumentParser(prog="netaudit", description="Find and label devices on a local IPv4 network.")
    command.add_argument("--db", type=str, default=str(store.DEFAULT_DB), help="Path to the device database.")
    actions = command.add_subparsers(dest="action", required=True)
    scan = actions.add_parser("scan", help="Find devices on the local network.")
    scan.add_argument("--subnet", help="IPv4 subnet to scan, such as 192.168.1.0/24.")
    scan.add_argument("--force", action="store_true", help="Allow subnets larger than /22.")
    scan.add_argument("--nmap", action="store_true", help="Use nmap host discovery.")
    scan.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    devices = actions.add_parser("devices", help="List devices from the latest scan.")
    devices.add_argument("--all", action="store_true", help="Include devices from older scans.")
    label = actions.add_parser("label", help="Name a device and mark it known.")
    label.add_argument("mac", type=mac_address)
    label.add_argument("name", help="Name to show in scan results.")
    forget = actions.add_parser("forget", help="Remove a device from the known list.")
    forget.add_argument("mac", type=mac_address)
    actions.add_parser("diff", help="Compare the two latest scans.")
    actions.add_parser("update-oui", help="Download the IEEE vendor list.")
    return command


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.action == "update-oui":
            oui.update_oui()
            print("Vendor list updated.")
            return 0
        with store.connect(args.db) as db:
            if args.action == "scan":
                subnet = discover.validate_subnet(args.subnet or discover.local_subnet(), args.force)
                devices = discover.discover(subnet, args.nmap)
                records = oui.load_oui()
                for device in devices:
                    device["vendor"] = oui.vendor(device["mac"], records)
                scanned_at = store.save_scan(db, subnet, devices)
                print(report.scan_report(devices, scanned_at, subnet, args.format, records is None))
                return 1 if any(device["status"] == "new" for device in devices) else 0
            if args.action == "devices":
                for row in store.list_devices(db, args.all):
                    print(f"{row['mac']}  {row['label'] or '(unlabeled)'}  {row['last_seen']}")
            elif args.action == "label":
                if not store.label_device(db, args.mac, args.name):
                    raise ValueError("Device not found. Scan first.")
                print(f"Labeled {args.mac} as {args.name}.")
            elif args.action == "forget":
                if not store.forget_device(db, args.mac):
                    raise ValueError("Device not found.")
                print(f"Forgot {args.mac}.")
            elif args.action == "diff":
                print(report.diff_report(compare(db)))
        return 0
    except (ValueError, OSError, subprocess.CalledProcessError, urllib.error.URLError) as error:
        print(f"netaudit: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
