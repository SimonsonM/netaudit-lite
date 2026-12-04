import concurrent.futures
import ipaddress
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path


def validate_subnet(value, force=False):
    network = ipaddress.IPv4Network(value, strict=False)
    if network.prefixlen < 22 and not force:
        raise ValueError("Subnets larger than /22 need --force.")
    return network


def parse_route(output):
    routes = [line.split() for line in output.splitlines()]
    default = next((parts for parts in routes if parts and parts[0] == "default"), None)
    if not default or "dev" not in default:
        raise ValueError("No default IPv4 route found. Pass --subnet.")
    interface = default[default.index("dev") + 1]
    for parts in routes:
        if parts and parts[0] != "default" and "dev" in parts and parts[parts.index("dev") + 1] == interface:
            try:
                return ipaddress.IPv4Network(parts[0], strict=False)
            except ValueError:
                continue
    raise ValueError("No IPv4 subnet found for the default interface. Pass --subnet.")


def local_subnet():
    result = subprocess.run(["ip", "-4", "route"], capture_output=True, text=True, check=True)
    return parse_route(result.stdout)


def _entry(ip, mac, subnet):
    try:
        address = ipaddress.IPv4Address(ip)
        if address not in subnet or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
            return None
    except ValueError:
        return None
    return {"ip": str(address), "mac": mac.lower()}


def parse_ip_neigh(output, subnet):
    devices = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 5 and "lladdr" in parts and parts[-1] in {"REACHABLE", "STALE", "DELAY"}:
            device = _entry(parts[0], parts[parts.index("lladdr") + 1], subnet)
            if device:
                devices.append(device)
    return devices


def parse_proc_arp(output, subnet):
    devices = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "0x2":
            device = _entry(parts[0], parts[3], subnet)
            if device:
                devices.append(device)
    return devices


def parse_arp_an(output, subnet):
    devices = []
    for line in output.splitlines():
        match = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+)", line)
        if match:
            mac = ":".join(part.zfill(2) for part in match[2].split(":"))
            device = _entry(match[1], mac, subnet)
            if device:
                devices.append(device)
    return devices


def parse_nmap(output, subnet):
    devices = []
    ip = None
    for line in output.splitlines():
        match = re.match(r"Nmap scan report for (?:.* \()?([0-9.]+)\)?$", line)
        if match:
            ip = match[1]
        match = re.match(r"MAC Address: ([0-9A-Fa-f:]{17})", line)
        if match and ip:
            device = _entry(ip, match[1], subnet)
            if device:
                devices.append(device)
            ip = None
    return devices


def read_neighbors(subnet):
    if sys.platform == "darwin":
        result = subprocess.run(["arp", "-an"], capture_output=True, text=True, check=True)
        return parse_arp_an(result.stdout, subnet)
    try:
        result = subprocess.run(["ip", "neigh"], capture_output=True, text=True, check=True)
        return parse_ip_neigh(result.stdout, subnet)
    except (FileNotFoundError, subprocess.CalledProcessError):
        return parse_proc_arp(Path("/proc/net/arp").read_text(), subnet)


def reverse_dns(ip):
    result = queue.Queue(maxsize=1)

    def lookup():
        try:
            result.put(socket.gethostbyaddr(ip)[0])
        except OSError:
            result.put("")

    threading.Thread(target=lookup, daemon=True).start()
    try:
        return result.get(timeout=1)
    except queue.Empty:
        return ""


def discover(subnet, use_nmap=False):
    if use_nmap:
        if not shutil.which("nmap"):
            raise ValueError("nmap is not installed.")
        result = subprocess.run(["nmap", "-sn", str(subnet)], capture_output=True, text=True, check=True)
        devices = parse_nmap(result.stdout, subnet)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
            list(pool.map(lambda ip: subprocess.run(
                ["ping", "-c1", "-W1", str(ip)], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, check=False,
            ), subnet.hosts()))
        devices = read_neighbors(subnet)
    unique = {device["mac"]: device for device in devices}
    for device in unique.values():
        device["hostname"] = reverse_dns(device["ip"])
    return sorted(unique.values(), key=lambda item: ipaddress.IPv4Address(item["ip"]))
