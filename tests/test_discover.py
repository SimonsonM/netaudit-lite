import ipaddress
import subprocess

import pytest

from netaudit_lite import discover

NET = ipaddress.IPv4Network("192.168.1.0/24")
MAC = "00:00:5e:00:53:01"


def test_route_and_limit(monkeypatch):
    route = "default via 192.168.1.1 dev eth0\n192.168.1.0/24 dev eth0 scope link src 192.168.1.5\n"
    monkeypatch.setattr(discover.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a, 0, route))
    assert discover.local_subnet() == NET
    with pytest.raises(ValueError, match="--force"):
        discover.validate_subnet("192.168.0.0/16")
    assert discover.validate_subnet("192.168.0.0/16", force=True).prefixlen == 16


def test_neighbor_parsers():
    ip_neigh = f"192.168.1.2 dev eth0 lladdr {MAC} REACHABLE\n192.168.1.3 dev eth0 FAILED\n"
    proc = f"IP address HW type Flags HW address Mask Device\n192.168.1.2 0x1 0x2 {MAC} * eth0\n192.168.1.3 0x1 0x0 00:00:00:00:00:00 * eth0\n"
    arp = f"? (192.168.1.2) at {MAC} on en0 ifscope [ethernet]\n? (192.168.1.3) at (incomplete) on en0\n"
    expected = [{"ip": "192.168.1.2", "mac": MAC}]
    assert discover.parse_ip_neigh(ip_neigh, NET) == expected
    assert discover.parse_proc_arp(proc, NET) == expected
    assert discover.parse_arp_an(arp, NET) == expected


def test_nmap_parser():
    output = f"Nmap scan report for 192.168.1.2\nHost is up.\nMAC Address: {MAC.upper()} (Example)\n"
    assert discover.parse_nmap(output, NET) == [{"ip": "192.168.1.2", "mac": MAC}]


def test_discovery_commands_are_mocked(monkeypatch):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if command[0] == "nmap":
            return subprocess.CompletedProcess(command, 0, f"Nmap scan report for 192.168.1.2\nMAC Address: {MAC}\n")
        return subprocess.CompletedProcess(command, 0, "")

    monkeypatch.setattr(discover.subprocess, "run", run)
    monkeypatch.setattr(discover, "read_neighbors", lambda subnet: [{"ip": "192.168.1.2", "mac": MAC}])
    monkeypatch.setattr(discover, "reverse_dns", lambda ip: "device.example")
    monkeypatch.setattr(discover.shutil, "which", lambda name: "/usr/bin/nmap")
    small = ipaddress.IPv4Network("192.168.1.0/30")
    assert discover.discover(small)[0]["hostname"] == "device.example"
    assert len([call for call in calls if call[0] == "ping"]) == 2
    assert discover.discover(small, use_nmap=True)[0]["mac"] == MAC
    assert calls[-1] == ["nmap", "-sn", str(small)]
