import json

from netaudit_lite import cli, discover

MAC1 = "00:00:5e:00:53:01"
MAC2 = "00:00:5e:00:53:02"
MAC3 = "00:00:5e:00:53:03"


def device(mac, ip):
    return {"mac": mac, "ip": ip, "hostname": ""}


def test_scan_lifecycle_and_diff(tmp_path, monkeypatch, capsys):
    db = str(tmp_path / "test.db")
    snapshots = [
        [device(MAC1, "192.168.1.2"), device(MAC2, "192.168.1.3")],
        [device(MAC1, "192.168.1.2"), device(MAC2, "192.168.1.3")],
        [device(MAC1, "192.168.1.4"), device(MAC3, "192.168.1.5")],
        [device(MAC1, "192.168.1.4"), device(MAC3, "192.168.1.5")],
    ]
    monkeypatch.setattr(discover, "discover", lambda *a: [item.copy() for item in snapshots.pop(0)])
    monkeypatch.setattr(cli.oui, "load_oui", dict)
    args = ["--db", db]
    scan = ["scan", "--subnet", "192.168.1.0/24", "--format", "json"]
    assert cli.main(args + scan) == 1
    assert [row["status"] for row in json.loads(capsys.readouterr().out)["devices"]] == ["new", "new"]
    assert cli.main(args + scan) == 0
    assert [row["status"] for row in json.loads(capsys.readouterr().out)["devices"]] == ["unlabeled", "unlabeled"]
    assert cli.main(args + ["label", MAC1, "Living room TV"]) == 0
    capsys.readouterr()
    assert cli.main(args + scan) == 1
    assert [row["status"] for row in json.loads(capsys.readouterr().out)["devices"]] == ["known", "new"]
    assert cli.main(args + ["diff"]) == 0
    changes = capsys.readouterr().out
    assert "appeared: 192.168.1.5" in changes
    assert "disappeared: 192.168.1.3" in changes
    assert "changed IP:" in changes
    assert cli.main(args + ["devices"]) == 0
    listing = capsys.readouterr().out
    assert MAC1 in listing and MAC3 in listing and MAC2 not in listing
    assert cli.main(args + ["forget", MAC1]) == 0
    capsys.readouterr()
    assert cli.main(args + scan) == 1
    assert json.loads(capsys.readouterr().out)["devices"][0]["status"] == "new"


def test_scan_error_without_network(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(discover, "discover", lambda *a: (_ for _ in ()).throw(ValueError("scan failed")))
    assert cli.main(["--db", str(tmp_path / "x.db"), "scan", "--subnet", "192.168.0.0/16"]) == 2
    assert "--force" in capsys.readouterr().err
    assert cli.main(["--db", str(tmp_path / "x.db"), "scan", "--subnet", "192.168.1.0/24"]) == 2
    assert "scan failed" in capsys.readouterr().err
