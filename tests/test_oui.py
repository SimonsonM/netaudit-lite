from pathlib import Path

from netaudit_lite import oui


def test_vendor_and_random_mac():
    fixture = Path(__file__).parent / "fixtures/oui-sample.csv"
    records = oui.load_oui(fixture)
    assert oui.vendor("00:00:5e:00:53:01", records) == "Example Devices"
    assert oui.vendor("02:00:5e:00:53:01", records) == "random"
    assert oui.vendor("00:00:5e:00:53:01", None) == "unknown"
