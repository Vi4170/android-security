from pathlib import Path

import pytest

from android_security_lab import cli
from android_security_lab.device import adb
from android_security_lab.device import AdbNotFoundError, DeviceState, parse_devices_output

MIXED = """\
* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
R52T1234ABC            device usb:1-1 product:gta7litewifi model:SM_T220 device:gta7litewifi transport_id:1
emulator-5554          unauthorized transport_id:2
192.168.1.20:5555      offline transport_id:3
ZX1G22XYZ              no permissions (user in plugdev group; are your udev rules wrong?); see [http://developer.android.com/tools/device.html] usb:1-2 transport_id:4
ABC999                 host

"""


def test_mixed_states():
    devices = parse_devices_output(MIXED)
    assert [d.serial for d in devices] == [
        "R52T1234ABC", "emulator-5554", "192.168.1.20:5555", "ZX1G22XYZ", "ABC999",
    ]
    assert [d.state for d in devices] == [
        DeviceState.DEVICE, DeviceState.UNAUTHORIZED, DeviceState.OFFLINE,
        DeviceState.NO_PERMISSIONS, DeviceState.UNKNOWN,
    ]
    first = devices[0]
    assert first.is_ready and first.model == "SM_T220"
    assert first.properties["transport_id"] == "1"
    assert not devices[1].is_ready
    assert devices[3].properties == {}  # free-text permission message is not parsed as props
    assert devices[4].raw_state == "host"


def test_plain_format_and_crlf():
    devices = parse_devices_output("List of devices attached\r\nSERIAL1\tdevice\r\n\r\n")
    assert len(devices) == 1
    assert devices[0].serial == "SERIAL1" and devices[0].state is DeviceState.DEVICE
    assert devices[0].properties == {}


@pytest.mark.parametrize("text", ["", "List of devices attached\n\n", "garbage\n\t\n"])
def test_no_devices(text):
    assert parse_devices_output(text) == []


def test_find_adb_env_override(tmp_path, monkeypatch):
    exe = tmp_path / "adb.exe"
    exe.write_text("")
    monkeypatch.setenv("ADB_PATH", str(exe))
    assert adb.find_adb() == exe


def test_find_adb_bad_override(tmp_path, monkeypatch):
    monkeypatch.setenv("ADB_PATH", str(tmp_path / "missing"))
    with pytest.raises(AdbNotFoundError):
        adb.find_adb()


def test_find_adb_missing(tmp_path, monkeypatch):
    for var in ("ADB_PATH", "ANDROID_HOME", "ANDROID_SDK_ROOT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(adb.shutil, "which", lambda _: None)
    monkeypatch.setattr(adb.Path, "home", lambda: tmp_path)
    with pytest.raises(AdbNotFoundError):
        adb.find_adb()


def test_cli_list(monkeypatch, capsys):
    monkeypatch.setattr(cli, "list_devices", lambda: parse_devices_output(MIXED))
    assert cli.main(["device", "list"]) == 0
    out = capsys.readouterr().out
    assert "R52T1234ABC" in out and "SM_T220" in out
    assert "accept the USB debugging prompt" in out


def test_cli_adb_missing(monkeypatch, capsys):
    def boom():
        raise AdbNotFoundError("adb not found")
    monkeypatch.setattr(cli, "list_devices", boom)
    assert cli.main(["device", "list"]) == cli.EXIT_ADB_NOT_FOUND
    assert "adb not found" in capsys.readouterr().err
