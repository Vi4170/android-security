import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from android_security_lab import cli
from android_security_lab.acquisition.device_info import (
    PROPERTIES,
    adb_form,
    collect_device_info,
    parse_getprop,
)
from android_security_lab.authorization import Operation, TargetStore, authorize_operation
from android_security_lab.authorization.session import (
    ALLOWED_GETPROPS,
    SESSION_TTL,
    AuthorizationDenied,
    DeviceSession,
    SessionExpired,
    UnsupportedOperation,
    open_device_session,
    open_device_session_for_serial,
)
from android_security_lab.device import AdbError, adb, parse_devices_output
from android_security_lab.evidence import Evidence, load

NOW = datetime(2026, 9, 25, 12, 0, tzinfo=timezone.utc)
SERIAL = "R52T1234ABC"
TABLET = f"{SERIAL}  device usb:1-1 product:gta7litewifi model:SM_T220 device:gta7litewifi"
PROPS = {
    "ro.product.model": "SM-T220",  # adb -l shows non-alphanumerics as '_': SM_T220
    "ro.product.name": "gta7litewifi",
    "ro.product.device": "gta7litewifi",
    "ro.product.manufacturer": "samsung",
    "ro.build.version.release": "13",
    "ro.build.version.sdk": "33",
    "ro.build.id": "TP1A.220624.014",
    "ro.build.fingerprint": "samsung/gta7litewifi/gta7litewifi:13/TP1A.220624.014/T220XXU4CWB1:user/release-keys",
    "ro.build.version.security_patch": "2023-02-01",
}


class FakeAdb:
    """Stands in for subprocess.run; only answers the commands this stage may issue."""

    def __init__(self, devices=(TABLET,), props=None):
        self.devices = "List of devices attached\n" + "\n".join(devices) + "\n"
        self.props = dict(PROPS if props is None else props)
        self.raise_on = {}
        self.calls = []

    def __call__(self, argv, **kwargs):
        assert isinstance(argv, list) and not kwargs.get("shell"), "must not use a shell"
        assert kwargs.get("timeout"), "every adb call needs a timeout"
        args = argv[1:]
        self.calls.append(args)
        for key, exc in self.raise_on.items():
            if key in args:
                if isinstance(exc, int):
                    return subprocess.CompletedProcess(argv, exc, "", "error: device offline")
                raise exc
        if args == ["devices", "-l"]:
            return subprocess.CompletedProcess(argv, 0, self.devices, "")
        if len(args) == 5 and args[0] == "-s" and args[2:4] == ["shell", "getprop"]:
            return subprocess.CompletedProcess(argv, 0, self.props.get(args[4], "") + "\n", "")
        raise AssertionError(f"unexpected adb invocation: {args}")

    def getprop_calls(self):
        return [c for c in self.calls if "getprop" in c]


@pytest.fixture
def fake(monkeypatch):
    f = FakeAdb()
    monkeypatch.setattr(adb.subprocess, "run", f)
    return f


@pytest.fixture
def store(tmp_path):
    with TargetStore(tmp_path / "t.sqlite") as s:
        yield s


def enroll(store, operations="device_info", authorize=True, model="SM_T220",
           product="gta7litewifi", serial=SERIAL):
    t = store.add(serial, "Tablet", operations=operations, device_model=model,
                  device_product=product, now=NOW)
    if authorize:
        t = store.authorize(t.target_id, NOW + timedelta(days=1), now=NOW)
    return t


def clock(offset=timedelta(minutes=1)):
    return lambda: NOW + offset


def open_session(store, ref="T001", op=Operation.DEVICE_INFO, **kw):
    kw.setdefault("clock", clock())
    return open_device_session(store, ref, op, adb=Path("adb"), **kw)


def denied(store, ref="T001", op=Operation.DEVICE_INFO, **kw):
    with pytest.raises(AuthorizationDenied) as exc:
        open_session(store, ref, op, **kw)
    assert not exc.value.result and exc.value.result.reason
    assert store.audit_entries()[-1]["action"] == "AUTHORIZATION_DENIED"
    return exc.value.result.reason


# -- successful collection ----------------------------------------------------

def test_authorized_collection(store, fake):
    enroll(store)
    ev = collect_device_info(open_session(store))
    r = ev.record
    assert r["status"] == "complete" and r["problems"] == {} and r["warnings"] == []
    assert r["target_id"] == "T001" and r["collected_at"] == "2026-09-25T12:01:00.000000+00:00"
    assert r["properties"]["ro.build.fingerprint"] == PROPS["ro.build.fingerprint"]
    assert r["properties"]["ro.build.version.security_patch"] == "2023-02-01"
    assert r["identity"]["observed"] == {"serial": SERIAL, "state": "device",
                                         "model": "SM_T220", "product": "gta7litewifi"}
    assert "not proof against spoofing" in r["identity"]["source"]
    assert ev.verify() and len(ev.sha256) == 64
    # Exactly discovery plus one fixed getprop per allowlisted property, all on -s SERIAL.
    assert fake.calls == [["devices", "-l"]] + [
        ["-s", SERIAL, "shell", "getprop", key] for key in PROPERTIES.values()]
    assert r["source"]["commands"] == [["adb", *c] for c in fake.calls]
    last = store.audit_entries()[-2:]
    assert [(e["action"], e["result"]) for e in last] == [
        ("AUTHORIZATION_CHECK", "allowed"), ("DEVICE_INFO_COLLECTED", "complete")]
    assert last[-1]["reason"] == f"sha256={ev.sha256}"


@pytest.mark.parametrize("value, shown", [("SM-T220", "SM_T220"), ("Pixel 7 Pro", "Pixel_7_Pro"),
                                          ("gta7litewifi", "gta7litewifi"), (chr(0xDC) + "n" + chr(0xEF), "_n_"),
                                          ("a.b/c:d", "a_b_c_d")])
def test_adb_form(value, shown):
    assert adb_form(value) == shown


def test_properties_are_on_the_allowlist():
    assert set(PROPERTIES.values()) <= ALLOWED_GETPROPS


def test_collection_among_multiple_devices(store, fake):
    fake.devices = ("List of devices attached\nemulator-5554  device product:sdk model:Pixel\n"
                    f"{TABLET}\n192.168.1.20:5555  offline\n")
    enroll(store)
    ev = collect_device_info(open_session(store))
    assert ev.record["status"] == "complete"
    assert all(c[1] == SERIAL for c in fake.getprop_calls())


def test_open_by_serial(store, fake):
    enroll(store)
    session = open_device_session_for_serial(store, SERIAL, Operation.DEVICE_INFO,
                                             adb=Path("adb"), clock=clock())
    assert session.target.target_id == "T001"


# -- evidence ---------------------------------------------------------------

def test_hash_is_deterministic(store, fake):
    enroll(store)
    a = collect_device_info(open_session(store))
    b = collect_device_info(open_session(store))
    assert a.sha256 == b.sha256
    reordered = Evidence.create(a.kind, a.target_id, dict(reversed(list(a.record.items()))))
    assert reordered.sha256 == a.sha256
    fake.props["ro.build.id"] = "OTHER"
    assert collect_device_info(open_session(store)).sha256 != a.sha256


def test_evidence_save_and_load(store, fake, isolated_data_dir):
    enroll(store)
    ev = collect_device_info(open_session(store))
    path = ev.save(NOW)
    assert path.parent == isolated_data_dir / "evidence" / "T001"
    assert path.name == "20260925T120000000000Z-device-info.json"
    loaded = load(path)
    assert loaded.verify() and loaded.sha256 == ev.sha256
    with pytest.raises(FileExistsError):  # evidence is never overwritten
        ev.save(NOW)
    data = json.loads(path.read_text())
    data["record"]["properties"]["ro.build.id"] = "tampered"
    path.write_text(json.dumps(data))
    assert not load(path).verify()


# -- device output handling ----------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("13\n", ("13", None)),
    ("13\r\n", ("13", None)),
    ("", (None, "missing")),
    ("\n", (None, "missing")),
    ("a\nb\n", (None, "malformed")),
    ("evil\x1b[2J", (None, "malformed")),
    ("x" * 300, (None, "malformed")),
])
def test_parse_getprop(raw, expected):
    assert parse_getprop(raw) == expected


def test_missing_and_malformed_properties(store, fake):
    del fake.props["ro.product.manufacturer"]
    fake.props["ro.build.fingerprint"] = "line1\nline2"
    fake.props["ro.build.id"] = "bad\x07bell"
    enroll(store)
    r = collect_device_info(open_session(store)).record
    assert r["status"] == "partial"
    assert r["problems"] == {"ro.product.manufacturer": "missing",
                             "ro.build.fingerprint": "malformed", "ro.build.id": "malformed"}
    assert r["properties"]["ro.build.fingerprint"] is None


def test_getprop_disagreeing_with_adb_identity_is_flagged(store, fake):
    fake.props["ro.product.name"] = "somethingelse"
    enroll(store)
    r = collect_device_info(open_session(store)).record
    assert r["status"] == "inconsistent" and "getprop product" in r["warnings"][0]
    assert store.audit_entries()[-1]["result"] == "inconsistent"


# -- denials: discovered device != authorized target ----------------------------

def test_connected_but_not_enrolled(store, fake):
    with pytest.raises(AuthorizationDenied, match="not enrolled"):
        open_device_session_for_serial(store, SERIAL, Operation.DEVICE_INFO,
                                       adb=Path("adb"), clock=clock())
    assert store.list_targets() == []  # discovery never enrolls
    assert fake.getprop_calls() == []


def test_unknown_target(store, fake):
    assert "not found" in denied(store, "T404")
    assert "malformed target ID" in denied(store, "; reboot")
    assert fake.calls == []


@pytest.mark.parametrize("state", ["pending", "expired", "revoked"])
def test_non_authorized_targets_never_touch_the_device(store, fake, state):
    enroll(store, authorize=state != "pending")
    if state == "revoked":
        store.revoke("T001", now=NOW)
    offset = timedelta(days=2) if state == "expired" else timedelta(minutes=1)
    reason = denied(store, clock=clock(offset))
    assert {"pending": "pending", "expired": "expired", "revoked": "revoked"}[state] in reason
    assert fake.calls == []  # not even discovery


# -- denials: authorized target != authorized operation ------------------------

def test_gate_rechecks_expiry_itself(store, fake, monkeypatch):
    enroll(store)
    monkeypatch.setattr(store, "_expire_due", lambda now: None)  # store fails to persist it
    assert "expired" in denied(store, clock=clock(timedelta(days=2)))


def test_operation_outside_scope(store, fake):
    enroll(store, operations="apk_analysis")
    assert "outside the target's scope" in denied(store)
    assert fake.getprop_calls() == []


def test_unknown_operation_rejected(store, fake):
    enroll(store)
    with pytest.raises(UnsupportedOperation):
        open_session(store, op="shell")


# -- denials: device identity -------------------------------------------------

@pytest.mark.parametrize("line, reason", [
    (f"{SERIAL}  unauthorized usb:1-1", "not ready for adb (state: 'unauthorized')"),
    (f"{SERIAL}  offline", "not ready for adb (state: 'offline')"),
    (f"{SERIAL}  device product:gta7litewifi model:Pixel_7", "model 'Pixel_7' does not match"),
    (f"{SERIAL}  device product:panther model:SM_T220", "product 'panther' does not match"),
    (f"{SERIAL}  device usb:1-1", "model None does not match"),  # identity info missing
    ("OTHERDEVICE  device product:gta7litewifi model:SM_T220", "is not connected"),
])
def test_identity_denials(store, fake, line, reason):
    fake.devices = f"List of devices attached\n{line}\n"
    enroll(store)
    assert reason in denied(store)
    assert fake.getprop_calls() == []


def test_no_devices_connected(store, fake):
    fake.devices = "List of devices attached\n\n"
    enroll(store)
    assert "is not connected" in denied(store)


def test_duplicate_serial_denied(store, fake):
    fake.devices = f"List of devices attached\n{TABLET}\n{TABLET}\n"
    enroll(store)
    assert "2 connected devices report serial" in denied(store)
    assert fake.getprop_calls() == []


def test_serial_mismatch_denied_by_gate(store):
    enroll(store)
    other = parse_devices_output("x\nOTHER1  device product:gta7litewifi model:SM_T220\n")[0]
    r = authorize_operation(store, "T001", "device_info", NOW, device=other, require_device=True)
    assert not r and "serial" in r.reason


@pytest.mark.parametrize("model, product", [("", ""), ("SM_T220", ""), ("", "gta7litewifi")])
def test_unbound_target_denied(store, fake, model, product):
    enroll(store, model=model, product=product)
    assert "no enrolled model/product" in denied(store)
    assert fake.getprop_calls() == []


# -- adb failures -------------------------------------------------------------

def test_adb_failure_during_collection(store, fake):
    enroll(store)
    session = open_session(store)
    fake.raise_on["ro.build.id"] = 1
    with pytest.raises(AdbError, match="exited 1"):
        collect_device_info(session)
    last = store.audit_entries()[-1]
    assert (last["action"], last["result"]) == ("DEVICE_INFO_COLLECTED", "failed")


def test_adb_timeout(store, fake):
    enroll(store)
    session = open_session(store)
    fake.raise_on["ro.build.fingerprint"] = subprocess.TimeoutExpired("adb", 15)
    with pytest.raises(AdbError, match="timed out"):
        collect_device_info(session)


def test_adb_devices_failure(store, fake):
    enroll(store)
    fake.raise_on["devices"] = 1
    with pytest.raises(AdbError):
        open_session(store)


# -- the session is the only way in, and only allows fixed commands --------------

@pytest.mark.parametrize("prop", [
    "persist.sys.usb.config", "ro.build.id; reboot", "$(id)", "", "ro.build.id ro.serialno",
])
def test_unsupported_getprop_rejected(store, fake, prop):
    enroll(store)
    session = open_session(store)
    with pytest.raises(UnsupportedOperation):
        session.getprop(prop)
    assert fake.getprop_calls() == []


def test_getprop_only_for_device_info_sessions(store, fake):
    enroll(store, operations="apk_analysis,device_info")
    session = open_session(store, op=Operation.APK_ANALYSIS)
    with pytest.raises(UnsupportedOperation):
        session.getprop("ro.build.id")
    with pytest.raises(UnsupportedOperation):
        collect_device_info(session)


def test_session_cannot_be_forged(store):
    t = enroll(store)
    device = parse_devices_output(f"x\n{TABLET}\n")[0]
    with pytest.raises(TypeError):
        DeviceSession(object(), store=store, target=t, device=device,
                      operation=Operation.DEVICE_INFO, adb=Path("adb"), clock=clock(),
                      timeout=1)
    with pytest.raises(UnsupportedOperation):
        collect_device_info(object())


def test_session_expires(store, fake):
    enroll(store)
    now = [NOW + timedelta(minutes=1)]
    session = open_session(store, clock=lambda: now[0])
    now[0] += SESSION_TTL + timedelta(seconds=1)
    with pytest.raises(SessionExpired):
        session.getprop("ro.build.id")


def test_session_never_outlives_authorization(store, fake):
    enroll(store)  # authorized until NOW + 1 day
    now = [NOW + timedelta(days=1) - timedelta(seconds=30)]
    session = open_session(store, clock=lambda: now[0])
    now[0] += timedelta(seconds=31)
    with pytest.raises(SessionExpired):
        collect_device_info(session)
    assert store.audit_entries()[-1]["result"] == "failed"


# -- CLI ------------------------------------------------------------------------

@pytest.fixture
def cli_env(tmp_path, monkeypatch, fake):
    exe = tmp_path / "adb.exe"
    exe.write_text("")
    monkeypatch.setenv("ADB_PATH", str(exe))
    db = str(tmp_path / "cli.sqlite")
    with TargetStore(db) as s:
        t = s.add(SERIAL, "Tablet", operations="device_info", device_model="SM_T220",
                  device_product="gta7litewifi")
        s.authorize(t.target_id, datetime.now(timezone.utc) + timedelta(days=1))
    return db


def test_cli_device_info(cli_env, capsys, isolated_data_dir):
    assert cli.main(["device", "info", "T001", "--db", cli_env]) == 0
    out = capsys.readouterr().out
    assert "SM-T220" in out and "2023-02-01" in out and "SHA-256:" in out
    assert "not proof against spoofing" in out
    saved = list((isolated_data_dir / "evidence" / "T001").glob("*-device-info.json"))
    assert len(saved) == 1 and load(saved[0]).verify()


def test_cli_device_info_json_no_save(cli_env, capsys, isolated_data_dir):
    assert cli.main(["device", "info", "--serial", SERIAL, "--db", cli_env, "--json",
                     "--no-save"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["saved"] is None and data["record"]["status"] == "complete"
    assert Evidence.create("device-info", "T001", data["record"]).sha256 == data["sha256"]
    assert not (isolated_data_dir / "evidence").exists()


def test_cli_not_connected(cli_env, fake, capsys):
    fake.devices = "List of devices attached\n\n"
    assert cli.main(["device", "info", "T001", "--db", cli_env]) == cli.EXIT_DENIED
    err = capsys.readouterr().err
    assert "DENIED" in err and "No authorized target device is currently connected" in err
    assert "Nothing was collected" in err


def test_cli_denials(cli_env, capsys):
    assert cli.main(["device", "info", "T009", "--db", cli_env]) == cli.EXIT_DENIED
    assert cli.main(["device", "info", "--serial", "NEWDEV", "--db", cli_env]) == 3
    assert "not enrolled" in capsys.readouterr().err
    with TargetStore(cli_env) as s:
        s.revoke("T001")
        assert len(s.list_targets()) == 1  # no auto-enrollment happened
    assert cli.main(["device", "info", "T001", "--db", cli_env]) == cli.EXIT_DENIED
    assert "revoked" in capsys.readouterr().err


def test_cli_adb_errors(cli_env, fake, monkeypatch, capsys):
    fake.raise_on["ro.build.id"] = subprocess.TimeoutExpired("adb", 15)
    assert cli.main(["device", "info", "T001", "--db", cli_env]) == cli.EXIT_ERROR
    assert "timed out" in capsys.readouterr().err
    monkeypatch.setenv("ADB_PATH", "Z:/definitely/missing/adb.exe")
    assert cli.main(["device", "info", "T001", "--db", cli_env]) == cli.EXIT_ADB_NOT_FOUND


def test_cli_inconsistent_exit_code(cli_env, fake, capsys):
    fake.props["ro.product.name"] = "other"
    assert cli.main(["device", "info", "T001", "--db", cli_env]) == cli.EXIT_ERROR
    assert "WARNING" in capsys.readouterr().out


def test_cli_requires_a_target(capsys):
    with pytest.raises(SystemExit):
        cli.main(["device", "info"])
    with pytest.raises(SystemExit):
        cli.main(["device", "info", "T001", "--serial", SERIAL])
