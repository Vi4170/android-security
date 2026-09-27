import inspect
import json
import subprocess
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from android_security_lab import cli
from android_security_lab.acquisition.packages import (
    MAX_LINES,
    Package,
    collect_packages,
    merge_package_lists,
    parse_package_list,
)
from android_security_lab.authorization import Operation, TargetStore
from android_security_lab.authorization.session import (
    PM_LISTS,
    AuthorizationDenied,
    DeviceSession,
    UnsupportedOperation,
    open_device_session,
    open_device_session_for_serial,
)
from android_security_lab.device import AdbError, adb
from android_security_lab.evidence import Evidence, load
from test_device_info import NOW, SERIAL, TABLET, FakeAdb, clock, enroll, store  # noqa: F401

SYSTEM = """\
package:/system/framework/framework-res.apk=android versionCode:33
package:/system/priv-app/Settings/Settings.apk=com.android.settings versionCode:33
package:/data/app/~~Xy12Ab==/com.google.android.webview-AbC9==/base.apk=com.google.android.webview versionCode:559914833
"""
THIRD_PARTY = """\
package:/data/app/~~aB3dE==/com.example.notes-Zx9==/base.apk=com.example.notes versionCode:42
package:/data/app/~~q1==/org.fdroid.fdroid-w2==/base.apk=org.fdroid.fdroid versionCode:1019050
"""
PM = ("pm", "list", "packages", "-f", "--show-versioncode")


class FakePm(FakeAdb):
    """FakeAdb that also answers exactly the two allowlisted pm listings, nothing else."""

    def __init__(self):
        super().__init__()
        self.lists = {"-s": SYSTEM, "-3": THIRD_PARTY}

    def __call__(self, argv, **kwargs):
        args = argv[1:]
        if len(args) == 9 and args[:3] == ["-s", SERIAL, "shell"] and tuple(args[3:8]) == PM:
            assert not kwargs.get("shell") and kwargs.get("timeout")
            self.calls.append(args)
            for key, exc in self.raise_on.items():
                if key == args[8]:
                    raise exc
            return subprocess.CompletedProcess(argv, 0, self.lists[args[8]], "")
        return super().__call__(argv, **kwargs)

    def pm_calls(self):
        return [c for c in self.calls if "pm" in c]


@pytest.fixture
def fake(monkeypatch):
    f = FakePm()
    monkeypatch.setattr(adb.subprocess, "run", f)
    return f


OP = Operation.PACKAGE_ENUMERATION


def open_session(store, ref="T001", op=OP, **kw):
    kw.setdefault("clock", clock())
    return open_device_session(store, ref, op, adb=Path("adb"), **kw)


def denied(store, ref="T001", **kw):
    with pytest.raises(AuthorizationDenied) as exc:
        open_session(store, ref, **kw)
    assert not exc.value.result
    last = store.audit_entries()[-1]
    assert (last["action"], last["operation"]) == ("AUTHORIZATION_DENIED", OP.value)
    return exc.value.result.reason


def enroll_pkg(store, **kw):
    kw.setdefault("operations", "package_enumeration")
    return enroll(store, **kw)


# -- successful enumeration ------------------------------------------------------

def test_authorized_enumeration(store, fake):
    enroll_pkg(store)
    ev = collect_packages(open_session(store))
    r = ev.record
    assert r["kind"] == "packages" and r["status"] == "complete" and r["problems"] == []
    assert r["target_id"] == "T001" and r["collected_at"] == "2026-09-25T12:01:00.000000+00:00"
    assert r["summary"] == {"total": 5, "system": 3, "third_party": 2, "problems": 0}
    assert [p["name"] for p in r["packages"]] == sorted(p["name"] for p in r["packages"])
    by_name = {p["name"]: p for p in r["packages"]}
    assert by_name["android"] == {"name": "android", "type": "system", "version_code": 33,
                                  "apk_path": "/system/framework/framework-res.apk"}
    # An updated system app lives under /data/app but is still typed by pm -s, not by path.
    assert by_name["com.google.android.webview"]["type"] == "system"
    assert by_name["com.example.notes"] == {
        "name": "com.example.notes", "type": "third_party", "version_code": 42,
        "apk_path": "/data/app/~~aB3dE==/com.example.notes-Zx9==/base.apk"}
    assert r["identity"]["observed"]["serial"] == SERIAL
    assert ev.verify() and len(ev.sha256) == 64
    assert fake.calls == [["devices", "-l"],
                          ["-s", SERIAL, "shell", *PM_LISTS["system"]],
                          ["-s", SERIAL, "shell", *PM_LISTS["third_party"]]]
    assert r["source"]["commands"] == [["adb", *c] for c in fake.calls]
    last = store.audit_entries()[-2:]
    assert [(e["action"], e["result"], e["operation"]) for e in last] == [
        ("AUTHORIZATION_CHECK", "allowed", OP.value),
        ("PACKAGES_ENUMERATED", "complete", OP.value)]
    assert last[-1]["reason"] == f"sha256={ev.sha256}; packages=5; problems=0"
    assert "com.example" not in last[-1]["reason"]  # package names stay out of the log


def test_enumeration_among_multiple_devices(store, fake):
    fake.devices = ("List of devices attached\nemulator-5554  device product:sdk model:Pixel\n"
                    f"{TABLET}\n")
    enroll_pkg(store)
    collect_packages(open_session(store))
    assert fake.pm_calls() and all(c[1] == SERIAL for c in fake.pm_calls())


def test_open_by_serial(store, fake):
    enroll_pkg(store)
    session = open_device_session_for_serial(store, SERIAL, OP, adb=Path("adb"), clock=clock())
    assert collect_packages(session).record["status"] == "complete"


def test_existing_device_info_scope_does_not_grant_packages(store, fake):
    enroll(store)  # the Stage 3 default scope: device_info only
    assert "outside the target's scope" in denied(store)
    assert fake.calls == [["devices", "-l"]]


# -- authorization ------------------------------------------------------------

def test_unknown_target(store, fake):
    assert "not found" in denied(store, "T404")
    assert fake.calls == []


@pytest.mark.parametrize("state", ["pending", "expired", "revoked"])
def test_non_authorized_targets_never_touch_the_device(store, fake, state):
    enroll_pkg(store, authorize=state != "pending")
    if state == "revoked":
        store.revoke("T001", now=NOW)
    offset = timedelta(days=2) if state == "expired" else timedelta(minutes=1)
    assert state in denied(store, clock=clock(offset))
    assert fake.calls == []


def test_missing_scope(store, fake):
    enroll_pkg(store, operations="device_info,apk_analysis")
    assert "operation package_enumeration is outside the target's scope" in denied(store)
    assert fake.pm_calls() == []


def test_scope_revoked_by_scope_change(store, fake):
    enroll_pkg(store, operations="device_info,package_enumeration")
    open_session(store)
    store.set_scope("T001", operations="device_info", now=NOW)
    assert "outside the target's scope" in denied(store)


def test_enumeration_never_modifies_the_target(store, fake):
    before = enroll_pkg(store)
    collect_packages(open_session(store))
    assert store.get("T001", NOW) == before
    assert {e["action"] for e in store.audit_entries()} == {
        "TARGET_CREATED", "TARGET_AUTHORIZED", "AUTHORIZATION_CHECK", "PACKAGES_ENUMERATED"}


# -- device ---------------------------------------------------------------------

@pytest.mark.parametrize("devices, reason", [
    ("", "is not connected"),
    (f"{SERIAL}  unauthorized usb:1-1", "state: 'unauthorized'"),
    (f"{SERIAL}  offline", "state: 'offline'"),
    ("OTHERDEVICE  device product:gta7litewifi model:SM_T220", "is not connected"),
    (f"{SERIAL}  device product:gta7litewifi model:Pixel_7", "model 'Pixel_7' does not match"),
    (f"{SERIAL}  device product:panther model:SM_T220", "product 'panther' does not match"),
    (f"{TABLET}\n{TABLET}", "2 connected devices report serial"),
])
def test_device_denials(store, fake, devices, reason):
    fake.devices = f"List of devices attached\n{devices}\n"
    enroll_pkg(store)
    assert reason in denied(store)
    assert fake.pm_calls() == []


# -- command safety -----------------------------------------------------------------

def test_pm_commands_are_exactly_the_fixed_read_only_listings():
    assert PM_LISTS == {
        "system": ("pm", "list", "packages", "-f", "--show-versioncode", "-s"),
        "third_party": ("pm", "list", "packages", "-f", "--show-versioncode", "-3"),
    }
    assert all(isinstance(v, tuple) for v in PM_LISTS.values())  # immutable


@pytest.mark.parametrize("which", [
    "all", "-s", "system; reboot", "system -u", "$(id)", "", None, ["system"],
    "install /sdcard/x.apk", "uninstall com.example.notes", "path com.example.notes",
    "dump com.example.notes", "SYSTEM",
])
def test_unsupported_package_command_rejected(store, fake, which):
    enroll_pkg(store)
    session = open_session(store)
    with pytest.raises(UnsupportedOperation):
        session.list_packages(which)
    assert fake.pm_calls() == []


@pytest.mark.parametrize("command", [
    ("pm", "install", "/sdcard/x.apk"), ("pm", "uninstall", "com.example.notes"),
    ("pm", "list", "packages", "-f", "--show-versioncode", "-s", "; reboot"),
    ("pm", "list", "packages"), ("getprop", "persist.sys.usb.config"), ("id",), (),
])
def test_even_the_private_runner_only_runs_allowlisted_commands(store, fake, command):
    enroll_pkg(store)
    session = open_session(store)
    with pytest.raises(UnsupportedOperation):
        session._run(*command)
    with pytest.raises(TypeError):  # and the allowlist cannot be edited at runtime
        PM_LISTS["system"] = ("pm", "uninstall", "com.example.notes")
    assert fake.pm_calls() == []


def test_no_arbitrary_shell_or_serial_parameter():
    # The only way in takes one allowlist key: no argv, no command text, no serial.
    assert list(inspect.signature(DeviceSession.list_packages).parameters) == ["self", "which"]
    assert not hasattr(DeviceSession, "shell") and not hasattr(DeviceSession, "run")


def test_pm_only_for_package_sessions(store, fake):
    enroll_pkg(store, operations="device_info,package_enumeration")
    info = open_session(store, op=Operation.DEVICE_INFO)
    with pytest.raises(UnsupportedOperation):
        info.list_packages("system")
    with pytest.raises(UnsupportedOperation):
        collect_packages(info)
    with pytest.raises(UnsupportedOperation):  # and packages sessions can't getprop
        open_session(store).getprop("ro.build.id")
    with pytest.raises(UnsupportedOperation):
        collect_packages(object())
    assert fake.pm_calls() == [] and fake.getprop_calls() == []


def test_unexpected_adb_invocation_is_caught_by_the_fake(fake):
    with pytest.raises(AssertionError, match="unexpected adb invocation"):
        fake(["adb", "-s", SERIAL, "shell", "pm", "list", "packages", "-u"], timeout=1)
    with pytest.raises(AssertionError):
        fake(["adb", "devices", "-l"], shell=True, timeout=1)


# -- parsing ------------------------------------------------------------------

def test_parse_normal_output():
    packages, problems = parse_package_list(SYSTEM, "system")
    assert problems == []
    assert packages[2] == Package("com.google.android.webview", "system",
                                  "/data/app/~~Xy12Ab==/com.google.android.webview-AbC9==/base.apk",
                                  559914833)


@pytest.mark.parametrize("line, expected", [
    ("package:/a/b.apk=com.x versionCode:7", Package("com.x", "system", "/a/b.apk", 7)),
    ("package:/a/b.apk=com.x", Package("com.x", "system", "/a/b.apk", None)),  # no versionCode
    ("  package:/a/b.apk=com.x   versionCode:7  \r", Package("com.x", "system", "/a/b.apk", 7)),
    ("package:/a==/b.apk=a.b_c.D9 versionCode:0", Package("a.b_c.D9", "system", "/a==/b.apk", 0)),
])
def test_parse_formatting_variations(line, expected):
    assert parse_package_list(line + "\n", "system") == ([expected], [])


@pytest.mark.parametrize("line, problem", [
    ("com.example.notes", "unrecognized format"),
    ("package:com.example.notes", "unrecognized format"),  # no path
    ("package:relative/b.apk=com.x", "unrecognized format"),
    ("Error: Unknown option: --show-versioncode", "unrecognized format"),
    ("package:/a/b.apk=com.x versionCode:7 uid:10001", "unrecognized format"),
    ("package:/a/b.apk=com..x", "invalid package name"),
    ("package:/a/b.apk=1com.x", "invalid package name"),
    ("package:/a/b.apk=com.x-y", "invalid package name"),
    ("package:/a/b.apk=com.\u00e9vil", "invalid package name"),
    ("package:/a/b.apk=com.x versionCode:-1", "invalid versionCode"),
    ("package:/a/b.apk=com.x versionCode:12345678901234567890", "invalid versionCode"),
    ("package:/a/b.apk=com.x versionCode:\u0661", "invalid versionCode"),  # non-ASCII digit
    ("package:/a/b.apk=com.x\x1b[2J", "control characters"),
    ("package:/a/\x00b.apk=com.x", "control characters"),
    ("package:/a/b.apk=com." + "x" * 300, "invalid package name"),
    ("package:/" + "p" * 1100 + "=com.x", "apk path too long"),
    ("package:/a=com.x " + "y" * 3000, "line too long"),
])
def test_parse_malformed_lines_are_reported_not_dropped(line, problem):
    good = "package:/ok.apk=com.ok versionCode:1"
    packages, problems = parse_package_list(f"{good}\n{line}\n{good}\n", "system")
    assert [p.name for p in packages] == ["com.ok", "com.ok"]
    assert len(problems) == 1
    p = problems[0]
    assert (p["source"], p["line"], p["problem"]) == ("system", 2, problem)
    assert p["excerpt"].isascii() and p["excerpt"].isprintable() and len(p["excerpt"]) <= 90


def test_parse_empty_output():
    for output in ("", "\n", "\r\n\r\n"):
        assert parse_package_list(output, "third_party") == ([], [])


def test_parse_caps_line_count():
    output = "package:/a.apk=com.x versionCode:1\n" * (MAX_LINES + 5)
    packages, problems = parse_package_list(output, "system")
    assert len(packages) == MAX_LINES
    assert problems == [{"source": "system",
                         "problem": f"output truncated after {MAX_LINES} lines"}]


def test_merge_reports_duplicates_and_conflicts():
    a = Package("com.a", "system", "/a.apk", 1)
    lists = {"system": [a, a, Package("com.b", "system", "/b.apk", 1)],
             "third_party": [Package("com.b", "third_party", "/b2.apk", 2)]}
    packages, problems = merge_package_lists(lists)
    assert [p.name for p in packages] == ["com.a", "com.b"] and packages[1].type == "system"
    assert problems == [
        {"source": "system", "package": "com.a", "problem": "duplicate record"},
        {"source": "third_party", "package": "com.b", "problem": "conflicting record; first kept",
         "discarded": asdict(Package("com.b", "third_party", "/b2.apk", 2))},
    ]


def test_malformed_output_marks_evidence_partial(store, fake):
    fake.lists["-s"] = SYSTEM + "garbage\x07line\npackage:/x.apk=android versionCode:33\n"
    enroll_pkg(store)
    r = collect_packages(open_session(store)).record
    assert r["status"] == "partial" and r["summary"]["problems"] == 2
    assert [p["problem"] for p in r["problems"]] == ["control characters", "conflicting record; first kept"]
    assert r["summary"]["total"] == 5
    assert store.audit_entries()[-1]["result"] == "partial"


def test_empty_output_is_partial(store, fake):
    fake.lists = {"-s": "", "-3": ""}
    enroll_pkg(store)
    r = collect_packages(open_session(store)).record
    assert r["status"] == "partial" and r["packages"] == []
    assert r["problems"] == [{"source": "system", "problem": "no system packages reported"}]


def test_no_third_party_packages_is_complete(store, fake):
    fake.lists["-3"] = ""
    enroll_pkg(store)
    r = collect_packages(open_session(store)).record
    assert r["status"] == "complete" and r["summary"]["third_party"] == 0


# -- evidence -----------------------------------------------------------------

def test_hash_is_deterministic(store, fake):
    enroll_pkg(store)
    a = collect_packages(open_session(store))
    assert collect_packages(open_session(store)).sha256 == a.sha256
    reordered = Evidence.create(a.kind, a.target_id, dict(reversed(list(a.record.items()))))
    assert reordered.sha256 == a.sha256
    # the package order pm reports does not matter either
    fake.lists["-s"] = "\n".join(reversed(SYSTEM.splitlines()))
    assert collect_packages(open_session(store)).sha256 == a.sha256
    fake.lists["-3"] = THIRD_PARTY.replace("versionCode:42", "versionCode:43")
    assert collect_packages(open_session(store)).sha256 != a.sha256


def test_evidence_save_never_overwrites(store, fake, isolated_data_dir):
    enroll_pkg(store)
    ev = collect_packages(open_session(store))
    path = ev.save(NOW)
    assert path == isolated_data_dir / "evidence" / "T001" / "20260925T120000000000Z-packages.json"
    assert load(path).verify() and load(path).sha256 == ev.sha256
    with pytest.raises(FileExistsError):
        ev.save(NOW)
    assert load(path).sha256 == ev.sha256


# -- adb failures (audited) ------------------------------------------------------------

def test_adb_failure_is_audited(store, fake):
    enroll_pkg(store)
    session = open_session(store)
    fake.raise_on["-3"] = subprocess.TimeoutExpired("adb", 15)
    with pytest.raises(AdbError, match="timed out"):
        collect_packages(session)
    last = store.audit_entries()[-1]
    assert (last["action"], last["result"], last["operation"]) == (
        "PACKAGES_ENUMERATED", "failed", OP.value)


# -- CLI ----------------------------------------------------------------------

@pytest.fixture
def cli_env(tmp_path, monkeypatch, fake):
    exe = tmp_path / "adb.exe"
    exe.write_text("")
    monkeypatch.setenv("ADB_PATH", str(exe))
    db = str(tmp_path / "cli.sqlite")
    with TargetStore(db) as s:
        t = s.add(SERIAL, "Tablet", operations="package_enumeration", device_model="SM_T220",
                  device_product="gta7litewifi")
        s.authorize(t.target_id, datetime.now(timezone.utc) + timedelta(days=1))
    return db


def test_cli_package_list(cli_env, capsys, isolated_data_dir):
    assert cli.main(["package", "list", "T001", "--db", cli_env]) == 0
    out = capsys.readouterr().out
    assert "com.example.notes" in out and "third_party" in out and "559914833" in out
    assert "5 (3 system, 2 third-party)" in out and "SHA-256:" in out
    assert "not proof against spoofing" in out
    saved = list((isolated_data_dir / "evidence" / "T001").glob("*-packages.json"))
    assert len(saved) == 1 and load(saved[0]).verify()
    assert load(saved[0]).sha256 in out
    with TargetStore(cli_env) as s:
        collected, stored = s.audit_entries()[-2:]
        assert collected["reason"].startswith(f"sha256={load(saved[0]).sha256}")
        assert stored["action"] == "EVIDENCE_SAVED" and saved[0].name in stored["reason"]


def test_cli_package_list_json_no_save(cli_env, capsys, isolated_data_dir):
    assert cli.main(["package", "list", "--serial", SERIAL, "--db", cli_env, "--json",
                     "--no-save"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["saved"] is None and data["record"]["summary"]["total"] == 5
    assert Evidence.create("packages", "T001", data["record"]).sha256 == data["sha256"]
    assert not (isolated_data_dir / "evidence").exists()


def test_cli_warnings_are_escaped(cli_env, fake, capsys):
    fake.lists["-3"] = "package:/x.apk=\x1b[31mevil\n"
    assert cli.main(["package", "list", "T001", "--db", cli_env, "--no-save"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "WARNING: third_party line 1: control characters" in out


def test_cli_denied(cli_env, capsys, isolated_data_dir):
    with TargetStore(cli_env) as s:
        s.set_scope("T001", operations="device_info")
    assert cli.main(["package", "list", "T001", "--db", cli_env]) == cli.EXIT_DENIED
    err = capsys.readouterr().err
    assert "DENIED" in err and "outside the target's scope" in err and "Nothing was collected" in err
    assert cli.main(["package", "list", "--serial", "NEWDEV", "--db", cli_env]) == cli.EXIT_DENIED
    with TargetStore(cli_env) as s:
        assert len(s.list_targets()) == 1  # nothing enrolled
        assert s.get("T001").operations == {Operation.DEVICE_INFO}  # scope untouched
    assert not (isolated_data_dir / "evidence").exists()


def test_cli_no_device(cli_env, fake, capsys):
    fake.devices = "List of devices attached\n\n"
    assert cli.main(["package", "list", "T001", "--db", cli_env]) == cli.EXIT_DENIED
    assert "No authorized target device is currently connected" in capsys.readouterr().err
    assert fake.pm_calls() == []


def test_cli_adb_errors(cli_env, fake, monkeypatch, capsys):
    fake.raise_on["-s"] = subprocess.TimeoutExpired("adb", 15)
    assert cli.main(["package", "list", "T001", "--db", cli_env]) == cli.EXIT_ERROR
    assert "timed out" in capsys.readouterr().err
    monkeypatch.setenv("ADB_PATH", "Z:/definitely/missing/adb.exe")
    assert cli.main(["package", "list", "T001", "--db", cli_env]) == cli.EXIT_ADB_NOT_FOUND


def test_cli_requires_a_target():
    with pytest.raises(SystemExit):
        cli.main(["package", "list"])
    with pytest.raises(SystemExit):
        cli.main(["package", "list", "T001", "--serial", SERIAL])
