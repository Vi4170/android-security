import copy
import hashlib
import inspect
import io
import json
import os
import random
import struct
import subprocess
import warnings
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from android_security_lab import cli
from android_security_lab.acquisition import apk as apk_mod
from android_security_lab.acquisition.apk import KIND, analyze_apk
from android_security_lab.acquisition.packages import collect_packages
from android_security_lab.analysis import manifest as mf
from android_security_lab.analysis.manifest import (
    ANDROID_NS,
    ATTR_IDS,
    ApkError,
    Element,
    exported_state,
    parse_apk,
    parse_axml,
)
from android_security_lab.authorization import Operation, TargetStore
from android_security_lab.authorization.inventory import MAX_INVENTORY_AGE, apk_path_problem
from android_security_lab.authorization.session import (
    APK_PULL_TIMEOUT,
    AuthorizationDenied,
    DeviceSession,
    UnsupportedOperation,
    open_device_session,
)
from android_security_lab.device import AdbError, adb
from android_security_lab.evidence import Evidence, load
from test_device_info import NOW, SERIAL, clock  # noqa: F401
from test_packages import FakePm

PKG = "com.example.notes"
REMOTE = "/data/app/~~aB3dE==/com.example.notes-Zx9==/base.apk"
APK_OP = Operation.APK_ANALYSIS
T_INV, T_APK = timedelta(minutes=1), timedelta(minutes=2)

# -- a minimal Android binary XML writer (test input only) -----------------------

NO_INDEX = 0xFFFFFFFF
NAME_IDS = {v: k for k, v in ATTR_IDS.items()}


def axml(root, *, utf8=False, resource_ids=True, omit_end=False):
    """Encode (tag, attrs, children) as AXML. attrs keys: "android:<name>" or plain names."""
    ids, others = [], ["android", ANDROID_NS]

    def collect(node):
        if isinstance(node, str):
            others.append(node)
            return
        tag, attrs, children = node
        others.append(tag)
        for key, value in attrs.items():
            name = key.split(":", 1)[-1]
            if key.startswith("android:") and resource_ids and name in NAME_IDS:
                ids.append(name) if name not in ids else None
            else:
                others.append(name)
            if isinstance(value, str) and not value.startswith("@0x"):
                others.append(value)
        for child in children:
            collect(child)

    collect(root)
    strings = ids + [s for s in dict.fromkeys(others) if s not in ids]
    idx = strings.index

    def pool():
        data, offsets = b"", []
        for s in strings:
            offsets.append(len(data))
            if utf8:
                raw = s.encode()
                data += bytes([len(s), len(raw)]) + raw + b"\0"
            else:
                data += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0"
        data += b"\0" * (-len(data) % 4)
        head = 28 + 4 * len(strings)
        return (struct.pack("<HHIIIIII", 1, 28, head + len(data), len(strings), 0,
                            0x100 if utf8 else 0, head, 0)
                + struct.pack(f"<{len(strings)}I", *offsets) + data)

    def value(v):
        if isinstance(v, bool):
            return NO_INDEX, 0x12, NO_INDEX if v else 0
        if isinstance(v, int):
            return NO_INDEX, 0x10, v & 0xFFFFFFFF
        if v.startswith("@0x"):
            return NO_INDEX, 0x01, int(v[3:], 16)
        return idx(v), 0x03, idx(v)

    def element(node):
        tag, attrs, children = node
        body = b""
        for key, v in attrs.items():
            ns = idx(ANDROID_NS) if key.startswith("android:") else NO_INDEX
            raw, dtype, data = value(v)
            body += struct.pack("<IIIHBBI", ns, idx(key.split(":", 1)[-1]), raw, 8, 0, dtype, data)
        out = (struct.pack("<HHIII", 0x0102, 16, 36 + len(body), 1, NO_INDEX)
               + struct.pack("<IIHHHHHH", NO_INDEX, idx(tag), 20, 20, len(attrs), 0, 0, 0) + body)
        for child in children:
            out += (struct.pack("<HHIIII", 0x0104, 16, 28, 1, NO_INDEX, idx(child))
                    + struct.pack("<HBBI", 8, 0, 3, idx(child))) if isinstance(child, str) \
                else element(child)
        if not omit_end:
            out += struct.pack("<HHIIIII", 0x0103, 16, 24, 1, NO_INDEX, NO_INDEX, idx(tag))
        return out

    ns_chunk = struct.pack("<HHIIIII", 0x0100, 16, 24, 1, NO_INDEX, idx("android"), idx(ANDROID_NS))
    resmap = struct.pack(f"<HHI{len(ids)}I", 0x0180, 8, 8 + 4 * len(ids), *[NAME_IDS[n] for n in ids])
    body = pool() + resmap + ns_chunk + element(root)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def el(tag, attrs=None, *children):
    return (tag, attrs or {}, list(children))


MANIFEST = el("manifest", {"package": PKG, "android:versionCode": 42, "android:versionName": "4.2"},
    el("uses-sdk", {"android:minSdkVersion": 24, "android:targetSdkVersion": 33}),
    el("uses-permission", {"android:name": "android.permission.INTERNET"}),
    el("uses-permission", {"android:name": "android.permission.CAMERA"}),
    el("uses-permission-sdk-23", {"android:name": "android.permission.READ_CONTACTS"}),
    el("application", {"android:debuggable": True, "android:allowBackup": False,
                       "android:dataExtractionRules": "@0x7f150000"},
       el("activity", {"android:name": ".MainActivity", "android:exported": True},
          el("intent-filter", {}, el("action", {"android:name": "android.intent.action.MAIN"}))),
       el("activity", {"android:name": ".Hidden"}),
       el("activity", {"android:name": "com.example.notes.Share"}, el("intent-filter")),
       el("activity-alias", {"android:name": ".Alias", "android:targetActivity": ".MainActivity",
                             "android:exported": False}),
       el("service", {"android:name": ".Sync", "android:exported": False,
                      "android:permission": "com.example.SYNC"}),
       el("receiver", {"android:name": "Boot", "android:exported": "true"}),
       el("provider", {"android:name": ".Data", "android:authorities": "com.example.notes.data",
                       "android:exported": False, "android:grantUriPermissions": True,
                       "android:readPermission": "com.example.READ"}),
       el("provider", {"android:name": ".Legacy", "android:authorities": "legacy"})))


def make_apk(manifest=None, extra=(), manifest_name="AndroidManifest.xml"):
    buf = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        warnings.simplefilter("ignore")  # duplicate names are deliberate in some tests
        if manifest_name:
            zf.writestr(manifest_name, axml(MANIFEST) if manifest is None else manifest)
        zf.writestr("classes.dex", b"dex\n035\0" + b"\0" * 100)
        for name, data in extra:
            zf.writestr(zipfile.ZipInfo(name), data)
    return buf.getvalue()


# -- fake adb and fixtures ------------------------------------------------------------

class FakeApk(FakePm):
    """FakePm that also serves `adb -s SERIAL pull <remote> <local>` with self.apk."""

    def __init__(self):
        super().__init__()
        self.apk = make_apk()
        self.pull_action = None
        self.pull_timeouts = []

    def __call__(self, argv, **kwargs):
        args = argv[1:]
        if "pull" in args:
            assert len(args) == 5 and args[:3] == ["-s", SERIAL, "pull"], args
            assert not kwargs.get("shell")
            self.calls.append(args)
            self.pull_timeouts.append(kwargs["timeout"])
            if "pull" in self.raise_on:
                exc = self.raise_on["pull"]
                if isinstance(exc, int):
                    return subprocess.CompletedProcess(argv, exc, "", "adb: error: failed")
                raise exc
            local = Path(args[4])
            if self.pull_action:
                self.pull_action(local)
            else:
                local.write_bytes(self.apk)
            return subprocess.CompletedProcess(argv, 0, "1 file pulled.\n", "")
        return super().__call__(argv, **kwargs)

    def pulls(self):
        return [c for c in self.calls if "pull" in c]


@pytest.fixture
def fake(monkeypatch):
    f = FakeApk()
    monkeypatch.setattr(adb.subprocess, "run", f)
    return f


@pytest.fixture
def store(tmp_path):
    with TargetStore(tmp_path / "t.sqlite") as s:
        yield s


def setup_target(store, operations="package_enumeration,apk_analysis", authorize=True):
    store.add(SERIAL, "Tablet", operations=operations, device_model="SM_T220",
              device_product="gta7litewifi", now=NOW)
    if authorize:
        store.authorize("T001", NOW + timedelta(days=5), now=NOW)


def inventory(store, save=True):
    session = open_device_session(store, "T001", Operation.PACKAGE_ENUMERATION,
                                  adb=Path("adb"), clock=clock(T_INV))
    ev = collect_packages(session)
    if save:
        ev.save(NOW + T_INV)
    return ev


def forge_inventory(store, mutate, *, audit=True, at=NOW + timedelta(minutes=1, seconds=30)):
    """Save a modified (but correctly hashed) inventory newer than the real one."""
    record = copy.deepcopy(inventory(store, save=False).record)
    mutate(record)
    ev = Evidence.create("packages", "T001", record)
    ev.save(at)
    if audit:
        store.record_audit(at, "T001", "PACKAGES_ENUMERATED", "complete",
                           f"sha256={ev.sha256}; packages=0; problems=0",
                           operation="package_enumeration")
    return ev


def apk_session(store, offset=T_APK, op=APK_OP):
    return open_device_session(store, "T001", op, adb=Path("adb"), clock=clock(offset))


def ready(store, fake):
    setup_target(store)
    inventory(store)


def denied(store, package=PKG, offset=T_APK):
    with pytest.raises(AuthorizationDenied) as exc:
        analyze_apk(apk_session(store, offset), package)
    last = store.audit_entries()[-1]
    assert (last["action"], last["operation"]) == ("AUTHORIZATION_DENIED", APK_OP.value)
    return exc.value.result.reason


# -- successful workflow ------------------------------------------------------------

def test_authorized_analysis(store, fake, isolated_data_dir):
    ready(store, fake)
    ev = analyze_apk(apk_session(store), PKG)
    r = ev.record
    assert r["kind"] == KIND and r["status"] == "complete", r["warnings"]
    assert r["target_id"] == "T001" and r["package"] == PKG
    assert r["collected_at"] == "2026-09-25T12:02:00.000000+00:00"
    assert r["identity"]["enrolled"] == {"serial": SERIAL, "model": "SM_T220",
                                         "product": "gta7litewifi"}
    assert r["identity"]["observed"]["serial"] == SERIAL
    assert r["inventory"]["record"] == {"name": PKG, "type": "third_party", "apk_path": REMOTE,
                                        "version_code": 42}
    assert r["inventory"]["file"] == "evidence/T001/20260925T120100000000Z-packages.json"
    assert r["apk"]["remote_path"] == REMOTE and r["apk"]["size"] == len(fake.apk)
    kept = isolated_data_dir / r["apk"]["local_path"]
    assert kept.name == "20260925T120200000000Z-apk-analysis.apk"
    assert kept.read_bytes() == fake.apk
    assert r["apk"]["sha256"] == hashlib.sha256(fake.apk).hexdigest()
    assert r["errors"] == [] and ev.verify()
    # exactly: discovery, then one pull of the inventoried path into a private work dir
    assert fake.calls[-2:] == [["devices", "-l"], fake.pulls()[0]]
    pull = fake.pulls()[0]
    assert pull[:4] == ["-s", SERIAL, "pull", REMOTE]
    assert Path(pull[4]).parent.parent == isolated_data_dir / "work"
    assert Path(pull[4]).name == "base.apk"
    assert not Path(pull[4]).parent.exists()  # work dir removed afterwards
    assert fake.pull_timeouts == [APK_PULL_TIMEOUT]
    assert r["source"]["commands"][-1] == ["adb", "-s", SERIAL, "pull", REMOTE, "<work>/base.apk"]


def test_audit_trail(store, fake):
    ready(store, fake)
    ev = analyze_apk(apk_session(store), PKG)
    last = store.audit_entries()[-3:]
    assert [(e["action"], e["result"], e["operation"]) for e in last] == [
        ("AUTHORIZATION_CHECK", "allowed", "apk_analysis"),
        ("APK_ACQUIRED", "ok", "apk_analysis"),
        ("APK_ANALYZED", "complete", "apk_analysis")]
    assert last[1]["reason"] == (f"package={PKG}; sha256={ev.record['apk']['sha256']}; "
                                 f"size={len(fake.apk)}")
    assert last[2]["reason"] == f"package={PKG}; sha256={ev.sha256}"
    reasons = " ".join(e["reason"] for e in store.audit_entries())
    assert "android.permission" not in reasons and "MainActivity" not in reasons


def test_system_package_path(store, fake):
    ready(store, fake)
    fake.apk = make_apk(axml(el("manifest", {"package": "android"}, el("application"))))
    r = analyze_apk(apk_session(store), "android").record
    assert fake.pulls()[0][3] == "/system/framework/framework-res.apk"
    assert r["status"] == "partial"  # inventory had versionCode 33, manifest declares none
    assert "differs from the inventory" in r["warnings"][0]


# -- authorization ------------------------------------------------------------------

def test_unknown_target(store, fake):
    with pytest.raises(AuthorizationDenied, match="not found"):
        open_device_session(store, "T404", APK_OP, adb=Path("adb"), clock=clock())
    assert fake.calls == []


@pytest.mark.parametrize("state", ["pending", "expired", "revoked"])
def test_non_authorized_targets(store, fake, state):
    setup_target(store, authorize=state != "pending")
    if state == "revoked":
        store.revoke("T001", now=NOW)
    offset = timedelta(days=6) if state == "expired" else T_APK
    with pytest.raises(AuthorizationDenied, match=state):
        apk_session(store, offset)
    assert fake.calls == []


@pytest.mark.parametrize("operations", ["package_enumeration", "device_info,package_enumeration"])
def test_missing_apk_analysis_scope(store, fake, operations):
    setup_target(store, operations=operations)
    inventory(store)
    with pytest.raises(AuthorizationDenied, match="apk_analysis is outside the target's scope"):
        apk_session(store)
    assert fake.pulls() == []


def test_analysis_never_changes_target_or_scope(store, fake):
    ready(store, fake)
    before = store.get("T001", NOW)
    analyze_apk(apk_session(store), PKG)
    assert store.get("T001", NOW) == before


# -- package validation against the inventory -----------------------------------------------

def test_package_not_in_inventory(store, fake):
    ready(store, fake)
    assert "'com.not.there' is not in the package inventory" in denied(store, "com.not.there")
    assert fake.pulls() == []


@pytest.mark.parametrize("package", [REMOTE, "/data/data/com.example.notes", "../../etc/passwd",
                                     "com.example.notes; reboot", "", "x" * 300, None, 42])
def test_paths_and_junk_are_not_packages(store, fake, package):
    ready(store, fake)
    reason = denied(store, package)
    assert "not in the package inventory" in reason or "invalid package name" in reason
    assert fake.pulls() == []


def test_no_inventory(store, fake):
    setup_target(store)
    assert "no package inventory for T001" in denied(store)


def test_unsaved_inventory_is_not_used(store, fake):
    setup_target(store)
    inventory(store, save=False)  # audited but never written (package list --no-save)
    assert "no package inventory" in denied(store)


def test_stale_inventory(store, fake):
    ready(store, fake)
    assert "stale" in denied(store, offset=T_INV + MAX_INVENTORY_AGE + timedelta(seconds=1))
    analyze_apk(apk_session(store, T_INV + MAX_INVENTORY_AGE), PKG)  # boundary still fine


def test_inventory_from_the_future(store, fake):
    setup_target(store)
    forge_inventory(store, lambda r: r.update(collected_at="2026-09-26T12:00:00.000000+00:00"))
    assert "stale or not yet valid" in denied(store)


def test_inventory_record_without_apk_path(store, fake):
    setup_target(store)
    forge_inventory(store, lambda r: r["packages"][2].update(apk_path=None))
    assert "APK path is not an absolute path" in denied(store)


def test_conflicting_inventory_records(store, fake):
    setup_target(store)
    forge_inventory(store, lambda r: r["problems"].append(
        {"source": "third_party", "package": PKG, "problem": "conflicting record; first kept"}))
    assert "conflicting records" in denied(store)


def test_duplicate_inventory_records(store, fake):
    setup_target(store)
    forge_inventory(store, lambda r: r["packages"].append(dict(r["packages"][2])))
    assert "conflicting records" in denied(store)


def test_inventory_not_in_audit_log_is_rejected(store, fake):
    setup_target(store)
    forge_inventory(store, lambda r: r["packages"][2].update(apk_path="/data/app/evil/base.apk"),
                    audit=False)
    assert "is not in the audit log" in denied(store)


def test_tampered_inventory_is_rejected(store, fake, isolated_data_dir):
    ready(store, fake)
    path = next((isolated_data_dir / "evidence" / "T001").glob("*-packages.json"))
    data = json.loads(path.read_text())
    data["record"]["packages"][2]["apk_path"] = "/data/data/com.example.notes/databases/n.db"
    path.write_text(json.dumps(data))
    assert "failed verification" in denied(store)


@pytest.mark.parametrize("body", ["not json", "{}", '{"sha256": "x", "record": []}',
                                  '{"sha256": "x", "record": {"kind": "packages"}}'])
def test_malformed_newest_inventory_blocks_even_with_an_older_good_one(store, fake,
                                                                        isolated_data_dir, body):
    ready(store, fake)
    (isolated_data_dir / "evidence" / "T001" / "20260925T120130000000Z-packages.json").write_text(body)
    reason = denied(store)
    assert "malformed" in reason or "failed verification" in reason


def test_inventory_from_another_identity(store, fake):
    setup_target(store)
    forge_inventory(store, lambda r: r["identity"]["observed"].update(model="Pixel_7"))
    assert "different device identity" in denied(store)


def test_inventory_of_another_target_is_not_used(store, fake):
    ready(store, fake)
    store.revoke("T001", now=NOW)
    store.add(SERIAL, "Tablet again", operations="apk_analysis", device_model="SM_T220",
              device_product="gta7litewifi", now=NOW)
    store.authorize("T002", NOW + timedelta(days=1), now=NOW)
    with pytest.raises(AuthorizationDenied, match="no package inventory for T002"):
        analyze_apk(open_device_session(store, "T002", APK_OP, adb=Path("adb"),
                                        clock=clock(T_APK)), PKG)


# -- acquisition is not arbitrary file extraction ----------------------------------------------

@pytest.mark.parametrize("path, problem", [
    (REMOTE, None),
    ("/system/framework/framework-res.apk", None),
    ("/apex/com.android.permission/priv-app/PermissionController@340/PermissionController.apk", None),
    ("/data/data/com.example.notes/databases/notes.db", "outside the permitted"),
    ("/data/data/com.example.notes/base.apk", "outside the permitted"),
    ("/data/user/0/com.example.notes/files/token.apk", "outside the permitted"),
    ("/sdcard/Download/x.apk", "outside the permitted"),
    ("/storage/emulated/0/x.apk", "outside the permitted"),
    ("/data/app/../data/com.x/secret.apk", "'..' segments"),
    ("/data/app/./x/base.apk", "'..' segments"),
    ("/data/app//x/base.apk", "'..' segments"),
    ("/data/app/x/base.apk; reboot", "permitted characters"),
    ("/data/app/x/base.apk\n", "permitted characters"),
    ("/data/app/$(id)/base.apk", "permitted characters"),
    ("/data/app/x/b ase.apk", "permitted characters"),
    ("data/app/x/base.apk", "permitted characters"),
    ("-a", "permitted characters"),
    ("/data/app/x/", "'..' segments"),
    ("/data/app/x/base.apk.db", "does not name an .apk"),
    ("/data/app/x/notes.db", "does not name an .apk"),
    (None, "permitted characters"),
    (["/data/app/x/base.apk"], "permitted characters"),
])
def test_apk_path_rules(path, problem):
    result = apk_path_problem(path)
    assert result is None if problem is None else problem in result


@pytest.mark.parametrize("path", ["/data/data/com.example.notes/databases/notes.db",
                                  "/sdcard/secret.apk", "/data/app/../../data/x.apk"])
def test_arbitrary_inventory_path_rejected(store, fake, path):
    setup_target(store)
    forge_inventory(store, lambda r: r["packages"][2].update(apk_path=path))
    assert "APK path" in denied(store)
    assert fake.pulls() == []


def test_pull_takes_no_path_or_arguments():
    params = inspect.signature(DeviceSession.pull_apk).parameters
    assert list(params) == ["self", "package", "integrity"]  # a policy, never a path
    assert params["integrity"].kind is inspect.Parameter.KEYWORD_ONLY


def test_pull_only_in_apk_sessions_and_no_generic_pull(store, fake):
    ready(store, fake)
    pkg_session = apk_session(store, op=Operation.PACKAGE_ENUMERATION)
    with pytest.raises(UnsupportedOperation):
        pkg_session.pull_apk(PKG)
    with pytest.raises(UnsupportedOperation):
        analyze_apk(pkg_session, PKG)
    session = apk_session(store)
    with pytest.raises(UnsupportedOperation):
        session._run("pull", REMOTE, "x")
    with pytest.raises(UnsupportedOperation):  # apk sessions can't list packages or getprop
        session.list_packages("system")
    with pytest.raises(UnsupportedOperation):
        session.getprop("ro.build.id")
    assert fake.pulls() == []


@pytest.mark.parametrize("devices, reason", [
    ("", "is not connected"),
    (f"{SERIAL}  unauthorized usb:1-1", "not ready"),
    (f"{SERIAL}  device product:gta7litewifi model:Pixel_7", "model 'Pixel_7' does not match"),
    ("OTHER1  device product:gta7litewifi model:SM_T220", "is not connected"),
])
def test_wrong_or_missing_device(store, fake, devices, reason):
    ready(store, fake)
    fake.devices = f"List of devices attached\n{devices}\n"
    with pytest.raises(AuthorizationDenied, match=reason):
        apk_session(store)
    assert fake.pulls() == []


@pytest.mark.parametrize("failure, match", [(1, "exited 1"),
                                            (subprocess.TimeoutExpired("adb", 300), "timed out")])
def test_adb_failures_are_audited_and_cleaned_up(store, fake, isolated_data_dir, failure, match):
    ready(store, fake)
    fake.raise_on["pull"] = failure
    with pytest.raises(AdbError, match=match):
        analyze_apk(apk_session(store), PKG)
    last = store.audit_entries()[-1]
    assert (last["action"], last["result"]) == ("APK_ACQUIRED", "failed")
    assert list((isolated_data_dir / "work").iterdir()) == []


@pytest.mark.parametrize("action, error", [
    (lambda p: p.mkdir(), "not a regular file"),
    (lambda p: None, "no APK file was written"),
    (lambda p: p.write_bytes(b""), "APK is empty"),
])
def test_pulled_object_validation(store, fake, action, error):
    ready(store, fake)
    fake.pull_action = action
    r = analyze_apk(apk_session(store), PKG).record
    assert r["status"] == "failed" and error in r["errors"][0]
    assert r["apk"]["local_path"] is None and r["manifest"] is None
    assert store.audit_entries()[-2]["result"] == "rejected"


def test_pulled_symlink_is_not_followed(store, fake, tmp_path):
    ready(store, fake)
    secret = tmp_path / "secret.apk"
    secret.write_bytes(make_apk())

    def link(p):
        try:
            os.symlink(secret, p)
        except OSError:
            pytest.skip("symlinks not permitted on this system")
    fake.pull_action = link
    r = analyze_apk(apk_session(store), PKG).record
    assert r["status"] == "failed" and "not a regular file" in r["errors"][0]


def test_oversized_apk(store, fake, monkeypatch):
    ready(store, fake)
    monkeypatch.setattr(apk_mod, "MAX_APK_SIZE", 100)
    r = analyze_apk(apk_session(store), PKG).record
    assert r["status"] == "failed" and "larger than 100 bytes" in r["errors"][0]
    assert r["apk"]["local_path"] is None and r["apk"]["size"] == len(fake.apk)


def test_malformed_apk_is_kept_and_reported(store, fake, isolated_data_dir):
    ready(store, fake)
    fake.apk = b"MZ this is not a zip" * 10
    r = analyze_apk(apk_session(store), PKG).record
    assert r["status"] == "failed" and "not a readable ZIP" in r["errors"][0]
    assert (isolated_data_dir / r["apk"]["local_path"]).read_bytes() == fake.apk
    assert [e["result"] for e in store.audit_entries()[-2:]] == ["ok", "failed"]


def test_remote_filename_never_names_local_files(store, fake, isolated_data_dir):
    setup_target(store)
    forge_inventory(store, lambda r: r["packages"][2].update(
        apk_path="/data/app/~~x==/com.example.notes-y==/..apk"))
    r = analyze_apk(apk_session(store), PKG).record
    assert r["apk"]["local_path"] == "evidence/T001/20260925T120200000000Z-apk-analysis.apk"


def test_manifest_for_another_package_is_inconsistent(store, fake):
    ready(store, fake)
    other = copy.deepcopy(MANIFEST)
    other[1]["package"] = "com.evil.other"
    fake.apk = make_apk(axml(other))
    r = analyze_apk(apk_session(store), PKG).record
    assert r["status"] == "inconsistent" and "manifest package 'com.evil.other'" in r["warnings"][0]


# -- APK / ZIP validation --------------------------------------------------------------

def write(tmp_path, data, name="x.apk"):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_valid_apk(tmp_path):
    result = parse_apk(write(tmp_path, make_apk()))
    assert result["warnings"] == [] and result["zip"]["entries"] == 2


@pytest.mark.parametrize("data, error", [
    (b"", "not a readable ZIP"),
    (b"garbage" * 50, "not a readable ZIP"),
    (make_apk()[:200], "not a readable ZIP"),
    (make_apk(manifest_name=None), "no AndroidManifest.xml"),
    (make_apk(manifest_name="androidmanifest.xml"), "no AndroidManifest.xml"),
    (make_apk(extra=[("AndroidManifest.xml", b"second")]), "more than one AndroidManifest.xml"),
    (make_apk(b'<?xml version="1.0"?><manifest package="x"/>'), "not Android binary XML"),
    (make_apk(axml(MANIFEST)[:300]), "malformed"),
    (make_apk(b"\0" * (mf.MAX_MANIFEST + 1)), "larger than"),
])
def test_invalid_apks(tmp_path, data, error):
    with pytest.raises(ApkError, match=error):
        parse_apk(write(tmp_path, data))


def test_lying_uncompressed_size_is_caught(tmp_path):
    data = bytearray(make_apk())
    for sig, offset in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):  # local + central header
        at = data.index(sig)
        struct.pack_into("<I", data, at + offset, 10)  # claim 10 bytes
    with pytest.raises(ApkError):
        parse_apk(write(tmp_path, bytes(data)))


def test_zip_traversal_and_unusual_names_are_reported_never_extracted(tmp_path):
    names = ["../../evil.so", "/etc/abs", "C:\\win.dll", "assets/\x07bell", "lib/..\\x",
             "res/\u202eexe.png", "assets/\u00fcnicode-ok.txt"]
    apk = write(tmp_path, make_apk(extra=[(n, b"x") for n in names]))
    before = set(tmp_path.rglob("*"))
    result = parse_apk(apk)
    assert set(tmp_path.rglob("*")) == before  # nothing written anywhere
    assert result["zip"]["unsafe_name_count"] == 6  # all but the plain unicode name
    assert all(n.isascii() and n.isprintable() for n in result["zip"]["unsafe_names"])
    assert "6 ZIP entries have unsafe names (never extracted)" in result["warnings"]
    assert result["manifest"]["package"] == PKG  # still analysed


def test_duplicate_non_manifest_entries_reported(tmp_path):
    result = parse_apk(write(tmp_path, make_apk(extra=[("classes.dex", b"again")])))
    assert result["zip"]["duplicate_names"] == ["'classes.dex'"]
    assert "ZIP has duplicate entry names" in result["warnings"]


def test_too_many_entries(tmp_path, monkeypatch):
    monkeypatch.setattr(mf, "MAX_ENTRIES", 3)
    with pytest.raises(ApkError, match="more than 3 entries"):
        parse_apk(write(tmp_path, make_apk(extra=[("a", b""), ("b", b"")])))


# -- static analysis ----------------------------------------------------------------

@pytest.fixture(scope="module")
def findings():
    return mf.analyze_manifest(parse_axml(axml(MANIFEST)), [])


def test_manifest_identity_and_sdk(findings):
    assert findings["manifest"] == {"package": PKG, "version_code": 42, "version_name": "4.2",
                                    "min_sdk": 24, "target_sdk": 33, "max_sdk": None}


def test_permissions(findings):
    assert findings["permissions"] == ["android.permission.CAMERA", "android.permission.INTERNET",
                                       "android.permission.READ_CONTACTS"]


def by_name(findings, kind):
    return {c["name"]: c for c in findings["components"][kind]}


def test_activities(findings):
    acts = by_name(findings, "activities")
    assert set(acts) == {f"{PKG}.MainActivity", f"{PKG}.Hidden", f"{PKG}.Share", f"{PKG}.Alias"}
    assert (acts[f"{PKG}.MainActivity"]["exported"], acts[f"{PKG}.MainActivity"]["exported_basis"]) == (True, "explicit")
    assert acts[f"{PKG}.MainActivity"]["intent_filters"] == 1
    assert (acts[f"{PKG}.Hidden"]["exported"], acts[f"{PKG}.Hidden"]["exported_basis"]) == (False, "default: no intent-filter")
    assert (acts[f"{PKG}.Share"]["exported"], acts[f"{PKG}.Share"]["exported_basis"]) == (True, "default: has an intent-filter")
    assert acts[f"{PKG}.Alias"]["element"] == "activity-alias"
    assert acts[f"{PKG}.Alias"]["target_activity"] == f"{PKG}.MainActivity"


def test_services_receivers_providers(findings):
    svc = by_name(findings, "services")[f"{PKG}.Sync"]
    assert (svc["exported"], svc["permission"]) == (False, "com.example.SYNC")
    rcv = by_name(findings, "receivers")[f"{PKG}.Boot"]  # legacy dot-less name, string "true"
    assert (rcv["exported"], rcv["exported_basis"]) == (True, "explicit")
    prov = by_name(findings, "providers")
    data = prov[f"{PKG}.Data"]
    assert (data["exported"], data["authorities"], data["grantUriPermissions"],
            data["readPermission"], data["writePermission"]) == (
        False, "com.example.notes.data", True, "com.example.READ", None)
    legacy = prov[f"{PKG}.Legacy"]
    assert legacy["exported"] is False and "targetSdkVersion 33" in legacy["exported_basis"]


def test_security_flags(findings):
    assert findings["flags"] == {"debuggable": True, "allowBackup": False,
                                 "fullBackupContent": None, "dataExtractionRules": "@0x7f150000",
                                 "networkSecurityConfig": None}


@pytest.mark.parametrize("kw", [{"utf8": True}, {"resource_ids": False}])
def test_encodings_and_missing_resource_map_give_same_findings(findings, kw):
    assert mf.analyze_manifest(parse_axml(axml(MANIFEST, **kw)), []) == findings


def test_missing_attributes():
    root = el("manifest", {}, el("uses-permission"),
              el("application", {}, el("service"), el("provider", {"android:name": ".P"})))
    w = []
    f = mf.analyze_manifest(parse_axml(axml(root)), w)
    assert f["manifest"] == dict.fromkeys(f["manifest"])  # all None
    assert f["flags"] == dict.fromkeys(mf.FLAGS)
    assert f["components"]["services"][0]["name"] is None
    assert f["components"]["providers"][0]["exported"] is None  # no targetSdk: undetermined
    assert "<uses-permission> without a usable android:name" in w
    assert "<service> without android:name" in w


@pytest.mark.parametrize("attrs, filters, sdk, expected", [
    ({"exported": True}, False, 33, (True, "explicit")),
    ({"exported": False}, True, 33, (False, "explicit")),
    ({"exported": "@0x7f050001"}, False, 33, (None, "explicit but unresolved ('@0x7f050001')")),
    ({}, True, 30, (True, "default: has an intent-filter")),
    ({}, False, 30, (False, "default: no intent-filter")),
])
def test_exported_state(attrs, filters, sdk, expected):
    assert exported_state("activity", attrs, filters, sdk) == expected


@pytest.mark.parametrize("sdk, expected", [(16, True), (17, False), (None, None), ("S", None)])
def test_provider_default_export(sdk, expected):
    assert exported_state("provider", {}, False, sdk)[0] is expected


def test_spoofed_attribute_names_are_not_trusted():
    w = []
    assert mf._attr_key(ANDROID_NS, "exported", 0x01010003, w) == "name"  # ID wins
    assert mf._attr_key(ANDROID_NS, "exported", 0x7F010001, w) == "exported@0x7f010001"
    assert mf._attr_key("http://evil", "exported", None, w) == "{http://evil}exported"
    assert len(w) == 2


def test_duplicate_attribute_first_kept():
    # the same attribute twice (by resource ID): the first wins and the repeat is reported
    root = el("manifest", {"package": "a.b"},
              el("application", {"android:debuggable": False, "debuggable": True}))
    w = []
    f = mf.analyze_manifest(parse_axml(axml(root), w), w)
    assert f["flags"]["debuggable"] is False
    assert w == ["<application> repeats attribute debuggable; first kept"]


@pytest.mark.parametrize("mutate, error", [
    (lambda b: b[:7], "too short"),
    (lambda b: b"\x01\x00" + b[2:], "not Android binary XML"),
    (lambda b: b[:len(b) - 24] + b"\0" * 24, "unbalanced end element|malformed|no complete root"),
    (lambda b: b[:40], "malformed"),
])
def test_malformed_axml(mutate, error):
    with pytest.raises(ApkError, match=error):
        parse_axml(mutate(axml(MANIFEST)))


def test_unbalanced_and_wrong_root():
    with pytest.raises(ApkError, match="no complete root"):
        parse_axml(axml(MANIFEST, omit_end=True))
    with pytest.raises(ApkError, match="not <manifest>"):
        mf.analyze_manifest(parse_axml(axml(el("html"))), [])


def test_depth_limit():
    node = el("leaf")
    for _ in range(mf.MAX_DEPTH + 1):
        node = el("n", {}, node)
    with pytest.raises(ApkError, match="depth"):
        parse_axml(axml(el("manifest", {}, node)))


def test_fuzzed_manifests_fail_cleanly():
    good = axml(MANIFEST)
    rng = random.Random(1234)
    for _ in range(2000):
        data = bytearray(good)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            findings = mf.analyze_manifest(parse_axml(bytes(data), []), [])
        except ApkError:
            continue
        json.dumps(findings, allow_nan=False)  # anything that parses is JSON-safe


# -- evidence -------------------------------------------------------------------

def test_hash_is_deterministic(store, fake):
    ready(store, fake)
    a = analyze_apk(apk_session(store), PKG, keep=False)
    assert analyze_apk(apk_session(store), PKG, keep=False).sha256 == a.sha256
    reordered = Evidence.create(KIND, "T001", dict(reversed(list(a.record.items()))))
    assert reordered.sha256 == a.sha256
    fake.apk = make_apk(extra=[("assets/extra.txt", b"1")])
    b = analyze_apk(apk_session(store), PKG, keep=False)
    assert b.sha256 != a.sha256 and b.record["apk"]["sha256"] != a.record["apk"]["sha256"]


def test_previous_evidence_is_never_overwritten(store, fake, isolated_data_dir):
    ready(store, fake)
    first = analyze_apk(apk_session(store), PKG)
    json_path = first.save(NOW + T_APK)
    kept = isolated_data_dir / first.record["apk"]["local_path"]
    original = kept.read_bytes()
    fake.apk = make_apk(extra=[("assets/new.txt", b"new")])
    with pytest.raises(FileExistsError):  # same timestamp: refuses rather than overwrite
        analyze_apk(apk_session(store), PKG)
    with pytest.raises(FileExistsError):
        first.save(NOW + T_APK)
    assert kept.read_bytes() == original and load(json_path).verify()
    assert store.audit_entries()[-1]["result"] == "failed"
    assert list((isolated_data_dir / "work").iterdir()) == []


# -- CLI ------------------------------------------------------------------------

@pytest.fixture
def cli_env(tmp_path, monkeypatch, fake):
    exe = tmp_path / "adb.exe"
    exe.write_text("")
    monkeypatch.setenv("ADB_PATH", str(exe))
    db = str(tmp_path / "cli.sqlite")
    with TargetStore(db) as s:
        s.add(SERIAL, "Tablet", operations="package_enumeration,apk_analysis",
              device_model="SM_T220", device_product="gta7litewifi")
        s.authorize("T001", datetime.now(timezone.utc) + timedelta(days=1))
    assert cli.main(["package", "list", "T001", "--db", db]) == 0
    return db


def test_cli_workflow(cli_env, capsys, isolated_data_dir):
    capsys.readouterr()
    assert cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env]) == 0
    out = capsys.readouterr().out
    assert f"Package:            {PKG}" in out and REMOTE in out
    assert "debuggable=True, allowBackup=False" in out
    assert "permission  android.permission.CAMERA" in out
    assert "Activities:         4 (2 exported)" in out
    assert f"activity       {PKG}.MainActivity  exported=True (explicit)" in out
    saved = list((isolated_data_dir / "evidence" / "T001").glob("*-apk-analysis.json"))
    assert len(saved) == 1 and load(saved[0]).verify() and load(saved[0]).sha256 in out
    assert len(list((isolated_data_dir / "evidence" / "T001").glob("*-apk-analysis.apk"))) == 1


def test_cli_json_no_save(cli_env, capsys, isolated_data_dir):
    capsys.readouterr()
    assert cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env, "--json", "--no-save"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["saved"] is None and data["record"]["apk"]["local_path"] is None
    assert Evidence.create(KIND, "T001", data["record"]).sha256 == data["sha256"]
    assert not list((isolated_data_dir / "evidence" / "T001").glob("*-apk-analysis*"))


def test_cli_denied(cli_env, capsys):
    with TargetStore(cli_env) as s:
        s.set_scope("T001", operations="package_enumeration")
    assert cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env]) == cli.EXIT_DENIED
    err = capsys.readouterr().err
    assert "outside the target's scope" in err and "Nothing was collected" in err
    with TargetStore(cli_env) as s:
        assert s.get("T001").operations == {Operation.PACKAGE_ENUMERATION}


def test_cli_package_not_found(cli_env, fake, capsys):
    assert cli.main(["apk", "analyze", "T001", "com.not.there", "--db", cli_env]) == cli.EXIT_DENIED
    assert "is not in the package inventory" in capsys.readouterr().err
    assert fake.pulls() == []


def test_cli_malformed_apk(cli_env, fake, capsys):
    fake.apk = b"not a zip at all"
    assert cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env]) == cli.EXIT_ERROR
    out = capsys.readouterr().out
    assert "status failed" in out and "ERROR: APK is not a readable ZIP archive" in out


def test_cli_escapes_apk_text(cli_env, fake, capsys):
    hostile = copy.deepcopy(MANIFEST)
    hostile[2][1][1]["android:name"] = "android.permission.X\x1b[2J"
    fake.apk = make_apk(axml(hostile))
    cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env, "--no-save"])
    assert "\x1b" not in capsys.readouterr().out


def test_cli_no_device(cli_env, fake, capsys):
    fake.devices = "List of devices attached\n\n"
    assert cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env]) == cli.EXIT_DENIED
    assert "No authorized target device is currently connected" in capsys.readouterr().err


def test_cli_requires_package():
    with pytest.raises(SystemExit):
        cli.main(["apk", "analyze", "T001"])


# -- security-review regressions ---------------------------------------------------------------

def test_string_pool_decode_budget():
    # 1200 offsets all pointing at one 4000-char string: 9.6 MB of decoding from ~13 KB
    s = "A" * 4000
    data = struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0"
    count = 1200
    head = 28 + 4 * count
    pool = (struct.pack("<HHIIIIII", 1, 28, head + len(data), count, 0, 0, head, 0)
            + struct.pack(f"<{count}I", *[0] * count) + data)
    doc = struct.pack("<HHI", 3, 8, 8 + len(pool)) + pool

    with pytest.raises(ApkError, match="too much data"):
        parse_axml(doc)


def test_declared_entry_count_checked_before_zip_is_parsed(tmp_path, monkeypatch):
    apk = write(tmp_path, make_apk(extra=[("a", b""), ("b", b"")]))
    monkeypatch.setattr(mf, "MAX_ENTRIES", 3)
    opened = []
    monkeypatch.setattr(mf.zipfile, "ZipFile", lambda *a, **k: opened.append(a))
    with pytest.raises(ApkError, match="more than 3 entries"):
        parse_apk(apk)
    assert opened == []  # refused from the end record alone


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(identity=[]),
    lambda r: r["identity"].update(observed="x"),
    lambda r: r.update(problems=7),
    lambda r: r.update(packages=[1, 2]),
    lambda r: r.update(packages="com.example.notes"),
    lambda r: r.update(collected_at=12),
])
def test_wrongly_shaped_inventory_is_a_denial_not_a_crash(store, fake, mutate):
    setup_target(store)
    forge_inventory(store, mutate)
    assert "malformed" in denied(store)
    assert fake.pulls() == []
