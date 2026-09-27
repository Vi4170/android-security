import base64
import copy
import hashlib
import json
import re
import socket
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import test_resources
from android_security_lab import cli, reporting
from android_security_lab.acquisition.apk import analyze_apk
from android_security_lab.acquisition.device_info import collect_device_info
from android_security_lab.acquisition.packages import collect_packages
from android_security_lab.authorization import Operation, TargetStore
from android_security_lab.authorization.session import open_device_session
from android_security_lab.device import adb
from android_security_lab.evidence import Evidence
from android_security_lab.reporting import Status, render
from test_apk import PKG, REMOTE, FakeApk, axml, el, make_apk
from test_device_info import NOW, SERIAL, clock
from test_network_security import PIN, certs, domain, nsc
from test_resources import package, table

REPORT_AT = NOW + timedelta(hours=1)
OTHER = "org.fdroid.fdroid"
T_DEV, T_INV, T_APK, T_APK2 = (timedelta(seconds=30), timedelta(minutes=1),
                               timedelta(minutes=2), timedelta(minutes=3))
XML_PATHS = ["res/xml/data_extraction_rules.xml", "res/xml/backup_rules.xml",
             "res/xml/network_security_config.xml"]
VERDICTS = re.compile(r"\b(vulnerab\w*|unsafe|exploit\w*|secure|insecure|dangerous|risk\w*|"
                      r"good|bad|critical|severity)\b", re.I)

MANIFEST = el("manifest", {"package": PKG, "android:versionCode": 42, "android:versionName": "4.2"},
    el("uses-sdk", {"android:minSdkVersion": 24, "android:targetSdkVersion": 33}),
    el("uses-permission", {"android:name": "android.permission.INTERNET"}),
    el("application", {"android:debuggable": True, "android:allowBackup": False,
                       "android:dataExtractionRules": "@0x7f020000",
                       "android:fullBackupContent": "@0x7f020001",
                       "android:networkSecurityConfig": "@0x7f020002"},
       el("activity", {"android:name": ".MainActivity", "android:exported": True},
          el("intent-filter")),
       el("service", {"android:name": ".Sync", "android:permission": "@0x7f050000"}),
       el("provider", {"android:name": ".Data", "android:authorities": "com.example.notes.data",
                       "android:exported": False})))
EXTRACTION = el("data-extraction-rules", {},
    el("cloud-backup", {"disableIfNoEncryptionCapabilities": "true"},
       el("include", {"domain": "file", "path": "notes/"}),
       el("exclude", {"domain": "database", "path": "cache.db"})),
    el("device-transfer", {}, el("include", {"domain": "sharedpref", "path": "prefs.xml"})))
BACKUP = el("full-backup-content", {}, el("exclude", {"domain": "sharedpref", "path": "device.xml"}))
NETWORK = nsc(el("base-config", {"cleartextTrafficPermitted": "false"}, certs("system")),
              el("domain-config", {"cleartextTrafficPermitted": "true"},
                 domain("example.com", includeSubdomains="true"), certs("@0x7f040000"),
                 el("pin-set", {"expiration": "2027-01-01"}, el("pin", {"digest": "SHA-256"}, PIN)),
                 el("domain-config", {}, domain("api.example.com"))),
              el("debug-overrides", {}, certs("user")))


def rich_apk(monkeypatch, manifest=MANIFEST):
    monkeypatch.setattr(test_resources, "PATHS", XML_PATHS)  # package() names files from it
    types = {"attr": {}, "xml": {0: "data_extraction_rules", 1: "backup_rules",
                                 2: "network_security_config"},
             "string": {0: "app_name"}, "raw": {0: "my_ca"}}
    arsc = table(package(0x7F, PKG, types), paths=XML_PATHS)
    files = [(XML_PATHS[0], axml(EXTRACTION)), (XML_PATHS[1], axml(BACKUP)),
             (XML_PATHS[2], axml(NETWORK))]
    return make_apk(axml(manifest), extra=[("resources.arsc", arsc)] + files)


OTHER_APK = make_apk(axml(el("manifest", {"package": OTHER, "android:versionCode": 1019050},
                             el("application"))))


# -- fixtures: real evidence from the real acquisition code, with a fake adb ---------

@pytest.fixture
def fake(monkeypatch):
    f = FakeApk()
    monkeypatch.setattr(adb.subprocess, "run", f)
    return f


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "t.sqlite"
    with TargetStore(path) as s:
        s.add(SERIAL, "Tablet", operations="device_info,package_enumeration,apk_analysis",
              device_model="SM_T220", device_product="gta7litewifi", now=NOW)
        s.authorize("T001", NOW + timedelta(days=5), now=NOW)
    return path


def acquire(db, op, collect, offset, save=True):
    with TargetStore(db) as store:
        session = open_device_session(store, "T001", op, adb=Path("adb"), clock=clock(offset))
        ev = collect(session)
    if save:
        ev.save(datetime.fromisoformat(ev.record["collected_at"]))
    return ev


def device(db, **kw):
    return acquire(db, Operation.DEVICE_INFO, collect_device_info, T_DEV, **kw)


def inventory(db, **kw):
    return acquire(db, Operation.PACKAGE_ENUMERATION, collect_packages, T_INV, **kw)


def apk(db, fake, data, pkg=PKG, offset=T_APK):
    fake.apk = data
    return acquire(db, Operation.APK_ANALYSIS, lambda s: analyze_apk(s, pkg), offset)


def generate(db, fmt="markdown", now=REPORT_AT):
    with TargetStore(db, readonly=True) as store:
        exam, text = reporting.generate(store, "T001", fmt, now)
    return exam.target.target_id, text, exam.items


def text(db, fmt="html"):
    return generate(db, fmt)[1]


def items(db):
    return {i.kind: i for i in generate(db)[2]}


def evidence_dir(data):
    return data / "evidence" / "T001"


def only(data, kind):
    [path] = evidence_dir(data).glob(f"*-{kind}.json")
    return path


def rewrite(path, mutate):
    """Change a saved evidence file in place, keeping its stored hash (tampering)."""
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))


def forge(db, record, mutate, *, audit=True):
    """Save a correctly hashed evidence file for a modified record (optionally audited)."""
    record = copy.deepcopy(record)
    mutate(record)
    ev = Evidence.create(record["kind"], "T001", record)
    at = datetime.fromisoformat(record["collected_at"])
    ev.save(at)
    if audit:
        with TargetStore(db) as s:
            s.record_audit(at, "T001", "DEVICE_INFO_COLLECTED", "complete", f"sha256={ev.sha256}")
    return ev


def has(html, *values):
    for v in values:
        assert render.h(v) in html, v


# -- verification -------------------------------------------------------------------

def test_valid_evidence_is_verified(db, fake):
    ev = device(db)
    item = items(db)["device-info"]
    assert (item.status, item.sha256, item.computed_sha256) == (Status.VERIFIED, ev.sha256, ev.sha256)
    assert item.audit["action"] == "DEVICE_INFO_COLLECTED"
    assert item.audit["timestamp"] == ev.record["collected_at"]


def test_changed_evidence_is_a_hash_mismatch(db, fake, isolated_data_dir):
    ev = device(db)
    rewrite(only(isolated_data_dir, "device-info"),
            lambda d: d["record"]["properties"].update({"ro.product.model": "Pixel 9"}))
    item = items(db)["device-info"]
    assert item.status is Status.HASH_MISMATCH and item.sha256 == ev.sha256
    assert item.computed_sha256 != ev.sha256 and "not the stored" in item.detail
    html = text(db)
    has(html, "Pixel 9", "HASH MISMATCH")  # shown, clearly marked, not discarded
    assert "are NOT verified" in html


def test_changed_stored_hash_is_a_hash_mismatch(db, fake, isolated_data_dir):
    device(db)
    rewrite(only(isolated_data_dir, "device-info"), lambda d: d.update(sha256="0" * 64))
    assert items(db)["device-info"].status is Status.HASH_MISMATCH


def test_missing_audit_record(db, fake):
    real = device(db, save=False)
    forge(db, real.record, lambda r: r.update(collected_at="2026-09-25T12:05:00.000000+00:00"),
          audit=False)
    item = items(db)["device-info"]
    assert item.status is Status.MISSING_AUDIT_RECORD and item.audit is None
    assert item.record is not None  # still shown, marked
    assert "MISSING AUDIT RECORD" in text(db)


def test_audit_entry_with_a_different_hash(db, fake):
    """A self-consistent forgery: rehashed, but the audit log recorded the original."""
    real = device(db, save=False)
    forged = forge(db, real.record, lambda r: r["properties"].update({"ro.build.id": "X"}),
                   audit=False)
    item = items(db)["device-info"]
    assert item.status is Status.HASH_MISMATCH
    assert item.sha256 == item.computed_sha256 == forged.sha256
    assert f"records sha256={real.sha256}" in item.detail


def test_malformed_evidence_is_unverifiable(db, isolated_data_dir):
    folder = evidence_dir(isolated_data_dir)
    folder.mkdir(parents=True)
    (folder / "20260925T120000000000Z-device-info.json").write_text("{not json")
    (folder / "20260925T120001000000Z-packages.json").write_text('{"sha256": 1, "record": []}')
    (folder / "20260925T120002000000Z-apk-analysis.json").write_text(
        '{"sha256": "x", "record": {"kind": "apk-analysis", "n": NaN}}')
    (folder / "notes.json").write_text("{}")
    found = generate(db)[2]
    assert [i.status for i in found] == [Status.UNVERIFIABLE] * 4
    assert all(i.record is None for i in found)
    assert "file name is not" in found[-1].detail
    html = text(db)
    has(html, "Not available — 1 device-info evidence file(s) exist but none could be rendered")


@pytest.mark.parametrize("schema", [99, True, "1", [1], {"v": 1}, None])
def test_unsupported_schema_is_listed_not_rendered(db, fake, schema):
    real = device(db, save=False)
    forge(db, real.record, lambda r: r.update(schema=schema))
    item = items(db)["device-info"]
    assert item.status is Status.VERIFIED and item.record is None
    assert f"schema {ascii(schema)[:20]} is not rendered" in item.detail
    assert "SM-T220" not in text(db)


@pytest.mark.parametrize("at", ["0001-01-01T00:00:00-01:00", "2026-09-25T12:00:30", "x", 5])
def test_odd_collection_times_are_unverifiable(db, fake, isolated_data_dir, at):
    real = device(db, save=False)
    record = {**real.record, "collected_at": at}
    folder = evidence_dir(isolated_data_dir)
    folder.mkdir(parents=True)
    (folder / "20260925T120030000000Z-device-info.json").write_text(json.dumps(
        {"sha256": Evidence.create("device-info", "T001", record).sha256, "record": record}))
    assert items(db)["device-info"].status is Status.UNVERIFIABLE


def test_evidence_of_another_target_or_kind_is_not_associated(db, fake, isolated_data_dir):
    real = device(db, save=False)
    forge(db, real.record, lambda r: r.update(target_id="T002"))
    forge(db, real.record, lambda r: r.update(collected_at="2026-09-25T12:09:00.000000+00:00",
                                              kind="packages"))
    only(isolated_data_dir, "packages").rename(  # a packages record under a device-info name
        evidence_dir(isolated_data_dir) / "20260925T120900000000Z-device-info.json")
    found = generate(db)[2]
    assert [i.status for i in found] == [Status.UNVERIFIABLE] * 2
    assert "names target 'T002', not T001" in found[0].detail
    assert "does not match the file name" in found[1].detail
    assert "SM-T220" not in text(db)


def test_renamed_evidence_is_not_taken_for_newer(db, fake, isolated_data_dir):
    device(db)
    path = only(isolated_data_dir, "device-info")
    path.rename(path.with_name("20260925T130000000000Z-device-info.json"))
    item = items(db)["device-info"]
    assert item.status is Status.UNVERIFIABLE and item.record is None
    assert "not the record's collection time" in item.detail


def test_inventory_takes_apk_hashes_from_verified_analyses_only(db, fake, isolated_data_dir):
    inventory(db)
    apk(db, fake, make_apk())
    rewrite(only(isolated_data_dir, "apk-analysis"),
            lambda d: d["record"]["apk"].update(sha256="f" * 64))
    html = text(db)
    row = re.search(r"<tr><td>com\.example\.notes</td>.*?</tr>", html)[0]
    assert "f" * 64 not in row and row.endswith("<td>-</td></tr>")
    has(html, "f" * 64, "HASH MISMATCH")  # still shown, in its own marked section


def test_saved_apk_files_are_not_evidence_records(db, fake, isolated_data_dir):
    inventory(db)
    apk(db, fake, make_apk())
    assert list(evidence_dir(isolated_data_dir).glob("*.apk"))
    assert sorted(i.kind for i in generate(db)[2]) == ["apk-analysis", "packages"]


# -- report generation ----------------------------------------------------------------

def test_no_evidence_at_all(db):
    md = text(db, "markdown")
    for kind in ("device-info", "packages", "apk-analysis"):
        assert render.md(f"Not available — no {kind} evidence exists for T001.") in md
    assert "No evidence files exist for this target." in md
    assert "Unknown" not in md


def test_only_device_evidence(db, fake):
    device(db)
    html = text(db)
    has(html, "SM-T220", "samsung", "13", "33", "TP1A.220624.014", "2023-02-01",
        "samsung/gta7litewifi/gta7litewifi:13/TP1A.220624.014/T220XXU4CWB1:user/release-keys",
        f"serial={SERIAL}, state=device, model=SM_T220, product=gta7litewifi",
        "adb devices -l (reported by the device; not proof against spoofing)",
        "Not available — no packages evidence exists for T001.",
        "Not available — no apk-analysis evidence exists for T001.",
        "1 VERIFIED, 0 HASH MISMATCH, 0 MISSING AUDIT RECORD, 0 UNVERIFIABLE")


def test_partial_device_evidence(db, fake):
    del fake.props["ro.build.version.security_patch"]
    device(db)
    has(text(db), "partial", "no value recorded (getprop output was missing)")


def test_package_inventory(db, fake):
    inventory(db)
    html = text(db)
    has(html, "com.android.settings", "/system/priv-app/Settings/Settings.apk", "system",
        "third_party", "559914833", REMOTE, "1019050")
    assert "Not available — no device-info evidence exists" in html


def test_apk_analysis_and_inventory_hash(db, fake, monkeypatch):
    inventory(db)
    ev = apk(db, fake, rich_apk(monkeypatch))
    html = text(db)
    has(html, ev.sha256, ev.record["apk"]["sha256"], REMOTE)
    row = re.search(r"<tr><td>com\.example\.notes</td>.*?</tr>", html)[0]
    assert ev.record["apk"]["sha256"] in row  # the analysed APK's hash, linked by inventory hash
    assert "org.fdroid.fdroid</td><td>third_party</td><td>1019050</td>" in html


def test_multiple_apk_analyses(db, fake, monkeypatch, isolated_data_dir):
    inventory(db)
    first = apk(db, fake, make_apk(), offset=T_APK)
    newest = apk(db, fake, rich_apk(monkeypatch), offset=T_APK2)
    other = apk(db, fake, OTHER_APK, pkg=OTHER, offset=T_APK2 + timedelta(seconds=1))
    target_id, md, found = generate(db)
    assert len(found) == 4 and all(i.status is Status.VERIFIED for i in found)
    heads = [line for line in md.split("## APK Analyses")[1].splitlines()
             if line.startswith("### ")]
    assert heads == [f"### {render.md(PKG)}", f"### {render.md(OTHER)}"]
    assert newest.sha256 in md and other.sha256 in md
    assert md.count(first.sha256) == 1  # only in the integrity table
    assert "superseded by newer evidence" in md


def test_failed_apk_analysis(db, fake):
    inventory(db)
    apk(db, fake, b"not a zip")
    has(text(db), "Manifest: not available — this analysis recorded no manifest findings "
                  "(status failed).", "failed")


def test_evidence_with_an_unexpected_structure_is_reported_not_guessed(db, fake):
    real = device(db, save=False)
    forge(db, real.record, lambda r: r.pop("properties"))
    html = text(db)
    has(html, "This evidence could not be rendered: its content does not have the expected "
              "structure (KeyError). See Evidence Integrity.")


# -- content ------------------------------------------------------------------------

def test_rich_content(db, fake, monkeypatch):
    device(db)
    inventory(db)
    apk(db, fake, rich_apk(monkeypatch))
    html = text(db)
    has(html,
        # manifest
        "4.2", "24", "com.example.notes.MainActivity", "explicit", "com.example.notes.data",
        "android.permission.INTERNET", "declared as true", "declared as false",
        "declared as @xml/network_security_config (@0x7f020002)",
        "declared as @xml/data_extraction_rules (@0x7f020000)",
        # resources
        "@0x7f050000 (unresolved: not in the resource table)", "@xml/backup_rules",
        "res/xml/network_security_config.xml",
        # backup rules
        "declared as sharedpref", "declared as device.xml",
        # data extraction rules, sections kept apart
        "<cloud-backup>", "<device-transfer>", "disableIfNoEncryptionCapabilities=true",
        "declared as notes/", "declared as cache.db", "declared as prefs.xml",
        # network security configuration
        "cleartextTrafficPermitted is declared as false.",
        "cleartextTrafficPermitted is declared as true.",
        "cleartextTrafficPermitted is not declared.",
        "A system trust anchor is declared; overridePins is not declared.",
        "A user trust anchor is declared; overridePins is not declared.",
        "A resource trust anchor is declared: @raw/my_ca (@0x7f040000)",
        "A certificate pin-set is present with 1 pin(s); expiration is declared as 2027-01-01.",
        "example.com", "api.example.com", "domain-config[1] (inside domain-config[0])",
        "cleartextTrafficPermitted is not declared here; it would inherit from domain-config[0].",
        "pin_set is not declared here; it would inherit from domain-config[0].",
        "<debug-overrides> is declared.")
    assert PIN not in html
    # every rendered finding carries its source evidence
    assert html.count("Source evidence") == 3


def test_verdict_terms_are_never_introduced(db, fake, monkeypatch):
    device(db)
    inventory(db)
    apk(db, fake, rich_apk(monkeypatch))
    for fmt in reporting.FORMATS:
        assert not VERDICTS.search(text(db, fmt))


def test_verdict_terms_absent_without_evidence(db):
    for fmt in reporting.FORMATS:
        assert not VERDICTS.search(text(db, fmt))


# -- escaping -------------------------------------------------------------------------

HOSTILE = "<script>alert('x')</script> <img src=x onerror=alert(1)> & \"q\" | *b* [l](j:)"


def hostile_evidence(db, fake, monkeypatch):
    with TargetStore(db) as s:
        s.set_scope("T001", scope_statement=HOSTILE, now=NOW)
    manifest = copy.deepcopy(MANIFEST)
    manifest[1]["android:versionName"] = HOSTILE
    manifest[2].append(el("uses-permission", {"android:name": HOSTILE + "\n# Heading‮"}))
    manifest[2][-2][2].append(el("activity", {"android:name": HOSTILE}))  # into <application>
    inventory(db)
    apk(db, fake, rich_apk(monkeypatch, manifest))


def test_html_escapes_evidence(db, fake, monkeypatch):
    hostile_evidence(db, fake, monkeypatch)
    html = text(db)
    assert "<script" not in html.lower() and "<img" not in html.lower()
    assert ("&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt; &lt;img src=x "
            "onerror=alert(1)&gt; &amp; &quot;q&quot;") in html
    assert "‮" not in html and "\\u202e" in html  # a bidi override is shown, not obeyed
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    assert not re.search(r"<(script|link|iframe|object|embed|img|base)\b|https?://|src=\"",
                         html.replace("&lt;", "").lower())


def test_html_policy_allows_exactly_its_own_stylesheet(db):
    html = text(db)
    css = re.search(r"<style>(.*?)</style>", html, re.S)[1]
    digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    assert f"style-src 'sha256-{digest}';" in html and html.count("<style>") == 1


def test_markdown_escapes_evidence(db, fake, monkeypatch):
    hostile_evidence(db, fake, monkeypatch)
    md = text(db, "markdown")
    for line in md.replace("**", "").splitlines():  # every markup character is escaped
        assert not re.search(r"(?<!\\)[<>&`*\[\]]", line.removeprefix("> ")), line
    assert render.md(HOSTILE) in md
    assert not any(line.startswith("# Heading") for line in md.splitlines())
    # the newline is shown escaped, inside its own bullet
    assert f"- {render.md(ascii(HOSTILE + chr(10) + '# Heading' + chr(0x202e)))}" in md
    heads = [line for line in md.splitlines() if line.startswith("#")]
    assert all(h.startswith(("# Android", "## ", "### ", "#### ", "##### ", "###### "))
               for h in heads)
    [row] = [line for line in md.splitlines() if line.startswith("| ") and render.md(HOSTILE) in line]
    assert len(re.findall(r"(?<!\\)\|", row)) == 9  # a '|' in a value never adds a cell


# -- determinism -----------------------------------------------------------------------

def test_same_evidence_same_report(db, fake, monkeypatch):
    device(db)
    inventory(db)
    apk(db, fake, rich_apk(monkeypatch))
    for fmt in reporting.FORMATS:
        assert generate(db, fmt)[1] == generate(db, fmt)[1]
        later = generate(db, fmt, REPORT_AT + timedelta(days=1))[1]
        diff = [(a, b) for a, b in zip(generate(db, fmt)[1].splitlines(), later.splitlines())
                if a != b]
        assert len(diff) == 1 and "Report generated at" in diff[0][0]


# -- read-only, offline -----------------------------------------------------------------

def snapshot(*roots):
    return {p: hashlib.sha256(p.read_bytes()).hexdigest()
            for root in roots for p in ([root] if root.is_file() else root.rglob("*"))
            if p.is_file()}


def test_nothing_is_contacted_or_modified(db, fake, monkeypatch, isolated_data_dir, capsys):
    device(db)
    inventory(db)
    apk(db, fake, rich_apk(monkeypatch))
    before = snapshot(isolated_data_dir, db)

    def forbidden(*a, **k):
        raise AssertionError("report generation must not run processes or use the network")
    monkeypatch.setattr(adb.subprocess, "run", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    for fmt in reporting.FORMATS:
        assert cli.main(["report", "T001", "--db", str(db), "--format", fmt]) == 0
    after = snapshot(isolated_data_dir, db)
    new = set(after) - set(before)
    assert {k: after[k] for k in before} == before  # evidence and database unchanged
    assert len(new) == 2 and all(p.parent.parent.name == "reports" for p in new)


def test_due_expiry_is_not_written_by_a_report(db, fake):
    device(db)
    with TargetStore(db) as s:
        audit = len(s.audit_entries(limit=None))
    md = generate(db, now=NOW + timedelta(days=30))[1]
    assert "The recorded expiry time has passed as of report generation." in md
    with TargetStore(db) as s:  # the report recorded no expiry transition and no audit entry
        assert len(s.audit_entries(limit=None)) == audit
        assert s.recorded("T001").status.value == "authorized"


def test_readonly_store_refuses_writes(db):
    with TargetStore(db, readonly=True) as s:
        with pytest.raises(Exception, match="readonly"):
            s.record_audit(NOW, "T001", "X", "ok", "x")


# -- CLI -------------------------------------------------------------------------------

@pytest.fixture
def ready(db, fake, monkeypatch):
    device(db)
    inventory(db)
    apk(db, fake, rich_apk(monkeypatch))
    return str(db)


@pytest.mark.parametrize("args, suffix", [([], ".md"), (["--format", "markdown"], ".md"),
                                          (["--format", "html"], ".html")])
def test_cli_report(ready, capsys, isolated_data_dir, args, suffix):
    assert cli.main(["report", "T001", "--db", ready, *args]) == 0
    out = capsys.readouterr().out
    [path] = (isolated_data_dir / "reports" / "T001").iterdir()
    assert path.suffix == suffix and f"Report written to {path}" in out
    assert "Evidence: 3 VERIFIED" in out
    body = path.read_text(encoding="utf-8")
    assert "Android Security Assessment Report" in body and "SM-T220" in body


def test_cli_output_path(ready, tmp_path, capsys, isolated_data_dir):
    out = tmp_path / "r.html"
    assert cli.main(["report", "t1", "--db", ready, "--format", "html", "--output", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert cli.main(["report", "T001", "--db", ready, "--output", str(out)]) == cli.EXIT_ERROR
    assert "exists" in capsys.readouterr().err  # never overwrites
    inside = evidence_dir(isolated_data_dir) / "r.md"
    assert cli.main(["report", "T001", "--db", ready, "--output", str(inside)]) == cli.EXIT_ERROR
    assert "inside the evidence directory" in capsys.readouterr().err and not inside.exists()


def test_cli_warns_about_unverified_evidence(ready, capsys, isolated_data_dir):
    rewrite(only(isolated_data_dir, "device-info"), lambda d: d["record"].update(status="x"))
    assert cli.main(["report", "T001", "--db", ready]) == 0
    captured = capsys.readouterr()
    assert "1 HASH MISMATCH" in captured.out and "HASH MISMATCH" in captured.err


def test_cli_errors(db, tmp_path, capsys):
    assert cli.main(["report", "T009", "--db", str(db)]) == cli.EXIT_ERROR
    assert "not found" in capsys.readouterr().err
    assert cli.main(["report", "T001", "--db", str(tmp_path / "none.sqlite")]) == cli.EXIT_ERROR
    assert "no target database" in capsys.readouterr().err
    assert not (tmp_path / "none.sqlite").exists()
    with pytest.raises(SystemExit):
        cli.main(["report", "T001", "--format", "pdf"])
