import inspect
import json
import random
import re
import struct
from pathlib import Path

import pytest

from android_security_lab import cli
from android_security_lab.acquisition.apk import analyze_apk
from android_security_lab.analysis import manifest as mf
from android_security_lab.analysis import resources as rs
from android_security_lab.analysis.resources import (
    FLAG_OFFSET16,
    FLAG_SPARSE,
    ApkError,
    parse_table,
    references,
    resolve_references,
)
from android_security_lab.evidence import Evidence
from test_apk import (  # noqa: F401
    MANIFEST, PKG, FakeApk, apk_session, axml, cli_env, el, make_apk, ready, store, write,
)
from android_security_lab.device import adb

# -- a minimal resources.arsc writer (test input only) ---------------------------------

CONFIG = struct.pack("<I", 64) + b"\0" * 60


def pool(strings, utf8=True):
    data, offsets = b"", []
    for s in strings:
        offsets.append(len(data))
        units = len(s.encode("utf-16-le")) // 2
        if utf8:
            raw = s.encode()
            length = lambda n: bytes([n]) if n < 128 else bytes([0x80 | n >> 8, n & 0xFF])  # noqa: E731
            data += length(units) + length(len(raw)) + raw + b"\0"
        else:
            data += struct.pack("<H", units) + s.encode("utf-16-le") + b"\0\0"
    data += b"\0" * (-len(data) % 4)
    head = 28 + 4 * len(strings)
    return (struct.pack("<HHIIIIII", 1, 28, head + len(data), len(strings), 0,
                        0x100 if utf8 else 0, head, 0)
            + struct.pack(f"<{len(strings)}I", *offsets) + data)


def type_chunk(tid, entries, flags=0, compact=False, values=None):
    """entries: {entry index: key index}; values: {entry index: global string index}"""
    values = values or {}
    sparse, off16 = flags & FLAG_SPARSE, flags & FLAG_OFFSET16
    count = len(entries) if sparse else (max(entries) + 1 if entries else 0)
    blobs, offsets = b"", {}
    for i in sorted(entries):
        offsets[i] = len(blobs)
        if compact:
            blobs += struct.pack("<HHI", entries[i], 0x0308, values.get(i, 0))  # string
        else:
            blobs += (struct.pack("<HHI", 8, 0, entries[i])
                      + struct.pack("<HBBI", 8, 0, 3, values.get(i, 0)))
    if sparse:
        index = b"".join(struct.pack("<HH", i, offsets[i] // 4) for i in sorted(entries))
    elif off16:
        index = b"".join(struct.pack("<H", offsets[i] // 4 if i in offsets else 0xFFFF)
                         for i in range(count))
    else:
        index = b"".join(struct.pack("<I", offsets.get(i, 0xFFFFFFFF)) for i in range(count))
    index += b"\0" * (-len(index) % 4)
    start = 84 + len(index)
    return (struct.pack("<HHIBBHII", 0x0201, 84, start + len(blobs), tid, flags, 0, count, start)
            + CONFIG + index + blobs)


def package(pid, name, types, utf8=True, extra=b"", **type_kw):
    """types: {type name: {entry index: key name}}"""
    names = list(types)
    keys = list(dict.fromkeys(k for t in types.values() for k in t.values()))
    tpool, kpool = pool(names, utf8), pool(keys, utf8)
    chunks = b"".join(
        type_chunk(ti, {i: keys.index(k) for i, k in types[tn].items()},
                   values={i: PATHS.index(f"res/{tn}/{k}.xml") for i, k in types[tn].items()
                           if f"res/{tn}/{k}.xml" in PATHS}, **type_kw)
        for ti, tn in enumerate(names, 1)) + extra
    head = (struct.pack("<HHII", 0x0200, 288, 288 + len(tpool) + len(kpool) + len(chunks), pid)
            + name.encode("utf-16-le")[:254].ljust(256, b"\0")
            + struct.pack("<IIIII", 288, len(names), 288 + len(tpool), len(keys), 0))
    return head + tpool + kpool + chunks


PATHS = ["res/xml/data_extraction_rules.xml", "res/xml/backup_rules.xml"]  # value pool


def table(*packages, paths=PATHS):
    body = pool(paths) + b"".join(packages)
    return struct.pack("<HHII", 2, 12, 12 + len(body), len(packages)) + body


TYPES = {"attr": {}, "xml": {0: "data_extraction_rules", 1: "backup_rules"},
         "string": {0: "app_name"}}
APP = package(0x7F, PKG, TYPES)
TABLE = table(APP)


# -- valid tables ---------------------------------------------------------------

def test_resolves_names_from_the_table():
    t = parse_table(TABLE)
    assert t.packages == {0x7F: PKG}
    assert t.resolve(0x7F020001) == {
        "id": "@0x7f020001", "status": "resolved", "package": PKG, "type": "xml",
        "name": "backup_rules", "reference": "@xml/backup_rules"}
    assert t.resolve(0x7F020000)["reference"] == "@xml/data_extraction_rules"
    assert t.resolve(0x7F030000)["reference"] == "@string/app_name"


def test_one_package_one_type_one_entry():
    t = parse_table(table(package(0x7F, "a.b", {"xml": {0: "only"}})))
    assert t.names == {0x7F010000: ("xml", "only")}


@pytest.mark.parametrize("kw", [{}, {"flags": FLAG_OFFSET16}, {"flags": FLAG_SPARSE},
                                {"compact": True}, {"utf8": False},
                                {"flags": FLAG_SPARSE, "compact": True}])
def test_table_variants_resolve_the_same(kw):
    assert parse_table(table(package(0x7F, PKG, TYPES, **kw))).names == parse_table(TABLE).names


@pytest.mark.parametrize("utf8", [True, False])
def test_unicode_names(utf8):
    t = parse_table(table(package(0x7F, "com.exämple", {"xml": {0: "régles_配置"}},
                                  utf8=utf8)))
    assert t.resolve(0x7F010000)["name"] == "régles_配置"
    assert t.packages[0x7F] == "com.exämple"


def test_multiple_packages():
    t = parse_table(table(APP, package(0x80, "com.example.feature", {"layout": {0: "screen"}})))
    assert t.resolve(0x80010000)["reference"] == "@layout/screen"
    assert t.resolve(0x80010000)["package"] == "com.example.feature"
    assert t.resolve(0x7F020001)["package"] == PKG


@pytest.mark.parametrize("flags", [0, FLAG_OFFSET16])
def test_holes_in_the_entry_table_are_unresolved(flags):
    t = parse_table(table(package(0x7F, PKG, {"xml": {2: "third"}}, flags=flags)))
    assert t.resolve(0x7F010002)["status"] == "resolved"
    assert t.resolve(0x7F010000) == {"id": "@0x7f010000", "status": "unresolved",
                                     "reason": "not in the resource table"}


@pytest.mark.parametrize("res_id", [0x7F020009, 0x7F090000, 0x7E020001, 0x01010003])
def test_unknown_ids_stay_unresolved_never_guessed(res_id):
    r = parse_table(TABLE).resolve(res_id)
    assert r == {"id": f"@0x{res_id:08x}", "status": "unresolved",
                 "reason": "not in the resource table"}


@pytest.mark.parametrize("res_id", [0, -1, 1 << 32, 0x7F000001, True, "0x7f020001", None, 1.5])
def test_invalid_ids(res_id):
    r = parse_table(TABLE).resolve(res_id)
    assert r["status"] == "invalid" and "name" not in r


def test_conflicting_configurations_are_unresolved():
    # two configurations of type 1 name entry 0 differently: which is right is unknowable
    keys = ["alpha", "beta"]
    body = (type_chunk(1, {0: 0, 1: 1}) + type_chunk(1, {0: 1, 1: 1}))
    tpool, kpool = pool(["xml"]), pool(keys)
    pkg = (struct.pack("<HHII", 0x0200, 288, 288 + len(tpool) + len(kpool) + len(body), 0x7F)
           + b"\0" * 256 + struct.pack("<IIIII", 288, 1, 288 + len(tpool), 2, 0) + tpool + kpool + body)
    t = parse_table(table(pkg))
    assert t.resolve(0x7F010000)["status"] == "unresolved"
    assert "inconsistently" in t.resolve(0x7F010000)["reason"]
    assert t.resolve(0x7F010001)["reference"] == "@xml/beta"  # same name in both: fine
    assert t.resolve(0x7F010001)["package"] == ""  # unnamed package kept as given


def test_duplicate_package_id_is_refused():
    with pytest.raises(ApkError, match="appears twice"):
        parse_table(table(APP, APP))


def test_unknown_chunks_are_skipped():
    spec = struct.pack("<HHI", 0x0202, 16, 16) + b"\0" * 8  # a type-spec chunk
    assert parse_table(table(package(0x7F, PKG, TYPES, extra=spec))).names == parse_table(TABLE).names


# -- malformed tables ------------------------------------------------------------

def patch(data, fmt, offset, *values):
    buf = bytearray(data)
    struct.pack_into(fmt, buf, offset, *values)
    return bytes(buf)


PKG_AT = 12 + len(pool(PATHS))
TPOOL_AT = PKG_AT + 288
KPOOL_AT = TPOOL_AT + len(pool(list(TYPES)))
TYPES_AT = KPOOL_AT + len(pool(["data_extraction_rules", "backup_rules", "app_name"]))
XML_AT = TYPES_AT + len(type_chunk(1, {}))  # the "xml" type chunk


@pytest.mark.parametrize("data, error", [
    (b"", "truncated chunk header"),
    (b"\x02\x00\x0c\x00", "truncated chunk header"),
    (patch(TABLE, "<H", 0, 0x0003), "not an Android resource table"),
    (patch(TABLE, "<H", 2, 8), "not an Android resource table"),
    (patch(TABLE, "<I", 4, len(TABLE) + 1), "malformed chunk"),
    (patch(TABLE, "<I", PKG_AT + 4, 0xFFFFFFF0), "malformed chunk"),  # package size
    (patch(TABLE, "<I", PKG_AT + 4, 12), "malformed chunk"),  # size < header
    (patch(TABLE, "<H", PKG_AT + 2, 200), "package header too small"),
    (patch(TABLE, "<I", PKG_AT + 8, 0x100), "package id 256 out of range"),
    (patch(TABLE, "<I", PKG_AT + 268, 0x7FFFFFFF), "string pool offset outside"),
    (patch(TABLE, "<I", PKG_AT + 276, 4), "string pool offset outside"),  # inside the header
    (patch(TABLE, "<I", KPOOL_AT + 8, 0x7FFFFFFF), "string pool count exceeds"),
    (patch(TABLE, "<I", KPOOL_AT + 28, 0xFFFF0000), "string offset outside"),
    (patch(TABLE, "<B", KPOOL_AT + 28 + 12 + 1, 0x7F), "string runs past"),  # utf-8 length
    (patch(TABLE, "<H", KPOOL_AT, 0x0200), "expected a string pool"),
    (patch(TABLE, "<B", XML_AT + 8, 0), "type id 0 has no type name"),
    (patch(TABLE, "<B", XML_AT + 8, 9), "type id 9 has no type name"),
    (patch(TABLE, "<B", XML_AT + 9, 0x04), "unsupported type chunk flags"),
    (patch(TABLE, "<I", XML_AT + 12, 0x10001), "declares 65537 entries"),
    (patch(TABLE, "<I", XML_AT + 12, 0x1000), "entry table outside"),  # index overlaps entries
    (patch(TABLE, "<I", XML_AT + 16, 0xFFFF), "entry table outside"),  # entriesStart
    (patch(TABLE, "<I", XML_AT + 84, 0x7FFFFFF0), "entry outside its type chunk"),
    (patch(TABLE, "<I", XML_AT + 84 + 8 + 4, 99), "key 99 out of range"),
    (patch(TABLE, "<H", XML_AT + 84 + 8, 4), "entry too small"),
], ids=lambda v: v if isinstance(v, str) else None)
def test_malformed_tables_are_refused(data, error):
    with pytest.raises(ApkError, match=error):
        parse_table(data)


def test_every_truncation_is_refused():
    for cut in range(len(TABLE)):
        with pytest.raises(ApkError):
            parse_table(TABLE[:cut])


def test_limits(monkeypatch):
    monkeypatch.setattr(rs, "MAX_ENTRIES", 2)
    with pytest.raises(ApkError, match="more than 2 resource entries"):
        parse_table(TABLE)
    monkeypatch.setattr(rs, "MAX_ENTRIES", 1_000_000)
    monkeypatch.setattr(rs, "MAX_PACKAGES", 1)
    with pytest.raises(ApkError, match="more than 1 packages"):
        parse_table(table(APP, package(0x80, "b.c", {"xml": {0: "x"}})))
    monkeypatch.setattr(rs, "MAX_PACKAGES", 256)
    monkeypatch.setattr(rs, "MAX_POOL_TEXT", 10)
    with pytest.raises(ApkError, match="too much data"):
        parse_table(TABLE)


def test_string_count_limit_checked_before_unpacking(monkeypatch):
    monkeypatch.setattr(rs, "MAX_STRINGS", 2)  # the key pool holds 3
    with pytest.raises(ApkError, match="more than 2 strings"):
        parse_table(TABLE)


def test_entry_slot_budget_counts_empty_slots(monkeypatch):
    holes = table(package(0x7F, PKG, {"xml": {5000: "late"}}))  # 5000 empty slots, 1 name
    monkeypatch.setattr(rs, "MAX_SLOTS", 4000)
    with pytest.raises(ApkError, match="more than 4000 entry slots"):
        parse_table(holes)
    monkeypatch.setattr(rs, "MAX_SLOTS", 5001)
    assert parse_table(holes).resolve(0x7F011388)["reference"] == "@xml/late"


def test_fuzzed_tables_fail_cleanly():
    rng = random.Random(6)
    for _ in range(3000):
        data = bytearray(TABLE)
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            t = parse_table(bytes(data))
        except ApkError:
            continue
        for res_id in (0x7F020000, 0x7F020001, 0x7F030000, 0x7F010000):
            json.dumps(t.resolve(res_id))


# -- references and the evidence section ----------------------------------------------

def test_references_are_found_anywhere_in_findings():
    findings = {"flags": {"a": "@0x7f020001", "b": True, "c": "@0x7f02000"},
                "components": {"x": [{"exported": "@0x7f050000", "name": "@0x7f020001z"}]}}
    assert references(findings) == {"@0x7f020001", "@0x7f050000"}


@pytest.mark.parametrize("data, error, status", [
    (None, None, "missing"),
    (b"junk", None, "failed"),
    (None, "APK has more than one resources.arsc entry", "failed"),
])
def test_unusable_tables_leave_everything_unresolved(data, error, status):
    warnings = []
    out, parsed = resolve_references({"flags": {"x": "@0x7f020001"}}, data, error, warnings)
    assert parsed is None
    assert out["table"]["status"] == status
    assert out["references"] == {"@0x7f020001": {"id": "@0x7f020001", "status": "unresolved",
                                                 "reason": f"resource table {status}"}}
    assert bool(warnings) is (status == "failed")


def test_reader_is_bytes_only():
    assert list(inspect.signature(parse_table).parameters) == ["buf"]
    source = Path(rs.__file__).read_text(encoding="utf-8")
    assert not re.search(r"\b(open|subprocess|socket|urllib|requests|os|pathlib|Path|zipfile)\b",
                         source.split('"""', 2)[2])  # code only, not the docstring


# -- APK integration ------------------------------------------------------------

REF_MANIFEST = el("manifest", {"package": PKG, "android:versionCode": 42},
                  el("uses-sdk", {"android:targetSdkVersion": 33}),
                  el("application", {"android:dataExtractionRules": "@0x7f020000",
                                     "android:fullBackupContent": "@0x7f020001",
                                     "android:allowBackup": "@0x7f050000"}))


RULES = axml(el("data-extraction-rules", {}, el("cloud-backup")))
BACKUP = axml(el("full-backup-content"))
XML_FILES = [("res/xml/data_extraction_rules.xml", RULES), ("res/xml/backup_rules.xml", BACKUP)]


def ref_apk(arsc=TABLE, xml=XML_FILES, **kw):
    extra = [("resources.arsc", arsc)] if arsc is not None else []
    return make_apk(axml(REF_MANIFEST), extra=extra + list(xml) + kw.get("extra", []))


def test_apk_references_resolved(tmp_path):
    r = mf.parse_apk(write(tmp_path, ref_apk()))
    assert r["flags"]["dataExtractionRules"] == "@0x7f020000"  # raw value kept
    res = r["resources"]
    assert res["table"] == {"status": "parsed", "packages": {"0x7f": PKG}, "entries": 3,
                            "conflicts": 0}
    assert res["references"]["@0x7f020000"]["reference"] == "@xml/data_extraction_rules"
    assert res["references"]["@0x7f020001"]["reference"] == "@xml/backup_rules"
    assert res["references"]["@0x7f050000"] == {"id": "@0x7f050000", "status": "unresolved",
                                                "reason": "not in the resource table"}
    assert r["warnings"] == []


def test_apk_without_table(tmp_path):
    r = mf.parse_apk(write(tmp_path, ref_apk(arsc=None)))
    assert r["resources"]["table"] == {"status": "missing"}
    assert {v["status"] for v in r["resources"]["references"].values()} == {"unresolved"}
    assert r["warnings"] == []


@pytest.mark.parametrize("apk, error", [
    (lambda: ref_apk(arsc=b"garbage"), "not an Android resource table|truncated|malformed"),
    (lambda: ref_apk(extra=[("resources.arsc", TABLE)]), "more than one resources.arsc"),
])
def test_apk_with_unusable_table_still_analysed(tmp_path, apk, error):
    r = mf.parse_apk(write(tmp_path, apk()))
    assert r["resources"]["table"]["status"] == "failed"
    assert re.search(error, r["resources"]["table"]["error"])
    assert r["warnings"][0].startswith("resources.arsc not used")
    assert r["manifest"]["package"] == PKG


def test_oversized_table(tmp_path, monkeypatch):
    monkeypatch.setattr(mf, "MAX_TABLE", 100)
    r = mf.parse_apk(write(tmp_path, ref_apk()))
    assert "larger than 100 bytes" in r["resources"]["table"]["error"]


def test_table_decompression_bound(tmp_path, monkeypatch):
    # a highly compressible "table" far larger than the limit is refused by declared size
    monkeypatch.setattr(mf, "MAX_TABLE", 1000)
    r = mf.parse_apk(write(tmp_path, ref_apk(arsc=b"\0" * 1_000_000)))
    assert "larger than 1000 bytes" in r["resources"]["table"]["error"]


@pytest.fixture
def fake(monkeypatch):
    f = FakeApk()
    monkeypatch.setattr(adb.subprocess, "run", f)
    return f


def test_evidence(store, fake):
    ready(store, fake)
    fake.apk = ref_apk()
    a = analyze_apk(apk_session(store), PKG, keep=False)
    r = a.record
    assert r["schema"] == 4 and r["status"] == "complete"
    assert r["resources"]["references"]["@0x7f020001"]["status"] == "resolved"
    assert r["resources"]["references"]["@0x7f050000"]["status"] == "unresolved"
    b = analyze_apk(apk_session(store), PKG, keep=False)
    assert b.sha256 == a.sha256 and b.record == a.record
    assert Evidence.create(a.kind, "T001", dict(reversed(list(r.items())))).sha256 == a.sha256
    fake.apk = ref_apk(arsc=table(package(0x7F, PKG, {"attr": {}, "xml": {0: "renamed"}})))
    c = analyze_apk(apk_session(store), PKG, keep=False)
    assert c.sha256 != a.sha256
    assert c.record["resources"]["references"]["@0x7f020000"]["reference"] == "@xml/renamed"
    fake.apk = ref_apk(arsc=b"junk")
    d = analyze_apk(apk_session(store), PKG, keep=False).record
    assert d["status"] == "partial" and d["warnings"][0].startswith("resources.arsc not used")
    assert d["resources"]["references"]["@0x7f020001"]["status"] == "unresolved"


def test_cli_shows_resolved_and_unresolved(cli_env, fake, capsys):
    fake.apk = ref_apk()
    capsys.readouterr()
    assert cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env, "--no-save"]) == 0
    out = capsys.readouterr().out
    assert "dataExtractionRules=@xml/data_extraction_rules (@0x7f020000)" in out
    assert "allowBackup=@0x7f050000 (unresolved)" in out
    assert "Resource table:     parsed, 3 references (2 resolved)" in out
