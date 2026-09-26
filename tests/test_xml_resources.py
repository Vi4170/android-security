import hashlib
import struct

import pytest

from android_security_lab import cli
from android_security_lab.acquisition.apk import analyze_apk
from android_security_lab.analysis import manifest as mf
from android_security_lab.analysis.manifest import ApkError, parse_apk, parse_axml
from android_security_lab.device import adb
from android_security_lab.evidence import Evidence
from test_apk import (  # noqa: F401
    PKG, FakeApk, apk_session, axml, cli_env, el, make_apk, ready, store, write,
)
from test_resources import (
    BACKUP, PATHS, RULES, TYPES, XML_AT, XML_FILES, package, ref_apk, table, type_chunk,
)

DER, BAK = "@0x7f020000", "@0x7f020001"  # @xml/data_extraction_rules, @xml/backup_rules


def sha(data):
    return hashlib.sha256(data).hexdigest()


def xml_of(tmp_path, apk):
    result = parse_apk(write(tmp_path, apk))
    return result["xml_resources"], result["warnings"]


def patch(data, fmt, offset, *values):
    buf = bytearray(data)
    struct.pack_into(fmt, buf, offset, *values)
    return bytes(buf)


# -- lookup -------------------------------------------------------------------

def test_resolved_xml_resources_are_located_parsed_and_hashed(tmp_path):
    xml, warnings = xml_of(tmp_path, ref_apk())
    assert warnings == []
    config = xml[DER]["files"][0].pop("configuration")
    assert xml[DER] == {
        "reference": "@xml/data_extraction_rules", "status": "complete", "errors": [],
        "referenced_by": ["application.dataExtractionRules"],
        "files": [{"member": "res/xml/data_extraction_rules.xml", "size": len(RULES),
                   "sha256": sha(RULES), "format": "binary-xml", "status": "complete",
                   "root": "data-extraction-rules", "elements": 2,
                   "purpose": "data-extraction-rules", "warnings": [], "errors": []}]}
    assert config["status"] == "complete" and config["sections"][0]["section"] == "cloud-backup"
    assert xml[BAK]["files"][0]["root"] == "full-backup-content"
    assert xml[BAK]["files"][0]["sha256"] == sha(BACKUP)
    assert "@0x7f050000" not in xml  # unresolved references are never looked up


def test_member_named_by_table_is_missing(tmp_path):
    xml, warnings = xml_of(tmp_path, ref_apk(xml=XML_FILES[:1]))
    assert xml[DER]["status"] == "complete"
    assert xml[BAK]["status"] == "missing"
    assert xml[BAK]["files"][0]["errors"] == ["no such member in the APK"]
    assert warnings == ["XML resource @xml/backup_rules (@0x7f020001): missing"]


def test_table_gives_no_file(tmp_path):
    no_string = patch(table(package(0x7F, PKG, TYPES)), "<B", XML_AT + 84 + 8 + 8 + 3, 0x10)
    xml, warnings = xml_of(tmp_path, ref_apk(arsc=no_string))
    assert xml[DER] == {"reference": "@xml/data_extraction_rules", "status": "missing",
                        "files": [], "referenced_by": ["application.dataExtractionRules"],
                        "errors": ["the resource table gives no file"]}
    assert "(@0x7f020000): missing" in warnings[0]


def test_table_file_value_out_of_range(tmp_path):
    bad = patch(table(package(0x7F, PKG, TYPES)), "<I", XML_AT + 84 + 8 + 8 + 4, 99)
    xml, _ = xml_of(tmp_path, ref_apk(arsc=bad))
    assert xml[DER]["status"] == "malformed"
    assert "string index 99 out of range" in xml[DER]["errors"][0]
    assert xml[BAK]["status"] == "complete"  # independent resources still examined


@pytest.mark.parametrize("name", [
    "../../evil.xml", "/etc/passwd", "res\\xml\\x.xml", "C:/x.xml", "res/xml/\x07.xml",
    "res/../../x.xml", "r" * 1100,
])
def test_unsafe_member_names_are_never_looked_up(tmp_path, name, monkeypatch):
    looked_up = []
    real = mf._read_member
    monkeypatch.setattr(mf, "_read_member",
                        lambda zf, infos, n, limit: looked_up.append(n) or real(zf, infos, n, limit))
    arsc = table(package(0x7F, PKG, TYPES), paths=[name, PATHS[1]])
    xml, _ = xml_of(tmp_path, ref_apk(arsc=arsc, xml=XML_FILES + [(name[:200], RULES)]))
    f = xml[DER]["files"][0]
    assert xml[DER]["status"] == "malformed" and "unsafe" in f["errors"][0]
    assert f["member"].isascii() and f["member"].isprintable() and len(f["member"]) <= 120
    assert f["sha256"] is None
    assert name not in looked_up and looked_up.count(PATHS[1]) == 1


def test_huge_file_name_is_refused_before_decoding(tmp_path, monkeypatch):
    arsc = table(package(0x7F, PKG, TYPES), paths=["r" * 5000, PATHS[1]])
    xml, _ = xml_of(tmp_path, ref_apk(arsc=arsc))
    assert xml[DER]["status"] == "malformed"
    assert "string longer than 4096 bytes" in xml[DER]["errors"][0]
    assert xml[BAK]["status"] == "complete"


def test_duplicate_member(tmp_path):
    xml, _ = xml_of(tmp_path, ref_apk(extra=[(PATHS[0], RULES)]))
    assert xml[DER]["status"] == "malformed"
    assert "more than one res/xml/data_extraction_rules.xml entry" in xml[DER]["files"][0]["errors"][0]


def test_directory_member(tmp_path):
    arsc = table(package(0x7F, PKG, TYPES), paths=["res/xml/dir/", PATHS[1]])
    xml, _ = xml_of(tmp_path, ref_apk(arsc=arsc, extra=[("res/xml/dir/", b"")]))
    assert "directory entry" in xml[DER]["files"][0]["errors"][0]


def test_each_configuration_file_is_examined(tmp_path):
    # a second configuration of type 2 (xml) gives entry 0 another file: both reported
    arsc = table(package(0x7F, PKG, TYPES, extra=type_chunk(2, {0: 0}, values={0: 1})))
    xml, _ = xml_of(tmp_path, ref_apk(arsc=arsc))
    assert [f["member"] for f in xml[DER]["files"]] == PATHS
    assert xml[DER]["status"] == "complete"


# -- formats ------------------------------------------------------------------

@pytest.mark.parametrize("data, fmt", [
    (b'<?xml version="1.0"?><data-extraction-rules/>', "text-xml"),
    (b'\xef\xbb\xbf\n  <data-extraction-rules/>', "text-xml"),
    (b"\x89PNG\r\n\x1a\n", "unknown"),
    (b"", "unknown"),
])
def test_non_binary_xml_is_hashed_but_not_parsed(tmp_path, data, fmt):
    xml, _ = xml_of(tmp_path, ref_apk(xml=[(PATHS[0], data), XML_FILES[1]]))
    f = xml[DER]["files"][0]
    assert (f["format"], f["status"], f["sha256"], f["size"]) == (fmt, "unsupported", sha(data), len(data))
    assert f["root"] is None and xml[DER]["status"] == "unsupported"


ATTRS = axml(el("full-backup-content", {}, el("include", {"domain": "file", "path": "."})))


def find_chunk(data, ctype):
    off = 8
    while off < len(data):
        t, _h, size = struct.unpack_from("<HHI", data, off)
        if t == ctype:
            return off
        off += size
    raise AssertionError


START = find_chunk(ATTRS, 0x0102) + len(struct.pack("<HHIII", 0, 0, 0, 0, 0)) - 16  # first element
INCLUDE = START + struct.unpack_from("<I", ATTRS, START + 4)[0]  # the <include> element


@pytest.mark.parametrize("data, error", [
    (RULES[:7], "too short to be binary XML"),
    (RULES[:60], "truncated"),
    (b"\x03\x00\x08\x00" + struct.pack("<I", 8), "no complete root"),  # no string pool, no root
    (patch(RULES, "<I", 8 + 28, 0xFFFFFF), "string offset outside"),
    (patch(RULES, "<I", 8 + 4, 3), "malformed chunk"),  # string pool chunk size < header
    (patch(ATTRS, "<H", INCLUDE + 24, 0xFFFF), "attributes run past"),
    (patch(ATTRS, "<H", INCLUDE + 26, 4), "attributes run past"),
    (patch(ATTRS, "<H", INCLUDE + 28, 2000), "more than 1024 attributes"),
    (patch(ATTRS, "<I", INCLUDE + 20, 0xFFFF), "string index 65535 out of range"),
    (patch(ATTRS, "<I", INCLUDE + 4, 0xFFFFFF), "malformed chunk"),  # element size
], ids=["short", "truncated", "empty", "pool-offset", "pool-size", "attr-start", "attr-size",
        "attr-count", "element-name", "element-size"])
def test_malformed_binary_xml(tmp_path, data, error):
    xml, warnings = xml_of(tmp_path, ref_apk(xml=[(PATHS[0], data), XML_FILES[1]]))
    f = xml[DER]["files"][0]
    assert f["status"] == "malformed" and error in f["errors"][0], f["errors"]
    assert f["errors"][0].startswith("res/xml/data_extraction_rules.xml")  # labelled correctly
    assert f["sha256"] == sha(data) and f["root"] is None
    assert xml[BAK]["status"] == "complete"
    assert any("malformed" in w for w in warnings)


# -- limits ---------------------------------------------------------------------

def test_member_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(mf, "MAX_XML", 10)
    xml, _ = xml_of(tmp_path, ref_apk())
    assert "larger than 10 bytes" in xml[DER]["files"][0]["errors"][0]


def test_decompression_limit_holds_for_a_bomb(tmp_path):
    bomb = b"\x03\x00" + b"\0" * (mf.MAX_XML + 10)  # compresses to a few KB
    xml, _ = xml_of(tmp_path, ref_apk(xml=[(PATHS[0], bomb), XML_FILES[1]]))
    assert "larger than 1048576 bytes" in xml[DER]["files"][0]["errors"][0]


def test_total_read_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(mf, "MAX_XML_TOTAL", len(RULES) + 5)
    xml, _ = xml_of(tmp_path, ref_apk())
    assert xml[DER]["status"] == "complete"
    assert "larger than 5 bytes" in xml[BAK]["files"][0]["errors"][0]


def test_resource_count_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(mf, "MAX_XML_RESOURCES", 1)
    xml, warnings = xml_of(tmp_path, ref_apk())
    assert list(xml) == [DER] and "only the first 1 of 2 XML resources" in warnings[0]


def nested(depth):
    node = el("leaf")
    for _ in range(depth):
        node = el("n", {}, node)
    return axml(node)


def test_depth_element_and_text_limits(tmp_path, monkeypatch):
    s = "A" * 4000
    data = struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0"
    head = 28 + 4 * 1200
    pool = (struct.pack("<HHIIIIII", 1, 28, head + len(data), 1200, 0, 0, head, 0)
            + struct.pack("<1200I", *[0] * 1200) + data)
    text_bomb = struct.pack("<HHI", 3, 8, 8 + len(pool)) + pool
    cases = [(nested(mf.MAX_DEPTH + 1), "depth"), (text_bomb, "too much data")]
    for data, error in cases:
        xml, _ = xml_of(tmp_path, ref_apk(xml=[(PATHS[0], data), XML_FILES[1]]))
        assert error in xml[DER]["files"][0]["errors"][0]
    many = axml(el("data-extraction-rules", {}, *[el("include") for _ in range(10)]))
    monkeypatch.setattr(mf, "MAX_ELEMENTS", 5)  # the manifest (3 elements) still fits
    xml, _ = xml_of(tmp_path, ref_apk(xml=[(PATHS[0], many), XML_FILES[1]]))
    assert "element count" in xml[DER]["files"][0]["errors"][0]


def test_attribute_limit_in_parser():
    root = el("x", {f"a{i}": "v" for i in range(mf.MAX_ATTRIBUTES + 1)})
    with pytest.raises(ApkError, match="more than 1024 attributes"):
        parse_axml(axml(root), name="res/xml/x.xml")


# -- isolation -------------------------------------------------------------------

def test_only_the_apk_itself_is_opened(tmp_path, monkeypatch):
    apk = write(tmp_path, ref_apk())
    opened, real = [], mf.zipfile.ZipFile
    monkeypatch.setattr(mf.zipfile, "ZipFile", lambda f, *a, **k: opened.append(f) or real(f, *a, **k))
    before = set(tmp_path.rglob("*"))
    parse_apk(apk)
    assert set(map(str, opened)) == {str(apk)}
    assert set(tmp_path.rglob("*")) == before  # nothing extracted or written


# -- evidence ---------------------------------------------------------------------

@pytest.fixture
def fake(monkeypatch):
    f = FakeApk()
    monkeypatch.setattr(adb.subprocess, "run", f)
    return f


def test_evidence(store, fake):
    ready(store, fake)
    fake.apk = ref_apk()
    a = analyze_apk(apk_session(store), PKG, keep=False)
    assert a.record["schema"] == 5 and a.record["status"] == "complete"
    assert a.record["xml_resources"][DER]["files"][0]["sha256"] == sha(RULES)
    b = analyze_apk(apk_session(store), PKG, keep=False)
    assert b.sha256 == a.sha256 and b.record == a.record
    assert Evidence.create(a.kind, "T001", dict(reversed(list(a.record.items())))).sha256 == a.sha256
    changed = axml(el("data-extraction-rules", {}, el("device-transfer")))
    fake.apk = ref_apk(xml=[(PATHS[0], changed), XML_FILES[1]])
    c = analyze_apk(apk_session(store), PKG, keep=False).record
    assert c["xml_resources"][DER]["files"][0]["sha256"] == sha(changed) != sha(RULES)
    fake.apk = ref_apk(xml=XML_FILES[:1])
    d = analyze_apk(apk_session(store), PKG, keep=False).record
    assert d["status"] == "partial"
    assert "XML resource @xml/backup_rules (@0x7f020001): missing" in d["warnings"]
    assert d["resources"]["references"]["@0x7f050000"]["status"] == "unresolved"
    reasons = " ".join(e["reason"] for e in store.audit_entries())
    assert "data-extraction-rules" not in reasons and "res/xml" not in reasons


def test_cli(cli_env, fake, capsys):
    fake.apk = ref_apk(xml=XML_FILES[:1])
    capsys.readouterr()
    assert cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env, "--no-save"]) == 0
    out = capsys.readouterr().out
    assert (f"xml         @xml/data_extraction_rules ({DER})  complete  "
            f"member=res/xml/data_extraction_rules.xml  sha256={sha(RULES)}") in out
    assert f"xml         @xml/backup_rules ({BAK})  missing" in out
    assert "WARNING: XML resource @xml/backup_rules (@0x7f020001): missing" in out
