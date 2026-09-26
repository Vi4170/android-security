import re
from pathlib import Path

import pytest

from android_security_lab import cli
from android_security_lab.acquisition.apk import analyze_apk
from android_security_lab.analysis import backup_rules as br
from android_security_lab.analysis.backup_rules import interpret, purpose
from android_security_lab.analysis.manifest import parse_apk, parse_axml
from android_security_lab.device import adb
from android_security_lab.evidence import Evidence
from test_apk import (  # noqa: F401
    PKG, FakeApk, apk_session, axml, cli_env, el, ready, store, write,
)
from test_resources import PATHS, XML_FILES, ref_apk

DER, BAK = "@0x7f020000", "@0x7f020001"


def tree(root):
    """Through the real binary-XML writer and parser, as the analysis sees it."""
    return parse_axml(axml(root), name="res/xml/test.xml")


def D(value):
    return {"value": value, "source": "declared"}


ABSENT = {"value": None, "source": "not declared"}


def rule(kind, domain=None, path=None, **attrs):
    a = {**({"domain": domain} if domain is not None else {}),
         **({"path": path} if path is not None else {}), **attrs}
    return el(kind, a)


# -- backup rules (<full-backup-content>) ------------------------------------------

def test_backup_rules_as_declared():
    c = interpret(tree(el("full-backup-content", {},
                          rule("include", "file", "notes/"),
                          rule("exclude", "database", "secret.db"),
                          rule("include", "sharedpref"),
                          rule("exclude", "sharedpref", "device.xml"))))
    assert c["type"] == "backup-rules" and c["status"] == "complete"
    assert c["rule_count"] == 4 and c["warnings"] == [] and c["errors"] == []
    [section] = c["sections"]
    assert section["section"] == "full-backup-content" and section["attributes"] == {}
    assert [(r["rule"], r["domain"], r["path"]) for r in section["rules"]] == [
        ("include", D("file"), D("notes/")),
        ("exclude", D("database"), D("secret.db")),
        ("include", D("sharedpref"), ABSENT),  # no path declared: nothing assumed
        ("exclude", D("sharedpref"), D("device.xml"))]


@pytest.mark.parametrize("kind", ["include", "exclude"])
def test_single_rule(kind):
    [s] = interpret(tree(el("full-backup-content", {}, rule(kind, "root", "a")))) ["sections"]
    assert s["rules"] == [{"rule": kind, "domain": D("root"), "path": D("a"), "attributes": {},
                           "warnings": [], "errors": []}]


def test_empty_backup_rules():
    c = interpret(tree(el("full-backup-content")))
    assert c["status"] == "complete" and c["sections"][0]["rules"] == []


def test_declared_extra_attributes_are_kept_verbatim():
    c = interpret(tree(el("full-backup-content", {},
                          rule("include", "file", "x", requireFlags="clientSideEncryption"))))
    r = c["sections"][0]["rules"][0]
    assert r["attributes"] == {"requireFlags": "clientSideEncryption"} and r["warnings"] == []


@pytest.mark.parametrize("element, problem, kind", [
    (rule("include", path="x"), "missing required attribute domain", "errors"),
    (rule("include", 5, "x"), "domain is not a string: 5", "errors"),
    (rule("exclude", "file", 7), "path is not a string: 7", "errors"),
    (rule("include", "files", "x"), "unrecognized domain value 'files'", "warnings"),
    (rule("include", "file", "x", color="red"), "unrecognized attributes: ['color']", "warnings"),
    (el("include", {"domain": "file"}, el("path")), "1 unexpected nested element(s) ignored",
     "warnings"),
])
def test_malformed_rules_are_kept_and_flagged(element, problem, kind):
    c = interpret(tree(el("full-backup-content", {}, element, rule("exclude", "database", "d"))))
    first, second = c["sections"][0]["rules"]
    assert first[kind] == [problem] and c["status"] == "partial"
    assert second["errors"] == [] and second["warnings"] == []  # independent rule unaffected


def test_unresolved_reference_value_is_unknown_not_guessed():
    r = interpret(tree(el("full-backup-content", {},
                          rule("include", "file", "@0x7f0a0001"))))["sections"][0]["rules"][0]
    assert r["path"] == {"value": "@0x7f0a0001", "source": "unknown"}


def test_unsupported_elements_are_recorded():
    c = interpret(tree(el("full-backup-content", {}, el("cloud-backup"),
                          rule("include", "file", "x"), el("mystery", {"a": "b"}))))
    assert c["unsupported"] == [{"element": "cloud-backup", "parent": "full-backup-content"},
                                {"element": "mystery", "parent": "full-backup-content"}]
    assert len(c["sections"][0]["rules"]) == 1 and c["status"] == "partial"
    assert "unsupported element 'mystery' in <full-backup-content> (not interpreted)" in c["warnings"]


def test_duplicate_and_conflicting_rules():
    c = interpret(tree(el("full-backup-content", {},
                          rule("include", "file", "x"), rule("include", "file", "x"),
                          rule("exclude", "file", "x"))))
    rules = c["sections"][0]["rules"]
    assert len(rules) == 3  # all kept, as declared
    assert rules[1]["warnings"] == ["duplicate of an earlier rule in this section"]
    assert rules[2]["warnings"] == ["the same domain and path are also declared as include"]


def test_many_rules_are_bounded(monkeypatch):
    monkeypatch.setattr(br, "MAX_RULES", 5)
    monkeypatch.setattr(br, "MAX_UNSUPPORTED", 2)
    c = interpret(tree(el("full-backup-content", {},
                          *[rule("include", "file", f"p{i}") for i in range(12)],
                          *[el("x") for _ in range(4)])))
    assert c["rule_count"] == 12 and len(c["sections"][0]["rules"]) == 5
    assert c["unsupported_count"] == 4 and len(c["unsupported"]) == 2
    assert "7 rules beyond the first 5 were counted but not recorded" in c["warnings"]
    assert "only the first 2 unsupported elements are recorded" in c["warnings"]


def test_many_sections_are_bounded():
    c = interpret(tree(el("data-extraction-rules", {},
                          *[el("cloud-backup") for _ in range(br.MAX_SECTIONS + 30)])))
    assert len(c["sections"]) == br.MAX_SECTIONS
    assert "30 sections beyond the first 16 were not recorded" in c["warnings"]


# -- data-extraction rules ---------------------------------------------------------

DATA_EXTRACTION = el("data-extraction-rules", {},
                     el("cloud-backup", {"disableIfNoEncryptionCapabilities": "true"},
                        rule("include", "file", "docs/"),
                        rule("exclude", "database", "cache.db")),
                     el("device-transfer", {},
                        rule("include", "root"),
                        rule("exclude", "sharedpref", "token.xml")))


def test_data_extraction_sections_stay_separate():
    c = interpret(tree(DATA_EXTRACTION))
    assert c["type"] == "data-extraction-rules" and c["status"] == "complete"
    cloud, transfer = c["sections"]
    assert cloud["section"] == "cloud-backup"
    assert cloud["attributes"] == {"disableIfNoEncryptionCapabilities": "true"}
    assert [(r["rule"], r["domain"], r["path"]) for r in cloud["rules"]] == [
        ("include", D("file"), D("docs/")), ("exclude", D("database"), D("cache.db"))]
    assert transfer["section"] == "device-transfer" and transfer["attributes"] == {}
    assert [(r["rule"], r["domain"], r["path"]) for r in transfer["rules"]] == [
        ("include", D("root"), ABSENT), ("exclude", D("sharedpref"), D("token.xml"))]


@pytest.mark.parametrize("section", ["cloud-backup", "device-transfer"])
@pytest.mark.parametrize("kind", ["include", "exclude"])
def test_each_section_and_rule_kind(section, kind):
    c = interpret(tree(el("data-extraction-rules", {}, el(section, {}, rule(kind, "file", "a")))))
    [s] = c["sections"]
    assert s["section"] == section and s["rules"][0]["rule"] == kind


def test_same_rule_in_both_sections_is_not_a_conflict():
    c = interpret(tree(el("data-extraction-rules", {},
                          el("cloud-backup", {}, rule("include", "file", "x")),
                          el("device-transfer", {}, rule("exclude", "file", "x")))))
    assert c["status"] == "complete"  # different sections, declared separately


def test_conflicting_rules_within_a_section():
    c = interpret(tree(el("data-extraction-rules", {},
                          el("device-transfer", {}, rule("include", "database", "a.db"),
                             rule("exclude", "database", "a.db")))))
    assert c["sections"][0]["rules"][1]["warnings"] == [
        "the same domain and path are also declared as include"]


def test_data_extraction_malformed_and_unsupported():
    c = interpret(tree(el("data-extraction-rules", {"mode": "x"},
                          el("cloud-backup", {"future": "1"}, rule("include", path="p"),
                             el("mystery")),
                          el("cloud-backup"),
                          rule("include", "file", "x"),
                          el("device-transfer", {}, rule("exclude", "file", "y")))))
    assert c["status"] == "partial"
    assert [s["section"] for s in c["sections"]] == ["cloud-backup", "cloud-backup",
                                                     "device-transfer"]
    assert c["unsupported"] == [{"element": "include", "parent": "data-extraction-rules"},
                                {"element": "mystery", "parent": "cloud-backup"}]
    assert "<cloud-backup> is declared more than once" in c["warnings"]
    assert "unrecognized attributes on <data-extraction-rules>: ['mode']" in c["warnings"]
    assert "unrecognized attributes on <cloud-backup>: ['future']" in c["warnings"]
    assert c["sections"][0]["rules"][0]["errors"] == ["missing required attribute domain"]
    assert c["sections"][2]["rules"][0]["errors"] == []  # independent section unaffected


@pytest.mark.parametrize("root", ["network-security-config", "paths", "PreferenceScreen", ""])
def test_unrecognized_roots_are_not_interpreted(root):
    t = tree(el(root or "x", {}, rule("include", "file", "x")))
    assert purpose(t) == "unknown" and interpret(t) is None


def test_interpreter_touches_nothing_but_the_tree():
    source = Path(br.__file__).read_text(encoding="utf-8").split('"""', 2)[2]
    assert not re.search(r"\b(open|os|pathlib|zipfile|subprocess|socket|urllib|requests|adb)\b",
                         source)


# -- integration -----------------------------------------------------------------

BACKUP_XML = axml(el("full-backup-content", {}, rule("exclude", "database", "secret.db")))
DE_XML = axml(DATA_EXTRACTION)
FILES = [(PATHS[0], DE_XML), (PATHS[1], BACKUP_XML)]


def analyse(tmp_path, files=FILES, **kw):
    r = parse_apk(write(tmp_path, ref_apk(xml=files, **kw)))
    return r["xml_resources"], r["warnings"]


def test_manifest_to_interpretation(tmp_path):
    xml, warnings = analyse(tmp_path)
    assert warnings == []
    de, bak = xml[DER], xml[BAK]
    assert de["referenced_by"] == ["application.dataExtractionRules"]
    assert bak["referenced_by"] == ["application.fullBackupContent"]
    assert de["files"][0]["purpose"] == "data-extraction-rules"
    assert de["files"][0]["configuration"] == interpret(tree(DATA_EXTRACTION))
    rules = bak["files"][0]["configuration"]["sections"][0]["rules"]
    assert [(r["rule"], r["domain"]["value"], r["path"]["value"]) for r in rules] == [
        ("exclude", "database", "secret.db")]


def test_structure_decides_not_the_attribute_name(tmp_path):
    # dataExtractionRules points at a <full-backup-content> file: reported as what it is
    xml, warnings = analyse(tmp_path, files=[(PATHS[0], BACKUP_XML), (PATHS[1], BACKUP_XML)])
    assert xml[DER]["files"][0]["purpose"] == "backup-rules"
    assert warnings == ["@xml/data_extraction_rules is referenced by dataExtractionRules but "
                        "its <full-backup-content> root is not data-extraction-rules; not "
                        "treated as one"]


def test_unknown_structure_is_parsed_but_not_interpreted(tmp_path):
    other = axml(el("paths", {}, el("files-path", {"name": "n", "path": "."})))
    xml, warnings = analyse(tmp_path, files=[(PATHS[0], other), FILES[1]])
    f = xml[DER]["files"][0]
    assert (f["status"], f["purpose"], f["configuration"]) == ("complete", "unknown", None)
    assert "root is not data-extraction-rules" in warnings[0]


@pytest.mark.parametrize("files, status", [
    (FILES[1:], "missing"),
    ([(PATHS[0], DE_XML[:50]), FILES[1]], "malformed"),
    ([(PATHS[0], b"<data-extraction-rules/>"), FILES[1]], "unsupported"),
])
def test_no_interpretation_without_a_parsed_file(tmp_path, files, status):
    xml, _ = analyse(tmp_path, files=files)
    assert xml[DER]["status"] == status
    assert all(f["configuration"] is None for f in xml[DER]["files"])
    assert xml[BAK]["files"][0]["configuration"]["type"] == "backup-rules"


def test_unresolved_references_are_not_interpreted(tmp_path):
    xml, _ = analyse(tmp_path, arsc=None)  # no resource table: nothing is resolved
    assert xml == {}


def test_partial_configuration_is_surfaced(tmp_path):
    bad = axml(el("full-backup-content", {}, rule("include", path="x")))
    _, warnings = analyse(tmp_path, files=[FILES[0], (PATHS[1], bad)])
    assert warnings == ["@xml/backup_rules (res/xml/backup_rules.xml): backup-rules only "
                        "partly understood; see its warnings/errors"]


@pytest.fixture
def fake(monkeypatch):
    f = FakeApk()
    monkeypatch.setattr(adb.subprocess, "run", f)
    return f


def test_evidence(store, fake):
    ready(store, fake)
    fake.apk = ref_apk(xml=FILES)
    a = analyze_apk(apk_session(store), PKG, keep=False)
    assert a.record["schema"] == 4 and a.record["status"] == "complete"
    b = analyze_apk(apk_session(store), PKG, keep=False)
    assert b.sha256 == a.sha256 and b.record == a.record
    assert Evidence.create(a.kind, "T001", dict(reversed(list(a.record.items())))).sha256 == a.sha256
    changed = axml(el("full-backup-content", {}, rule("include", "database", "secret.db")))
    fake.apk = ref_apk(xml=[FILES[0], (PATHS[1], changed)])
    c = analyze_apk(apk_session(store), PKG, keep=False)
    assert c.sha256 != a.sha256
    rules = c.record["xml_resources"][BAK]["files"][0]["configuration"]["sections"][0]["rules"]
    assert rules[0]["rule"] == "include"
    reasons = " ".join(e["reason"] for e in store.audit_entries())
    assert "secret.db" not in reasons and "database" not in reasons


def test_cli(cli_env, fake, capsys):
    fake.apk = ref_apk(xml=FILES)
    capsys.readouterr()
    assert cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env, "--no-save"]) == 0
    out = capsys.readouterr().out
    assert ("data-extraction-rules (@xml/data_extraction_rules, "
            "res/xml/data_extraction_rules.xml): complete") in out
    assert "  cloud-backup disableIfNoEncryptionCapabilities=true:" in out
    assert "    exclude  domain=database path=cache.db" in out
    assert "  device-transfer:" in out
    assert "    include  domain=root path=(not declared)" in out
    assert "backup-rules (@xml/backup_rules, res/xml/backup_rules.xml): complete" in out
    assert not re.search(r"vulnerab|insecure|unsafe|exploit", out, re.I)
