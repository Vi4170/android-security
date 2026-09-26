import base64
import json
import re
from pathlib import Path

import pytest

from android_security_lab import cli
from android_security_lab.acquisition.apk import analyze_apk
from android_security_lab.analysis import manifest as mf
from android_security_lab.analysis import network_security as ns
from android_security_lab.analysis.manifest import ApkError, parse_apk, parse_axml
from android_security_lab.analysis.resources import parse_table
from android_security_lab.device import adb
from android_security_lab.evidence import Evidence
from test_apk import (  # noqa: F401
    PKG, FakeApk, apk_session, axml, cli_env, el, make_apk, ready, store, write,
)
from test_resources import package, table

NSC = "@0x7f020000"  # @xml/network_security_config
CA = "@0x7f030000"  # @raw/my_ca
NSC_PATH = "res/xml/network_security_config.xml"
TABLE = table(package(0x7F, PKG, {"attr": {}, "xml": {0: "network_security_config"},
                                  "raw": {0: "my_ca"}}), paths=[NSC_PATH])
RESOLVE = lambda ref: parse_table(TABLE).resolve(int(ref[3:], 16))  # noqa: E731
PIN = base64.b64encode(bytes(range(32))).decode()
PIN2 = base64.b64encode(bytes(range(32, 64))).decode()


def D(value):
    return {"value": value, "source": "declared"}


ABSENT = {"value": None, "source": "not_declared"}


def nsc(*children, **root_attrs):
    return el("network-security-config", root_attrs, *children)


def interpret(root):
    return ns.interpret(parse_axml(axml(root), name=NSC_PATH), RESOLVE)


def certs(*srcs, **attrs):
    return el("trust-anchors", {}, *[el("certificates", {"src": s, **attrs}) for s in srcs])


def domain(name, **attrs):
    return el("domain", attrs, name)


# -- base configuration -----------------------------------------------------------

@pytest.mark.parametrize("value, expected", [("true", D(True)), ("false", D(False)),
                                             (True, D(True)), (False, D(False))])
def test_base_cleartext_declared(value, expected):
    c = interpret(nsc(el("base-config", {"cleartextTrafficPermitted": value})))
    assert c["base_config"]["cleartextTrafficPermitted"] == expected
    assert c["status"] == "complete"


def test_base_cleartext_absent_is_not_a_value():
    c = interpret(nsc(el("base-config", {}, certs("system"))))
    assert c["base_config"]["cleartextTrafficPermitted"] == ABSENT  # never assumed true/false
    assert c["domain_configs"] == [] and c["debug_overrides"] is None


def test_no_base_config_at_all():
    assert interpret(nsc())["base_config"] is None


@pytest.mark.parametrize("value, problem", [
    ("yes", "cleartextTrafficPermitted is not true or false: 'yes'"),
    (1, "cleartextTrafficPermitted is not true or false: 1"),
])
def test_base_malformed_value(value, problem):
    c = interpret(nsc(el("base-config", {"cleartextTrafficPermitted": value})))
    assert c["base_config"]["cleartextTrafficPermitted"] == D(value)  # kept as declared
    assert c["errors"] == [f"base-config: {problem}"] and c["status"] == "partial"


def test_base_reference_value_is_unknown():
    c = interpret(nsc(el("base-config", {"cleartextTrafficPermitted": "@0x7f050001"})))
    assert c["base_config"]["cleartextTrafficPermitted"] == {"value": "@0x7f050001",
                                                            "source": "unknown"}


def test_base_unrecognized_attributes_are_kept():
    c = interpret(nsc(el("base-config", {"cleartextTrafficPermitted": "false", "mode": "x"})))
    assert c["base_config"]["other_attributes"] == {"mode": "x"}
    assert c["warnings"] == ["base-config: unrecognized attributes ['mode']"]


# -- domain configuration ------------------------------------------------------------

def test_domain_configuration():
    c = interpret(nsc(el("domain-config", {"cleartextTrafficPermitted": "true"},
                         domain("example.com", includeSubdomains="true"),
                         domain("api.example.org"))))
    [dc] = c["domain_configs"]
    assert (dc["index"], dc["parent"], dc["depth"]) == (0, None, 0)
    assert dc["cleartextTrafficPermitted"] == D(True)
    assert dc["domains"] == [
        {"name": D("example.com"), "includeSubdomains": D(True), "other_attributes": {}},
        {"name": D("api.example.org"), "includeSubdomains": ABSENT, "other_attributes": {}}]
    assert c["status"] == "complete"


def test_domain_names_kept_exactly():
    c = interpret(nsc(el("domain-config", {}, domain("Example.COM."), domain("  padded.org  "))))
    assert [d["name"]["value"] for d in c["domain_configs"][0]["domains"]] == [
        "Example.COM.", "  padded.org  "]  # recorded exactly: case, dot and spaces kept
    assert c["errors"] == []  # the trimmed form is a valid host name
    assert c["warnings"] == ["domain-config[0]/domain[1]: text has surrounding whitespace "
                             "(recorded exactly)"]


def test_multiple_domain_configs():
    c = interpret(nsc(el("domain-config", {}, domain("a.com")),
                      el("domain-config", {"cleartextTrafficPermitted": "false"}, domain("b.com"))))
    assert [dc["domains"][0]["name"]["value"] for dc in c["domain_configs"]] == ["a.com", "b.com"]
    assert c["domain_configs"][0]["cleartextTrafficPermitted"] == ABSENT


def test_nested_inheritance_is_recorded_not_copied():
    c = interpret(nsc(
        el("base-config", {"cleartextTrafficPermitted": "false"}, certs("system")),
        el("domain-config", {"cleartextTrafficPermitted": "true"}, domain("a.com"),
           el("pin-set", {}, el("pin", {"digest": "SHA-256"}, PIN)),
           el("domain-config", {}, domain("inner.a.com"),
              el("domain-config", {}, domain("deep.a.com"), certs("user")))),
        el("domain-config", {}, domain("b.com"))))
    outer, inner, deep, other = c["domain_configs"]
    assert (inner["parent"], inner["depth"], deep["parent"], deep["depth"]) == (0, 1, 1, 2)
    assert inner["cleartextTrafficPermitted"] == ABSENT  # its own value: not declared
    assert inner["inherits_from"] == {"cleartextTrafficPermitted": "domain-config[0]",
                                      "trust_anchors": "base-config",
                                      "pin_set": "domain-config[0]"}
    assert deep["inherits_from"] == {"cleartextTrafficPermitted": "domain-config[0]",
                                     "pin_set": "domain-config[0]"}
    assert outer["inherits_from"] == {"trust_anchors": "base-config"}
    assert other["inherits_from"] == {"cleartextTrafficPermitted": "base-config",
                                      "trust_anchors": "base-config", "pin_set": None}


def test_nothing_to_inherit_from():
    c = interpret(nsc(el("domain-config", {}, domain("a.com"))))
    assert c["domain_configs"][0]["inherits_from"] == dict.fromkeys(
        ("cleartextTrafficPermitted", "trust_anchors", "pin_set"))


@pytest.mark.parametrize("child, problem", [
    (domain(""), "domain[0]: domain has no name"),
    (domain("a b.com"), "domain[0]: domain is not a valid host name: 'a b.com'"),
    (domain("x" * 300), "domain[0]: domain is not a valid host name"),
    (el("domain", {}, "bad\x07.com"), "domain is not a valid host name: 'bad\\x07.com'"),
    (domain("a.com", includeSubdomains="maybe"), "includeSubdomains is not true or false"),
])
def test_malformed_domains(child, problem):
    c = interpret(nsc(el("domain-config", {}, child)))
    assert any(problem in e for e in c["errors"]), c["errors"]
    assert len(c["domain_configs"][0]["domains"]) == 1  # kept, flagged


def test_domain_config_without_domain_and_odd_content():
    c = interpret(nsc(el("domain-config", {"future": "1"}, el("mystery"),
                         el("domain", {}, el("sub"), "a.com"))))
    assert "domain-config[0]: domain-config declares no <domain>" not in c["errors"]
    assert "domain-config[0]: unrecognized attributes ['future']" in c["warnings"]
    assert "domain-config[0]: unsupported element 'mystery' (not interpreted)" in c["warnings"]
    assert "domain-config[0]/domain[0]: 1 unexpected nested element(s) ignored" in c["warnings"]
    empty = interpret(nsc(el("domain-config", {"cleartextTrafficPermitted": "true"})))
    assert empty["errors"] == ["domain-config[0]: domain-config declares no <domain>"]


# -- trust anchors --------------------------------------------------------------------

def test_trust_anchor_sources():
    c = interpret(nsc(el("base-config", {}, certs("system", "user", CA, "@0x7f030009"))))
    got = [(x["src"]["kind"], x["src"]["value"], x["src"]["source"])
           for x in c["base_config"]["trust_anchors"]["certificates"]]
    assert got == [("system", "system", "declared"), ("user", "user", "declared"),
                   ("resource", CA, "unknown"), ("resource", "@0x7f030009", "unknown")]
    bundled, missing = c["base_config"]["trust_anchors"]["certificates"][2:]
    assert bundled["src"]["resource"]["reference"] == "@raw/my_ca"  # named, never read
    assert missing["src"]["resource"]["status"] == "unresolved"
    assert bundled["overridePins"] == ABSENT


def test_override_pins_and_malformed_sources():
    c = interpret(nsc(el("base-config", {}, el("trust-anchors", {},
                         el("certificates", {"src": "user", "overridePins": "true"}),
                         el("certificates", {"overridePins": "false"}),
                         el("certificates", {"src": "@raw/my_ca"}),
                         el("pin")))))
    user, nosrc, other = c["base_config"]["trust_anchors"]["certificates"]
    assert user["overridePins"] == D(True)
    assert nosrc["src"] == {"value": None, "source": "not_declared", "kind": None}
    assert "base-config/trust-anchors/certificates[1]: missing required attribute src" in c["errors"]
    assert other["src"]["kind"] == "other"
    assert any("unrecognized certificate source '@raw/my_ca'" in w for w in c["warnings"])
    assert any("unsupported element 'pin'" in w for w in c["warnings"])


def test_empty_and_duplicate_trust_anchors():
    c = interpret(nsc(el("base-config", {}, el("trust-anchors"), certs("user"))))
    assert c["base_config"]["trust_anchors"]["certificates"] == []  # first one used, empty
    assert "base-config: 2 <trust-anchors>; only the first is used" in c["warnings"]


# -- pinning ---------------------------------------------------------------------------

def test_pin_set():
    c = interpret(nsc(el("domain-config", {}, domain("a.com"),
                         el("pin-set", {"expiration": "2027-01-01"},
                            el("pin", {"digest": "SHA-256"}, PIN),
                            el("pin", {"digest": "SHA-256"}, PIN2)))))
    pins = c["domain_configs"][0]["pin_set"]
    assert pins["expiration"] == D("2027-01-01")
    assert pins["pins"][0] == {"digest": D("SHA-256"), "value_present": True,
                               "decoded_length": 32, "other_attributes": {}}
    assert len(pins["pins"]) == 2 and c["status"] == "complete"
    assert PIN not in json.dumps(c)  # the pin value itself is not stored


def test_pin_set_without_expiration():
    c = interpret(nsc(el("domain-config", {}, domain("a.com"),
                         el("pin-set", {}, el("pin", {"digest": "SHA-256"}, PIN)))))
    assert c["domain_configs"][0]["pin_set"]["expiration"] == ABSENT


@pytest.mark.parametrize("pin_set, problem, kind", [
    (el("pin-set", {"expiration": "2027-13-01"}, el("pin", {"digest": "SHA-256"}, PIN)),
     "expiration is not a yyyy-MM-dd date: '2027-13-01'", "errors"),
    (el("pin-set", {"expiration": "tomorrow"}, el("pin", {"digest": "SHA-256"}, PIN)),
     "expiration is not a yyyy-MM-dd date: 'tomorrow'", "errors"),
    (el("pin-set", {}, el("pin", {"digest": "SHA-256"})), "pin has no value", "errors"),
    (el("pin-set", {}, el("pin", {"digest": "SHA-256"}, "not base64!")),
     "pin value is not base64", "errors"),
    (el("pin-set", {}, el("pin", {}, PIN)), "missing required attribute digest", "errors"),
    (el("pin-set", {}, el("pin", {"digest": "MD5"}, PIN)), "unrecognized digest 'MD5'",
     "warnings"),
    (el("pin-set", {}, el("certificates")), "unsupported element 'certificates'", "warnings"),
])
def test_malformed_pins(pin_set, problem, kind):
    c = interpret(nsc(el("domain-config", {}, domain("a.com"), pin_set)))
    assert any(problem in m for m in c[kind]), c[kind]
    assert c["status"] == "partial"


# -- debug overrides -------------------------------------------------------------------

def test_debug_overrides():
    c = interpret(nsc(el("debug-overrides", {}, certs("user", "system"))))
    d = c["debug_overrides"]
    assert d["present"] is True
    assert [x["src"]["kind"] for x in d["trust_anchors"]["certificates"]] == ["user", "system"]
    assert c["base_config"] is None  # says nothing about whether the app is a debug build


def test_malformed_debug_overrides():
    c = interpret(nsc(el("debug-overrides", {"on": "1"}, el("domain")),
                      el("debug-overrides", {}, certs("user"))))
    assert c["debug_overrides"]["trust_anchors"] is None  # first one used; it has none
    assert "network-security-config: 2 <debug-overrides>; only the first is used" in c["warnings"]
    assert "debug-overrides: unsupported element 'domain' (not interpreted)" in c["warnings"]
    assert "debug-overrides: unrecognized attributes ['on']" in c["warnings"]


# -- unknown and malformed structures ------------------------------------------------------------

def test_unknown_elements_and_duplicates():
    c = interpret(nsc(el("base-config", {"cleartextTrafficPermitted": "false"}),
                      el("base-config", {"cleartextTrafficPermitted": "true"}),
                      el("certificate-transparency"), mode="strict"))
    assert c["base_config"]["cleartextTrafficPermitted"] == D(False)  # the first
    assert c["unsupported"] == [{"element": "certificate-transparency",
                                 "parent": "network-security-config"}]
    assert "network-security-config: 2 <base-config>; only the first is used" in c["warnings"]
    assert "network-security-config: unrecognized attributes ['mode']" in c["warnings"]


@pytest.mark.parametrize("root", ["full-backup-content", "network-security", "paths"])
def test_other_roots_are_not_interpreted(root):
    assert ns.interpret(parse_axml(axml(el(root, {}, el("base-config"))))) is None


def test_limits(monkeypatch):
    for name, value in [("MAX_DOMAIN_CONFIGS", 2), ("MAX_DOMAINS", 3), ("MAX_PINS", 2),
                        ("MAX_CERTIFICATES", 1), ("MAX_UNSUPPORTED", 1)]:
        monkeypatch.setattr(ns, name, value)
    c = interpret(nsc(
        el("base-config", {}, certs("system", "user")),
        el("domain-config", {}, domain("a"), domain("b"), domain("c"), domain("d"),
           el("pin-set", {}, *[el("pin", {"digest": "SHA-256"}, PIN) for _ in range(4)]),
           el("x"), el("y")),
        el("domain-config", {}, domain("e")), el("domain-config", {}, domain("f"))))
    assert len(c["domain_configs"]) == 2 and c["counts"]["domain_configs"] == 3
    assert len(c["domain_configs"][0]["domains"]) == 3 and c["counts"]["domains"] == 5
    assert len(c["domain_configs"][0]["pin_set"]["pins"]) == 2 and c["counts"]["pins"] == 4
    assert len(c["base_config"]["trust_anchors"]["certificates"]) == 1
    assert len(c["unsupported"]) == 1 and c["unsupported_count"] == 2
    for kind in ("domain configs", "domains", "pins", "certificates"):
        assert any(f"more than" in w and kind in w for w in c["warnings"]), kind


def test_deep_nesting_is_iterative():
    node = el("domain-config", {}, domain("leaf"))
    for i in range(60):  # near the parser's depth limit; no recursion in the interpreter
        node = el("domain-config", {}, domain(f"d{i}"), node)
    c = interpret(nsc(node))
    assert len(c["domain_configs"]) == 61 and c["domain_configs"][-1]["depth"] == 60


def test_interpreter_touches_nothing_but_the_tree():
    source = Path(ns.__file__).read_text(encoding="utf-8").split('"""', 2)[2]
    assert not re.search(r"\b(open|os|pathlib|zipfile|subprocess|socket|ssl|urllib|requests|"
                         r"http|adb)\b", source)


# -- parser text support ---------------------------------------------------------------

def test_text_is_bounded(monkeypatch):
    monkeypatch.setattr(mf, "MAX_TEXT", 10)
    with pytest.raises(ApkError, match="element text exceeds 10 characters"):
        parse_axml(axml(nsc(el("domain-config", {}, domain("a" * 11)))))
    with pytest.raises(ApkError, match="element text exceeds 10 characters"):  # summed
        parse_axml(axml(nsc(el("domain-config", {}, *[domain("abcd") for _ in range(3)]))))


def test_text_chunk_bounds():
    data = bytearray(axml(nsc(el("domain-config", {}, domain("a.com")))))
    at = data.index(b"\x04\x01\x10\x00")  # the text chunk header
    data[at + 4:at + 8] = (18).to_bytes(4, "little")  # too small to hold its string index
    with pytest.raises(ApkError):
        parse_axml(bytes(data))


# -- integration ------------------------------------------------------------------

MANIFEST = el("manifest", {"package": PKG, "android:versionCode": 42},
              el("application", {"android:networkSecurityConfig": NSC}))
CONFIG = nsc(el("base-config", {"cleartextTrafficPermitted": "false"}, certs("system")),
             el("domain-config", {"cleartextTrafficPermitted": "true"},
                domain("example.com", includeSubdomains="true"),
                certs(CA), el("pin-set", {"expiration": "2027-01-01"},
                                el("pin", {"digest": "SHA-256"}, PIN))),
             el("debug-overrides", {}, certs("user")))


def nsc_apk(config=CONFIG, arsc=TABLE, files=None):
    extra = [("resources.arsc", arsc)] if arsc is not None else []
    files = [(NSC_PATH, axml(config) if not isinstance(config, bytes) else config)] \
        if files is None else files
    return make_apk(axml(MANIFEST), extra=extra + files)


def test_manifest_to_network_security_config(tmp_path):
    r = parse_apk(write(tmp_path, nsc_apk()))
    assert r["flags"]["networkSecurityConfig"] == NSC
    assert r["resources"]["references"][NSC]["reference"] == "@xml/network_security_config"
    x = r["xml_resources"][NSC]
    assert x["referenced_by"] == ["application.networkSecurityConfig"]
    f = x["files"][0]
    assert f["purpose"] == "network-security-config" and r["warnings"] == []
    c = f["configuration"]
    assert c == interpret(CONFIG) and c["status"] == "complete"
    cert = c["domain_configs"][0]["trust_anchors"]["certificates"][0]
    assert cert["src"]["resource"]["reference"] == "@raw/my_ca"


@pytest.mark.parametrize("kw, status", [
    ({"files": []}, "missing"),
    ({"config": axml(CONFIG)[:80]}, "malformed"),
    ({"config": b"<network-security-config/>"}, "unsupported"),
])
def test_no_interpretation_without_a_parsed_file(tmp_path, kw, status):
    r = parse_apk(write(tmp_path, nsc_apk(**kw)))
    assert r["xml_resources"][NSC]["status"] == status
    assert all(f["configuration"] is None for f in r["xml_resources"][NSC]["files"])


def test_unresolved_reference(tmp_path):
    r = parse_apk(write(tmp_path, nsc_apk(arsc=None)))
    assert r["resources"]["references"][NSC]["status"] == "unresolved"
    assert r["xml_resources"] == {}


def test_wrong_root_is_reported_not_reinterpreted(tmp_path):
    r = parse_apk(write(tmp_path, nsc_apk(config=el("full-backup-content", {},
                                                    el("include", {"domain": "file"})))))
    f = r["xml_resources"][NSC]["files"][0]
    assert f["purpose"] == "backup-rules" and f["configuration"]["type"] == "backup-rules"
    assert r["warnings"] == ["@xml/network_security_config is referenced by networkSecurityConfig "
                             "but its <full-backup-content> root is not network-security-config; "
                             "not treated as one"]


def test_alongside_backup_configurations(tmp_path, monkeypatch):
    import test_resources
    from test_resources import PATHS as BACKUP_PATHS, TYPES
    monkeypatch.setattr(test_resources, "PATHS", BACKUP_PATHS + [NSC_PATH])  # file values
    types = {**TYPES, "xml": {**TYPES["xml"], 2: "network_security_config"}}
    arsc = table(package(0x7F, PKG, types), paths=BACKUP_PATHS + [NSC_PATH])
    manifest = el("manifest", {"package": PKG}, el("application", {
        "android:dataExtractionRules": "@0x7f020000", "android:fullBackupContent": "@0x7f020001",
        "android:networkSecurityConfig": "@0x7f020002"}))
    files = [(BACKUP_PATHS[0], axml(el("data-extraction-rules", {}, el("cloud-backup")))),
             (BACKUP_PATHS[1], axml(el("full-backup-content"))), (NSC_PATH, axml(CONFIG))]
    r = parse_apk(write(tmp_path, make_apk(axml(manifest),
                                           extra=[("resources.arsc", arsc)] + files)))
    purposes = {x["reference"]: x["files"][0]["purpose"] for x in r["xml_resources"].values()}
    assert purposes == {"@xml/data_extraction_rules": "data-extraction-rules",
                        "@xml/backup_rules": "backup-rules",
                        "@xml/network_security_config": "network-security-config"}
    assert r["warnings"] == []


@pytest.fixture
def fake(monkeypatch):
    f = FakeApk()
    monkeypatch.setattr(adb.subprocess, "run", f)
    return f


def test_evidence(store, fake):
    ready(store, fake)
    fake.apk = nsc_apk()
    a = analyze_apk(apk_session(store), PKG, keep=False)
    assert a.record["schema"] == 5 and a.record["status"] == "complete"
    b = analyze_apk(apk_session(store), PKG, keep=False)
    assert b.sha256 == a.sha256 and b.record == a.record
    assert Evidence.create(a.kind, "T001", dict(reversed(list(a.record.items())))).sha256 == a.sha256
    changed = nsc(el("base-config", {"cleartextTrafficPermitted": "true"}, certs("system")))
    fake.apk = nsc_apk(config=changed)
    assert analyze_apk(apk_session(store), PKG, keep=False).sha256 != a.sha256
    reasons = " ".join(e["reason"] for e in store.audit_entries())
    assert "example.com" not in reasons and "cleartext" not in reasons


def test_cli(cli_env, fake, capsys):
    fake.apk = nsc_apk()
    capsys.readouterr()
    assert cli.main(["apk", "analyze", "T001", PKG, "--db", cli_env, "--no-save"]) == 0
    out = capsys.readouterr().out
    assert ("network-security-config (@xml/network_security_config, "
            "res/xml/network_security_config.xml): complete") in out
    assert "  base-config cleartextTrafficPermitted: declared = false" in out
    assert "      system: system  overridePins: not_declared" in out
    assert "    domain example.com  includeSubdomains: declared = true" in out
    assert "    cleartextTrafficPermitted: declared = true" in out
    assert f"      resource: @raw/my_ca ({CA})  overridePins: not_declared" in out
    assert "    pin-set: present, 1 pin(s), expiration: declared = 2027-01-01" in out
    assert "      pin digest: declared = SHA-256  value present: true" in out
    assert "  debug-overrides: present" in out
    assert "      user: user  overridePins: not_declared" in out
    assert PIN not in out
    assert not re.search(r"vulnerab|insecure|\bsecure\b|unsafe|exploit", out, re.I)
