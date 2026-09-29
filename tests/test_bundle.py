"""Stage 12: portable evidence bundles, verified offline on another machine. No device."""

import base64
import hashlib
import json
import os
import shutil
import socket
from datetime import timedelta

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization  # noqa: E402

from android_security_lab import cli, config, integrity  # noqa: E402
from android_security_lab.acquisition.apk import analyze_apk  # noqa: E402
from android_security_lab.authorization import Operation, TargetStore  # noqa: E402
from android_security_lab.device import adb  # noqa: E402
from android_security_lab.evidence import Evidence, canonical_json  # noqa: E402
from android_security_lab.integrity import signing  # noqa: E402
from android_security_lab.integrity.policy import Failure  # noqa: E402
from android_security_lab.reporting import bundle  # noqa: E402
from android_security_lab.reporting.bundle import (  # noqa: E402
    CHAIN_BROKEN, CHECKPOINT_MISMATCH, HASH_MISMATCH, SIGNATURE_INVALID, SIGNATURE_VERIFIED,
    UNVERIFIABLE, UNVERIFIED, VERIFIED,
)
from test_apk import APK_OP, PKG, T_APK, apk_session, fake, inventory, setup_target, store  # noqa: E402,F401,E501
from test_device_info import NOW  # noqa: E402
from test_signing import reseal as reseal_checkpoint  # noqa: E402

OTHER = "org.fdroid.fdroid"  # also in the fake inventory


@pytest.fixture
def keys(tmp_path):
    return {n: signing.generate(tmp_path / f"keys-{n}") for n in ("a", "b")}


def anchor(keys, name="a", pin=True):
    kid, _, public = keys[name]
    return signing.trust_anchors([public], [kid] if pin else [])


def populate(store, packages=(PKG,)):
    """Target, saved inventory and saved APK analyses (with their APKs), as the CLI does."""
    setup_target(store)
    cli._save(store, inventory(store, save=False), Operation.PACKAGE_ENUMERATION)
    for n, package in enumerate(packages):
        ev = analyze_apk(apk_session(store, T_APK + timedelta(seconds=10 * n)), package)
        cli._save(store, ev, APK_OP)


def sign(store, keys, name="a", now=NOW + timedelta(hours=1)):
    signer = signing.load_private(keys[name][1], allow_open_permissions=True)
    chain = integrity.verify_chain(store, integrity.load_checkpoints(),
                                   {signer.key_id: signer.public})
    return integrity.write_checkpoint(chain, now, signer)


@pytest.fixture
def signed(store, fake, keys, tmp_path):
    """A target with an inventory and one APK analysis, signed with key "a", exported."""
    populate(store)
    sign(store, keys)
    out, manifest, skipped, _ = bundle.export(store, "T001", tmp_path / "bundle")
    assert skipped == []
    return out


def manifest(root):
    return json.loads((root / "bundle.json").read_text())


def seal(m):
    m["bundle_sha256"] = hashlib.sha256(canonical_json(
        {k: v for k, v in m.items() if k != "bundle_sha256"})).hexdigest()
    return m


def write_manifest(root, m):
    (root / "bundle.json").write_text(json.dumps(seal(m)))


def reseal(root):
    """What someone rewriting the bundle does: recompute every size and hash and the seal."""
    m = manifest(root)
    m["files"] = [e for e in m["files"] if (root / e["path"]).exists()]
    for e in m["files"]:
        data = (root / e["path"]).read_bytes()
        e["size"], e["sha256"] = len(data), hashlib.sha256(data).hexdigest()
    write_manifest(root, m)


def one(root, pattern):
    [path] = root.glob(pattern)
    return path


def edit_json(path, change):
    data = json.loads(path.read_text())
    change(data)
    path.write_text(json.dumps(data))


def audit_rows(root):
    return json.loads((root / "audit" / "audit-log.json").read_text())["rows"]


def set_audit_rows(root, rows):
    (root / "audit" / "audit-log.json").write_text(json.dumps(
        {"format": bundle.AUDIT_FORMAT, "rows": rows}))


def rechain(rows):
    """Recompute every hash-chain value: a consistent, rebuilt log (no key needed)."""
    prev = integrity.GENESIS
    for n, r in enumerate(rows, 1):
        r["chain_seq"], r["prev_hash"] = n, prev
        r["record_hash"] = prev = integrity.record_hash(n, prev, r)
    return rows


def check(root, status, failure=None, **kw):
    result = bundle.verify(root, **kw)
    assert result.status == status, (result.status, result.failure, result.detail)
    if failure is not None:
        assert result.failure is failure, result.failure
    assert result.ok is (status in (VERIFIED, SIGNATURE_VERIFIED))
    return result


# -- export ---------------------------------------------------------------------------------

def test_export_layout_and_manifest(signed, keys, isolated_data_dir):
    m = manifest(signed)
    assert (m["format"], m["version"], m["target_id"]) == (bundle.FORMAT, 1, "T001")
    paths = [e["path"] for e in m["files"]]
    assert paths == sorted(paths)
    types = {e["path"]: e["type"] for e in m["files"]}
    assert types["target.json"] == "target" and types["audit/audit-log.json"] == "audit-log"
    assert types["verification.json"] == "verification"
    assert sorted(t for t in types.values() if t == "evidence") == ["evidence"] * 2
    assert list(types.values()).count("apk") == 1 and list(types.values()).count("checkpoint") == 1
    for e in m["files"]:
        data = (signed / e["path"]).read_bytes()
        assert (len(data), hashlib.sha256(data).hexdigest()) == (e["size"], e["sha256"])
        if e["type"] in ("evidence", "apk", "checkpoint"):  # copied byte for byte
            source = isolated_data_dir / e["path"]
            assert source.read_bytes() == data
    assert m["bundle_sha256"] == seal(dict(m))["bundle_sha256"]
    assert {p.relative_to(signed).as_posix() for p in signed.rglob("*") if p.is_file()} == {
        *paths, "bundle.json"}


def test_export_never_includes_keys_or_other_files(store, fake, keys, tmp_path,
                                                    isolated_data_dir):
    populate(store)
    signing.generate()  # data/keys/ holds a private key
    sign(store, keys)
    ev = isolated_data_dir / "evidence" / "T001"
    (ev / "notes.txt").write_text("not evidence")
    (ev / "20260101T000000000000Z-apk-analysis.apk").write_bytes(b"no analysis")
    (isolated_data_dir / "integrity" / ".hidden.json").write_text("{}")
    out, m, skipped, _ = bundle.export(store, "T001", tmp_path / "b")
    assert len(skipped) == 3 and any("notes.txt" in s for s in skipped)
    names = {p.name for p in out.rglob("*")}
    assert not any(n.endswith((".key", ".pub", ".txt")) or n.startswith(".") for n in names)
    assert "20260101T000000000000Z-apk-analysis.apk" not in names
    private = next((isolated_data_dir / "keys").glob("*.key")).read_bytes()
    body = [line for line in private.decode().splitlines() if "-----" not in line]
    blob = b"".join(p.read_bytes() for p in out.rglob("*") if p.is_file()).decode("latin-1")
    assert not any(line in blob for line in body) and "PRIVATE KEY" not in blob


def test_export_is_deterministic(store, fake, keys, tmp_path, monkeypatch):
    populate(store, (PKG, OTHER))
    sign(store, keys)
    a = bundle.export(store, "T001", tmp_path / "a")[0]
    real = os.listdir
    monkeypatch.setattr(os, "listdir", lambda p: list(reversed(real(p))))  # other fs order
    b = bundle.export(store, "T001", tmp_path / "b")[0]
    assert (a / "bundle.json").read_bytes() == (b / "bundle.json").read_bytes()
    for e in manifest(a)["files"]:
        assert (a / e["path"]).read_bytes() == (b / e["path"]).read_bytes()


def test_export_refusals_and_cleanup(store, fake, tmp_path, isolated_data_dir, monkeypatch):
    populate(store)
    (tmp_path / "exists").mkdir()
    with pytest.raises(FileExistsError):
        bundle.export(store, "T001", tmp_path / "exists")
    for area in ("evidence", "integrity", "keys"):
        with pytest.raises(bundle.BundleError, match=f"data/{area}"):
            bundle.export(store, "T001", isolated_data_dir / area / "b")
    monkeypatch.setitem(bundle.MAX_SIZE, "apk", 10)
    with pytest.raises(bundle.BundleError, match="larger than"):
        bundle.export(store, "T001", tmp_path / "partial")
    assert not (tmp_path / "partial").exists()  # never half a bundle


# -- verify: the good cases ---------------------------------------------------------------

def test_verified_without_a_trust_anchor(signed):
    r = check(signed, VERIFIED)
    assert any("no trust anchor" in n for n in r.notes)
    assert all(i.status.value == "VERIFIED" for i in r.exam.items) and r.target_id == "T001"


def test_signature_verified_with_the_pinned_external_key(signed, keys):
    r = check(signed, SIGNATURE_VERIFIED, public_keys=anchor(keys))
    assert r.failure is None and "signed integrity checkpoint verified" in r.detail
    check(signed, SIGNATURE_VERIFIED, public_keys=anchor(keys, pin=False))


def test_verified_on_another_machine_without_db_device_adb_network_or_private_key(
        signed, keys, tmp_path, monkeypatch):
    other = tmp_path / "other-machine"
    other.mkdir()
    moved = shutil.copytree(signed, other / "bundle")
    public = shutil.copy(keys["a"][2], other / "lab.pub")  # only the public key travels
    shutil.rmtree(keys["a"][1].parent)  # the private key is not on this machine
    shutil.rmtree(signed)
    monkeypatch.setenv(config.DATA_ENV, str(other / "data"))  # empty: no db, keys, evidence

    def forbidden(*a, **k):
        raise AssertionError("no private key, process, network or device")
    for owner, name in ((signing, "load_private"), (signing, "default_private_key"),
                        (adb.subprocess, "run"), (socket, "socket")):
        monkeypatch.setattr(owner, name, forbidden)
    trusted = signing.trust_anchors([public], [keys["a"][0]])
    check(moved, SIGNATURE_VERIFIED, public_keys=trusted)
    assert not (other / "data").exists()  # verification wrote nothing


def test_partial_evidence_and_no_apk_analysis(store, fake, keys, tmp_path):
    populate(store, packages=())
    sign(store, keys)
    out = bundle.export(store, "T001", tmp_path / "b")[0]
    assert [e["type"] for e in manifest(out)["files"]].count("apk") == 0
    check(out, SIGNATURE_VERIFIED, public_keys=anchor(keys))


def test_target_without_any_evidence(store, fake, tmp_path):
    setup_target(store)
    out = bundle.export(store, "T001", tmp_path / "b")[0]
    assert not [e for e in manifest(out)["files"] if e["type"] == "evidence"]
    check(out, VERIFIED)


def test_multiple_apk_analyses(store, fake, keys, tmp_path):
    populate(store, (PKG, OTHER))
    sign(store, keys)
    out = bundle.export(store, "T001", tmp_path / "b")[0]
    assert [e["type"] for e in manifest(out)["files"]].count("apk") == 2
    r = check(out, SIGNATURE_VERIFIED, public_keys=anchor(keys))
    assert sum(i.kind == "apk-analysis" for i in r.exam.items) == 2


# -- verify: keys ------------------------------------------------------------------------------

def test_wrong_key(signed, keys):
    check(signed, UNVERIFIED, Failure.SIGNED_UNTRUSTED, public_keys=anchor(keys, "b"))


def test_key_id_mismatch_is_refused_before_verification(keys):
    with pytest.raises(signing.SigningError, match="not a pinned"):
        signing.trust_anchors([keys["b"][2]], [keys["a"][0]])


def test_missing_public_key_when_required(signed):
    check(signed, UNVERIFIED, Failure.MISSING_PUBLIC_KEY, require_signature=True)


def test_unsigned_checkpoint(store, fake, keys, tmp_path):
    populate(store)
    integrity.write_checkpoint(integrity.verify_chain(store, integrity.load_checkpoints()),
                               NOW + timedelta(hours=1))
    out = bundle.export(store, "T001", tmp_path / "b")[0]
    check(out, VERIFIED)
    check(out, UNVERIFIED, Failure.UNSIGNED, public_keys=anchor(keys))


def test_evidence_newer_than_the_signed_checkpoint(store, fake, keys, tmp_path):
    populate(store)
    sign(store, keys)
    cli._save(store, analyze_apk(apk_session(store, T_APK + timedelta(seconds=30)), OTHER),
              APK_OP)
    out = bundle.export(store, "T001", tmp_path / "b")[0]
    check(out, VERIFIED)
    check(out, UNVERIFIED, Failure.NOT_COVERED, public_keys=anchor(keys))


# -- verify: tampering ---------------------------------------------------------------------------

def test_modified_evidence(signed, keys):
    evidence = one(signed, "evidence/T001/*-packages.json")
    edit_json(evidence, lambda d: d["record"]["summary"].update(total=99))
    check(signed, HASH_MISMATCH)  # the manifest no longer matches
    reseal(signed)  # ... and after rewriting the manifest, the evidence's own hash does not
    check(signed, HASH_MISMATCH, Failure.EVIDENCE_MISMATCH)
    check(signed, HASH_MISMATCH, Failure.EVIDENCE_MISMATCH, public_keys=anchor(keys))


def test_replaced_evidence(signed, keys):
    """A new, correctly hashed record: the audit entry at its collection time records another
    hash; then a forged entry breaks the chain; then a rebuilt chain disagrees with the
    signed checkpoint."""
    path = one(signed, "evidence/T001/*-packages.json")
    data = json.loads(path.read_text())
    record = data["record"]
    record["summary"]["total"] = 99
    forged = Evidence.create("packages", "T001", record)
    old = data["sha256"]
    path.write_text(json.dumps({"sha256": forged.sha256, "record": record}))
    reseal(signed)
    r = check(signed, HASH_MISMATCH, Failure.EVIDENCE_MISMATCH)
    assert "evidence hash HASH MISMATCH" in r.detail
    rows = audit_rows(signed)
    for r in rows:
        r["reason"] = (r["reason"] or "").replace(old, forged.sha256)
    set_audit_rows(signed, rows)
    reseal(signed)
    check(signed, CHAIN_BROKEN, Failure.CHAIN_BROKEN)
    set_audit_rows(signed, rechain(rows))
    reseal(signed)
    check(signed, CHECKPOINT_MISMATCH, Failure.CHECKPOINT_MISMATCH, public_keys=anchor(keys))


def test_added_evidence_without_an_audit_record(signed):
    record = {"kind": "device-info", "target_id": "T001", "schema": 1,
              "collected_at": "2026-09-25T12:00:30.000000+00:00"}
    ev = Evidence.create("device-info", "T001", record)
    (signed / "evidence" / "T001" / "20260925T120030000000Z-device-info.json").write_text(
        json.dumps({"sha256": ev.sha256, "record": record}))
    m = manifest(signed)
    m["files"].append(entry("evidence/T001/20260925T120030000000Z-device-info.json"))
    m["files"].sort(key=lambda e: e["path"])
    write_manifest(signed, m)
    reseal(signed)
    check(signed, UNVERIFIED, Failure.AUDIT_MISMATCH)


def test_apk_not_named_by_its_analysis(store, fake, tmp_path):
    """An analysis kept without its APK; someone adds arbitrary bytes under the APK's name."""
    populate(store, packages=())
    cli._save(store, analyze_apk(apk_session(store), PKG, keep=False), APK_OP)
    out = bundle.export(store, "T001", tmp_path / "b")[0]
    check(out, VERIFIED)
    analysis = one(out, "evidence/T001/*-apk-analysis.json")
    (out / "evidence" / "T001" / analysis.name.replace(".json", ".apk")).write_bytes(b"PK junk")
    m = manifest(out)
    m["files"].append(entry(f"evidence/T001/{analysis.name.replace('.json', '.apk')}", "apk"))
    m["files"].sort(key=lambda e: e["path"])
    write_manifest(out, m)
    reseal(out)
    assert "is not the APK its analysis record names" in check(out, UNVERIFIABLE).detail


def test_non_canonical_target(signed):
    edit_json(signed / "target.json", lambda d: d.update(operations=sorted(d["operations"],
                                                                           reverse=True)))
    reseal(signed)
    assert "target.json is malformed" in check(signed, UNVERIFIABLE).detail


def test_deleted_evidence(signed):
    one(signed, "evidence/T001/*-packages.json").unlink()
    r = check(signed, HASH_MISMATCH)
    assert "missing" in r.detail
    reseal(signed)  # removed from the manifest too: the audit log recorded it as saved
    check(signed, HASH_MISMATCH, Failure.EVIDENCE_MISMATCH)


def test_replaced_apk(signed):
    one(signed, "evidence/T001/*.apk").write_bytes(b"PK\x03\x04 another apk")
    check(signed, HASH_MISMATCH)
    reseal(signed)
    r = check(signed, HASH_MISMATCH, Failure.EVIDENCE_MISMATCH)
    assert "does not match the SHA-256" in r.detail


def test_modified_manifest(signed):
    m = manifest(signed)
    m["files"][0]["size"] += 1
    (signed / "bundle.json").write_text(json.dumps(m))  # not resealed
    assert "bundle_sha256" in check(signed, HASH_MISMATCH).detail
    write_manifest(signed, m)  # resealed: the file no longer has that size
    check(signed, HASH_MISMATCH)


def test_expected_bundle_sha256(signed):
    sealed = manifest(signed)["bundle_sha256"]
    check(signed, VERIFIED, expect_sha256=sealed.upper())
    edit_json(one(signed, "evidence/T001/*-packages.json"), lambda d: d.update(sha256="0" * 64))
    reseal(signed)
    r = check(signed, HASH_MISMATCH, expect_sha256=sealed)
    assert "not the expected" in r.detail


def test_modified_checkpoint(signed, keys):
    cp = one(signed, "integrity/*.json")
    reseal_checkpoint(cp, created_at="2001-01-01T00:00:00.000000+00:00")
    check(signed, HASH_MISMATCH)
    reseal(signed)
    check(signed, SIGNATURE_INVALID, Failure.SIGNATURE_INVALID, public_keys=anchor(keys))
    cp.write_text(cp.read_text().replace("2001", "2002"))  # not even self-consistent
    reseal(signed)
    check(signed, UNVERIFIABLE, Failure.CHECKPOINT_MALFORMED)


def test_broken_chain(signed, keys):
    rows = audit_rows(signed)
    rows[1]["result"] = "edited"
    set_audit_rows(signed, rows)
    reseal(signed)
    check(signed, CHAIN_BROKEN, Failure.CHAIN_BROKEN)
    check(signed, CHAIN_BROKEN, Failure.CHAIN_BROKEN, public_keys=anchor(keys))


def test_truncated_log_against_the_checkpoint(signed, keys):
    set_audit_rows(signed, audit_rows(signed)[:-1])
    reseal(signed)
    check(signed, CHECKPOINT_MISMATCH, Failure.CHECKPOINT_MISMATCH, public_keys=anchor(keys))


@pytest.mark.parametrize("change", [
    lambda r: r.update(chain_seq=True),  # would become 1 inside SQLite
    lambda r: r.update(chain_seq=1.0),
    lambda r: r.update(reason=["x"]),
    lambda r: r.update(extra="x"),
    lambda r: r.pop("record_hash"),
    lambda r: r.update(id="1"),
])
def test_malformed_audit_rows(signed, change):
    rows = audit_rows(signed)
    change(rows[0])
    set_audit_rows(signed, rows)
    reseal(signed)
    assert "audit-log.json is malformed" in check(signed, UNVERIFIABLE).detail


def test_duplicate_audit_ids(signed):
    rows = audit_rows(signed)
    rows[1]["id"] = rows[0]["id"]
    set_audit_rows(signed, rows)
    reseal(signed)
    check(signed, UNVERIFIABLE)


def test_target_consistency(signed):
    edit_json(signed / "target.json", lambda d: d.update(target_id="T002"))
    reseal(signed)
    assert "T002" in check(signed, UNVERIFIABLE).detail
    edit_json(signed / "target.json", lambda d: d.update(target_id="T001", status="bogus"))
    reseal(signed)
    check(signed, UNVERIFIABLE)


def test_evidence_of_another_target(signed):
    path = one(signed, "evidence/T001/*-packages.json")
    edit_json(path, lambda d: d["record"].update(target_id="T002"))
    edit_json(path, lambda d: d.update(sha256=Evidence.create(
        "packages", "T002", d["record"]).sha256))
    reseal(signed)
    check(signed, HASH_MISMATCH, Failure.EVIDENCE_MISMATCH)


# -- verify: structure -------------------------------------------------------------------------

def bad(root, mutate, status=UNVERIFIABLE):
    m = manifest(root)
    mutate(m)
    write_manifest(root, m)
    return check(root, status).detail


def entry(path, kind="evidence", data=b"x"):
    return {"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "type": kind}


@pytest.mark.parametrize("path, message", [
    ("../outside.json", "'..'"),
    ("evidence/T001/../../x.json", "'..'"),
    ("/etc/passwd", "absolute"),
    ("C:/Windows/x.json", "absolute"),
    ("evidence\\T001\\x.json", "absolute"),
    ("evidence//T001/x.json", "empty"),
    ("evidence/T002/20260925T120000000000Z-packages.json", "not allowed"),
    ("evidence/T001/notes.txt", "not allowed"),
    ("keys/ed25519.key", "not allowed"),
])
def test_unsafe_paths(signed, path, message):
    assert message in bad(signed, lambda m: m["files"].insert(0, entry(path)))


def test_duplicate_and_case_duplicate_paths(signed):
    original = (signed / "bundle.json").read_bytes()
    first = manifest(signed)["files"][0]
    assert "duplicated" in bad(signed, lambda m: m["files"].insert(0, dict(first)))
    (signed / "bundle.json").write_bytes(original)
    def case_pair(m):  # both names are valid checkpoint names; they differ only by case
        m["files"] += [entry("integrity/A.json", "checkpoint"),
                       entry("integrity/a.json", "checkpoint")]
        m["files"].sort(key=lambda e: e["path"])
    assert "only by case" in bad(signed, case_pair)


@pytest.mark.parametrize("mutate, message", [
    (lambda m: m["files"].reverse(), "order"),
    (lambda m: m["files"][0].update(type="apk"), "not allowed"),
    (lambda m: m["files"][0].update(size=-1), "size"),
    (lambda m: m["files"][0].update(size=True), "size"),
    (lambda m: m["files"][0].update(size=bundle.MAX_SIZE[m["files"][0]["type"]] + 1), "size"),
    (lambda m: m["files"][0].update(sha256="A" * 64), "sha256"),
    (lambda m: m["files"][0].update(extra=1), "exactly"),
    (lambda m: m.update(version=2), "version-1"),
    (lambda m: m.update(version=True), "version-1"),
    (lambda m: m.update(format="zip"), "version-1"),
    (lambda m: m.update(target_id="T1"), "target ID"),
    (lambda m: m.update(files={}), "list"),
    (lambda m: m.update(extra=1), "exactly"),
    (lambda m: m["files"].pop(next(i for i, e in enumerate(m["files"])
                                   if e["type"] == "target")), "exactly one target"),
    (lambda m: m["files"].pop(next(i for i, e in enumerate(m["files"])
                                   if e["path"].endswith("-apk-analysis.json"))), "without"),
])
def test_malformed_manifest(signed, mutate, message):
    assert message in bad(signed, mutate)


@pytest.mark.parametrize("content", [b"", b"{", b"[]", b"\xff\xfe", b'{"format": 1, "format": 2}'])
def test_unreadable_manifest(signed, content):
    (signed / "bundle.json").write_bytes(content)
    check(signed, UNVERIFIABLE)


def test_missing_manifest_or_not_a_directory(signed, tmp_path):
    check(tmp_path / "nowhere", UNVERIFIABLE)
    (tmp_path / "file").write_text("x")
    check(tmp_path / "file", UNVERIFIABLE)
    (signed / "bundle.json").unlink()
    check(signed, UNVERIFIABLE)


def test_unexpected_files_and_directories(signed):
    (signed / "evidence" / "T001" / "extra.json").write_text("{}")
    assert "unexpected file" in check(signed, UNVERIFIABLE).detail
    (signed / "evidence" / "T001" / "extra.json").unlink()
    (signed / "keys").mkdir()
    assert "unexpected directory" in check(signed, UNVERIFIABLE).detail


def test_oversized_manifest_and_members(signed, monkeypatch):
    monkeypatch.setattr(bundle, "MAX_MANIFEST", 100)
    check(signed, UNVERIFIABLE)
    monkeypatch.undo()
    monkeypatch.setitem(bundle.MAX_SIZE, "evidence", 10)
    assert "size" in check(signed, UNVERIFIABLE).detail


def test_member_grown_beyond_its_listed_size(signed):
    path = one(signed, "evidence/T001/*-packages.json")
    path.write_bytes(path.read_bytes() + b" " * 4096)
    check(signed, HASH_MISMATCH)


def test_symlinked_member_is_refused(signed, tmp_path):
    target = one(signed, "evidence/T001/*-packages.json")
    outside = tmp_path / "outside.json"
    shutil.copy(target, outside)
    target.unlink()
    try:
        target.symlink_to(outside)
    except OSError:
        pytest.skip("cannot create symlinks here")
    assert "link" in check(signed, UNVERIFIABLE).detail


def test_junction_directory_is_refused(signed, tmp_path):
    outside = tmp_path / "outside"
    shutil.copytree(signed / "evidence" / "T001", outside)
    shutil.rmtree(signed / "evidence" / "T001")
    try:
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(outside), str(signed / "evidence" / "T001"))
        else:
            (signed / "evidence" / "T001").symlink_to(outside, target_is_directory=True)
    except (OSError, ImportError):
        pytest.skip("cannot create directory links here")
    assert "link" in check(signed, UNVERIFIABLE).detail


def test_crash_is_never_verified(signed, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("disk on fire")
    monkeypatch.setattr(integrity, "verify_chain", boom)
    r = check(signed, UNVERIFIABLE)
    assert "RuntimeError" in r.detail and "disk on fire" not in r.detail


def test_verify_uses_no_process_network_or_device(signed, keys, monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("no process, network or device")
    monkeypatch.setattr(adb.subprocess, "run", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    check(signed, SIGNATURE_VERIFIED, public_keys=anchor(keys))


# -- CLI --------------------------------------------------------------------------------------

def run(*args):
    return cli.main([str(a) for a in args])


def test_cli_help():
    for args in (["bundle", "--help"], ["bundle", "export", "--help"],
                 ["bundle", "verify", "--help"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(args)
        assert exc.value.code == 0


def test_cli_export_and_verify(store, fake, keys, tmp_path, capsys, isolated_data_dir):
    populate(store, (PKG, OTHER))
    sign(store, keys)
    db, out = tmp_path / "t.sqlite", tmp_path / "bundle"
    capsys.readouterr()
    assert run("bundle", "export", "T001", "--output", out, "--db", db) == 0
    printed = capsys.readouterr().out
    sealed = manifest(out)["bundle_sha256"]
    assert sealed in printed
    kid, private, public = keys["a"]
    assert run("bundle", "verify", out, "--public-key", public, "--key-id", kid,
               "--expect-sha256", sealed) == 0
    text = capsys.readouterr().out
    assert "Result: SIGNATURE_VERIFIED" in text and "fingerprint pinned" in text
    assert run("bundle", "verify", out) == 0
    assert "Result: VERIFIED" in capsys.readouterr().out
    assert run("bundle", "verify", out, "--public-key", keys["b"][2]) == cli.EXIT_INTEGRITY
    assert "UNVERIFIED (SIGNED_UNTRUSTED" in capsys.readouterr().out
    assert run("bundle", "verify", out, "--public-key", keys["b"][2], "--key-id",
               kid) == cli.EXIT_ERROR  # key-ID mismatch: refused before reading the bundle
    assert run("bundle", "verify", out, "--require-signature") == cli.EXIT_INTEGRITY
    assert run("bundle", "verify", out, "--expect-sha256", "xyz") == cli.EXIT_ERROR
    assert run("bundle", "verify", out, "--public-key", private) == cli.EXIT_ERROR
    edit_json(one(out, "evidence/T001/*-packages.json"),
              lambda d: d["record"]["summary"].update(total=1))
    assert run("bundle", "verify", out, "--public-key", public) == cli.EXIT_INTEGRITY
    assert "Result: HASH MISMATCH" in capsys.readouterr().out
    assert run("bundle", "export", "T001", "--output", out, "--db", db) == cli.EXIT_ERROR

    secret = private.read_bytes()
    seed = serialization.load_pem_private_key(secret, None).private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())
    secrets = [seed.hex(), base64.b64encode(seed).decode(),
               *[line for line in secret.decode().splitlines() if "-----" not in line]]
    out_text = capsys.readouterr()
    blobs = [p.read_bytes().decode("latin-1") for p in out.rglob("*") if p.is_file()]
    assert not any(s in b for s in secrets for b in blobs + [out_text.out, out_text.err])
