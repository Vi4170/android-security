"""Stage 10: APK acquisition gated on a signed integrity checkpoint. No device: fake adb."""

import base64
import json
import socket
import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization  # noqa: E402

from android_security_lab import cli, integrity, reporting  # noqa: E402
from android_security_lab.acquisition.apk import analyze_apk  # noqa: E402
from android_security_lab.authorization import session as session_mod  # noqa: E402
from android_security_lab.authorization import TargetStore  # noqa: E402
from android_security_lab.authorization.session import (  # noqa: E402
    AuthorizationDenied, IntegrityDenied,
)
from android_security_lab.device import adb  # noqa: E402
from android_security_lab.evidence import Evidence, load  # noqa: E402
from android_security_lab.integrity import policy as policy_mod, signing  # noqa: E402
from android_security_lab.integrity.policy import (  # noqa: E402
    REASON_PREFIX, Failure, IntegrityPolicy,
)
from test_apk import (  # noqa: E402,F401
    APK_OP, PKG, apk_session, cli_env, fake, forge_inventory, inventory, ready, setup_target,
    store,
)
from test_device_info import NOW  # noqa: E402
from test_integrity import tamper  # noqa: E402
from test_report import VERDICTS  # noqa: E402
from test_signing import reseal  # noqa: E402


@pytest.fixture
def keys(tmp_path):
    """{"a": (key_id, private, public), "b": ...}: two independent key pairs."""
    return {n: signing.generate(tmp_path / f"keys-{n}") for n in ("a", "b")}


def public(keys, *names):
    return tuple(signing.load_public(keys[n][2]) for n in names)


def policy(keys, *names, checkpoints=()):
    return IntegrityPolicy(True, public(keys, *names), tuple(checkpoints))


def sign(store, keys, name="a", now=NOW + timedelta(minutes=1, seconds=30)):
    """A checkpoint of the current chain, signed with key `name` (None: unsigned)."""
    signer = signing.load_private(keys[name][1], allow_open_permissions=True) if name else None
    chain = integrity.verify_chain(store, integrity.load_checkpoints(),
                                   {signer.key_id: signer.public} if signer else {})
    return integrity.write_checkpoint(chain, now, signer)


def gated(store, pol, package=PKG):
    return analyze_apk(apk_session(store), package, keep=False, integrity=pol)


def denied(store, fake, pol, failure, isolated_data_dir=None):
    """The acquisition is refused by the integrity policy, audited, and nothing is pulled."""
    before = len(store.audit_entries(limit=None))
    with pytest.raises(IntegrityDenied) as exc:
        analyze_apk(apk_session(store), PKG, integrity=pol)
    result = exc.value.integrity
    assert result.failure is failure, result
    assert not result and not exc.value.result
    assert fake.pulls() == []
    entries = store.audit_entries(limit=None)[before:]
    assert [(e["action"], e["result"], e["operation"]) for e in entries] == [
        ("AUTHORIZATION_CHECK", "allowed", APK_OP.value),  # the session
        ("AUTHORIZATION_DENIED", "denied", APK_OP.value)]  # the integrity policy
    assert entries[1]["reason"].startswith(f"{REASON_PREFIX}{failure.value}; ")
    if isolated_data_dir is not None:
        assert not (isolated_data_dir / "work").exists()
        assert not list((isolated_data_dir / "evidence" / "T001").glob("*-apk-analysis*"))
    return result


def gate_never_called(monkeypatch):
    def called(*a, **k):
        raise AssertionError("integrity gate reached")
    monkeypatch.setattr(policy_mod, "check", called)


# -- passing ------------------------------------------------------------------------

def test_signed_checkpoint_with_trusted_key_allows_the_pull(store, fake, keys):
    ready(store, fake)
    sign(store, keys)
    ev = gated(store, policy(keys, "a"))
    r = ev.record
    assert r["schema"] == 6 and r["status"] == "complete" and len(fake.pulls()) == 1
    p = r["integrity"]
    assert p["policy"] == "require_signed_checkpoint" and p["result"] == "PASSED"
    assert p["key_id"] == keys["a"][0] and p["checkpoint"].endswith("-checkpoint.json")
    assert p["covered_chain_positions"] < p["chain_length"]  # the session's check is newer
    last = store.audit_entries()[-4:]
    assert [(e["action"], e["result"]) for e in last] == [
        ("AUTHORIZATION_CHECK", "allowed"), ("AUTHORIZATION_CHECK", "allowed"),
        ("APK_ACQUIRED", "ok"), ("APK_ANALYZED", "complete")]
    assert last[1]["reason"].startswith(f"{REASON_PREFIX}PASSED; ")
    assert keys["a"][0] in last[1]["reason"]


def test_one_trusted_key_among_several_is_enough(store, fake, keys):
    ready(store, fake)
    sign(store, keys)
    assert gated(store, policy(keys, "b", "a")).record["integrity"]["key_id"] == keys["a"][0]


def test_without_a_requirement_nothing_changes(store, fake):
    ready(store, fake)
    for pol in (None, IntegrityPolicy(False)):
        assert gated(store, pol).record["integrity"] is None
        assert not store.audit_entries()[-3]["reason"].startswith(REASON_PREFIX)


def test_gate_runs_after_inventory_and_before_the_pull(store, fake, keys, monkeypatch):
    ready(store, fake)
    sign(store, keys)
    order = []
    real = policy_mod.check

    def check(*a, **k):
        order.append("gate")
        return real(*a, **k)
    find = session_mod.find_package

    def find_package(*a):
        order.append("inventory")
        return find(*a)
    monkeypatch.setattr(policy_mod, "check", check)
    monkeypatch.setattr(session_mod, "find_package", find_package)
    fake.pull_action = lambda local: (order.append("pull"), local.write_bytes(fake.apk))
    gated(store, policy(keys, "a"))
    assert order == ["inventory", "gate", "pull"]


def test_gate_verifies_the_chain_before_recording_its_own_decision(store, fake, keys):
    """No circularity: the decision record is appended after the state it judged."""
    ready(store, fake)
    sign(store, keys)
    gated(store, policy(keys, "a"))
    decision = next(e for e in store.audit_entries(limit=None)
                    if (e["reason"] or "").startswith(REASON_PREFIX))
    judged = int(decision["reason"].split(" of ")[1].split()[0])
    assert decision["chain_seq"] == judged + 1  # it saw the session's check, not itself


# -- failing: each one fails closed, is audited, and pulls nothing ------------------------

def test_missing_public_key(store, fake, keys, isolated_data_dir):
    ready(store, fake)
    sign(store, keys)
    denied(store, fake, IntegrityPolicy(True), Failure.MISSING_PUBLIC_KEY, isolated_data_dir)


def test_no_checkpoint(store, fake, keys, isolated_data_dir):
    ready(store, fake)
    denied(store, fake, policy(keys, "a"), Failure.NO_CHECKPOINT, isolated_data_dir)


def test_unsigned_checkpoint(store, fake, keys):
    ready(store, fake)
    sign(store, keys, name=None)
    denied(store, fake, policy(keys, "a"), Failure.UNSIGNED)


@pytest.mark.parametrize("signed_by, trusted", [("a", "b"), ("b", "a")])
def test_signed_by_an_untrusted_or_wrong_key(store, fake, keys, signed_by, trusted):
    ready(store, fake)
    sign(store, keys, signed_by)
    result = denied(store, fake, policy(keys, trusted), Failure.SIGNED_UNTRUSTED)
    assert "another key ID" in result.detail and result.key_id is None


def test_unsigned_newer_checkpoint_does_not_hide_an_untrusted_one(store, fake, keys):
    ready(store, fake)
    sign(store, keys, "b")
    sign(store, keys, None, now=NOW + timedelta(minutes=1, seconds=40))
    denied(store, fake, policy(keys, "a"), Failure.SIGNED_UNTRUSTED)


def test_invalid_signature(store, fake, keys):
    ready(store, fake)
    reseal(sign(store, keys), created_at="2001-01-01T00:00:00.000000+00:00")
    denied(store, fake, policy(keys, "a"), Failure.SIGNATURE_INVALID)


def test_key_id_relabelled_to_a_trusted_key(store, fake, keys):
    ready(store, fake)
    reseal(sign(store, keys, "b"), key_id=keys["a"][0])  # claims to be key a
    denied(store, fake, policy(keys, "a"), Failure.SIGNATURE_INVALID)


def test_invalid_signature_blocks_even_with_another_valid_checkpoint(store, fake, keys):
    ready(store, fake)
    sign(store, keys)
    reseal(sign(store, keys, now=NOW + timedelta(minutes=1, seconds=40)),
           created_at="2001-01-01T00:00:00.000000+00:00")
    denied(store, fake, policy(keys, "a"), Failure.SIGNATURE_INVALID)


@pytest.mark.parametrize("content", [b"{", b"[]", b'{"version": 2}', b"\xff" * 10])
def test_malformed_checkpoint(store, fake, keys, isolated_data_dir, content):
    ready(store, fake)
    sign(store, keys)
    (isolated_data_dir / "integrity" / "99999999T000000000000Z-checkpoint.json").write_bytes(content)
    denied(store, fake, policy(keys, "a"), Failure.CHECKPOINT_MALFORMED)


def test_broken_chain_even_though_the_signature_verifies(store, fake, keys, tmp_path):
    ready(store, fake)
    sign(store, keys)
    tamper(tmp_path / "t.sqlite", ("UPDATE audit_log SET reason = 'edited' WHERE id = 1",))
    denied(store, fake, policy(keys, "a"), Failure.CHAIN_BROKEN)


def test_record_appended_after_the_checkpoint_but_unchained(store, fake, keys, tmp_path):
    ready(store, fake)
    sign(store, keys)
    tamper(tmp_path / "t.sqlite", ("INSERT INTO audit_log (timestamp, target_ref, action, "
                                   "result, reason) VALUES ('x', 'T001', 'X', 'ok', 'x')",))
    denied(store, fake, policy(keys, "a"), Failure.CHAIN_BROKEN)


def test_unverifiable_chain(store, fake, keys, monkeypatch):
    ready(store, fake)
    sign(store, keys)
    monkeypatch.setattr(integrity, "MAX_AUDIT_ROWS", 3)
    denied(store, fake, policy(keys, "a"), Failure.CHAIN_UNVERIFIABLE)


def test_truncated_log_is_a_checkpoint_mismatch(store, fake, keys, tmp_path):
    ready(store, fake)
    store.record_audit(NOW + timedelta(minutes=1, seconds=10), "T001", "X", "ok", "filler")
    sign(store, keys)
    last = store.audit_entries()[-1]["id"]  # the filler, not the inventory's record
    tamper(tmp_path / "t.sqlite", ("DELETE FROM audit_log WHERE id = ?", (last,)))
    denied(store, fake, policy(keys, "a"), Failure.CHECKPOINT_MISMATCH)


def test_rollback_detected_only_against_a_newer_checkpoint(store, fake, keys, tmp_path,
                                                          isolated_data_dir):
    ready(store, fake)
    sign(store, keys)
    snapshot = sqlite3.connect(tmp_path / "old.sqlite")
    store.conn.backup(snapshot)  # the state an attacker will roll back to
    store.record_audit(NOW + timedelta(minutes=1, seconds=35), "T001", "X", "ok", "later")
    newer = sign(store, keys, now=NOW + timedelta(minutes=1, seconds=40))
    kept = tmp_path / "elsewhere.json"
    kept.write_bytes(newer.read_bytes())
    newer.unlink()  # the attacker also removes the local copy
    snapshot.backup(store.conn)  # ... and rolls the database back
    snapshot.close()
    # the local state is consistent again, so it passes (the documented limitation) ...
    assert gated(store, policy(keys, "a")).record["integrity"]["result"] == "PASSED"
    # ... the rollback shows once a newer checkpoint copy kept elsewhere is supplied
    snapshot = sqlite3.connect(tmp_path / "old.sqlite")
    snapshot.backup(store.conn)
    fake.calls.clear()
    denied(store, fake, policy(keys, "a", checkpoints=[str(kept)]), Failure.CHECKPOINT_MISMATCH)


def test_checkpoint_of_another_database_state(store, fake, keys, tmp_path):
    ready(store, fake)
    other = tmp_path / "other.sqlite"
    with TargetStore(other) as s:  # a different log, signed with the trusted key
        s.record_audit(NOW, "T009", "X", "ok", "other")
        chain = integrity.verify_chain(s, [], {})
    body = json.loads(sign(store, keys).read_text())
    elsewhere = tmp_path / "other-checkpoint.json"
    elsewhere.write_text(json.dumps({**body, "chain_head": chain.head}))
    reseal(elsewhere)
    denied(store, fake, policy(keys, "a", checkpoints=[str(elsewhere)]),
           Failure.CHECKPOINT_MISMATCH)


def test_inventory_newer_than_the_checkpoint_is_not_covered(store, fake, keys):
    setup_target(store)
    sign(store, keys)
    inventory(store)
    result = denied(store, fake, policy(keys, "a"), Failure.NOT_COVERED)
    assert "package inventory" in result.detail


def test_other_evidence_not_covered(store, fake, keys, isolated_data_dir):
    """Evidence exists that no signed checkpoint covers: the next pull waits for one."""
    ready(store, fake)
    sign(store, keys)
    ev = gated(store, policy(keys, "a"))
    ev.save(NOW + timedelta(minutes=2))
    fake.calls.clear()
    result = denied(store, fake, policy(keys, "a"), Failure.NOT_COVERED)
    assert "apk-analysis" in result.detail
    sign(store, keys, now=NOW + timedelta(minutes=2, seconds=30))
    fake.calls.clear()
    assert gated(store, policy(keys, "a")).record["integrity"]["result"] == "PASSED"


def test_evidence_hash_mismatch(store, fake, keys, isolated_data_dir):
    ready(store, fake)
    gated(store, None).save(NOW + timedelta(minutes=2))
    sign(store, keys, now=NOW + timedelta(minutes=2, seconds=30))
    [saved] = (isolated_data_dir / "evidence" / "T001").glob("*-apk-analysis.json")
    data = json.loads(saved.read_text())
    data["record"]["status"] = "edited"
    saved.write_text(json.dumps(data))
    fake.calls.clear()
    denied(store, fake, policy(keys, "a"), Failure.EVIDENCE_MISMATCH)


def test_saved_evidence_deleted_after_signing(store, fake, keys, isolated_data_dir):
    ready(store, fake)
    ev = gated(store, None)
    cli._save(store, ev, APK_OP)
    sign(store, keys, now=NOW + timedelta(minutes=2, seconds=30))
    next((isolated_data_dir / "evidence" / "T001").glob("*-apk-analysis.json")).unlink()
    fake.calls.clear()
    denied(store, fake, policy(keys, "a"), Failure.EVIDENCE_MISMATCH)


def test_evidence_without_an_audit_record(store, fake, keys):
    ready(store, fake)
    sign(store, keys)
    Evidence.create("device-info", "T001", {
        "kind": "device-info", "target_id": "T001", "schema": 1,
        "collected_at": "2026-09-25T12:00:30.000000+00:00"}).save(NOW + timedelta(seconds=30))
    denied(store, fake, policy(keys, "a"), Failure.AUDIT_MISMATCH)


def test_cryptography_unavailable(store, fake, keys, monkeypatch):
    ready(store, fake)
    sign(store, keys)
    pol = policy(keys, "a")

    def unavailable():
        raise signing.SigningError("signing needs the optional 'cryptography' package")
    monkeypatch.setattr(signing, "_crypto", unavailable)
    denied(store, fake, pol, Failure.CRYPTO_UNAVAILABLE)


def test_verification_error_fails_closed(store, fake, keys, monkeypatch):
    ready(store, fake)
    sign(store, keys)

    def boom(*a, **k):
        raise RuntimeError("disk on fire")
    monkeypatch.setattr(reporting, "examine", boom)
    result = denied(store, fake, policy(keys, "a"), Failure.VERIFICATION_ERROR)
    assert "disk on fire" not in result.reason


def test_anything_integrity_verify_reports_also_denies(store, fake, keys, monkeypatch):
    ready(store, fake)
    sign(store, keys)
    monkeypatch.setattr(reporting.Examination, "problems", lambda self, *a, **k: ["surprise"])
    denied(store, fake, policy(keys, "a"), Failure.INTEGRITY_PROBLEM)


def test_check_never_passes_without_a_requirement(store, keys):
    assert not policy_mod.check(store, "T001", {}, IntegrityPolicy(False, public(keys, "a")))


def test_private_key_is_not_a_trust_anchor(keys):
    signer = signing.load_private(keys["a"][1], allow_open_permissions=True)
    for bad in (signer, keys["a"][2], "key", signer.public.raw):
        with pytest.raises(TypeError):
            IntegrityPolicy(True, (bad,))
    with pytest.raises(signing.SigningError, match="private key"):
        signing.load_public(keys["a"][1])
    a, b = public(keys, "a", "b")
    with pytest.raises(ValueError, match="key_id"):  # key A's name on key B's bytes
        IntegrityPolicy(True, (signing.PublicKey(a.key_id, b.raw, "forged"),))


def test_session_expiring_during_verification_pulls_nothing(store, fake, keys, monkeypatch):
    ready(store, fake)
    sign(store, keys)
    session = apk_session(store)
    real = policy_mod.check

    def slow(*a, **k):
        result = real(*a, **k)
        session.clock = lambda: NOW + timedelta(minutes=5)  # past SESSION_TTL
        return result
    monkeypatch.setattr(policy_mod, "check", slow)
    with pytest.raises(session_mod.SessionExpired):
        analyze_apk(session, PKG, integrity=policy(keys, "a"))
    assert fake.pulls() == []


def test_keys_in_data_keys_are_never_trusted_implicitly(store, fake, isolated_data_dir):
    ready(store, fake)
    signing.generate()  # data/keys/, the default location
    signer = signing.load_private(signing.default_private_key(), allow_open_permissions=True)
    integrity.write_checkpoint(integrity.verify_chain(
        store, integrity.load_checkpoints(), {signer.key_id: signer.public}),
        NOW + timedelta(minutes=1, seconds=30), signer)
    denied(store, fake, IntegrityPolicy(True), Failure.MISSING_PUBLIC_KEY)


# -- the earlier checks still come first -------------------------------------------------------

@pytest.mark.parametrize("change", [
    lambda s: s.set_scope("T001", operations="package_enumeration"),  # operation not in scope
    lambda s: s.revoke("T001"),  # target no longer authorized
])
def test_authorization_failures_never_reach_the_gate(store, fake, keys, monkeypatch, change):
    ready(store, fake)
    sign(store, keys)
    change(store)
    gate_never_called(monkeypatch)
    with pytest.raises(AuthorizationDenied) as exc:
        gated(store, policy(keys, "a"))
    assert not isinstance(exc.value, IntegrityDenied) and fake.pulls() == []


def test_unknown_target_never_reaches_the_gate(store, fake, keys, monkeypatch):
    gate_never_called(monkeypatch)
    with pytest.raises(AuthorizationDenied):
        gated(store, policy(keys, "a"))
    assert fake.pulls() == []


def entry(record):
    return next(p for p in record["packages"] if p["name"] == PKG)


@pytest.mark.parametrize("package, mutate", [
    ("com.not.there", None),  # not inventoried
    (PKG, lambda r: entry(r).update(apk_path="/data/data/x/base.apk")),  # bad path
    (PKG, lambda r: r["packages"].append(dict(entry(r)))),  # conflicting records
])
def test_inventory_and_path_failures_never_reach_the_gate(store, fake, keys, monkeypatch,
                                                          package, mutate):
    ready(store, fake)
    if mutate:
        forge_inventory(store, mutate)
    sign(store, keys)  # even a signed checkpoint over it does not help
    gate_never_called(monkeypatch)
    with pytest.raises(AuthorizationDenied) as exc:
        gated(store, policy(keys, "a"), package)
    assert not isinstance(exc.value, IntegrityDenied) and fake.pulls() == []


def test_stale_inventory_never_reaches_the_gate(store, fake, keys, monkeypatch):
    ready(store, fake)
    sign(store, keys)
    gate_never_called(monkeypatch)
    with pytest.raises(AuthorizationDenied):
        analyze_apk(apk_session(store, offset=timedelta(hours=25)), PKG,
                    integrity=policy(keys, "a"))
    assert fake.pulls() == []


# -- CLI and report ------------------------------------------------------------------------

def run(*args):
    return cli.main(list(args))


def test_cli_help_lists_the_policy(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["apk", "analyze", "--help"])
    out = capsys.readouterr().out
    assert exc.value.code == 0
    assert "--require-signed-integrity" in out and "--public-key" in out and "--checkpoint" in out


def test_cli_workflow_report_and_no_private_key_leak(cli_env, keys, capsys, isolated_data_dir,
                                                     tmp_path, monkeypatch):
    db, (kid, private, pub) = cli_env, keys["a"]
    assert run("integrity", "checkpoint", "--key", str(private), "--db", db) == 0
    assert run("apk", "analyze", "T001", PKG, "--db", db, "--require-signed-integrity",
               "--public-key", str(pub)) == 0
    out = capsys.readouterr().out
    assert f"require_signed_checkpoint: PASSED (key {kid[:16]}" in out
    # the new evidence is not covered yet: the next acquisition is denied until re-signed
    assert run("apk", "analyze", "T001", PKG, "--db", db, "--require-signed-integrity",
               "--public-key", str(pub)) == cli.EXIT_DENIED
    err = capsys.readouterr().err
    assert "NOT_COVERED" in err and "Nothing was collected" in err
    for fmt in reporting.FORMATS:
        assert run("report", "T001", "--db", db, "--format", fmt, "--public-key", str(pub)) == 0
    reports = [p.read_text(encoding="utf-8").replace(r"\_", "_")  # Markdown escapes _
               for p in (isolated_data_dir / "reports" / "T001").iterdir()]
    for text in reports:
        assert "APK Acquisition Integrity Policy" in text and "PASSED" in text
        assert "NOT_COVERED" in text and "require_signed_checkpoint: PASSED (checkpoint" in text
        assert not VERDICTS.search(text)
    out = capsys.readouterr()

    pem = private.read_bytes()
    seed = serialization.load_pem_private_key(pem, None).private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())
    secrets = [seed.hex(), base64.b64encode(seed).decode(),
               *[line for line in pem.decode().splitlines() if "-----" not in line]]
    written = [p.read_bytes().decode("latin-1") for p in isolated_data_dir.rglob("*")
               if p.is_file()] + [Path(db).read_bytes().decode("latin-1"), out.out, out.err]
    assert not any(s in blob for s in secrets for blob in written)


def test_cli_requires_a_public_key(cli_env, fake, capsys):
    capsys.readouterr()
    assert run("apk", "analyze", "T001", PKG, "--db", cli_env,
               "--require-signed-integrity") == cli.EXIT_DENIED
    assert "MISSING_PUBLIC_KEY" in capsys.readouterr().err and fake.pulls() == []


@pytest.mark.parametrize("extra", [["--public-key", "x.pub"], ["--checkpoint", "x.json"]])
def test_cli_key_without_the_requirement_is_refused(cli_env, fake, capsys, extra):
    fake.calls.clear()
    assert run("apk", "analyze", "T001", PKG, "--db", cli_env, *extra) == cli.EXIT_ERROR
    assert fake.calls == []


def test_cli_private_key_or_missing_crypto_stops_before_any_access(cli_env, fake, keys, capsys,
                                                                  monkeypatch):
    def audit_count():
        with TargetStore(cli_env, readonly=True) as s:
            return len(s.audit_entries(limit=None))
    fake.calls.clear()
    before = audit_count()
    assert run("apk", "analyze", "T001", PKG, "--db", cli_env, "--require-signed-integrity",
               "--public-key", str(keys["a"][1])) == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "holds a private key" in err and "PRIVATE KEY" not in err

    def unavailable():
        raise signing.SigningError("signing needs the optional 'cryptography' package")
    monkeypatch.setattr(signing, "_crypto", unavailable)
    assert run("apk", "analyze", "T001", PKG, "--db", cli_env, "--require-signed-integrity",
               "--public-key", str(keys["a"][2])) == cli.EXIT_ERROR
    assert fake.calls == []
    assert audit_count() == before


def test_integrity_check_uses_no_process_network_or_device(store, fake, keys, monkeypatch,
                                                           isolated_data_dir):
    ready(store, fake)
    sign(store, keys)
    [inv] = (isolated_data_dir / "evidence" / "T001").glob("*-packages.json")
    provenance = {"file": inv.relative_to(isolated_data_dir).as_posix(),
                  "sha256": load(inv).sha256}

    def forbidden(*a, **k):
        raise AssertionError("no process, network or device in the integrity check")
    monkeypatch.setattr(adb.subprocess, "run", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    fake.calls.clear()
    assert policy_mod.check(store, "T001", provenance, policy(keys, "a"))
    assert fake.calls == []


def test_gate_is_bound_to_the_inventory_the_path_came_from(store, fake, keys, isolated_data_dir):
    ready(store, fake)
    sign(store, keys)
    [inv] = (isolated_data_dir / "evidence" / "T001").glob("*-packages.json")
    rel = inv.relative_to(isolated_data_dir).as_posix()
    for provenance in ({"file": rel, "sha256": "0" * 64}, {"file": "evidence/T001/x.json",
                                                         "sha256": load(inv).sha256}, {}):
        result = policy_mod.check(store, "T001", provenance, policy(keys, "a"))
        assert result.failure is Failure.EVIDENCE_MISMATCH


def test_cryptography_unavailable_is_named_even_without_signed_checkpoints(store, fake, keys,
                                                                         monkeypatch):
    ready(store, fake)
    sign(store, keys, None)
    pol = policy(keys, "a")

    def unavailable():
        raise signing.SigningError("signing needs the optional 'cryptography' package")
    monkeypatch.setattr(signing, "_crypto", unavailable)
    denied(store, fake, pol, Failure.CRYPTO_UNAVAILABLE)
