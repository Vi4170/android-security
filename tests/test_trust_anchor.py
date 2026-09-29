"""Stage 11: an external trust anchor. The private key lives on a signing machine; the
assessment machine holds only a public key, pinned to its fingerprint. No device: fake adb."""

import base64
import json
import shutil
import socket
import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from android_security_lab import cli, integrity, reporting  # noqa: E402
from android_security_lab.acquisition.apk import analyze_apk  # noqa: E402
from android_security_lab.authorization import TargetStore  # noqa: E402
from android_security_lab.authorization.session import IntegrityDenied  # noqa: E402
from android_security_lab.device import adb  # noqa: E402
from android_security_lab.integrity import signing  # noqa: E402
from android_security_lab.integrity.policy import Failure, IntegrityPolicy  # noqa: E402
from android_security_lab.integrity.signing import (  # noqa: E402
    SIGNATURE_INVALID, SIGNATURE_VERIFIED, SIGNED_UNTRUSTED, SigningError,
)
from test_apk import PKG, apk_session, cli_env, fake, ready, store  # noqa: E402,F401
from test_device_info import NOW  # noqa: E402
from test_integrity import tamper  # noqa: E402
from test_report import VERDICTS  # noqa: E402
from test_signing import reseal  # noqa: E402

# RFC 8032 section 7.1, test 1: a fixed public key and its fingerprint, computed separately
RFC8032_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
RFC8032_KEY_ID = "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9"


@pytest.fixture
def machines(tmp_path):
    """A signing machine (private keys) and a transfer medium (public keys, checkpoints),
    both outside the assessment machine's data directory and data/keys/."""
    signer, usb = tmp_path / "signing-machine", tmp_path / "usb"
    usb.mkdir()
    keys = {}
    for name in ("a", "b"):
        kid, private, public = signing.generate(signer / name)
        keys[name] = (kid, private, shutil.copy(public, usb / f"{name}.pub"))
    return signer, usb, keys


def anchor(keys, name, pin=True):
    """What the assessment machine trusts: the public key file, pinned to its key ID."""
    kid, _, public = keys[name]
    return signing.trust_anchors([public], [kid] if pin else [])


def external_checkpoint(store, keys, usb, name="a", now=NOW + timedelta(minutes=1, seconds=30)):
    """Unsigned checkpoint made here, signed on the signing machine, copied back here."""
    unsigned = integrity.write_checkpoint(
        integrity.verify_chain(store, integrity.load_checkpoints()), now)
    signer = signing.load_private(keys[name][1], allow_open_permissions=True)
    signed = integrity.sign_checkpoint_file(unsigned, signer, usb / f"signed-{unsigned.name}")
    return shutil.copy(signed, integrity.checkpoint_dir() / f"{unsigned.stem}-signed.json"), signed


def gate(store, keys, name="a", pin=True, checkpoints=()):
    pol = IntegrityPolicy(True, tuple(anchor(keys, name, pin).values()), tuple(checkpoints))
    return analyze_apk(apk_session(store), PKG, keep=False, integrity=pol)


def refused(store, fake, keys, failure, **kw):
    with pytest.raises(IntegrityDenied) as exc:
        gate(store, keys, **kw)
    assert exc.value.integrity.failure is failure, exc.value.integrity
    assert fake.pulls() == []


# -- fingerprints ------------------------------------------------------------------------------

def pem(raw: bytes) -> bytes:
    return ed25519.Ed25519PublicKey.from_public_bytes(raw).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def test_fingerprint_is_deterministic(tmp_path):
    lf = tmp_path / "rfc.pub"
    lf.write_bytes(pem(RFC8032_PUBLIC))
    crlf = tmp_path / "rfc-crlf.pub"
    crlf.write_bytes(pem(RFC8032_PUBLIC).replace(b"\n", b"\r\n"))
    for path in (lf, crlf):  # the fingerprint is of the key, not of the file's bytes
        assert signing.load_public(path).key_id == RFC8032_KEY_ID
        assert signing.load_public(path, RFC8032_KEY_ID.upper()).pinned is True
    assert signing.load_public(lf).pinned is False


@pytest.mark.parametrize("text", [RFC8032_KEY_ID[:16], RFC8032_KEY_ID + "0", "g" * 64, "",
                                  None, 42, f" {RFC8032_KEY_ID[:-1]}"])
def test_only_full_fingerprints_are_accepted(text):
    with pytest.raises(SigningError, match="64-hex-digit"):
        signing.parse_key_id(text)


def test_pinned_key_must_match_exactly(machines):
    _, _, keys = machines
    with pytest.raises(SigningError, match="not the expected") as exc:
        signing.load_public(keys["b"][2], keys["a"][0])
    assert keys["a"][0] in str(exc.value) and keys["b"][0] in str(exc.value)
    assert "PUBLIC KEY" not in str(exc.value)


def test_trust_anchors_pin_both_ways(machines):
    _, _, keys = machines
    both = signing.trust_anchors([keys["a"][2], keys["b"][2]], [keys["a"][0], keys["b"][0]])
    assert set(both) == {keys["a"][0], keys["b"][0]} and all(k.pinned for k in both.values())
    assert not any(k.pinned for k in signing.trust_anchors([keys["a"][2]]).values())
    with pytest.raises(SigningError, match="not a pinned"):  # a key file nobody vouched for
        signing.trust_anchors([keys["a"][2], keys["b"][2]], [keys["a"][0]])
    with pytest.raises(SigningError, match="no --public-key has the pinned key ID"):
        signing.trust_anchors([keys["a"][2]], [keys["a"][0], keys["b"][0]])
    with pytest.raises(SigningError, match="none was given"):
        signing.trust_anchors([], [keys["a"][0]])
    assert signing.trust_anchors() == {}


def test_modified_public_key_is_refused_when_pinned(machines):
    _, usb, keys = machines
    text = keys["a"][2].read_text()
    body = text.splitlines()[1]
    for i in (-2, -5, -10):  # change key bytes (not the fixed SPKI header)
        c = body[i]
        changed = text.replace(body, body[:i] + ("A" if c != "A" else "B") + body[i + 1:])
        path = usb / f"modified{i}.pub"
        path.write_text(changed)
        with pytest.raises(SigningError):
            signing.load_public(path, keys["a"][0])


# -- import --------------------------------------------------------------------------------

def test_import_checks_the_fingerprint_and_keeps_a_canonical_copy(machines, isolated_data_dir):
    _, _, keys = machines
    kid = keys["a"][0]
    key, path = signing.import_public(keys["a"][2], kid)
    assert path == isolated_data_dir / "trust" / f"ed25519-{kid[:16]}.pub"
    assert key.pinned and signing.load_public(path, kid).raw == key.raw
    with pytest.raises(FileExistsError):  # never overwrites
        signing.import_public(keys["a"][2], kid)
    with pytest.raises(SigningError, match="not the expected"):
        signing.import_public(keys["b"][2], kid, isolated_data_dir / "other.pub")
    assert not (isolated_data_dir / "other.pub").exists()
    with pytest.raises(SigningError, match="private key"):
        signing.import_public(keys["a"][1], kid, isolated_data_dir / "p.pub")
    with pytest.raises(SigningError, match="data/evidence"):
        signing.import_public(keys["a"][2], kid, isolated_data_dir / "evidence" / "x.pub")


def test_imported_key_is_not_trusted_automatically(store, fake, machines, isolated_data_dir):
    _, usb, keys = machines
    ready(store, fake)
    external_checkpoint(store, keys, usb)
    signing.import_public(keys["a"][2], keys["a"][0])
    signed = [c for c in integrity.verify_chain(store, integrity.load_checkpoints()).checkpoints
              if c.key_id]
    assert signed and all(c.signature == SIGNED_UNTRUSTED for c in signed)
    with pytest.raises(IntegrityDenied) as exc:
        analyze_apk(apk_session(store), PKG, integrity=IntegrityPolicy(True))
    assert exc.value.integrity.failure is Failure.MISSING_PUBLIC_KEY and fake.pulls() == []


# -- signing on another machine ---------------------------------------------------------------

def test_sign_checkpoint_file_keeps_the_payload_and_verifies_here(store, fake, machines):
    _, usb, keys = machines
    ready(store, fake)
    local, signed = external_checkpoint(store, keys, usb)
    unsigned = json.loads(sorted(integrity.checkpoint_dir().glob("*Z-checkpoint.json"))[0]
                          .read_text())
    body = json.loads(signed.read_text())
    assert body["version"] == 2 and body["key_id"] == keys["a"][0]
    for field in ("chain_length", "chain_head", "legacy_records", "legacy_digest", "created_at"):
        assert body[field] == unsigned[field]
    result = integrity.verify_chain(store, integrity.load_checkpoints(), anchor(keys, "a"))
    assert {c.signature for c in result.checkpoints} == {"UNSIGNED", SIGNATURE_VERIFIED}
    assert result.status == integrity.CHAIN_VERIFIED


def test_sign_checkpoint_file_refusals(store, fake, machines):
    _, usb, keys = machines
    ready(store, fake)
    local, signed = external_checkpoint(store, keys, usb)
    signer = signing.load_private(keys["a"][1], allow_open_permissions=True)
    with pytest.raises(integrity.CheckpointRefused, match="already signed"):
        integrity.sign_checkpoint_file(signed, signer, usb / "twice.json")
    [unsigned] = integrity.checkpoint_dir().glob("*Z-checkpoint.json")
    edited = usb / "edited.json"
    edited.write_text(unsigned.read_text().replace('"chain_length": ', '"chain_length": 1'))
    with pytest.raises(integrity.CheckpointRefused, match="not a valid checkpoint"):
        integrity.sign_checkpoint_file(edited, signer, usb / "edited-signed.json")
    with pytest.raises(FileExistsError):
        integrity.sign_checkpoint_file(unsigned, signer, signed)
    assert not (usb / "twice.json").exists() and not (usb / "edited-signed.json").exists()


def test_signing_a_forged_but_resealed_checkpoint_does_not_help(store, fake, machines, tmp_path):
    """The signer does not read the log; the assessment machine still matches the chain."""
    _, usb, keys = machines
    ready(store, fake)
    [unsigned] = [integrity.write_checkpoint(
        integrity.verify_chain(store, integrity.load_checkpoints()), NOW + timedelta(minutes=1))]
    forged = usb / "forged.json"
    shutil.copy(unsigned, forged)
    unsigned.unlink()
    reseal(forged, chain_head="0" * 64)
    signer = signing.load_private(keys["a"][1], allow_open_permissions=True)
    integrity.sign_checkpoint_file(forged, signer, integrity.checkpoint_dir() / "f-signed.json")
    refused(store, fake, keys, Failure.CHECKPOINT_MISMATCH)


# -- the Stage 10 gate with only the external public key ----------------------------------------

def test_gate_passes_with_only_the_external_public_key(store, fake, machines, monkeypatch,
                                                       isolated_data_dir):
    signer_dir, usb, keys = machines
    ready(store, fake)
    external_checkpoint(store, keys, usb)
    shutil.rmtree(signer_dir)  # the private key is not on this machine

    def private_key_needed(*a, **k):
        raise AssertionError("a private key was needed")
    monkeypatch.setattr(signing, "load_private", private_key_needed)
    monkeypatch.setattr(signing, "default_private_key", private_key_needed)
    assert not (isolated_data_dir / "keys").exists()
    p = gate(store, keys).record["integrity"]
    assert p["result"] == "PASSED" and p["key_id"] == keys["a"][0]
    assert p["key_fingerprint_pinned"] is True and len(fake.pulls()) == 1
    fake.calls.clear()
    assert gate(store, keys, pin=False).record["integrity"]["key_fingerprint_pinned"] is False


def test_wrong_key(store, fake, machines):
    _, usb, keys = machines
    ready(store, fake)
    external_checkpoint(store, keys, usb, "a")
    refused(store, fake, keys, Failure.SIGNED_UNTRUSTED, name="b")  # unknown to this checkpoint


def test_modified_checkpoint(store, fake, machines):
    _, usb, keys = machines
    ready(store, fake)
    local, _ = external_checkpoint(store, keys, usb)
    reseal(local, created_at="2001-01-01T00:00:00.000000+00:00")
    refused(store, fake, keys, Failure.SIGNATURE_INVALID)
    local.write_text(local.read_text().replace("2001", "2002"))  # not even resealed
    refused(store, fake, keys, Failure.CHECKPOINT_MALFORMED)


def test_unsigned_checkpoint_only(store, fake, machines):
    _, _, keys = machines
    ready(store, fake)
    integrity.write_checkpoint(integrity.verify_chain(store, integrity.load_checkpoints()),
                               NOW + timedelta(minutes=1, seconds=30))
    refused(store, fake, keys, Failure.UNSIGNED)


def test_broken_chain(store, fake, machines, tmp_path):
    _, usb, keys = machines
    ready(store, fake)
    external_checkpoint(store, keys, usb)
    tamper(tmp_path / "t.sqlite", ("UPDATE audit_log SET result = 'x' WHERE id = 2",))
    refused(store, fake, keys, Failure.CHAIN_BROKEN)


def test_rollback_against_a_newer_externally_kept_checkpoint(store, fake, machines, tmp_path):
    _, usb, keys = machines
    ready(store, fake)
    external_checkpoint(store, keys, usb)
    snapshot = sqlite3.connect(tmp_path / "old.sqlite")
    store.conn.backup(snapshot)
    store.record_audit(NOW + timedelta(minutes=1, seconds=35), "T001", "X", "ok", "later")
    local, kept = external_checkpoint(store, keys, usb, now=NOW + timedelta(minutes=1, seconds=40))
    for newer in (local, *integrity.checkpoint_dir().glob("*T120140*")):
        Path(newer).unlink(missing_ok=True)
    snapshot.backup(store.conn)  # rolled back, local newer checkpoints removed
    snapshot.close()
    refused(store, fake, keys, Failure.CHECKPOINT_MISMATCH, checkpoints=[str(kept)])


def test_missing_key_file(store, fake, machines, tmp_path):
    _, _, keys = machines
    with pytest.raises(SigningError, match="cannot read key file"):
        signing.trust_anchors([tmp_path / "nowhere.pub"], [keys["a"][0]])


# -- CLI: two machines, one public key ---------------------------------------------------------

def run(*args):
    return cli.main([str(a) for a in args])


def test_cli_two_machine_workflow(cli_env, fake, capsys, tmp_path, isolated_data_dir,
                                  monkeypatch):
    db, signer_dir, usb = cli_env, tmp_path / "signing-machine", tmp_path / "usb"
    usb.mkdir()
    # signing machine: key pair, public key exported to the transfer medium
    assert run("integrity", "key", "generate", "--dir", signer_dir) == 0
    [private] = signer_dir.glob("*.key")
    assert run("integrity", "key", "export-public", "--key", private, "--output",
               usb / "lab.pub") == 0
    kid = capsys.readouterr().err.split("Key ID: ")[1].split()[0]
    # assessment machine: unsigned checkpoint out ...
    assert run("integrity", "checkpoint", "--db", db) == 0
    [unsigned] = (isolated_data_dir / "integrity").glob("*.json")
    shutil.copy(unsigned, usb / "unsigned.json")
    # ... signed on the signing machine ...
    assert run("integrity", "sign-checkpoint", usb / "unsigned.json", "--key", private,
               "--output", usb / "signed.json") == 0
    secret = private.read_bytes()
    shutil.rmtree(signer_dir)

    def private_key_needed(*a, **k):
        raise AssertionError("a private key was needed")
    monkeypatch.setattr(signing, "load_private", private_key_needed)
    monkeypatch.setattr(signing, "default_private_key", private_key_needed)
    # ... and back: the public key is imported against its fingerprint
    assert run("integrity", "key", "import-public", usb / "lab.pub", "--key-id", kid) == 0
    trusted = isolated_data_dir / "trust" / f"ed25519-{kid[:16]}.pub"
    shutil.copy(usb / "signed.json", isolated_data_dir / "integrity" / "z-signed.json")
    anchor_args = ["--public-key", trusted, "--key-id", kid]
    capsys.readouterr()
    assert run("integrity", "verify", "T001", "--db", db, "--require-signature",
               *anchor_args) == 0
    assert "fingerprint pinned" in capsys.readouterr().out
    assert run("apk", "analyze", "T001", PKG, "--db", db, "--require-signed-integrity",
               *anchor_args) == 0
    assert "PASSED (key" in capsys.readouterr().out and len(fake.pulls()) == 1
    for fmt in reporting.FORMATS:
        assert run("report", "T001", "--db", db, "--format", fmt, *anchor_args) == 0
    out = capsys.readouterr()
    for path in (isolated_data_dir / "reports" / "T001").iterdir():
        text = path.read_text(encoding="utf-8").replace("\\_", "_").replace("\\-", "-")
        assert kid in text and "verified with the supplied trust anchor" in text
        assert "Fingerprint pinned" in text and "fingerprint pinned" in text
        assert not VERDICTS.search(text)
    assert not (isolated_data_dir / "keys").exists()

    pem_lines = [line for line in secret.decode().splitlines() if "-----" not in line]
    seed = serialization.load_pem_private_key(secret, None).private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())
    secrets = pem_lines + [seed.hex(), base64.b64encode(seed).decode()]
    blobs = [p.read_bytes().decode("latin-1") for p in [*isolated_data_dir.rglob("*"),
                                                        *usb.iterdir()] if p.is_file()]
    blobs += [Path(db).read_bytes().decode("latin-1"), out.out, out.err]
    assert not any(s in b for s in secrets for b in blobs)


@pytest.fixture
def signed_env(cli_env, machines, isolated_data_dir):
    """cli_env with a checkpoint signed by key "a" on the signing machine."""
    _, usb, keys = machines
    assert run("integrity", "checkpoint", "--db", cli_env) == 0
    [unsigned] = (isolated_data_dir / "integrity").glob("*.json")
    integrity.sign_checkpoint_file(unsigned, signing.load_private(
        keys["a"][1], allow_open_permissions=True), isolated_data_dir / "integrity" / "s.json")
    return cli_env, usb, keys


def acquire(env, fake, capsys, *extra):
    fake.calls.clear()
    capsys.readouterr()
    rc = run("apk", "analyze", "T001", PKG, "--db", env[0], *extra)
    return rc, capsys.readouterr().err, fake.pulls()


def test_cli_wrong_or_unknown_key(signed_env, fake, capsys):
    _, usb, keys = signed_env
    rc, err, pulls = acquire(signed_env, fake, capsys, "--require-signed-integrity",
                             "--public-key", keys["b"][2], "--key-id", keys["a"][0])
    assert rc == cli.EXIT_ERROR and "not a pinned --key-id" in err and fake.calls == []
    rc, err, pulls = acquire(signed_env, fake, capsys, "--require-signed-integrity",
                             "--public-key", keys["b"][2], "--key-id", keys["b"][0])
    assert rc == cli.EXIT_DENIED and "SIGNED_UNTRUSTED" in err and pulls == []


def test_cli_modified_public_key(signed_env, fake, capsys):
    _, usb, keys = signed_env
    text = keys["a"][2].read_text()
    body = text.splitlines()[1]
    modified = usb / "modified.pub"
    modified.write_text(text.replace(body, body[:-3] + ("A" if body[-3] != "A" else "B")
                                     + body[-2:]))
    rc, err, pulls = acquire(signed_env, fake, capsys, "--require-signed-integrity",
                             "--public-key", modified, "--key-id", keys["a"][0])
    assert rc == cli.EXIT_ERROR and fake.calls == []
    rc, err, pulls = acquire(signed_env, fake, capsys, "--require-signed-integrity",
                             "--public-key", modified)  # unpinned: still never verifies
    assert rc in (cli.EXIT_ERROR, cli.EXIT_DENIED) and pulls == []


@pytest.mark.parametrize("extra, message", [
    (["--require-signed-integrity", "--public-key", "missing.pub"], "cannot read key file"),
    (["--require-signed-integrity", "--key-id", RFC8032_KEY_ID], "none was given"),
    (["--key-id", RFC8032_KEY_ID], "apply only with"),
    (["--require-signed-integrity", "--public-key", "{a}", "--key-id", "abc"], "64-hex-digit"),
])
def test_cli_missing_or_malformed_anchor_stops_before_any_access(signed_env, fake, capsys,
                                                                  extra, message):
    extra = [e.replace("{a}", str(signed_env[2]["a"][2])) for e in extra]
    rc, err, pulls = acquire(signed_env, fake, capsys, *extra)
    assert rc == cli.EXIT_ERROR and message in err and fake.calls == []


def test_cli_import_refuses_a_mismatched_key(signed_env, capsys, isolated_data_dir):
    _, _, keys = signed_env
    assert run("integrity", "key", "import-public", keys["b"][2], "--key-id",
               keys["a"][0]) == cli.EXIT_ERROR
    assert "not the expected" in capsys.readouterr().err
    assert not (isolated_data_dir / "trust").exists()


def test_cli_sign_checkpoint_refuses_bad_input(signed_env, capsys, isolated_data_dir, tmp_path):
    _, _, keys = signed_env
    assert run("integrity", "sign-checkpoint", isolated_data_dir / "integrity" / "s.json",
               "--key", keys["a"][1], "--output", tmp_path / "o.json") == cli.EXIT_ERROR
    assert "already signed" in capsys.readouterr().err and not (tmp_path / "o.json").exists()


def test_cli_help_lists_the_new_commands(capsys):
    for args in (["integrity", "sign-checkpoint", "--help"],
                 ["integrity", "key", "import-public", "--help"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(args)
        assert exc.value.code == 0
    assert "--key-id" in capsys.readouterr().out


def test_key_handling_uses_no_process_network_or_device(machines, monkeypatch, tmp_path,
                                                        isolated_data_dir):
    _, usb, keys = machines

    def forbidden(*a, **k):
        raise AssertionError("no process, network or device")
    monkeypatch.setattr(adb.subprocess, "run", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    signing.trust_anchors([keys["a"][2]], [keys["a"][0]])
    signing.import_public(keys["a"][2], keys["a"][0])
    with TargetStore(tmp_path / "x.sqlite") as s:
        s.record_audit(NOW, "T001", "X", "ok", "x")
        unsigned = integrity.write_checkpoint(integrity.verify_chain(s, []), NOW)
        integrity.sign_checkpoint_file(unsigned, signing.load_private(
            keys["a"][1], allow_open_permissions=True), usb / "s.json")
        assert integrity.verify_chain(s, integrity.load_checkpoints([usb / "s.json"]),
                                      anchor(keys, "a")).signed_covered[0] == 1


def test_report_never_overstates_the_trust_anchor(store, fake, machines, tmp_path):
    _, usb, keys = machines
    ready(store, fake)
    local, _ = external_checkpoint(store, keys, usb)
    reseal(local, created_at="2001-01-01T00:00:00.000000+00:00")  # signature now invalid

    def md(anchors):
        with TargetStore(tmp_path / "t.sqlite", readonly=True) as s:
            text = reporting.generate(s, "T001", "markdown", NOW, anchors)[1]
        return text.replace(r"\_", "_").replace(r"\-", "-")
    text = md(anchor(keys, "a", pin=False))
    row = next(line for line in text.splitlines() if local.name in line)
    assert SIGNATURE_INVALID in row and "| supplied, but the signature did not verify |" in row
    assert "verified with the supplied trust anchor" not in text
    assert f"| {keys['a'][0]} | no |" in text  # the anchor, not pinned
    assert f"| {keys['a'][0]} | yes |" in md(anchor(keys, "a"))
    assert "No trust anchor was supplied" in md({})
