import base64
import hashlib
import json
import os
import socket
from datetime import timedelta

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa  # noqa: E402

from android_security_lab import cli, integrity, reporting  # noqa: E402
from android_security_lab.authorization import TargetStore  # noqa: E402
from android_security_lab.device import adb  # noqa: E402
from android_security_lab.integrity import CHAIN_BROKEN, CHAIN_VERIFIED, signing  # noqa: E402
from android_security_lab.integrity.signing import (  # noqa: E402
    SIGNATURE_INVALID, SIGNATURE_UNVERIFIABLE, SIGNATURE_VERIFIED, SIGNED_UNTRUSTED, UNSIGNED,
    SigningError,
)
from test_device_info import NOW  # noqa: E402
from test_integrity import cli_db, tamper  # noqa: E402,F401
from test_report import VERDICTS, db, device, fake, inventory  # noqa: E402,F401

T1, T2, T3 = (NOW + timedelta(hours=h) for h in (2, 3, 4))


@pytest.fixture
def keys(tmp_path):
    """Two independent key pairs: "a" (this installation) and "b" (another key)."""
    return {name: signing.generate(tmp_path / f"keys-{name}") for name in ("a", "b")}


def pub(private):
    return private.with_suffix(".pub")


def trusted(*public_paths) -> dict:
    loaded = [signing.load_public(p) for p in public_paths]
    return {k.key_id: k for k in loaded}


def verified(db, *public_paths, extra=()):
    with TargetStore(db, readonly=True) as s:
        return integrity.verify_chain(s, integrity.load_checkpoints(extra), trusted(*public_paths))


def sign_checkpoint(db, private, now=T1):
    signer = signing.load_private(private, allow_open_permissions=True)
    return integrity.write_checkpoint(verified(db, pub(private)), now, signer)


def examine(db, *public_paths):
    with TargetStore(db, readonly=True) as s:
        return reporting.examine(s, "T001", public_keys=trusted(*public_paths))


def report(db, fmt, *public_paths):
    with TargetStore(db, readonly=True) as s:
        return reporting.generate(s, "T001", fmt, T3, trusted(*public_paths))[1]


def reseal(path, **changes):
    """Edit a checkpoint and recompute checkpoint_sha256 (anyone can; no key needed)."""
    body = json.loads(path.read_text())
    body.update(changes)
    body["checkpoint_sha256"] = hashlib.sha256(integrity.canonical_json(
        integrity.payload(body))).hexdigest()
    path.write_text(json.dumps(body))


def only_checkpoint(result):
    [c] = result.checkpoints
    return c


# -- keys ---------------------------------------------------------------------------

def test_generate_key_pair(keys, tmp_path):
    kid, private, public = keys["a"]
    assert private.name == f"ed25519-{kid[:16]}.key" and public.name == f"ed25519-{kid[:16]}.pub"
    assert private.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    assert public.read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----")
    signer = signing.load_private(private, allow_open_permissions=True)
    assert signer.key_id == signing.load_public(public).key_id == kid
    assert kid != keys["b"][0]
    assert kid[:16] in repr(signer) and "PRIVATE" not in repr(signer)


def test_fingerprint_is_sha256_of_the_raw_public_key(tmp_path):
    private = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    raw = private.public_key().public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw)
    path = tmp_path / "k.pub"
    path.write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    assert signing.load_public(path).key_id == hashlib.sha256(raw).hexdigest()
    assert signing.load_public(path).key_id == signing.load_public(path).key_id  # stable


def test_generate_never_overwrites_and_refuses_evidence_areas(keys, isolated_data_dir):
    second = signing.generate(keys["a"][1].parent)
    assert second[0] != keys["a"][0] and keys["a"][1].exists()
    for area in ("evidence", "reports"):
        with pytest.raises(SigningError, match=f"inside data/{area}"):
            signing.generate(isolated_data_dir / area / "T001")


def test_default_key_location(isolated_data_dir):
    with pytest.raises(SigningError, match="run `integrity key generate`"):
        signing.default_private_key()
    kid, private, _ = signing.generate()
    assert private.parent == isolated_data_dir / "keys"
    assert signing.default_private_key() == private
    signing.generate()
    with pytest.raises(SigningError, match="several keys"):
        signing.default_private_key()


def write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_malformed_and_wrong_keys(tmp_path, keys):
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    encrypted = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw"))
    cases = {
        "garbage.key": (b"not a key", "not an unencrypted PKCS#8"),
        "big.key": (b"x" * 5000, "larger than 4096"),
        "rsa.key": (rsa_key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()), None),
        "encrypted.key": (encrypted, "not an unencrypted PKCS#8"),
    }
    for name, (data, match) in cases.items():
        path = write(tmp_path, name, data)
        with pytest.raises(SigningError, match=match or "larger than|not an Ed25519") as exc:
            signing.load_private(path, allow_open_permissions=True)
        assert "BEGIN" not in str(exc.value)  # no key material in messages
    with pytest.raises(SigningError, match="holds a private key"):
        signing.load_public(keys["a"][1])
    with pytest.raises(SigningError, match="not a SubjectPublicKeyInfo"):
        signing.load_public(write(tmp_path, "g.pub", b"garbage"))
    rsa_pub = write(tmp_path, "rsa.pub", rsa_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(SigningError, match="not an Ed25519 public key"):
        signing.load_public(rsa_pub)
    with pytest.raises(SigningError, match="cannot read key file"):
        signing.load_private(tmp_path / "missing.key")


def test_symlinked_key_is_refused(tmp_path, keys):
    link = tmp_path / "link.key"
    try:
        link.symlink_to(keys["a"][1])
    except OSError:
        pytest.skip("cannot create symlinks here")
    with pytest.raises(SigningError, match="not a regular file"):
        signing.load_private(link, allow_open_permissions=True)


def test_open_permissions_are_detected():
    assert signing.open_mode_problem(0o100600) is None
    assert "0o644" in signing.open_mode_problem(0o100644)
    assert signing.open_mode_problem(0o100640)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_open_private_key_refused_on_posix(keys):
    private = keys["a"][1]
    assert private.stat().st_mode & 0o777 == 0o600  # created private
    private.chmod(0o644)
    with pytest.raises(SigningError, match="let other users read it"):
        signing.load_private(private)
    assert signing.load_private(private, allow_open_permissions=True).key_id == keys["a"][0]


# -- signing and verification ------------------------------------------------------------

def test_signed_checkpoint_format_and_verification(db, keys):
    kid, private, public = keys["a"]
    path = sign_checkpoint(db, private)
    body = json.loads(path.read_text())
    assert body["version"] == 2 and body["key_id"] == kid
    assert body["signature_algorithm"] == "ed25519" and len(base64.b64decode(body["signature"])) == 64
    assert set(body) == integrity.V2_FIELDS and "PRIVATE" not in path.read_text()
    c = only_checkpoint(verified(db, public))
    assert (c.status, c.signature, c.key_id, c.key_supplied) == (
        "MATCHED", SIGNATURE_VERIFIED, kid, True)


def test_unsigned_checkpoints_still_work(db, keys):
    path = integrity.write_checkpoint(verified(db), T1)  # Stage 8 format, unchanged
    assert set(json.loads(path.read_text())) == integrity.V1_FIELDS
    c = only_checkpoint(verified(db, keys["a"][2]))
    assert (c.status, c.signature, c.key_id) == ("MATCHED", UNSIGNED, None)


def test_signature_depends_on_content_and_is_deterministic(db, fake, keys):
    first = sign_checkpoint(db, keys["a"][1], T1)
    device(db)
    second = sign_checkpoint(db, keys["a"][1], T2)
    assert json.loads(first.read_text())["signature"] != json.loads(second.read_text())["signature"]
    signer = signing.load_private(keys["a"][1], allow_open_permissions=True)
    assert signer.sign(b"x") == signer.sign(b"x")  # Ed25519 is deterministic


def test_no_key_supplied_is_untrusted_not_verified(db, keys):
    sign_checkpoint(db, keys["a"][1])
    c = only_checkpoint(verified(db))
    assert c.signature == SIGNED_UNTRUSTED and "public key not supplied" in c.signature_detail
    assert c.key_supplied is False


def test_wrong_key_is_a_key_mismatch(db, keys):
    sign_checkpoint(db, keys["a"][1])
    c = only_checkpoint(verified(db, keys["b"][2]))
    assert c.signature == SIGNED_UNTRUSTED
    assert "supplied public key(s) have a different key ID" in c.signature_detail


def test_corrupted_signature(db, keys):
    path = sign_checkpoint(db, keys["a"][1])
    body = json.loads(path.read_text())
    raw = bytearray(base64.b64decode(body["signature"]))
    raw[0] ^= 1
    body["signature"] = base64.b64encode(bytes(raw)).decode()  # signature is not sealed
    path.write_text(json.dumps(body))
    c = only_checkpoint(verified(db, keys["a"][2]))
    assert c.signature == SIGNATURE_INVALID and "does not verify" in c.signature_detail


@pytest.mark.parametrize("signature", ["!!!", "QUJD", "A" * 200, 5, None,
                                       base64.b64encode(bytes(64)).decode().rstrip("=") + "=="])
def test_malformed_signature(db, keys, signature):
    path = sign_checkpoint(db, keys["a"][1])
    body = json.loads(path.read_text())
    body["signature"] = signature
    path.write_text(json.dumps(body))
    c = only_checkpoint(verified(db, keys["a"][2]))
    assert c.signature == SIGNATURE_INVALID


@pytest.mark.parametrize("field, value", [
    ("chain_length", 0), ("created_at", "2030-01-01T00:00:00.000000+00:00"),
    ("legacy_records", 7),
])
def test_resealed_content_change_invalidates_the_signature(db, keys, field, value):
    path = sign_checkpoint(db, keys["a"][1])
    reseal(path, **{field: value})
    c = only_checkpoint(verified(db, keys["a"][2]))
    assert c.signature == SIGNATURE_INVALID


def test_edit_without_reseal_is_an_invalid_checkpoint(db, keys):
    path = sign_checkpoint(db, keys["a"][1])
    body = json.loads(path.read_text())
    body["chain_length"] += 1
    path.write_text(json.dumps(body))
    c = only_checkpoint(verified(db, keys["a"][2]))
    assert c.status == "INVALID" and c.signature == "-"


def test_key_id_swapped_to_another_trusted_key(db, keys):
    path = sign_checkpoint(db, keys["a"][1])
    reseal(path, key_id=keys["b"][0])
    c = only_checkpoint(verified(db, keys["a"][2], keys["b"][2]))
    assert c.signature == SIGNATURE_INVALID  # key_id is signed too


@pytest.mark.parametrize("changes, detail", [
    ({"signature_algorithm": "rsa-pss"}, "unsupported signature algorithm"),
    ({"version": 3}, "unsupported checkpoint version"),
    ({"version": 1}, "unexpected or missing fields"),  # a v2 body claiming v1
    ({"key_id": "abc"}, "key_id is not a SHA-256"),
    ({"extra": 1}, "unexpected or missing fields"),
])
def test_unsupported_or_ambiguous_checkpoints(db, keys, changes, detail):
    path = sign_checkpoint(db, keys["a"][1])
    reseal(path, **changes)
    c = only_checkpoint(verified(db, keys["a"][2]))
    assert c.status == "INVALID" and detail in c.detail


def test_duplicate_json_fields_are_rejected(db, keys):
    path = sign_checkpoint(db, keys["a"][1])
    text_ = path.read_text()
    path.write_text(text_.replace('"chain_length":', '"chain_length": 0, "chain_length":', 1))
    c = only_checkpoint(verified(db, keys["a"][2]))
    assert c.status == "INVALID" and "ValueError" in c.detail


def test_stripped_signature_is_only_unsigned(db, keys):
    """Removing the signature and resealing as version 1 yields an UNSIGNED checkpoint,
    which never counts as signature-verified."""
    path = sign_checkpoint(db, keys["a"][1])
    body = json.loads(path.read_text())
    for k in ("key_id", "signature_algorithm", "signature"):
        body.pop(k)
    path.write_text(json.dumps(body))
    reseal(path, version=1)
    result = verified(db, keys["a"][2])
    assert only_checkpoint(result).signature == UNSIGNED and result.signed_covered[0] == 0


def test_missing_cryptography_never_verifies(db, keys, monkeypatch):
    sign_checkpoint(db, keys["a"][1])
    public = trusted(keys["a"][2])

    def unavailable():
        raise SigningError("signing needs the optional 'cryptography' package")
    monkeypatch.setattr(signing, "_crypto", unavailable)
    with TargetStore(db, readonly=True) as s:
        c = only_checkpoint(integrity.verify_chain(s, integrity.load_checkpoints(), public))
    assert c.signature == SIGNATURE_UNVERIFIABLE
    with pytest.raises(SigningError, match="optional 'cryptography'"):
        signing.load_private(keys["a"][1])


# -- chain interaction -------------------------------------------------------------------

def test_valid_chain_and_signature(db, fake, keys):
    device(db)
    sign_checkpoint(db, keys["a"][1])
    exam = examine(db, keys["a"][2])
    [item] = exam.items
    assert exam.chain.status == CHAIN_VERIFIED
    assert exam.chain.coverage(item.audit).startswith(
        f"covered by a signature-verified checkpoint (key {keys['a'][0][:16]}")
    assert exam.problems(require_signature=True) == []


def test_broken_chain_with_valid_signature(db, fake, keys):
    device(db)
    sign_checkpoint(db, keys["a"][1])
    tamper(db, ("UPDATE audit_log SET reason = 'edited' WHERE id = 2",))
    exam = examine(db, keys["a"][2])
    c = only_checkpoint(exam.chain)
    assert exam.chain.status == CHAIN_BROKEN and c.signature == SIGNATURE_VERIFIED
    assert exam.linkage(exam.items[0]) == CHAIN_BROKEN and exam.problems()


def test_valid_chain_with_invalid_signature_covers_nothing(db, fake, keys):
    device(db)
    path = sign_checkpoint(db, keys["a"][1])
    reseal(path, created_at="2099-01-01T00:00:00.000000+00:00")
    exam = examine(db, keys["a"][2])
    assert exam.chain.status == CHAIN_VERIFIED  # the log itself is intact
    assert only_checkpoint(exam.chain).signature == SIGNATURE_INVALID
    assert exam.chain.covered == 0 and exam.chain.coverage(exam.items[0].audit).startswith("not")
    assert any("SIGNATURE_INVALID" in p for p in exam.problems())
    with pytest.raises(integrity.CheckpointRefused, match="invalid signature"):
        sign_checkpoint(db, keys["a"][1], T2)


def test_appended_records_after_a_signed_checkpoint(db, fake, keys):
    sign_checkpoint(db, keys["a"][1], T1)
    device(db)  # appended after the signed checkpoint
    exam = examine(db, keys["a"][2])
    assert exam.problems() == []  # not a problem by default...
    assert any("not covered by a signature-verified checkpoint" in p
               for p in exam.problems(require_signature=True))  # ...but not signed either
    sign_checkpoint(db, keys["a"][1], T2)
    assert examine(db, keys["a"][2]).problems(require_signature=True) == []


def test_unauthorized_key_does_not_satisfy_require_signature(db, fake, keys):
    device(db)
    sign_checkpoint(db, keys["b"][1])  # someone else's key
    exam = examine(db, keys["a"][2])
    assert only_checkpoint(exam.chain).signature == SIGNED_UNTRUSTED
    assert exam.problems(require_signature=True)


def test_rollback_needs_an_external_signed_checkpoint(db, fake, keys, tmp_path, isolated_data_dir):
    old = sign_checkpoint(db, keys["a"][1], T1)
    old_length = verified(db).length
    device(db)
    newest = sign_checkpoint(db, keys["a"][1], T2)
    kept = tmp_path / "usb.json"
    kept.write_bytes(newest.read_bytes())
    newest.unlink()  # roll the local state back to the older signed checkpoint
    tamper(db, (f"DELETE FROM audit_log WHERE chain_seq > {old_length}",))
    result = verified(db, keys["a"][2])
    assert result.status == CHAIN_VERIFIED and only_checkpoint(result).source == old.name
    assert only_checkpoint(result).signature == SIGNATURE_VERIFIED  # local view: undetected
    result = verified(db, keys["a"][2], extra=[str(kept)])
    assert result.status == CHAIN_BROKEN  # the external signed copy reveals it


# -- key rotation -------------------------------------------------------------------------

def test_key_rotation(db, fake, keys):
    sign_checkpoint(db, keys["a"][1], T1)
    device(db)
    sign_checkpoint(db, keys["b"][1], T2)

    def statuses(*publics):
        return [c.signature for c in verified(db, *publics).checkpoints]
    assert statuses(keys["a"][2]) == [SIGNATURE_VERIFIED, SIGNED_UNTRUSTED]
    assert statuses(keys["b"][2]) == [SIGNED_UNTRUSTED, SIGNATURE_VERIFIED]
    assert statuses(keys["a"][2], keys["b"][2]) == [SIGNATURE_VERIFIED] * 2


# -- reporting ----------------------------------------------------------------------------

def test_report_shows_signature_status(db, fake, keys):
    device(db)
    sign_checkpoint(db, keys["a"][1])
    kid = keys["a"][0]
    md = report(db, "markdown")
    row = next(line for line in md.splitlines() if "checkpoint.json" in line and "| MATCHED" in line)
    assert "SIGNED\\_UNTRUSTED" in row and kid in row and "| not supplied |" in row
    assert "SIGNATURE\\_VERIFIED" not in row
    assert "not signature\\-verified" in md or "not signature-verified" in md
    md = report(db, "markdown", keys["a"][2])
    row = next(line for line in md.splitlines() if "checkpoint.json" in line and "| MATCHED" in line)
    assert "SIGNATURE\\_VERIFIED" in row and "| verified with the supplied trust anchor |" in row
    assert f"signature-verified checkpoint (key {kid[:16]}" in md
    for fmt in reporting.FORMATS:
        assert not VERDICTS.search(report(db, fmt, keys["a"][2]))


# -- CLI and leakage --------------------------------------------------------------------------

def test_cli_help():
    for args in (["integrity", "key", "--help"], ["integrity", "checkpoint", "--help"],
                 ["integrity", "verify", "--help"], ["report", "--help"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(args)
        assert exc.value.code == 0


def test_cli_sign_fails_closed_without_a_key(cli_db, capsys, isolated_data_dir):
    assert cli.main(["integrity", "checkpoint", "--sign", "--db", cli_db]) == cli.EXIT_ERROR
    assert "run `integrity key generate`" in capsys.readouterr().err
    bad = isolated_data_dir / "bad.key"
    bad.write_text("nope")
    assert cli.main(["integrity", "checkpoint", "--key", str(bad), "--db", cli_db]) == 1
    assert not (isolated_data_dir / "integrity").exists()  # nothing, not even unsigned


def test_cli_workflow_and_no_private_key_leak(cli_db, capsys, isolated_data_dir, tmp_path,
                                              monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("no processes or network")
    monkeypatch.setattr(adb.subprocess, "run", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)

    assert cli.main(["integrity", "key", "generate"]) == 0
    private = signing.default_private_key()
    public = tmp_path / "exported.pub"
    kid = signing.load_private(private, allow_open_permissions=True).key_id
    assert cli.main(["integrity", "key", "export-public", "--output", str(public)]) == 0
    assert cli.main(["integrity", "key", "export-public"]) == 0
    assert cli.main(["integrity", "checkpoint", "--sign", "--db", cli_db]) == 0
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db]) == 0  # untrusted != problem
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db,
                     "--require-signature"]) == cli.EXIT_INTEGRITY
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db, "--public-key", str(public),
                     "--require-signature"]) == 0
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db, "--public-key",
                     str(private)]) == cli.EXIT_ERROR  # a private key is not a public key
    for fmt in reporting.FORMATS:
        assert cli.main(["report", "T001", "--db", cli_db, "--format", fmt,
                         "--public-key", str(public)]) == 0
    out = capsys.readouterr()

    # Everything the tool wrote or printed, except the private key file itself
    signer_bytes = private.read_bytes()
    seed = serialization.load_pem_private_key(signer_bytes, None).private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    secrets = [seed.hex(), base64.b64encode(seed).decode(),
               *[line for line in signer_bytes.decode().splitlines() if "-----" not in line]]
    written = [p.read_bytes().decode("utf-8", "replace") for p in isolated_data_dir.rglob("*")
               if p.is_file() and p != private]
    written += [open(cli_db, "rb").read().decode("latin-1"), out.out, out.err,
                public.read_text()]
    for blob in written:
        assert not any(s in blob for s in secrets)
    assert "PRIVATE KEY" not in out.out + out.err
    assert kid in out.out + out.err and "-----BEGIN PUBLIC KEY-----" in out.out
    reports = list((isolated_data_dir / "reports" / "T001").iterdir())
    assert len(reports) == 2 and all(kid in r.read_text(encoding="utf-8") for r in reports)
    # signing wrote no audit record
    with TargetStore(cli_db, readonly=True) as s:
        assert not [e for e in s.audit_entries(limit=None) if "CHECKPOINT" in e["action"]]


def test_cli_invalid_signature_exit_code(cli_db, capsys, isolated_data_dir):
    assert cli.main(["integrity", "key", "generate"]) == 0
    assert cli.main(["integrity", "checkpoint", "--sign", "--db", cli_db]) == 0
    [cp] = (isolated_data_dir / "integrity").glob("*.json")
    reseal(cp, created_at="2001-01-01T00:00:00.000000+00:00")
    public = signing.default_private_key().with_suffix(".pub")
    capsys.readouterr()
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db, "--public-key",
                     str(public)]) == cli.EXIT_INTEGRITY
    assert "SIGNATURE_INVALID" in capsys.readouterr().err
    assert cli.main(["integrity", "checkpoint", "--sign", "--db", cli_db]) == cli.EXIT_INTEGRITY
    # an unsigned checkpoint is refused too, once the damaged signature's key is supplied
    assert cli.main(["integrity", "checkpoint", "--db", cli_db]) == 0  # key not supplied: unseen
    assert cli.main(["integrity", "checkpoint", "--db", cli_db, "--public-key",
                     str(public)]) == cli.EXIT_INTEGRITY
