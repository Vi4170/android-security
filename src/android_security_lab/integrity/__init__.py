"""Tamper-evident audit log: a SHA-256 hash chain over audit records, plus checkpoints.

Tamper-EVIDENT, not tamper-proof. Changing, deleting, inserting, reordering or duplicating
an audit record breaks the chain; deleting records from the end, or rebuilding the whole
chain, is detected against a checkpoint made earlier. Someone who controls this computer
can still rewrite the database, the evidence and every local checkpoint consistently; only
a checkpoint copy kept elsewhere (`integrity verify --checkpoint FILE`) can reveal that.

Record hash (chain version 1), with evidence.canonical_json (sorted keys, no whitespace,
ASCII escapes; every value is text, an integer or null, so no float/locale ambiguity):

    record_hash = SHA-256(canonical_json({"chain": 1, "seq": n, "previous_hash": h(n-1),
        "record": {"timestamp", "target_ref", "action", "operation", "result", "reason"}}))
    h(0) = GENESIS = SHA-256("android-security-lab/audit-chain/v1/genesis")

The stored text of each field is hashed exactly (timestamps are stored as UTC ISO 8601
text). SQLite row IDs only order the rows; they are never part of a hash. Rows written
before the chain existed (schema < 3) have no chain values: they stay LEGACY_UNCHAINED,
are never back-filled, and must all precede the first chained row.

Reads the audit log and data/integrity/*.json only; never writes the database, never
repairs anything, and never contacts a device or the network.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .. import config
from ..evidence import canonical_json
from . import signing

CHAIN_VERSION = 1
GENESIS = hashlib.sha256(b"android-security-lab/audit-chain/v1/genesis").hexdigest()
FIELDS = ("timestamp", "target_ref", "action", "operation", "result", "reason")
CHECKPOINT_FORMAT = "android-security-lab/audit-checkpoint"
MAX_AUDIT_ROWS = 100_000  # rows verified in one pass; more is UNVERIFIABLE
MAX_FIELD = 4096  # characters per audit field (record_audit stores <= 1000)
MAX_CHECKPOINT = 64 * 1024  # bytes per checkpoint file
MAX_CHECKPOINTS = 1000  # newest checkpoint files checked
MAX_PROBLEMS = 20  # recorded; the rest are counted
HASH_RE = re.compile(r"[0-9a-f]{64}")
_BINARY = getattr(os, "O_BINARY", 0)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

CHAIN_VERIFIED = "CHAIN_VERIFIED"
CHAIN_BROKEN = "CHAIN_BROKEN"
LEGACY_UNCHAINED = "LEGACY_UNCHAINED"
UNVERIFIABLE = "UNVERIFIABLE"


def record_hash(seq: int, previous_hash: str, record: dict) -> str:
    """The chain hash of one audit record (the FIELDS of `record`) at position `seq`."""
    return hashlib.sha256(canonical_json({
        "chain": CHAIN_VERSION, "seq": seq, "previous_hash": previous_hash,
        "record": {k: record[k] for k in FIELDS}})).hexdigest()


def _legacy_line(record: dict) -> bytes:
    return canonical_json({k: record[k] for k in FIELDS}) + b"\n"  # canonical JSON has no \n


# -- checkpoints ------------------------------------------------------------------

def checkpoint_dir() -> Path:
    """data/integrity/: beside, never inside, data/evidence/ and data/reports/."""
    return config.data_dir() / "integrity"


def _seal(body: dict) -> dict:
    return {**body, "checkpoint_sha256": hashlib.sha256(canonical_json(body)).hexdigest()}


@dataclass
class Checkpoint:
    source: str  # file name (data/integrity) or the path given
    status: str  # "MATCHED", "MISMATCH" or "INVALID"
    detail: str
    length: int | None = None
    head: str | None = None
    created_at: str | None = None
    signature: str = signing.UNSIGNED  # see integrity.signing; "-" if unreadable
    key_id: str | None = None
    key_supplied: bool = False
    signature_detail: str = "version-1 checkpoint (unsigned)"


V1_FIELDS = frozenset({"format", "version", "chain_version", "genesis", "chain_length",
                       "chain_head", "legacy_records", "legacy_digest", "created_at",
                       "checkpoint_sha256"})
V2_FIELDS = V1_FIELDS | {"key_id", "signature_algorithm", "signature"}


def _no_duplicates(pairs: list) -> dict:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate field")  # one field, one meaning
    return dict(pairs)


def payload(body: dict) -> dict:
    """What is sealed and signed: everything except checkpoint_sha256 and the signature."""
    return {k: v for k, v in body.items() if k not in ("checkpoint_sha256", "signature")}


def _read_checkpoint(path: Path, source: str) -> Checkpoint | dict:
    """The sealed body, or an INVALID Checkpoint."""
    def invalid(detail: str) -> Checkpoint:
        return Checkpoint(source, "INVALID", detail, signature="-", signature_detail="-")
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):  # no symlinks (Windows has no O_NOFOLLOW)
            raise OSError("not a regular file")
        fd = os.open(path, os.O_RDONLY | _BINARY | _NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise OSError("not a regular file")
            data = fh.read(MAX_CHECKPOINT + 1)
        if len(data) > MAX_CHECKPOINT:
            raise OSError(f"larger than {MAX_CHECKPOINT} bytes")
        body = json.loads(data.decode("ascii"), object_pairs_hook=_no_duplicates)
        version = body.get("version")
        if type(version) is not int or version not in (1, 2):
            return invalid(f"unsupported checkpoint version {ascii(version)[:20]}")
        if set(body) != (V1_FIELDS if version == 1 else V2_FIELDS):
            return invalid(f"not a version-{version} audit checkpoint (unexpected or missing "
                           "fields)")
        if body["checkpoint_sha256"] != hashlib.sha256(canonical_json(payload(body))).hexdigest():
            return invalid("checkpoint_sha256 does not match its content")
        ok = (body["format"] == CHECKPOINT_FORMAT and body["chain_version"] == CHAIN_VERSION
              and body["genesis"] == GENESIS
              and type(body["chain_length"]) is int and body["chain_length"] >= 0
              and isinstance(body["chain_head"], str) and HASH_RE.fullmatch(body["chain_head"])
              and type(body["legacy_records"]) is int and isinstance(body["legacy_digest"], str)
              and isinstance(body["created_at"], str))
        if not ok:
            return invalid(f"not a version-{version} audit checkpoint")
        if version == 2 and body["signature_algorithm"] != signing.ALGORITHM:
            return invalid(f"unsupported signature algorithm "
                           f"{ascii(body['signature_algorithm'])[:40]}")
        if version == 2 and not (isinstance(body["key_id"], str)
                                 and HASH_RE.fullmatch(body["key_id"])):
            return invalid("key_id is not a SHA-256 key fingerprint")
        return body
    except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError, AttributeError,
            RecursionError) as exc:
        return invalid(f"unreadable or malformed ({type(exc).__name__})")

def load_checkpoints(extra: list[str] = (), folder: Path | None = None
                     ) -> list[tuple[str, Checkpoint | dict]]:
    """[(source, body or INVALID Checkpoint)] for data/integrity/*.json (or `folder`, e.g. an
    evidence bundle's; newest MAX_CHECKPOINTS, by name) and any extra checkpoint files given
    explicitly."""
    folder = folder or checkpoint_dir()
    names = sorted(p.name for p in folder.iterdir() if p.suffix == ".json") \
        if folder.is_dir() else []
    found = [(n, _read_checkpoint(folder / n, n)) for n in names[-MAX_CHECKPOINTS:]]
    return found + [(str(p), _read_checkpoint(Path(p), str(p))) for p in extra]


# -- verification ---------------------------------------------------------------------

@dataclass
class ChainResult:
    status: str  # CHAIN_VERIFIED | CHAIN_BROKEN | LEGACY_UNCHAINED | UNVERIFIABLE
    length: int = 0  # chained records
    legacy: int = 0  # records from before the chain
    head: str = GENESIS
    problems: list[str] = field(default_factory=list)
    problem_count: int = 0
    checkpoints: list[Checkpoint] = field(default_factory=list)
    legacy_ids: set = field(default_factory=set)  # row IDs accepted as legacy
    legacy_digest: str = ""  # SHA-256 over the canonical legacy records, in row order

    @property
    def covered(self) -> int:
        """Chained records fixed by a matching checkpoint whose signature is not invalid."""
        return max((c.length for c in self.checkpoints if c.status == "MATCHED"
                    and c.signature != signing.SIGNATURE_INVALID), default=0)

    @property
    def signed_covered(self) -> tuple[int, str | None]:
        """(positions fixed by a matching, signature-verified checkpoint, its key ID)."""
        best = max(((c.length, c.key_id) for c in self.checkpoints if c.status == "MATCHED"
                    and c.signature == signing.SIGNATURE_VERIFIED), default=(0, None))
        return best

    def signature_covered(self, entry: dict) -> bool:
        return (self.linkage(entry) == CHAIN_VERIFIED
                and entry["chain_seq"] <= self.signed_covered[0])

    def coverage(self, entry: dict) -> str:
        if self.linkage(entry) != CHAIN_VERIFIED:
            return "-"
        signed, key = self.signed_covered
        if entry["chain_seq"] <= signed:
            return (f"covered by a signature-verified checkpoint (key {key[:16]}, chain "
                    f"positions 1-{signed})")
        if entry["chain_seq"] <= self.covered:
            return (f"covered by a checkpoint that is not signature-verified (chain positions "
                    f"1-{self.covered})")
        return "not covered by any checkpoint (appended after the newest one)"

    @property
    def signature_summary(self) -> str:
        found = [c.signature for c in self.checkpoints if c.signature != "-"]
        return ", ".join(f"{found.count(s)} {s}" for s in (
            signing.SIGNATURE_VERIFIED, signing.SIGNED_UNTRUSTED, signing.SIGNATURE_INVALID,
            signing.SIGNATURE_UNVERIFIABLE, signing.UNSIGNED) if s in found) or "none"

    @property
    def checkpoint_status(self) -> str:
        found = {c.status for c in self.checkpoints}
        for status in ("MISMATCH", "INVALID", "MATCHED"):
            if status in found:
                return status
        return "NONE"

    def linkage(self, entry: dict) -> str:
        """The chain status of one audit entry (a row of the audit log)."""
        if self.status == UNVERIFIABLE:
            return UNVERIFIABLE
        if entry.get("record_hash") is None:
            return LEGACY_UNCHAINED if entry.get("id") in self.legacy_ids else CHAIN_BROKEN
        return CHAIN_VERIFIED if self.status == CHAIN_VERIFIED else CHAIN_BROKEN


def _problem(result: ChainResult, text: str) -> None:
    result.problem_count += 1
    if len(result.problems) < MAX_PROBLEMS:
        result.problems.append(text)


def _bad_row(row) -> str | None:
    if any(row[k] is not None and not isinstance(row[k], str) for k in FIELDS):
        return "a field is not text"
    if any(isinstance(row[k], str) and len(row[k]) > MAX_FIELD for k in FIELDS):
        return f"a field is longer than {MAX_FIELD} characters"
    return None


def verify_chain(store, checkpoints: list[tuple[str, Checkpoint | dict]] = (),
                 public_keys: dict | None = None) -> ChainResult:
    """Walk the whole audit log once, in row order, bounded; never writes or repairs.
    `public_keys` ({key_id: signing.PublicKey}) are the only keys whose signatures count."""
    public_keys = public_keys or {}
    result = ChainResult(CHAIN_VERIFIED)
    wanted = {body["chain_length"] for _, body in checkpoints if isinstance(body, dict)}
    at: dict[int, str] = {0: GENESIS} if 0 in wanted else {}
    legacy = hashlib.sha256()
    prev, seq, started = GENESIS, 0, False
    cols = ", ".join(f"substr({k}, 1, {MAX_FIELD + 1}) AS {k}" for k in FIELDS)
    rows = store.conn.execute(f"SELECT id, {cols}, chain_seq, prev_hash, record_hash "
                              "FROM audit_log ORDER BY id")
    for count, row in enumerate(rows, 1):
        if count > MAX_AUDIT_ROWS:
            return ChainResult(UNVERIFIABLE, problems=[
                f"more than {MAX_AUDIT_ROWS} audit records; the chain was not verified"],
                problem_count=1)
        where = f"audit row {row['id']}"
        chain = (row["chain_seq"], row["prev_hash"], row["record_hash"])
        if chain == (None, None, None):
            if started:
                _problem(result, f"{where}: unchained record after the chain started")
            elif bad := _bad_row(row):
                _problem(result, f"{where}: legacy record is malformed ({bad})")
            else:
                result.legacy += 1
                result.legacy_ids.add(row["id"])
                legacy.update(_legacy_line(row))
            continue
        started = True
        seq += 1
        stored_seq, stored_prev, stored_hash = chain
        if (type(stored_seq) is not int or not isinstance(stored_prev, str)
                or not isinstance(stored_hash, str) or not HASH_RE.fullmatch(stored_prev)
                or not HASH_RE.fullmatch(stored_hash)):
            _problem(result, f"{where}: malformed chain values")
            stored_hash = stored_hash if isinstance(stored_hash, str) else ""
        elif bad := _bad_row(row):
            _problem(result, f"{where}: malformed record ({bad})")
        else:
            if stored_seq != seq:
                _problem(result, f"{where}: chain position {stored_seq}, expected {seq} "
                                 "(a record was removed, inserted, duplicated or reordered)")
            if stored_prev != prev:
                _problem(result, f"{where}: previous hash does not match the record before it")
            if record_hash(stored_seq, stored_prev, row) != stored_hash:
                _problem(result, f"{where}: record content does not match its hash")
        prev = stored_hash
        if seq in wanted:
            at[seq] = stored_hash
    result.length, result.head, result.legacy_digest = seq, prev, legacy.hexdigest()

    for source, body in checkpoints:
        if isinstance(body, Checkpoint):
            result.checkpoints.append(body)
            continue
        n = body["chain_length"]
        c = Checkpoint(source, "MATCHED", f"covers {n} of {seq} chained records", n,
                       body["chain_head"], str(body.get("created_at")))
        if n > seq:
            c.status, c.detail = "MISMATCH", (f"records {n} chained records; the log has "
                                              f"{seq} (records were removed?)")
        elif at.get(n) != body["chain_head"]:
            c.status, c.detail = "MISMATCH", f"the chain head at record {n} differs"
        elif (body["legacy_records"], body["legacy_digest"]) != (result.legacy,
                                                                 result.legacy_digest):
            c.status, c.detail = "MISMATCH", "the legacy (unchained) records differ"
        if c.status == "MISMATCH":
            _problem(result, f"checkpoint {source}: {c.detail}")
        if body["version"] == 2:
            c.key_id, c.key_supplied = body["key_id"], body["key_id"] in public_keys
            c.signature, c.signature_detail = signing.check(
                canonical_json(payload(body)), body["key_id"], body["signature"], public_keys)
        result.checkpoints.append(c)

    if result.problem_count:
        result.status = CHAIN_BROKEN
    elif seq == 0 and result.legacy:
        result.status = LEGACY_UNCHAINED
    return result


# -- writing a checkpoint (explicit operation) ----------------------------------------------

class CheckpointRefused(ValueError):
    """The chain or an existing checkpoint did not verify, so nothing was written."""


def write_checkpoint(result: ChainResult, now: datetime, signer=None) -> Path:
    """Record the verified chain head in a new data/integrity/<utc-time>-checkpoint.json,
    signed (version 2) when a signing.Signer is given. Refuses a chain that did not verify
    or a checkpoint whose signature is invalid: a checkpoint never blesses altered records.
    The audit chain itself is not written to."""
    if result.status not in (CHAIN_VERIFIED, LEGACY_UNCHAINED):
        raise CheckpointRefused(f"audit chain is {result.status}; no checkpoint written")
    if any(c.signature == signing.SIGNATURE_INVALID for c in result.checkpoints):
        raise CheckpointRefused("an existing checkpoint has an invalid signature; no "
                                "checkpoint written")
    body = {"format": CHECKPOINT_FORMAT, "version": 1, "chain_version": CHAIN_VERSION,
            "genesis": GENESIS, "chain_length": result.length, "chain_head": result.head,
            "legacy_records": result.legacy, "legacy_digest": result.legacy_digest,
            "created_at": now.astimezone(timezone.utc).isoformat("T", "microseconds")}
    folder = checkpoint_dir()
    folder.mkdir(parents=True, exist_ok=True)
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return _write(_sign(body, signer), folder / f"{stamp}-checkpoint.json")


def _sign(body: dict, signer) -> dict:
    """Seal a version-1 body, or make it version 2 and sign it when a Signer is given."""
    if signer is not None:
        body = {**body, "version": 2, "key_id": signer.key_id,
                "signature_algorithm": signing.ALGORITHM}
    body = _seal(body)
    if signer is not None:  # signed last, over exactly the sealed payload
        body["signature"] = signing.encode_signature(signer.sign(canonical_json(payload(body))))
    return body


def _write(body: dict, path: Path) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as fh:
        fh.write(json.dumps(body, indent=2, sort_keys=True) + "\n")
    return path


def sign_checkpoint_file(source: Path, signer, output: Path) -> Path:
    """On a separate signing machine: sign an unsigned (version-1) checkpoint file made on
    the assessment machine, writing a new version-2 file. No audit log is read, so the
    signature attests only that the key holder approved this chain head; the assessment
    machine still checks it against its own chain. Anything but a well-formed,
    self-consistent version-1 checkpoint is refused, and nothing is overwritten."""
    body = _read_checkpoint(Path(source), str(source))
    if isinstance(body, Checkpoint):
        raise CheckpointRefused(f"not a valid checkpoint ({body.detail}); nothing signed")
    if body["version"] != 1:
        raise CheckpointRefused("the checkpoint is already signed; sign the unsigned one")
    return _write(_sign({k: body[k] for k in V1_FIELDS - {"checkpoint_sha256"}}, signer),
                  Path(output))
