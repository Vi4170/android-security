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


def _read_checkpoint(path: Path, source: str) -> Checkpoint | dict:
    """The sealed body, or an INVALID Checkpoint."""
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
        body = json.loads(data.decode("ascii"))
        sealed = body.pop("checkpoint_sha256")
        if sealed != hashlib.sha256(canonical_json(body)).hexdigest():
            return Checkpoint(source, "INVALID", "checkpoint_sha256 does not match its content")
        ok = (body.get("format") == CHECKPOINT_FORMAT and body.get("version") == 1
              and body.get("chain_version") == CHAIN_VERSION and body.get("genesis") == GENESIS
              and type(body.get("chain_length")) is int and body["chain_length"] >= 0
              and isinstance(body.get("chain_head"), str) and HASH_RE.fullmatch(body["chain_head"])
              and type(body.get("legacy_records")) is int
              and isinstance(body.get("legacy_digest"), str))
        if not ok:
            return Checkpoint(source, "INVALID", "not a version-1 audit checkpoint")
        return body
    except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError, AttributeError,
            RecursionError) as exc:
        return Checkpoint(source, "INVALID", f"unreadable or malformed ({type(exc).__name__})")


def load_checkpoints(extra: list[str] = ()) -> list[tuple[str, Checkpoint | dict]]:
    """[(source, body or INVALID Checkpoint)] for data/integrity/*.json (newest
    MAX_CHECKPOINTS, by name) and any extra checkpoint files given explicitly."""
    folder = checkpoint_dir()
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
        """Chained records fixed by a matching checkpoint (the first `covered` positions)."""
        return max((c.length for c in self.checkpoints if c.status == "MATCHED"), default=0)

    def coverage(self, entry: dict) -> str:
        if self.linkage(entry) != CHAIN_VERIFIED:
            return "-"
        if entry["chain_seq"] <= self.covered:
            return f"covered by a checkpoint (chain positions 1-{self.covered})"
        return "not covered by any checkpoint (appended after the newest one)"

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


def verify_chain(store, checkpoints: list[tuple[str, Checkpoint | dict]] = ()) -> ChainResult:
    """Walk the whole audit log once, in row order, bounded; never writes or repairs."""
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
        result.checkpoints.append(c)

    if result.problem_count:
        result.status = CHAIN_BROKEN
    elif seq == 0 and result.legacy:
        result.status = LEGACY_UNCHAINED
    return result


# -- writing a checkpoint (explicit operation) ----------------------------------------------

def write_checkpoint(result: ChainResult, now: datetime) -> Path:
    """Record the verified chain head in a new data/integrity/<utc-time>-checkpoint.json.
    Refuses a chain that did not verify: a checkpoint never blesses altered records."""
    if result.status not in (CHAIN_VERIFIED, LEGACY_UNCHAINED):
        raise ValueError(f"audit chain is {result.status}; no checkpoint written")
    body = _seal({"format": CHECKPOINT_FORMAT, "version": 1, "chain_version": CHAIN_VERSION,
                  "genesis": GENESIS, "chain_length": result.length, "chain_head": result.head,
                  "legacy_records": result.legacy, "legacy_digest": result.legacy_digest,
                  "created_at": now.astimezone(timezone.utc).isoformat("T", "microseconds")})
    folder = checkpoint_dir()
    folder.mkdir(parents=True, exist_ok=True)
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = folder / f"{stamp}-checkpoint.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as fh:
        fh.write(json.dumps(body, indent=2, sort_keys=True) + "\n")
    return path
