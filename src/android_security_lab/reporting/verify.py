"""Saved evidence for one target, each file checked against its hash and the audit log.

Reads only data/evidence/<target>/*.json (regular files, bounded, symlinks not followed)
and audit entries the caller passes in. Nothing is written, and no device is contacted.

    VERIFIED              the record's canonical SHA-256 equals the hash stored in the
                          file, and the append-only audit log recorded that hash
    HASH MISMATCH         the record does not hash to the stored hash, or the audit entry
                          made at its collection time records a different hash
    MISSING AUDIT RECORD  the hashes agree but the audit log never recorded this one
    UNVERIFIABLE          unreadable/malformed, not this target's evidence of that kind, or
                          not named for its collection time (renamed); never rendered

The canonical form is evidence.canonical_json(), the function that produced the hash.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

from .. import config
from ..evidence import canonical_json
from ..integrity import MAX_AUDIT_ROWS

MAX_AUDIT_ENTRIES = MAX_AUDIT_ROWS  # per target, for linkage
MAX_EVIDENCE = 64 * 1024 * 1024  # bytes per evidence file; real ones are KBs to a few MBs
NAME_RE = re.compile(r"(\d{8}T\d{12}Z)-(device-info|packages|apk-analysis)\.json")
SHA_RE = re.compile(r"(?:^|; )sha256=([0-9a-f]{64})(?=;|$)")
ACTIONS = {"device-info": "DEVICE_INFO_COLLECTED", "packages": "PACKAGES_ENUMERATED",
           "apk-analysis": "APK_ANALYZED"}
RENDERED_SCHEMAS = {"device-info": {1}, "packages": {1}, "apk-analysis": {5, 6}}
_BINARY = getattr(os, "O_BINARY", 0)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class Status(str, Enum):
    VERIFIED = "VERIFIED"
    HASH_MISMATCH = "HASH MISMATCH"
    MISSING_AUDIT_RECORD = "MISSING AUDIT RECORD"
    UNVERIFIABLE = "UNVERIFIABLE"


@dataclass(frozen=True)
class Item:
    file: str  # relative to the data directory
    status: Status
    detail: str
    kind: str | None = None
    schema: object = None
    collected_at: str | None = None
    sha256: str | None = None  # as stored in the file
    computed_sha256: str | None = None
    audit: dict | None = None  # the matching audit entry: time, action, result, chain values
    record: dict | None = None  # set only if this report version can render it


def _read(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | _BINARY | _NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("not a regular file")
        data = fh.read(MAX_EVIDENCE + 1)
    if len(data) > MAX_EVIDENCE:
        raise OSError(f"larger than {MAX_EVIDENCE} bytes")
    return json.loads(data.decode("ascii"))


def _hash(entry: dict) -> str | None:
    m = SHA_RE.search(entry["reason"] or "")
    return m[1] if m else None


def _stamp(collected_at) -> str | None:
    """The time part of the name Evidence.save() gives a record collected at `collected_at`."""
    try:
        at = datetime.fromisoformat(collected_at)
        return at.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") if at.tzinfo else None
    except (TypeError, ValueError, OverflowError):
        return None


def _audit(entry: dict) -> dict:
    return {k: entry.get(k) for k in ("id", "timestamp", "action", "result", "chain_seq",
                                       "record_hash")}


def examine(path: Path, target_id: str, audit: list[dict], root: Path | None = None) -> Item:
    rel = path.relative_to(root or config.data_dir()).as_posix()
    name = NAME_RE.fullmatch(path.name)
    if not name:
        return Item(rel, Status.UNVERIFIABLE, "file name is not <time>-<kind>.json")
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise OSError("not a regular file")
        data = _read(path)
        stored, record = data["sha256"], data["record"]
        if not isinstance(stored, str) or not isinstance(record, dict):
            raise TypeError("sha256/record have the wrong type")
        computed = hashlib.sha256(canonical_json(record)).hexdigest()
    except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError, RecursionError) as exc:
        return Item(rel, Status.UNVERIFIABLE, f"unreadable or malformed ({type(exc).__name__})",
                    kind=name[2])
    kind, at = record.get("kind"), record.get("collected_at")
    item = dict(file=rel, kind=name[2], schema=record.get("schema"),
                collected_at=at if isinstance(at, str) else None, sha256=stored,
                computed_sha256=computed)
    if kind != name[2]:
        return Item(**item, status=Status.UNVERIFIABLE,
                    detail=f"record kind {ascii(kind)[:80]} does not match the file name")
    if record.get("target_id") != target_id:
        return Item(**item, status=Status.UNVERIFIABLE,
                    detail=f"record names target {ascii(record.get('target_id'))[:80]}, "
                           f"not {target_id}")
    if _stamp(at) != name[1]:  # a renamed file must not pass for newer evidence
        return Item(**item, status=Status.UNVERIFIABLE,
                    detail="the file name's time is not the record's collection time")

    entries = [e for e in audit if e["action"] == ACTIONS[kind]]
    package = record.get("package")
    same_time = [e for e in entries if e["timestamp"] == at
                 and (kind != "apk-analysis" or (e["reason"] or "").startswith(
                     f"package={package};"))]
    recorded = next((e for e in entries if _hash(e) == computed), None)
    if computed != stored:
        status, entry = Status.HASH_MISMATCH, recorded or next(iter(same_time), None)
        detail = f"the record hashes to {computed}, not the stored {stored[:64]}"
    elif recorded:
        status, entry = Status.VERIFIED, recorded
        detail = "recomputed SHA-256 matches the file and the audit log"
    elif same_time:
        status, entry = Status.HASH_MISMATCH, same_time[0]
        detail = (f"the audit entry at its collection time records sha256="
                  f"{_hash(same_time[0])}, not {computed}")
    else:
        status, entry = Status.MISSING_AUDIT_RECORD, None
        detail = f"no {ACTIONS[kind]} audit entry records sha256={computed}"
    schema = record.get("schema")
    renderable = type(schema) is int and schema in RENDERED_SCHEMAS[kind]  # not True, not [1]
    if not renderable:
        detail += f"; schema {ascii(record.get('schema'))[:20]} is not rendered by this version"
    return Item(**item, status=status, detail=detail, audit=_audit(entry) if entry else None,
                record=record if renderable else None)


def collect(target_id: str, audit: list[dict], root: Path | None = None) -> list[Item]:
    """Every *.json file in the target's evidence directory under `root` (default: the data
    directory; an evidence bundle's directory otherwise), in name (= time) order."""
    root = root or config.data_dir()
    folder = root / "evidence" / target_id
    if not folder.is_dir():
        return []
    return [examine(p, target_id, audit, root) for p in sorted(folder.iterdir())
            if p.suffix == ".json"]
