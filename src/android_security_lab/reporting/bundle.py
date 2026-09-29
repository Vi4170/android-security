"""Portable evidence bundles: one target's saved evidence, plus everything needed to verify
it on another machine, offline, without the database, device, adb, private key or network.

    export(store, "T001", Path("OUT"))      -> OUT/, a new directory (never merged/overwritten)
    verify(Path("OUT"), keys, require_signature, expect_sha256) -> BundleResult

Layout (relative `/` paths; nothing else may exist in the directory):

    bundle.json                                 manifest (below)
    target.json                                 the target as recorded (Target.to_dict)
    audit/audit-log.json                        the whole audit log, every hash-chain column
    evidence/<target>/<time>-<kind>.json        saved evidence, byte for byte
    evidence/<target>/<time>-apk-analysis.apk   a pulled APK, only with its analysis record
    integrity/<name>.json                       checkpoints from data/integrity/, byte for byte
    verification.json                           export-time results: informational, never trusted

The manifest lists every other file (path, size, SHA-256, type), sorted by path, and
bundle_sha256 = SHA-256(canonical_json(manifest without bundle_sha256)). No export time is
recorded, so the same evidence state always gives the same bundle and hash.

The audit chain is one chain over all targets, so the whole log is included: a record's
hash can only be checked against the record before it with the record's content, and
leaving other targets' records out (or hashing them only) would let an altered record be
spliced in unnoticed. The manifest by itself only shows the files are the ones it lists;
tamper evidence comes from the chain plus a checkpoint signature verified with a supplied
public key, or from bundle_sha256 matching a value recorded elsewhere (--expect-sha256).

Reading a bundle validates every path, type and size in the manifest first, refuses links,
junctions, unexpected files and directories, reads files without following links and within
limits, and never extracts or executes anything.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

from .. import config, integrity
from ..authorization.store import Status as TargetStatus, Target, parse_operations, parse_target_id
from ..evidence import canonical_json
from ..integrity import HASH_RE, MAX_AUDIT_ROWS, MAX_CHECKPOINT, MAX_CHECKPOINTS, policy, signing
from ..integrity.policy import REASON_PREFIX, Failure
from . import Examination, _saved, examine
from . import verify as evidence_verify

FORMAT = "android-security-lab/evidence-bundle"
AUDIT_FORMAT = "android-security-lab/audit-log"
VERSION = 1
MANIFEST = "bundle.json"
MANIFEST_FIELDS = {"format", "version", "target_id", "files", "bundle_sha256"}
ENTRY_FIELDS = {"path", "size", "sha256", "type"}
AUDIT_COLUMNS = ("id", "timestamp", "target_ref", "action", "operation", "result", "reason",
                 "chain_seq", "prev_hash", "record_hash")
TARGET_FIELDS = {"target_id", "adb_serial", "name", "description", "status", "authorized_at",
                 "expires_at", "scope_statement", "operations", "notes", "device_model",
                 "device_product", "created_at", "updated_at"}
MAX_MANIFEST = 8 * 1024 * 1024  # bytes
MAX_FILES = 10_000  # files listed in one bundle
MAX_SIZE = {  # bytes per file, by type
    "target": 64 * 1024,
    "audit-log": 256 * 1024 * 1024,  # MAX_AUDIT_ROWS records of at most ~1.3 KB
    "evidence": evidence_verify.MAX_EVIDENCE,
    "apk": 512 * 1024 * 1024,  # acquisition.apk.MAX_APK_SIZE (not imported: no device code)
    "checkpoint": MAX_CHECKPOINT,
    "verification": 16 * 1024 * 1024,
}
APK_RE = re.compile(r"(\d{8}T\d{12}Z)-apk-analysis\.apk")
CHECKPOINT_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,122}\.json")
DIRS = ("audit", "evidence", "integrity")  # plus evidence/<target>
_BINARY = getattr(os, "O_BINARY", 0)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

# Results, strongest first. Everything but the first two is a failure.
VERIFIED = "VERIFIED"  # consistent: files, hashes, chain, checkpoints; no signature required
SIGNATURE_VERIFIED = "SIGNATURE_VERIFIED"  # ... and all evidence under a verified signature
UNVERIFIED = "UNVERIFIED"  # a required signature/coverage/audit record is not established
CHAIN_BROKEN = integrity.CHAIN_BROKEN
SIGNATURE_INVALID = signing.SIGNATURE_INVALID
CHECKPOINT_MISMATCH = "CHECKPOINT_MISMATCH"
HASH_MISMATCH = evidence_verify.Status.HASH_MISMATCH.value  # "HASH MISMATCH"
UNVERIFIABLE = integrity.UNVERIFIABLE  # malformed, unexpected, or not checkable
STATUS_OF = {
    Failure.CHAIN_BROKEN: CHAIN_BROKEN,
    Failure.SIGNATURE_INVALID: SIGNATURE_INVALID,
    Failure.CHECKPOINT_MISMATCH: CHECKPOINT_MISMATCH,
    Failure.EVIDENCE_MISMATCH: HASH_MISMATCH,
    Failure.CHECKPOINT_MALFORMED: UNVERIFIABLE,
    Failure.CHAIN_UNVERIFIABLE: UNVERIFIABLE,
    Failure.CRYPTO_UNAVAILABLE: UNVERIFIABLE,
    Failure.VERIFICATION_ERROR: UNVERIFIABLE,
}  # anything else (no key, unsigned, untrusted, not covered, no audit record): UNVERIFIED


class BundleError(ValueError):
    """The bundle cannot be written, or an argument is unusable."""


class _Refused(Exception):
    def __init__(self, status: str, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


@dataclass
class BundleResult:
    status: str
    detail: str
    failure: Failure | None = None  # the precise integrity-policy state, when one applies
    target_id: str | None = None
    bundle_sha256: str | None = None
    files: int = 0
    exam: Examination | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status in (VERIFIED, SIGNATURE_VERIFIED)


def parse_sha256(text) -> str:
    kid = text.strip().lower() if isinstance(text, str) else None
    if kid is None or not HASH_RE.fullmatch(kid):
        raise BundleError("a bundle SHA-256 is 64 hex digits")
    return kid


def _json(obj) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
            + "\n").encode("ascii")


def _sealed(body: dict) -> str:
    return hashlib.sha256(canonical_json(body)).hexdigest()


def _is_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE)


def kind_of(path: str, target_id: str) -> str | None:
    """The only type a bundled path may have, or None if the path may not be bundled."""
    if path in ("target.json", "verification.json"):
        return path[:-5]
    if path == "audit/audit-log.json":
        return "audit-log"
    parts = path.split("/")
    if len(parts) == 2 and parts[0] == "integrity" and CHECKPOINT_RE.fullmatch(parts[1]):
        return "checkpoint"
    if len(parts) == 3 and parts[:2] == ["evidence", target_id]:
        if evidence_verify.NAME_RE.fullmatch(parts[2]):
            return "evidence"
        if APK_RE.fullmatch(parts[2]):
            return "apk"
    return None


# -- export ----------------------------------------------------------------------------

def _copy(source: Path, dest: Path, limit: int) -> tuple[int, str]:
    """(size, sha256) of a regular, non-link file copied (exclusive create) while hashing."""
    if _is_link(os.lstat(source)):
        raise BundleError(f"{source.name} is a link; not bundled")
    fd = os.open(source, os.O_RDONLY | _BINARY | _NOFOLLOW)
    with os.fdopen(fd, "rb") as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise BundleError(f"{source.name} is not a regular file")
        dest.parent.mkdir(parents=True, exist_ok=True)
        out = os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600), "wb")
        digest, size = hashlib.sha256(), 0
        with out:
            while chunk := src.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise BundleError(f"{source.name} is larger than {limit} bytes")
                digest.update(chunk)
                out.write(chunk)
    return size, digest.hexdigest()


def _write(dest: Path, data: bytes) -> tuple[int, str]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600), "wb") as fh:
        fh.write(data)
    return len(data), hashlib.sha256(data).hexdigest()


def _regular(path: Path) -> bool:
    st = os.lstat(path)
    return stat.S_ISREG(st.st_mode) and not _is_link(st)


def _sources(target_id: str) -> tuple[dict[str, Path], list[str]]:
    """({bundle path: local file}, [skipped, with why]) for this target's evidence and the
    checkpoints. Only names of the saved-evidence and checkpoint shapes are ever taken."""
    data, files, skipped = config.data_dir(), {}, []
    folder = data / "evidence" / target_id
    names = sorted(os.listdir(folder)) if folder.is_dir() else []
    analyses = {n for n in names if n.endswith("-apk-analysis.json")}
    for name in names:
        path = f"evidence/{target_id}/{name}"
        kind = kind_of(path, target_id)
        if kind == "apk" and name[:-4] + ".json" not in analyses:
            kind = None  # an APK is bundled only with its analysis record
        if kind is None or not _regular(folder / name):
            skipped.append(f"{path}: not saved evidence of a known shape, or not a regular file")
            continue
        files[path] = folder / name
    folder = integrity.checkpoint_dir()
    names = sorted(n for n in os.listdir(folder) if n.endswith(".json")) \
        if folder.is_dir() else []
    for name in names[-MAX_CHECKPOINTS:]:  # the checkpoints verify_chain would use
        if kind_of(f"integrity/{name}", target_id) == "checkpoint" and _regular(folder / name):
            files[f"integrity/{name}"] = folder / name
        else:
            skipped.append(f"integrity/{name}: not a checkpoint file name, or not a regular file")
    return files, skipped


def _refuse_inside(output: Path) -> None:
    resolved = output.resolve()
    for area in ("evidence", "integrity", "keys", "trust"):
        root = (config.data_dir() / area).resolve()
        if resolved == root or root in resolved.parents:
            raise BundleError(f"refusing to write a bundle inside data/{area}/")


def export(store, target_ref: str, output: Path) -> tuple[Path, dict, list[str], Examination]:
    """Write a new bundle directory for one target: (path, manifest, skipped, examination).
    Reads the database (read-only store), data/evidence/<target>/ and data/integrity/ only;
    never keys. Fails closed: on any error the partly written directory is removed."""
    target = store.recorded(target_ref)
    tid = target.target_id
    output = Path(output)
    _refuse_inside(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    os.mkdir(output)  # a new directory: an existing one is never merged or overwritten
    try:
        rows = [dict(r) for r in store.conn.execute(
            f"SELECT {', '.join(AUDIT_COLUMNS)} FROM audit_log ORDER BY id")]
        if len(rows) > MAX_AUDIT_ROWS:
            raise BundleError(f"more than {MAX_AUDIT_ROWS} audit records")
        exam = examine(store, tid)
        verification = {
            "note": "export-time results, informational only: `bundle verify` recomputes "
                    "everything and never reads this file's conclusions",
            "audit_chain": {"status": exam.chain.status, "chained_records": exam.chain.length,
                            "legacy_records": exam.chain.legacy, "chain_head": exam.chain.head},
            "checkpoints": [{"source": c.source, "status": c.status, "signature": c.signature,
                             "key_id": c.key_id} for c in exam.chain.checkpoints],
            "evidence": [{"file": i.file, "evidence_hash": i.status.value,
                          "audit_linkage": exam.linkage(i)} for i in exam.items]}
        generated = {"target.json": _json(target.to_dict()),
                     "audit/audit-log.json": _json({"format": AUDIT_FORMAT, "rows": rows}),
                     "verification.json": _json(verification)}
        files, skipped = _sources(tid)
        entries = []
        for path in sorted({*generated, *files}):
            kind = kind_of(path, tid)
            if path in generated:
                size, sha = _write(output / path, generated[path])
                if size > MAX_SIZE[kind]:
                    raise BundleError(f"{path} is larger than {MAX_SIZE[kind]} bytes")
            else:
                size, sha = _copy(files[path], output / path, MAX_SIZE[kind])
            entries.append({"path": path, "size": size, "sha256": sha, "type": kind})
        if len(entries) > MAX_FILES:
            raise BundleError(f"more than {MAX_FILES} files")
        manifest = {"format": FORMAT, "version": VERSION, "target_id": tid, "files": entries}
        manifest["bundle_sha256"] = _sealed(manifest)
        _write(output / MANIFEST, _json(manifest))  # last: a bundle without it is incomplete
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)  # we created it; never leave half a bundle
        raise
    return output, manifest, skipped, exam


# -- verify -----------------------------------------------------------------------------

def _no_duplicates(pairs: list) -> dict:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate JSON field")
    return dict(pairs)


def _read(path: Path, limit: int) -> bytes:
    """A regular, non-link file of at most `limit` bytes."""
    if _is_link(os.lstat(path)):
        raise OSError("a link")
    fd = os.open(path, os.O_RDONLY | _BINARY | _NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("not a regular file")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise OSError(f"larger than {limit} bytes")
    return data


def _hash_member(path: Path, limit: int) -> tuple[int, str]:
    if _is_link(os.lstat(path)):
        raise OSError("a link")
    fd = os.open(path, os.O_RDONLY | _BINARY | _NOFOLLOW)
    digest, size = hashlib.sha256(), 0
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("not a regular file")
        while chunk := fh.read(1 << 20):
            size += len(chunk)
            if size > limit:
                raise OSError("larger than its listed size")
            digest.update(chunk)
    return size, digest.hexdigest()


def _load_json(data: bytes):
    return json.loads(data.decode("ascii"), object_pairs_hook=_no_duplicates)


def _manifest(root: Path) -> dict:
    try:
        manifest = _load_json(_read(root / MANIFEST, MAX_MANIFEST))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise _Refused(UNVERIFIABLE, f"{MANIFEST} is missing, oversized or malformed "
                                     f"({type(exc).__name__}: {str(exc)[:80]})") from None
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        raise _Refused(UNVERIFIABLE, f"{MANIFEST} does not have exactly the manifest fields")
    if manifest["format"] != FORMAT or manifest["version"] != VERSION \
            or type(manifest["version"]) is not int:
        raise _Refused(UNVERIFIABLE, "not a version-1 evidence bundle")
    tid = manifest["target_id"]
    try:
        if not isinstance(tid, str) or f"T{parse_target_id(tid):03d}" != tid:
            raise ValueError
    except ValueError:
        raise _Refused(UNVERIFIABLE, "the manifest's target ID is malformed") from None
    files = manifest["files"]
    if not isinstance(files, list) or len(files) > MAX_FILES:
        raise _Refused(UNVERIFIABLE, f"the file list is not a list of at most {MAX_FILES}")
    if not isinstance(manifest["bundle_sha256"], str) or manifest["bundle_sha256"] != _sealed(
            {k: v for k, v in manifest.items() if k != "bundle_sha256"}):
        raise _Refused(HASH_MISMATCH, "the manifest does not match its bundle_sha256")
    previous, folded, counts = "", set(), {}
    for e in files:
        if not isinstance(e, dict) or set(e) != ENTRY_FIELDS:
            raise _Refused(UNVERIFIABLE, "a manifest entry does not have exactly path, size, "
                                         "sha256 and type")
        path, size, sha, kind = e["path"], e["size"], e["sha256"], e["type"]
        if not isinstance(path, str) or not path or len(path) > 256:
            raise _Refused(UNVERIFIABLE, "a manifest path is not a short string")
        shown = ascii(path)[:80]
        if path.startswith(("/", "\\")) or re.match(r"[A-Za-z]:", path) or "\\" in path:
            raise _Refused(UNVERIFIABLE, f"absolute or non-/ path {shown}")
        if any(seg in ("", ".", "..") for seg in path.split("/")):
            raise _Refused(UNVERIFIABLE, f"path {shown} has empty, '.' or '..' segments")
        if path <= previous:
            raise _Refused(UNVERIFIABLE, f"path {shown} is duplicated or out of order")
        if path.lower() in folded:
            raise _Refused(UNVERIFIABLE, f"path {shown} differs from another only by case")
        if path == MANIFEST or kind_of(path, tid) != kind or kind not in MAX_SIZE:
            raise _Refused(UNVERIFIABLE, f"path {shown} is not allowed as type {ascii(kind)[:20]}")
        if type(size) is not int or not 0 <= size <= MAX_SIZE[kind]:
            raise _Refused(UNVERIFIABLE, f"{path}: size is not 0-{MAX_SIZE[kind]} bytes")
        if not isinstance(sha, str) or not HASH_RE.fullmatch(sha):
            raise _Refused(UNVERIFIABLE, f"{path}: sha256 is not 64 lowercase hex digits")
        previous = path
        folded.add(path.lower())
        counts[kind] = counts.get(kind, 0) + 1
    for kind in ("target", "audit-log", "verification"):
        if counts.get(kind) != 1:
            raise _Refused(UNVERIFIABLE, f"the bundle must list exactly one {kind} file")
    listed = {e["path"] for e in files}
    for p in listed:
        if kind_of(p, tid) == "apk" and p[:-4] + ".json" not in listed:
            raise _Refused(UNVERIFIABLE, f"{p}: an APK without its analysis record")
    return manifest


def _walk(root: Path, target_id: str) -> set[str]:
    """Every file in the bundle; links, junctions, special files, unknown directories and
    too many or too deep entries are refused."""
    allowed = {*DIRS, f"evidence/{target_id}"}
    found, stack = set(), [(root, "")]
    while stack:
        folder, prefix = stack.pop()
        with os.scandir(folder) as entries:
            for entry in entries:
                rel = prefix + entry.name
                st = entry.stat(follow_symlinks=False)
                if _is_link(st):
                    raise _Refused(UNVERIFIABLE, f"{ascii(rel)[:80]} is a link or junction")
                if stat.S_ISDIR(st.st_mode):
                    if rel not in allowed:
                        raise _Refused(UNVERIFIABLE, f"unexpected directory {ascii(rel)[:80]}")
                    stack.append((Path(entry.path), rel + "/"))
                elif stat.S_ISREG(st.st_mode):
                    found.add(rel)
                else:
                    raise _Refused(UNVERIFIABLE, f"{ascii(rel)[:80]} is not a regular file")
                if len(found) > MAX_FILES + 1:
                    raise _Refused(UNVERIFIABLE, "too many files")
    return found


def _target(data: bytes, tid: str) -> Target:
    try:
        d = _load_json(data)
        if not isinstance(d, dict) or set(d) != TARGET_FIELDS or not all(
                isinstance(d[k], str) for k in TARGET_FIELDS - {"operations", "authorized_at",
                                                                 "expires_at"}):
            raise ValueError("fields")
        when = lambda v: None if v is None else datetime.fromisoformat(v)  # noqa: E731
        target = Target(parse_target_id(d["target_id"]), d["adb_serial"], d["name"],
                        d["description"], TargetStatus(d["status"]), when(d["authorized_at"]),
                        when(d["expires_at"]), d["scope_statement"],
                        parse_operations(d["operations"]), d["notes"],
                        when(d["created_at"]), when(d["updated_at"]), d["device_model"],
                        d["device_product"])
        if target.to_dict() != d:
            raise ValueError("not canonical")
    except (ValueError, TypeError, AttributeError, UnicodeDecodeError, RecursionError) as exc:
        raise _Refused(UNVERIFIABLE, f"target.json is malformed ({type(exc).__name__})") from None
    if target.target_id != tid:
        raise _Refused(UNVERIFIABLE, f"target.json is {target.target_id}, the manifest {tid}")
    return target


def _audit_store(data: bytes) -> SimpleNamespace:
    """The bundled audit log in a private in-memory SQLite table shaped like audit_log (no
    column affinity, so values keep their JSON types), for integrity.verify_chain."""
    try:
        body = _load_json(data)
        if not isinstance(body, dict) or set(body) != {"format", "rows"} \
                or body["format"] != AUDIT_FORMAT or not isinstance(body["rows"], list):
            raise ValueError("not a bundled audit log")
        rows = body["rows"]
        if len(rows) > MAX_AUDIT_ROWS:
            raise ValueError(f"more than {MAX_AUDIT_ROWS} records")
        for r in rows:  # bool/float/list/dict would change meaning inside SQLite
            if not isinstance(r, dict) or set(r) != set(AUDIT_COLUMNS) or not all(
                    v is None or type(v) in (str, int) for v in r.values()) \
                    or type(r["id"]) is not int:
                raise ValueError("malformed audit record")
    except (ValueError, TypeError, UnicodeDecodeError, RecursionError) as exc:
        raise _Refused(UNVERIFIABLE, f"audit/audit-log.json is malformed "
                                     f"({type(exc).__name__}: {str(exc)[:80]})") from None
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(f"CREATE TABLE audit_log (id INTEGER PRIMARY KEY, "
                 f"{', '.join(AUDIT_COLUMNS[1:])})")
    try:
        conn.executemany(f"INSERT INTO audit_log VALUES ({', '.join('?' * len(AUDIT_COLUMNS))})",
                         [tuple(r[c] for c in AUDIT_COLUMNS) for r in rows])
    except sqlite3.Error:
        raise _Refused(UNVERIFIABLE, "audit/audit-log.json has duplicate record IDs") from None
    return SimpleNamespace(conn=conn)


def verify(root: Path, public_keys: dict | None = None, require_signature: bool = False,
           expect_sha256: str | None = None) -> BundleResult:
    """Check a bundle offline. Signatures are required when public keys are given or
    `require_signature`; only `public_keys` ({key_id: signing.PublicKey}) are trusted. Never
    raises for a bad bundle: anything unexpected is UNVERIFIABLE."""
    try:
        return _verify(Path(root), public_keys or {}, require_signature, expect_sha256)
    except _Refused as exc:
        return BundleResult(exc.status, exc.detail)
    except Exception as exc:  # noqa: BLE001 - a crash must never read as verified
        return BundleResult(UNVERIFIABLE, f"verification failed ({type(exc).__name__})")


def _verify(root: Path, keys: dict, require_signature: bool, expect: str | None) -> BundleResult:
    try:
        st = os.lstat(root)
    except OSError:
        raise _Refused(UNVERIFIABLE, "the bundle directory does not exist") from None
    if _is_link(st) or not stat.S_ISDIR(st.st_mode):
        raise _Refused(UNVERIFIABLE, "the bundle is not a directory (links are refused)")
    manifest = _manifest(root)
    tid, sealed = manifest["target_id"], manifest["bundle_sha256"]
    if expect is not None and parse_sha256(expect) != sealed:
        raise _Refused(HASH_MISMATCH, f"bundle_sha256 is {sealed}, not the expected "
                                      f"{parse_sha256(expect)}")
    listed = {e["path"]: e for e in manifest["files"]}
    present = _walk(root, tid) - {MANIFEST}
    if extra := sorted(present - set(listed)):
        raise _Refused(UNVERIFIABLE, f"unexpected file {ascii(extra[0])[:80]} is not in the "
                                     "manifest")
    if missing := sorted(set(listed) - present):
        raise _Refused(HASH_MISMATCH, f"{missing[0]} is listed in the manifest but missing")
    for path, e in listed.items():
        try:
            size, sha = _hash_member(root / path, e["size"])
        except OSError as exc:
            raise _Refused(HASH_MISMATCH, f"{path}: {exc}") from None
        if (size, sha) != (e["size"], e["sha256"]):
            raise _Refused(HASH_MISMATCH, f"{path}: content does not match the manifest")

    target = _target(_read(root / "target.json", MAX_SIZE["target"]), tid)
    store = _audit_store(_read(root / "audit" / "audit-log.json", MAX_SIZE["audit-log"]))
    chain = integrity.verify_chain(store, integrity.load_checkpoints(folder=root / "integrity"),
                                   keys)
    audit = [dict(r) for r in store.conn.execute(
        "SELECT * FROM audit_log WHERE target_ref = ? ORDER BY id", (tid,))]
    items = evidence_verify.collect(tid, audit, root)
    decisions = [e for e in audit if (e["reason"] or "").startswith(REASON_PREFIX)
                 and e["action"] in ("AUTHORIZATION_CHECK", "AUTHORIZATION_DENIED")]
    exam = Examination(target, items, chain, _saved(items, audit), decisions,
                       sorted(keys.values(), key=lambda k: k.key_id))
    result = BundleResult(UNVERIFIABLE, "", None, tid, sealed, len(listed), exam)

    required = require_signature or bool(keys)
    outcome = policy.evaluate(exam, keys, required)
    if outcome.failure is not None:
        result.status = STATUS_OF.get(outcome.failure, UNVERIFIED)
        result.failure, result.detail = outcome.failure, outcome.detail
        return result
    referenced = set()
    for i in items:  # the APK bytes must be the ones the (verified) analysis recorded
        apk = (i.record or {}).get("apk") if i.kind == "apk-analysis" else None
        if not isinstance(apk, dict) or not isinstance(apk.get("local_path"), str):
            continue
        referenced.add(apk["local_path"])
        member = listed.get(apk["local_path"])
        if member is None:
            result.notes.append(f"{apk['local_path']} is referenced by {i.file} but not in the "
                                "bundle; its bytes are not verified")
        elif member["sha256"] != apk.get("sha256"):
            result.status, result.failure = HASH_MISMATCH, Failure.EVIDENCE_MISMATCH
            result.detail = f"{apk['local_path']} does not match the SHA-256 in {i.file}"
            return result
    for path, e in listed.items():
        if e["type"] == "apk" and path not in referenced:
            result.detail = f"{path} is not the APK its analysis record names"
            return result  # UNVERIFIABLE
    if not keys:
        result.notes.append("no trust anchor (--public-key) was supplied, so checkpoint "
                            "signatures were not verified: this shows the bundle is internally "
                            "consistent, not who vouched for it")
    result.status = SIGNATURE_VERIFIED if required else VERIFIED
    result.detail = outcome.detail
    return result
