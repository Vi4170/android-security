"""Enrolled targets, their authorization state and scope, and the audit log (SQLite).

A target is an ADB serial the user has explicitly enrolled. Enrolling never
authorizes: new targets start PENDING, and only `authorize()` grants access,
for a bounded time and an explicit set of operations.

A target may also be bound to the model/product adb reports for it; the gate
then refuses a connected device whose identity does not match.

State transitions:
    (add)                         -> pending
    pending | expired | authorized -> authorized   (authorize / renew)
    authorized                    -> expired      (automatic once expires_at passes)
    pending | authorized | expired -> revoked      (final; re-enroll as a new target)
"""

from __future__ import annotations

import os
import re
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path

from ..integrity import FIELDS, GENESIS, HASH_RE, record_hash

MAX_AUTHORIZATION = timedelta(days=365)
SERIAL_RE = re.compile(r"[A-Za-z0-9._:\-]{1,64}")
TARGET_ID_RE = re.compile(r"[Tt](\d{1,9})")


class Status(str, Enum):
    PENDING = "pending"
    AUTHORIZED = "authorized"
    EXPIRED = "expired"
    REVOKED = "revoked"


class Operation(str, Enum):
    """Operation classes a target's scope can grant. Nothing here implements them."""

    DEVICE_INFO = "device_info"
    PACKAGE_ENUMERATION = "package_enumeration"
    APK_ANALYSIS = "apk_analysis"
    EVIDENCE_ACQUISITION = "evidence_acquisition"
    RUNTIME_ANALYSIS = "runtime_analysis"
    NETWORK_ANALYSIS = "network_analysis"


class TargetError(ValueError):
    """Invalid input or a disallowed state transition."""


class TargetNotFound(TargetError):
    pass


@dataclass(frozen=True)
class Target:
    id: int
    adb_serial: str
    name: str
    description: str
    status: Status
    authorized_at: datetime | None
    expires_at: datetime | None
    scope_statement: str
    operations: frozenset[Operation]
    notes: str
    created_at: datetime
    updated_at: datetime
    device_model: str = ""  # identity binding from `adb devices -l`; empty = not bound
    device_product: str = ""

    @property
    def target_id(self) -> str:
        return f"T{self.id:03d}"

    def to_dict(self) -> dict:
        ts = lambda dt: dt.isoformat() if dt else None  # noqa: E731
        return {
            "target_id": self.target_id,
            "adb_serial": self.adb_serial,
            "name": self.name,
            "description": self.description,
            "status": self.status.value,
            "authorized_at": ts(self.authorized_at),
            "expires_at": ts(self.expires_at),
            "scope_statement": self.scope_statement,
            "operations": sorted(op.value for op in self.operations),
            "notes": self.notes,
            "device_model": self.device_model,
            "device_product": self.device_product,
            "created_at": ts(self.created_at),
            "updated_at": ts(self.updated_at),
        }


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def require_aware(dt: datetime, what: str = "time") -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise TargetError(f"{what} must include a timezone")
    return dt.astimezone(timezone.utc)


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _dt(text: str | None) -> datetime | None:
    return datetime.fromisoformat(text) if text else None


def _safe(value, limit: int = 64) -> str:
    """Audit values (which may carry adb or device output) are stored escaped and bounded."""
    text = str(value)
    return text if text.isprintable() and len(text) <= limit else ascii(text)[:limit]


def parse_target_id(ref: str) -> int:
    m = TARGET_ID_RE.fullmatch(ref.strip()) if isinstance(ref, str) else None
    if not m or int(m.group(1)) == 0:
        raise TargetError(f"malformed target ID {ref!r} (expected e.g. T001)")
    return int(m.group(1))


def parse_operations(value: str | Iterable[str]) -> frozenset[Operation]:
    items = value.split(",") if isinstance(value, str) else value
    ops = set()
    for item in items:
        item = str(item.value if isinstance(item, Operation) else item).strip()
        if not item:
            continue
        try:
            ops.add(Operation(item))
        except ValueError:
            choices = ", ".join(op.value for op in Operation)
            raise TargetError(f"unknown operation {item!r} (choose from: {choices})") from None
    return frozenset(ops)


def _ops_text(ops: Iterable[Operation]) -> str:
    return ",".join(sorted(op.value for op in ops))


def validate_grant(expires_at: datetime, operations: frozenset[Operation],
                   now: datetime) -> datetime:
    """Check an authorization grant; return the expiry in UTC."""
    expires = require_aware(expires_at, "expiry time")
    if expires <= now:
        raise TargetError("expiry time must be in the future")
    if expires - now > MAX_AUTHORIZATION:
        raise TargetError(f"authorization may not exceed {MAX_AUTHORIZATION.days} days")
    if not operations:
        raise TargetError("scope is empty: grant at least one operation")
    return expires


def _clean(value: str, field: str, max_len: int, required: bool = False) -> str:
    value = (value or "").strip()
    if required and not value:
        raise TargetError(f"{field} is required")
    if len(value) > max_len:
        raise TargetError(f"{field} is longer than {max_len} characters")
    if not value.isprintable():  # no control/format chars: keeps terminal output and logs clean
        raise TargetError(f"{field} contains non-printable characters")
    return value


def _prop(value: str, field: str) -> str:
    value = _clean(value, field, 64)
    if any(c.isspace() for c in value):  # adb -l property values never contain spaces
        raise TargetError(f"{field} may not contain spaces")
    return value


def validate_serial(serial: str) -> str:
    serial = (serial or "").strip()
    if not SERIAL_RE.fullmatch(serial):
        raise TargetError(f"invalid ADB serial {serial!r} (1-64 chars: letters, digits, . _ : -)")
    return serial


# Append only; never edit an entry that has shipped. Index i migrates user_version i -> i+1.
MIGRATIONS = [
    """
    CREATE TABLE targets (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        adb_serial      TEXT NOT NULL,
        name            TEXT NOT NULL,
        description     TEXT NOT NULL DEFAULT '',
        status          TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'authorized', 'expired', 'revoked')),
        authorized_at   TEXT,
        expires_at      TEXT,
        scope_statement TEXT NOT NULL DEFAULT '',
        operations      TEXT NOT NULL DEFAULT '',
        notes           TEXT NOT NULL DEFAULT '',
        created_at      TEXT NOT NULL,
        updated_at      TEXT NOT NULL,
        CHECK (status != 'authorized' OR (authorized_at IS NOT NULL AND expires_at IS NOT NULL))
    );
    -- one live enrollment per serial; revoked rows are history
    CREATE UNIQUE INDEX targets_live_serial ON targets(adb_serial) WHERE status != 'revoked';

    CREATE TABLE audit_log (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT NOT NULL,
        target_ref  TEXT NOT NULL,
        action      TEXT NOT NULL,
        operation   TEXT,
        result      TEXT NOT NULL,
        reason      TEXT NOT NULL
    );
    CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    """,
    """
    ALTER TABLE targets ADD COLUMN device_model TEXT NOT NULL DEFAULT '';
    ALTER TABLE targets ADD COLUMN device_product TEXT NOT NULL DEFAULT '';
    """,
    # v3: hash chain (see integrity/). Existing rows keep NULLs: legacy, never back-filled.
    """
    ALTER TABLE audit_log ADD COLUMN chain_seq INTEGER;
    ALTER TABLE audit_log ADD COLUMN prev_hash TEXT;
    ALTER TABLE audit_log ADD COLUMN record_hash TEXT;
    CREATE UNIQUE INDEX audit_log_chain_seq ON audit_log(chain_seq);
    """,
]


class TargetStore:
    def __init__(self, path: Path | str, readonly: bool = False):
        """readonly: open an existing, current-schema database with SQLite mode=ro; nothing
        (no directory, migration, expiry or audit entry) can be written through it."""
        path = Path(path)
        if readonly:
            if not path.is_file():
                raise TargetError(f"no target database at {path}")
            self.conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True,
                                        isolation_level=None, timeout=10)
            self.conn.row_factory = sqlite3.Row
            version = self.conn.execute("PRAGMA user_version").fetchone()[0]
            if version != len(MIGRATIONS):
                self.conn.close()
                raise TargetError(f"database schema v{version} is not the current "
                                  f"v{len(MIGRATIONS)}; run a target command first")
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.conn.row_factory = sqlite3.Row
        if os.name == "posix":
            os.chmod(path, 0o600)
        self._migrate()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> TargetStore:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @contextmanager
    def _tx(self) -> Iterator[None]:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        self.conn.execute("COMMIT")

    def _migrate(self) -> None:
        # ponytail: no cross-process migration lock; fine for a single-user local tool.
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if version > len(MIGRATIONS):
            raise TargetError(
                f"database schema v{version} is newer than this tool supports (v{len(MIGRATIONS)})"
            )
        for i in range(version, len(MIGRATIONS)):
            try:
                self.conn.executescript(
                    f"BEGIN IMMEDIATE; {MIGRATIONS[i]} PRAGMA user_version = {i + 1}; COMMIT;"
                )
            except sqlite3.Error:
                if self.conn.in_transaction:
                    self.conn.execute("ROLLBACK")
                raise

    # -- audit -------------------------------------------------------------

    def record_audit(self, now: datetime, target_ref: str, action: str, result: str,
                     reason: str, operation: str | None = None) -> None:
        """Append one record to the hash chain (in the caller's transaction, or its own)."""
        record = {"timestamp": _ts(now), "target_ref": _safe(target_ref), "action": action,
                  "operation": _safe(operation) if operation else None, "result": result,
                  "reason": _safe(reason, 1000)}
        if self.conn.in_transaction:
            self._append_audit(record)
        else:
            with self._tx():
                self._append_audit(record)

    def _append_audit(self, record: dict) -> None:
        last = self.conn.execute(
            "SELECT chain_seq, record_hash FROM audit_log WHERE record_hash IS NOT NULL"
            " ORDER BY id DESC LIMIT 1").fetchone()
        if last and (type(last[0]) is not int or not isinstance(last[1], str)
                     or not HASH_RE.fullmatch(last[1])):  # tampered head: fail closed, clearly
            raise TargetError("the audit chain's newest record is malformed; nothing was "
                              "recorded (see `integrity verify`)")
        seq, prev = (last[0] + 1, last[1]) if last else (1, GENESIS)
        self.conn.execute(
            "INSERT INTO audit_log (timestamp, target_ref, action, operation, result, reason,"
            " chain_seq, prev_hash, record_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (*(record[k] for k in FIELDS), seq, prev, record_hash(seq, prev, record)),
        )

    def has_audit(self, target_ref: str, action: str, reason_prefix: str) -> bool:
        """Whether the audit log holds `action` for `target_ref` with a reason starting so."""
        return self.conn.execute(
            "SELECT 1 FROM audit_log WHERE target_ref = ? AND action = ?"
            " AND substr(reason, 1, ?) = ? LIMIT 1",
            (target_ref, action, len(reason_prefix), reason_prefix),
        ).fetchone() is not None

    def audit_entries(self, target_ref: str | None = None, limit: int | None = 50) -> list[dict]:
        """The most recent `limit` entries (None: all), oldest first."""
        sql, args = "SELECT * FROM audit_log", []
        if target_ref:
            sql += " WHERE target_ref = ?"
            args.append(target_ref)
        rows = self.conn.execute(sql + " ORDER BY id DESC LIMIT ?",
                                 (*args, -1 if limit is None else limit)).fetchall()
        return [dict(r) for r in reversed(rows)]

    def _change(self, action: str, ref: str, now: datetime, apply) -> Target:
        """Run apply() in a transaction and audit it; failed attempts are audited too."""
        try:
            with self._tx():
                target, reason = apply()
                self.record_audit(now, target.target_id, action, "ok", reason)
            return target
        except TargetError as exc:
            with self._tx():
                self.record_audit(now, ref, action, "failed", str(exc))
            raise

    # -- reads -------------------------------------------------------------

    def _row(self, row: sqlite3.Row) -> Target:
        return Target(
            id=row["id"],
            adb_serial=row["adb_serial"],
            name=row["name"],
            description=row["description"],
            status=Status(row["status"]),
            authorized_at=_dt(row["authorized_at"]),
            expires_at=_dt(row["expires_at"]),
            scope_statement=row["scope_statement"],
            operations=parse_operations(row["operations"]),
            notes=row["notes"],
            created_at=_dt(row["created_at"]),
            updated_at=_dt(row["updated_at"]),
            device_model=row["device_model"],
            device_product=row["device_product"],
        )

    def _fetch(self, target_id: int) -> Target:
        row = self.conn.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone()
        if row is None:
            raise TargetNotFound(f"target T{target_id:03d} not found")
        return self._row(row)

    def _expire_due(self, now: datetime) -> None:
        rows = self.conn.execute(
            "SELECT id, expires_at FROM targets WHERE status = 'authorized'"
        ).fetchall()
        due = [r["id"] for r in rows if _dt(r["expires_at"]) <= now]
        if not due:
            return
        with self._tx():
            for target_id in due:
                cur = self.conn.execute(
                    "UPDATE targets SET status = 'expired', updated_at = ?"
                    " WHERE id = ? AND status = 'authorized'",
                    (_ts(now), target_id),
                )
                if cur.rowcount:
                    self.record_audit(now, f"T{target_id:03d}", "TARGET_EXPIRED", "ok",
                                      "authorization expiry time reached")

    def get(self, ref: str, now: datetime | None = None) -> Target:
        target_id = parse_target_id(ref)
        self._expire_due(require_aware(now or utcnow()))
        return self._fetch(target_id)

    def recorded(self, ref: str) -> Target:
        """The target exactly as stored: a due expiry is not applied (works read-only)."""
        return self._fetch(parse_target_id(ref))

    def list_targets(self, now: datetime | None = None) -> list[Target]:
        self._expire_due(require_aware(now or utcnow()))
        return [self._row(r) for r in self.conn.execute("SELECT * FROM targets ORDER BY id")]

    def find_by_serial(self, serial: str, now: datetime | None = None) -> Target | None:
        """The live (non-revoked) enrollment for an ADB serial, if any. Never creates one."""
        self._expire_due(require_aware(now or utcnow()))
        row = self.conn.execute(
            "SELECT * FROM targets WHERE adb_serial = ? AND status != 'revoked'", (serial,)
        ).fetchone()
        return self._row(row) if row else None

    # -- writes ------------------------------------------------------------

    def add(self, adb_serial: str, name: str, description: str = "", scope_statement: str = "",
            operations: str | Iterable[str] = (), notes: str = "", device_model: str = "",
            device_product: str = "", now: datetime | None = None) -> Target:
        """Enroll a target. It starts PENDING; this never authorizes anything."""
        now = require_aware(now or utcnow())
        ref = str(adb_serial)

        def apply():
            serial = validate_serial(adb_serial)
            values = (
                serial,
                _clean(name, "name", 100, required=True),
                _clean(description, "description", 500),
                _clean(scope_statement, "scope statement", 1000),
                _ops_text(parse_operations(operations)),
                _clean(notes, "notes", 2000),
                _prop(device_model, "model"),
                _prop(device_product, "product"),
                _ts(now),
                _ts(now),
            )
            try:
                cur = self.conn.execute(
                    "INSERT INTO targets (adb_serial, name, description, scope_statement,"
                    " operations, notes, device_model, device_product, created_at, updated_at,"
                    " status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
                    values,
                )
            except sqlite3.IntegrityError:
                existing = self.conn.execute(
                    "SELECT id FROM targets WHERE adb_serial = ? AND status != 'revoked'", (serial,)
                ).fetchone()
                if existing is None:
                    raise
                raise TargetError(
                    f"serial {serial} is already enrolled as T{existing['id']:03d}"
                ) from None
            return self._fetch(cur.lastrowid), f"enrolled serial {serial} as pending"

        return self._change("TARGET_CREATED", ref, now, apply)

    def authorize(self, ref: str, expires_at: datetime,
                  operations: str | Iterable[str] | None = None,
                  now: datetime | None = None) -> Target:
        """Grant authorization until expires_at for the target's (or the given) operations."""
        now = require_aware(now or utcnow())
        self._expire_due(now)

        def apply():
            target = self._fetch(parse_target_id(ref))
            if target.status is Status.REVOKED:
                raise TargetError(f"{target.target_id} is revoked; enroll it again as a new target")
            ops = target.operations if operations is None else parse_operations(operations)
            expires = validate_grant(expires_at, ops, now)
            self.conn.execute(
                "UPDATE targets SET status = 'authorized', authorized_at = ?, expires_at = ?,"
                " operations = ?, updated_at = ? WHERE id = ?",
                (_ts(now), _ts(expires), _ops_text(ops), _ts(now), target.id),
            )
            return self._fetch(target.id), f"authorized until {_ts(expires)} for {_ops_text(ops)}"

        return self._change("TARGET_AUTHORIZED", ref, now, apply)

    def set_scope(self, ref: str, operations: str | Iterable[str] | None = None,
                  scope_statement: str | None = None, now: datetime | None = None) -> Target:
        """Replace a target's operations and/or scope statement. Status and expiry are unchanged;
        an authorized target left with no operations is denied everything."""
        now = require_aware(now or utcnow())
        self._expire_due(now)

        def apply():
            if operations is None and scope_statement is None:
                raise TargetError("nothing to change: give operations and/or a scope statement")
            target = self._fetch(parse_target_id(ref))
            if target.status is Status.REVOKED:
                raise TargetError(f"{target.target_id} is revoked")
            ops = target.operations if operations is None else parse_operations(operations)
            statement = (target.scope_statement if scope_statement is None
                         else _clean(scope_statement, "scope statement", 1000))
            self.conn.execute(
                "UPDATE targets SET operations = ?, scope_statement = ?, updated_at = ?"
                " WHERE id = ?",
                (_ops_text(ops), statement, _ts(now), target.id),
            )
            reason = (f"operations {_ops_text(target.operations) or '(none)'}"
                      f" -> {_ops_text(ops) or '(none)'}")
            if statement != target.scope_statement:
                reason += "; scope statement updated"
            return self._fetch(target.id), reason

        return self._change("TARGET_SCOPE_CHANGED", ref, now, apply)

    def revoke(self, ref: str, reason: str = "", now: datetime | None = None) -> Target:
        now = require_aware(now or utcnow())
        self._expire_due(now)

        def apply():
            target = self._fetch(parse_target_id(ref))
            if target.status is Status.REVOKED:
                raise TargetError(f"{target.target_id} is already revoked")
            why = _clean(reason, "reason", 500)
            self.conn.execute(
                "UPDATE targets SET status = 'revoked', updated_at = ? WHERE id = ?",
                (_ts(now), target.id),
            )
            return self._fetch(target.id), f"revoked (was {target.status.value})" + (
                f": {why}" if why else "")

        return self._change("TARGET_REVOKED", ref, now, apply)
