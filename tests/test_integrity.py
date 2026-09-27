import hashlib
import json
import shutil
import socket
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from android_security_lab import cli, integrity, reporting
from android_security_lab.authorization import TargetStore
from android_security_lab.authorization.store import MIGRATIONS, TargetError
from android_security_lab.device import adb
from android_security_lab.evidence import Evidence
from android_security_lab.integrity import (
    CHAIN_BROKEN, CHAIN_VERIFIED, GENESIS, LEGACY_UNCHAINED, UNVERIFIABLE, record_hash,
)
from android_security_lab.reporting import Status, examine
from test_device_info import NOW, SERIAL
from test_report import (  # noqa: F401
    apk, db, device, evidence_dir, fake, generate, inventory, only, rewrite, rich_apk, text,
)


def chain(db, extra=()):
    with TargetStore(db, readonly=True) as s:
        return integrity.verify_chain(s, integrity.load_checkpoints(extra))


def rows(db):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    out = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id")]
    conn.close()
    return out


def tamper(db, *statements):
    """What someone editing the database file directly could do (triggers dropped)."""
    conn = sqlite3.connect(db)
    conn.executescript("DROP TRIGGER IF EXISTS audit_log_no_update;"
                       "DROP TRIGGER IF EXISTS audit_log_no_delete;")
    for sql, *params in statements:
        conn.execute(sql, *params)
    conn.commit()
    conn.close()


def checkpoint(db, now=NOW + timedelta(hours=2)):
    return integrity.write_checkpoint(chain(db), now)


def linkage(db):
    with TargetStore(db, readonly=True) as s:
        exam = examine(s, "T001")
    return {i.kind: (i.status, exam.linkage(i)) for i in exam.items}


# -- the chain itself ---------------------------------------------------------------

def test_genesis_is_a_fixed_documented_value():
    assert GENESIS == hashlib.sha256(b"android-security-lab/audit-chain/v1/genesis").hexdigest()


def test_first_record_hash_format(db):
    first = rows(db)[0]
    assert (first["chain_seq"], first["prev_hash"]) == (1, GENESIS)
    body = {"chain": 1, "seq": 1, "previous_hash": GENESIS,
            "record": {k: first[k] for k in ("timestamp", "target_ref", "action", "operation",
                                             "result", "reason")}}
    expected = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"),
                                         ensure_ascii=True).encode()).hexdigest()
    assert first["record_hash"] == expected == record_hash(1, GENESIS, first)


def test_multiple_records_link(db, fake):
    device(db)
    inventory(db)
    rs = rows(db)
    assert [r["chain_seq"] for r in rs] == list(range(1, len(rs) + 1))
    assert all(b["prev_hash"] == a["record_hash"] for a, b in zip(rs, rs[1:]))
    result = chain(db)
    assert (result.status, result.length, result.legacy) == (CHAIN_VERIFIED, len(rs), 0)
    assert result.head == rs[-1]["record_hash"]


def test_deterministic_and_identical_records(tmp_path):
    def build(path):
        with TargetStore(path) as s:
            s.add(SERIAL, "Tablet", now=NOW)
            for _ in range(2):  # two identical records
                s.record_audit(NOW, "T001", "NOTE", "ok", "same")
        return [r["record_hash"] for r in rows(path)]
    a, b = build(tmp_path / "a.sqlite"), build(tmp_path / "b.sqlite")
    assert a == b  # same records -> same chain values
    assert a[1] != a[2]  # identical content, different position -> different hash
    assert chain(tmp_path / "a.sqlite").status == CHAIN_VERIFIED


@pytest.mark.parametrize("statement, problem", [
    (("UPDATE audit_log SET reason = 'edited' WHERE id = 2",), "record content does not match"),
    (("UPDATE audit_log SET timestamp = '2020-01-01T00:00:00.000000+00:00' WHERE id = 2",),
     "record content does not match"),
    (("UPDATE audit_log SET prev_hash = ? WHERE id = 2", ("0" * 64,)), "previous hash"),
    (("UPDATE audit_log SET record_hash = ? WHERE id = 2", ("f" * 64,)), "does not match its hash"),
    (("DELETE FROM audit_log WHERE id = 2",), "chain position"),
    (("UPDATE audit_log SET chain_seq = 7 WHERE id = 2",), "chain position 7, expected 2"),
    (("UPDATE audit_log SET chain_seq = 'x' WHERE id = 2",), "malformed chain values"),
    (("UPDATE audit_log SET reason = x'00ff' WHERE id = 2",), "malformed record"),
    (("UPDATE audit_log SET chain_seq = NULL, prev_hash = NULL, record_hash = NULL WHERE id = 2",),
     "unchained record after the chain started"),
])
def test_tampering_breaks_the_chain(db, fake, statement, problem):
    device(db)
    tamper(db, statement)
    result = chain(db)
    assert result.status == CHAIN_BROKEN
    assert any(problem in p for p in result.problems), result.problems


def test_inserted_record_breaks_the_chain(db, fake):
    device(db)
    r = rows(db)
    at = r[1]  # a well-formed copy slipped in between rows 1 and 2
    tamper(db, ("DROP INDEX audit_log_chain_seq",), ("UPDATE audit_log SET id = id + 100 WHERE id >= 2",),
           ("INSERT INTO audit_log (id, timestamp, target_ref, action, operation, result, reason,"
            " chain_seq, prev_hash, record_hash) VALUES (2, ?, 'T001', 'X', NULL, 'ok', 'x', 2, ?, ?)",
            (at["timestamp"], r[0]["record_hash"],
             record_hash(2, r[0]["record_hash"], {**at, "target_ref": "T001", "action": "X",
                                                   "operation": None, "result": "ok",
                                                   "reason": "x"}))))
    result = chain(db)
    assert result.status == CHAIN_BROKEN and any("chain position" in p for p in result.problems)


def test_reordered_records_break_the_chain(db, fake):
    device(db)
    tamper(db, ("UPDATE audit_log SET id = -1 WHERE id = 2",),
           ("UPDATE audit_log SET id = 2 WHERE id = 3",), ("UPDATE audit_log SET id = 3 WHERE id = -1",))
    assert chain(db).status == CHAIN_BROKEN


def test_duplicate_position_breaks_the_chain(db, fake):
    device(db)
    tamper(db, ("DROP INDEX audit_log_chain_seq",),
           ("INSERT INTO audit_log (timestamp, target_ref, action, operation, result, reason,"
            " chain_seq, prev_hash, record_hash) SELECT timestamp, target_ref, action, operation,"
            " result, reason, chain_seq, prev_hash, record_hash FROM audit_log WHERE id = 2",))
    result = chain(db)
    assert result.status == CHAIN_BROKEN and any("expected" in p for p in result.problems)


def test_duplicate_position_is_refused_by_the_database(db):
    with TargetStore(db) as s, pytest.raises(sqlite3.IntegrityError):
        s.conn.execute("INSERT INTO audit_log (timestamp, target_ref, action, result, reason,"
                       " chain_seq) VALUES ('t', 'T001', 'X', 'ok', 'x', 1)")


@pytest.mark.parametrize("statement", [
    "UPDATE audit_log SET chain_seq = 'x' WHERE id = (SELECT max(id) FROM audit_log)",
    "UPDATE audit_log SET record_hash = 'garbage' WHERE id = (SELECT max(id) FROM audit_log)",
])
def test_malformed_chain_head_fails_closed_with_a_clear_error(db, statement, capsys):
    tamper(db, (statement,))
    count = len(rows(db))
    with TargetStore(db) as s, pytest.raises(TargetError, match="newest record is malformed"):
        s.record_audit(NOW, "T001", "NOTE", "ok", "x")
    assert len(rows(db)) == count  # nothing chained onto the malformed head
    assert cli.main(["target", "show", "T001", "--db", str(db)]) == 0  # reads still work
    assert chain(db).status == CHAIN_BROKEN


def test_verification_is_bounded(db, fake, monkeypatch):
    device(db)
    monkeypatch.setattr(integrity, "MAX_AUDIT_ROWS", 2)
    result = chain(db)
    assert result.status == UNVERIFIABLE and "more than 2 audit records" in result.problems[0]
    monkeypatch.setattr(integrity, "MAX_AUDIT_ROWS", 100_000)
    tamper(db, ("UPDATE audit_log SET reason = ? WHERE id = 2", ("x" * 5000,)))
    assert any("longer than 4096" in p for p in chain(db).problems)


def test_verification_never_writes_or_repairs(db, fake):
    device(db)
    tamper(db, ("UPDATE audit_log SET reason = 'edited' WHERE id = 2",))
    before = rows(db)
    assert chain(db).status == CHAIN_BROKEN
    assert rows(db) == before  # the altered record is preserved as it is
    with TargetStore(db) as s:  # new records keep chaining; the break stays visible
        s.record_audit(NOW, "T001", "NOTE", "ok", "later")
    assert chain(db).status == CHAIN_BROKEN


# -- legacy (pre-chain) records -------------------------------------------------------------

def legacy_db(tmp_path, evidence_record=None):
    """A schema-v2 database (before the chain) with one target and legacy audit rows."""
    path = tmp_path / "old.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(MIGRATIONS[0] + MIGRATIONS[1] + "PRAGMA user_version = 2;")
    ts = NOW.isoformat(timespec="microseconds")
    conn.execute("INSERT INTO targets (adb_serial, name, status, authorized_at, expires_at,"
                 " operations, created_at, updated_at, device_model, device_product) VALUES"
                 " (?, 'Tablet', 'authorized', ?, ?, 'device_info', ?, ?, 'SM_T220', 'gta7litewifi')",
                 (SERIAL, ts, (NOW + timedelta(days=5)).isoformat(timespec="microseconds"), ts, ts))
    conn.execute("INSERT INTO audit_log (timestamp, target_ref, action, result, reason)"
                 " VALUES (?, 'T001', 'TARGET_CREATED', 'ok', 'old')", (ts,))
    if evidence_record:
        ev = Evidence.create("device-info", "T001", evidence_record)
        ev.save(datetime.fromisoformat(evidence_record["collected_at"]))
        conn.execute("INSERT INTO audit_log (timestamp, target_ref, action, operation, result,"
                     " reason) VALUES (?, 'T001', 'DEVICE_INFO_COLLECTED', 'device_info',"
                     " 'complete', ?)", (evidence_record["collected_at"], f"sha256={ev.sha256}"))
    conn.commit()
    conn.close()
    return path


def test_migration_keeps_legacy_rows_unchanged_and_unchained(tmp_path):
    path = legacy_db(tmp_path)
    before = [{k: r[k] for k in ("id", "timestamp", "target_ref", "action", "result", "reason")}
              for r in rows(path)]
    TargetStore(path).close()  # migrates to v3; writes no audit record
    after = rows(path)
    assert [{k: r[k] for k in before[0]} for r in after] == before
    assert all(r["record_hash"] is None and r["chain_seq"] is None for r in after)
    result = chain(path)
    assert (result.status, result.length, result.legacy) == (LEGACY_UNCHAINED, 0, 1)


def test_legacy_and_chained_evidence(tmp_path, db, fake):
    old = device(db, save=False).record  # a realistic record, saved under the legacy database
    path = legacy_db(tmp_path, old)
    with TargetStore(path) as s:  # v3 from here on
        s.record_audit(NOW + timedelta(hours=1), "T001", "NOTE", "ok", "after the upgrade")
    result = chain(path)
    assert (result.status, result.length, result.legacy) == (CHAIN_VERIFIED, 1, 2)
    with TargetStore(path, readonly=True) as s:
        exam = examine(s, "T001")
    [item] = exam.items
    assert (item.status, exam.linkage(item)) == (Status.VERIFIED, LEGACY_UNCHAINED)
    assert exam.problems() == []  # legacy is reported, not a problem
    with TargetStore(path, readonly=True) as s:
        md = reporting.generate(s, "T001", "markdown", NOW + timedelta(hours=2))[1]
    assert "matches the local database only and is not chain-verified" in md
    assert "Audit linkage:** LEGACY\\_UNCHAINED" in md


def test_unchained_row_hidden_among_legacy_ids_is_still_legacy_only(tmp_path):
    """A row without chain values can only ever be LEGACY_UNCHAINED, never chain-verified."""
    path = legacy_db(tmp_path)
    TargetStore(path).close()
    assert chain(path).linkage({"id": 1, "record_hash": None}) == LEGACY_UNCHAINED
    assert chain(path).linkage({"id": 99, "record_hash": None}) == CHAIN_BROKEN


# -- evidence linkage -----------------------------------------------------------------------

def test_valid_evidence_is_chain_verified(db, fake):
    device(db)
    assert linkage(db)["device-info"] == (Status.VERIFIED, CHAIN_VERIFIED)
    md = text(db, "markdown")
    assert ("Evidence hash verified against its recorded audit entry. The audit chain "
            "containing that entry is intact.") in md


def test_broken_chain_is_not_the_strongest_status(db, fake):
    device(db)
    tamper(db, ("UPDATE audit_log SET reason = 'edited' WHERE id = 1",))  # an unrelated row
    assert linkage(db)["device-info"] == (Status.VERIFIED, CHAIN_BROKEN)
    md = text(db, "markdown")
    assert "- **Evidence hash:** VERIFIED" in md and "- **Audit linkage:** CHAIN\\_BROKEN" in md
    assert "should not be treated as chain-verified" in md


def test_changed_evidence(db, fake, isolated_data_dir):
    device(db)
    rewrite(only(isolated_data_dir, "device-info"), lambda d: d["record"].update(status="x"))
    assert linkage(db)["device-info"][0] is Status.HASH_MISMATCH


def test_hash_recorded_for_another_target_is_not_linkage(db, fake, isolated_data_dir):
    real = device(db, save=False)
    real.save(datetime.fromisoformat(real.record["collected_at"]))
    tamper(db, ("DELETE FROM audit_log WHERE action = 'DEVICE_INFO_COLLECTED'",))
    with TargetStore(db) as s:  # the right hash, recorded for the wrong target
        s.record_audit(NOW, "T002", "DEVICE_INFO_COLLECTED", "complete", f"sha256={real.sha256}")
    status, link = linkage(db)["device-info"]
    assert (status, link) == (Status.MISSING_AUDIT_RECORD, None)


def test_unverifiable_chain_in_report(db, fake, monkeypatch):
    device(db)
    monkeypatch.setattr(integrity, "MAX_AUDIT_ROWS", 1)
    assert linkage(db)["device-info"] == (Status.VERIFIED, UNVERIFIABLE)
    assert "The audit chain could not be verified." in text(db, "markdown")


# -- checkpoints ----------------------------------------------------------------------------

def test_valid_and_stale_checkpoint(db, fake):
    device(db)
    path = checkpoint(db)
    assert path.parent.name == "integrity" and path.parent.parent.name == "data"
    result = chain(db)
    assert result.checkpoint_status == "MATCHED" and result.status == CHAIN_VERIFIED
    inventory(db)  # the checkpoint is now stale: it still has to be a prefix of the chain
    result = chain(db)
    [c] = result.checkpoints
    assert c.status == "MATCHED" and f"covers {c.length} of {result.length}" in c.detail


def test_keyless_appends_are_shown_as_not_checkpoint_covered(db, fake):
    """No secret key: a forged record can be appended with a valid chain hash. The report
    must not present it as fixed by a checkpoint."""
    checkpoint(db)
    real = device(db, save=False)
    forged = {**real.record, "status": "partial"}
    ev = Evidence.create("device-info", "T001", forged)
    ev.save(datetime.fromisoformat(forged["collected_at"]))
    with TargetStore(db) as s:
        s.record_audit(datetime.fromisoformat(forged["collected_at"]), "T001",
                       "DEVICE_INFO_COLLECTED", "partial", f"sha256={ev.sha256}")
    assert linkage(db)["device-info"] == (Status.VERIFIED, CHAIN_VERIFIED)
    md = text(db, "markdown")
    assert "not covered by any checkpoint (appended after the newest one)" in md
    assert "anyone able to write the database can append new, correctly chained records" in md
    checkpoint(db, NOW + timedelta(hours=3))
    assert (f"covered by a checkpoint that is not signature-verified (chain positions "
            f"1-{chain(db).length})") in text(db, "markdown")


def test_checkpoint_is_deterministic(tmp_path, monkeypatch):
    outputs = []
    for name in ("a", "b"):
        monkeypatch.setenv("ANDROID_SECURITY_LAB_DATA", str(tmp_path / name))
        db_path = tmp_path / f"{name}.sqlite"
        with TargetStore(db_path) as s:
            s.add(SERIAL, "Tablet", now=NOW)
        outputs.append(checkpoint(db_path).read_bytes())
    assert outputs[0] == outputs[1]


def test_missing_checkpoint(db):
    result = chain(db)
    assert result.checkpoint_status == "NONE" and result.status == CHAIN_VERIFIED
    assert "No checkpoint exists" in text(db, "markdown")


def reseal(path, **changes):
    body = json.loads(path.read_text())
    body.pop("checkpoint_sha256")
    body.update(changes)
    path.write_text(json.dumps(integrity._seal(body)))


@pytest.mark.parametrize("change, detail", [
    ({"chain_head": "a" * 64}, "chain head at record"),
    ({"chain_length": 99}, "records were removed"),
    ({"legacy_records": 3}, "legacy"),
])
def test_resealed_checkpoint_that_disagrees(db, change, detail):
    path = checkpoint(db)
    reseal(path, **change)
    result = chain(db)
    assert result.checkpoint_status == "MISMATCH" and result.status == CHAIN_BROKEN
    assert detail in result.checkpoints[0].detail


@pytest.mark.parametrize("content", ["{not json", "[]", '{"checkpoint_sha256": "x"}', "x" * 70000],
                         ids=["not-json", "list", "unsealed", "oversized"])
def test_malformed_checkpoint(db, content):
    checkpoint(db).write_text(content)
    result = chain(db)
    assert result.checkpoint_status == "INVALID" and result.status == CHAIN_VERIFIED


def test_edited_checkpoint_without_reseal_is_invalid(db):
    path = checkpoint(db)
    body = json.loads(path.read_text())
    body["chain_length"] -= 1  # edited, but checkpoint_sha256 left as it was
    path.write_text(json.dumps(body))
    assert chain(db).checkpoints[0].status == "INVALID"


def test_truncation_and_rebuild_are_detected_by_a_checkpoint(db, fake):
    device(db)
    checkpoint(db)
    n = len(rows(db))
    tamper(db, (f"DELETE FROM audit_log WHERE id = {n}",))  # drop the newest record
    assert chain(db).status == CHAIN_BROKEN
    tamper(db, ("DELETE FROM audit_log",))  # rebuild the whole log from scratch
    with TargetStore(db) as s:
        s.record_audit(NOW, "T001", "TARGET_CREATED", "ok", "rebuilt")
    result = chain(db)
    assert result.status == CHAIN_BROKEN and result.checkpoint_status == "MISMATCH"


def test_external_checkpoint_copy(db, fake, tmp_path, isolated_data_dir):
    device(db)
    kept = tmp_path / "usb" / "cp.json"
    kept.parent.mkdir()
    shutil.copy(checkpoint(db), kept)
    shutil.rmtree(isolated_data_dir / "integrity")  # the local copy is removed...
    tamper(db, ("DELETE FROM audit_log WHERE id > 1",))  # ...and the log truncated
    assert chain(db).checkpoint_status == "NONE"  # nothing local notices a clean truncation
    assert chain(db, [str(kept)]).status == CHAIN_BROKEN  # the external copy does


def test_legacy_rows_changed_after_a_checkpoint(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_SECURITY_LAB_DATA", str(tmp_path / "data"))
    path = legacy_db(tmp_path)
    TargetStore(path).close()
    integrity.write_checkpoint(chain(path), NOW)
    tamper(path, ("UPDATE audit_log SET reason = 'changed' WHERE id = 1",))
    result = chain(path)
    assert result.checkpoint_status == "MISMATCH" and result.status == CHAIN_BROKEN


def test_checkpoint_refused_for_a_broken_chain(db, fake, isolated_data_dir, capsys):
    device(db)
    tamper(db, ("UPDATE audit_log SET reason = 'edited' WHERE id = 2",))
    assert cli.main(["integrity", "checkpoint", "--db", str(db)]) == cli.EXIT_INTEGRITY
    assert "CHAIN_BROKEN; no checkpoint written" in capsys.readouterr().err
    assert not (isolated_data_dir / "integrity").exists()
    with pytest.raises(ValueError):
        integrity.write_checkpoint(chain(db), NOW)


# -- CLI, saved-evidence records and boundaries ------------------------------------------------

@pytest.fixture
def cli_db(tmp_path, monkeypatch, fake):
    exe = tmp_path / "adb.exe"
    exe.write_text("")
    monkeypatch.setenv("ADB_PATH", str(exe))
    path = tmp_path / "cli.sqlite"
    with TargetStore(path) as s:
        s.add(SERIAL, "Tablet", operations="device_info", device_model="SM_T220",
              device_product="gta7litewifi")
        s.authorize("T001", datetime.now(timezone.utc) + timedelta(days=1))
    assert cli.main(["device", "info", "T001", "--db", str(path)]) == 0
    return str(path)


def test_cli_verify_and_checkpoint(cli_db, capsys, isolated_data_dir):
    capsys.readouterr()
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db]) == 0
    out = capsys.readouterr().out
    assert "evidence hash VERIFIED, audit linkage CHAIN_VERIFIED" in out
    assert "Audit chain: CHAIN_VERIFIED" in out and "no integrity problems found" in out
    assert cli.main(["integrity", "checkpoint", "--db", cli_db]) == 0
    assert "Checkpoint written to" in capsys.readouterr().out
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db]) == 0
    assert "checkpoints: MATCHED" in capsys.readouterr().out


def test_deleted_evidence_is_detected(cli_db, capsys, isolated_data_dir):
    only(isolated_data_dir, "device-info").unlink()
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db]) == cli.EXIT_INTEGRITY
    err = capsys.readouterr().err
    assert "recorded as saved" in err and "but not found" in err
    assert "but not found" in text(cli_db)  # the report says so too


def test_replaced_evidence_is_detected(cli_db, capsys, isolated_data_dir):
    path = only(isolated_data_dir, "device-info")
    data = json.loads(path.read_text())
    data["record"]["properties"]["ro.product.model"] = "Other"
    data["sha256"] = Evidence.create("device-info", "T001", data["record"]).sha256  # valid file
    path.write_text(json.dumps(data))
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db]) == cli.EXIT_INTEGRITY
    err = capsys.readouterr().err
    assert "evidence hash HASH MISMATCH" in err and "recorded as saved with sha256=" in err


def test_report_shows_the_chain(cli_db, capsys, isolated_data_dir):
    assert cli.main(["report", "T001", "--db", cli_db]) == 0
    out = capsys.readouterr().out
    assert "Audit chain: CHAIN_VERIFIED" in out and "checkpoints: NONE" in out
    [report] = (isolated_data_dir / "reports" / "T001").iterdir()
    body = report.read_text(encoding="utf-8")
    assert "## Evidence Integrity" in body and "### Audit Chain" in body
    assert "tamper-evident, not tamper-proof" in body


def test_integrity_commands_stay_offline(cli_db, monkeypatch, isolated_data_dir):
    def forbidden(*a, **k):
        raise AssertionError("integrity checks must not run processes or use the network")
    monkeypatch.setattr(adb.subprocess, "run", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    before = {p: p.read_bytes() for p in isolated_data_dir.rglob("*") if p.is_file()}
    db_bytes = open(cli_db, "rb").read()
    assert cli.main(["integrity", "verify", "T001", "--db", cli_db]) == 0
    assert cli.main(["integrity", "checkpoint", "--db", cli_db]) == 0
    assert cli.main(["report", "T001", "--db", cli_db]) == 0
    assert {p: p.read_bytes() for p in before} == before and open(cli_db, "rb").read() == db_bytes
