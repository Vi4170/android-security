import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from android_security_lab.authorization import (
    Decision,
    Operation,
    Status,
    TargetError,
    TargetNotFound,
    TargetStore,
    authorize_operation,
)
from android_security_lab.authorization.store import MIGRATIONS
from android_security_lab.device import parse_devices_output

NOW = datetime(2026, 9, 25, 12, 0, tzinfo=timezone.utc)
OPS = "device_info,package_enumeration"


@pytest.fixture
def db(tmp_path):
    return tmp_path / "targets.sqlite"


@pytest.fixture
def store(db):
    with TargetStore(db) as s:
        yield s


def enroll(store, serial="ABC123456", **kw):
    kw.setdefault("operations", OPS)
    return store.add(serial, "My Android Tablet", description="Test tablet",
                     scope_statement="Security testing of this device and its installed apps.",
                     now=NOW, **kw)


def authorized(store, days=30, **kw):
    t = enroll(store, **kw)
    return store.authorize(t.target_id, NOW + timedelta(days=days), now=NOW)


def actions(store, ref=None):
    return [(e["action"], e["result"]) for e in store.audit_entries(ref)]


# -- enrollment ---------------------------------------------------------------

def test_add_creates_pending_target(store):
    t = enroll(store)
    assert t.target_id == "T001"
    assert t.status is Status.PENDING
    assert t.authorized_at is None and t.expires_at is None
    assert t.operations == {Operation.DEVICE_INFO, Operation.PACKAGE_ENUMERATION}
    assert t.created_at == t.updated_at == NOW
    assert actions(store) == [("TARGET_CREATED", "ok")]


def test_list_and_get(store):
    enroll(store, "SER1")
    enroll(store, "SER2")
    assert [t.target_id for t in store.list_targets(NOW)] == ["T001", "T002"]
    assert store.get("T002", NOW).adb_serial == "SER2"
    assert store.get("t2", NOW).target_id == "T002"  # lenient ID spelling


def test_unknown_and_malformed_ids(store):
    with pytest.raises(TargetNotFound):
        store.get("T404", NOW)
    for bad in ["", "X001", "T", "T0", "T-1", "1; DROP TABLE targets", "T1x"]:
        with pytest.raises(TargetError):
            store.get(bad, NOW)


@pytest.mark.parametrize("kwargs", [
    {"adb_serial": ""},
    {"adb_serial": "has space"},
    {"adb_serial": "x" * 65},
    {"adb_serial": "ok'; --"},
    {"name": "   "},
    {"name": "evil\x1b[2Jname"},
    {"name": "n" * 101},
    {"notes": "line\nbreak"},
    {"operations": "device_info,root_everything"},
])
def test_malformed_input_rejected(store, kwargs):
    args = {"adb_serial": "SER1", "name": "Tablet", **kwargs}
    with pytest.raises(TargetError):
        store.add(now=NOW, **args)
    assert store.list_targets(NOW) == []
    assert actions(store) == [("TARGET_CREATED", "failed")]


def test_serial_formats_accepted(store):
    for serial in ["emulator-5554", "192.168.1.20:5555", "R52T1234ABC", "adb-XYZ._adb-tls-connect._tcp"]:
        store.add(serial, "x", now=NOW)


def test_duplicate_serial_rejected(store):
    enroll(store)
    with pytest.raises(TargetError, match="already enrolled as T001"):
        enroll(store)
    assert len(store.list_targets(NOW)) == 1


def test_revoked_serial_can_be_reenrolled_as_new_target(store):
    t = enroll(store)
    store.revoke(t.target_id, now=NOW)
    t2 = enroll(store)
    assert t2.target_id == "T002" and t2.status is Status.PENDING
    assert store.find_by_serial("ABC123456", NOW).target_id == "T002"


# -- state transitions --------------------------------------------------------

def test_authorize(store):
    t = authorized(store)
    assert t.status is Status.AUTHORIZED
    assert t.authorized_at == NOW and t.expires_at == NOW + timedelta(days=30)
    assert actions(store)[-1] == ("TARGET_AUTHORIZED", "ok")


def test_authorize_can_replace_operations(store):
    t = enroll(store)
    t = store.authorize("T001", NOW + timedelta(days=1), operations=["apk_analysis"], now=NOW)
    assert t.operations == {Operation.APK_ANALYSIS}


@pytest.mark.parametrize("expires, ops, match", [
    (NOW - timedelta(seconds=1), None, "future"),
    (NOW, None, "future"),
    (NOW + timedelta(days=366), None, "exceed"),
    (datetime(2027, 1, 1), None, "timezone"),
    (NOW + timedelta(days=1), "", "scope is empty"),
    (NOW + timedelta(days=1), "bogus", "unknown operation"),
])
def test_authorize_validation(store, expires, ops, match):
    enroll(store)
    with pytest.raises(TargetError, match=match):
        store.authorize("T001", expires, operations=ops, now=NOW)
    assert store.get("T001", NOW).status is Status.PENDING
    assert actions(store)[-1] == ("TARGET_AUTHORIZED", "failed")


def test_authorize_unknown_target(store):
    with pytest.raises(TargetNotFound):
        store.authorize("T009", NOW + timedelta(days=1), now=NOW)


def test_revoke_is_final(store):
    authorized(store)
    t = store.revoke("T001", reason="engagement ended", now=NOW)
    assert t.status is Status.REVOKED
    with pytest.raises(TargetError, match="revoked"):
        store.authorize("T001", NOW + timedelta(days=1), now=NOW)
    with pytest.raises(TargetError, match="already revoked"):
        store.revoke("T001", now=NOW)
    entry = store.audit_entries("T001")[-3]
    assert entry["action"] == "TARGET_REVOKED" and "engagement ended" in entry["reason"]


def test_expiry_is_persisted_and_renewable(store):
    authorized(store, days=1)
    later = NOW + timedelta(days=1)  # exactly at expiry counts as expired
    assert store.get("T001", later).status is Status.EXPIRED
    assert ("TARGET_EXPIRED", "ok") in actions(store)
    # Winding the clock back does not resurrect an expired authorization.
    assert store.get("T001", NOW).status is Status.EXPIRED
    t = store.authorize("T001", later + timedelta(days=1), now=later)
    assert t.status is Status.AUTHORIZED


def test_timezones_normalized_to_utc(store):
    enroll(store)
    ist = timezone(timedelta(hours=5, minutes=30))
    t = store.authorize("T001", datetime(2026, 9, 26, 17, 30, tzinfo=ist), now=NOW)
    assert t.expires_at == datetime(2026, 9, 26, 12, 0, tzinfo=timezone.utc)
    with pytest.raises(TargetError, match="timezone"):
        store.get("T001", datetime(2026, 9, 25))


# -- authorization gate -------------------------------------------------------

def test_gate_allows_in_scope_operation(store):
    authorized(store)
    r = authorize_operation(store, "T001", Operation.DEVICE_INFO, NOW + timedelta(hours=1))
    assert r.decision is Decision.AUTHORIZED and r and r.allowed
    assert r.reason == "target is authorized and operation is within scope"
    assert str(r).startswith("AUTHORIZED\nreason:")
    assert r.target.adb_serial == "ABC123456"
    assert store.audit_entries()[-1]["action"] == "AUTHORIZATION_CHECK"


@pytest.mark.parametrize("setup, ref, op, reason", [
    (enroll, "T001", "device_info", "pending authorization"),
    (authorized, "T001", "network_analysis", "outside the target's scope"),
    (authorized, "T001", "rm -rf", "unknown operation"),
    (authorized, "T999", "device_info", "not found"),
    (authorized, "garbage", "device_info", "malformed target ID"),
])
def test_gate_denials(store, setup, ref, op, reason):
    setup(store)
    r = authorize_operation(store, ref, op, NOW)
    assert r.decision is Decision.DENIED and not r
    assert reason in r.reason
    last = store.audit_entries()[-1]
    assert (last["action"], last["result"], last["operation"]) == (
        "AUTHORIZATION_DENIED", "denied", op)


def test_gate_denies_expired(store):
    authorized(store, days=1)
    r = authorize_operation(store, "T001", "device_info", NOW + timedelta(days=2))
    assert not r and r.reason == "target authorization has expired"


def test_gate_denies_revoked(store):
    authorized(store)
    store.revoke("T001", now=NOW)
    r = authorize_operation(store, "T001", "device_info", NOW)
    assert not r and r.reason == "target authorization has been revoked"


def test_gate_denies_before_authorization_start(store):
    authorized(store)
    r = authorize_operation(store, "T001", "device_info", NOW - timedelta(seconds=1))
    assert not r and "not yet valid" in r.reason


def test_gate_rereads_target_object(store):
    t = authorized(store)
    store.revoke("T001", now=NOW)
    assert not authorize_operation(store, t, "device_info", NOW)  # stale object is not trusted


def test_gate_requires_aware_time(store):
    authorized(store)
    with pytest.raises(TargetError):
        authorize_operation(store, "T001", "device_info", datetime(2026, 9, 25))


# -- device integration -------------------------------------------------------

def test_discovered_device_is_not_a_target(store):
    devices = parse_devices_output("List of devices attached\nNEWDEV1  device model:X\n")
    assert store.find_by_serial(devices[0].serial, NOW) is None
    assert store.list_targets(NOW) == []
    r = authorize_operation(store, "T001", "device_info", NOW)
    assert not r


# -- persistence and schema ---------------------------------------------------

def test_persistence_across_instances(db):
    with TargetStore(db) as s:
        authorized(s)
    with TargetStore(db) as s:
        t = s.get("T001", NOW)
        assert t.status is Status.AUTHORIZED and t.expires_at == NOW + timedelta(days=30)
        assert authorize_operation(s, "T001", "device_info", NOW)
        assert len(s.audit_entries()) == 3


def test_database_initialization(db):
    TargetStore(db).close()
    conn = sqlite3.connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"targets", "audit_log"} <= tables
    conn.close()
    TargetStore(db).close()  # reopening does not re-run migrations


def test_newer_schema_refused(db):
    conn = sqlite3.connect(db)
    conn.execute(f"PRAGMA user_version = {len(MIGRATIONS) + 1}")
    conn.close()
    with pytest.raises(TargetError, match="newer"):
        TargetStore(db)


def test_audit_log_is_append_only(store):
    enroll(store)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store.conn.execute("DELETE FROM audit_log")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store.conn.execute("UPDATE audit_log SET result = 'ok'")


def test_db_rejects_authorized_without_expiry(store):
    enroll(store)
    with pytest.raises(sqlite3.IntegrityError):
        store.conn.execute("UPDATE targets SET status = 'authorized' WHERE id = 1")


def test_audit_escapes_hostile_refs(store):
    authorize_operation(store, "T1\x1b[31m", "device_info", NOW)
    entry = store.audit_entries()[-1]
    assert entry["target_ref"].isprintable() and "\x1b" not in entry["reason"]


# -- device identity binding --------------------------------------------------

def device(serial="ABC123456", **props):
    line = " ".join(f"{k}:{v}" for k, v in props.items())
    return parse_devices_output(f"List of devices attached\n{serial}  device {line}\n")[0]


def bound(store):
    t = store.add("ABC123456", "Tablet", operations=OPS, device_model="SM_T220",
                  device_product="gta7litewifi", now=NOW)
    return store.authorize(t.target_id, NOW + timedelta(days=1), now=NOW)


def test_gate_accepts_matching_device(store):
    t = bound(store)
    assert (t.device_model, t.device_product) == ("SM_T220", "gta7litewifi")
    d = device(model="SM_T220", product="gta7litewifi", transport_id="1")
    assert authorize_operation(store, "T001", "device_info", NOW, device=d)


@pytest.mark.parametrize("dev, reason", [
    (device("OTHER1", model="SM_T220", product="gta7litewifi"), "serial"),
    (device(model="Pixel_7", product="gta7litewifi"), "model"),
    (device(model="SM_T220", product="panther"), "product"),
    (device(), "model None"),  # e.g. USB debugging not yet authorized: no properties reported
])
def test_gate_denies_identity_mismatch(store, dev, reason):
    bound(store)
    r = authorize_operation(store, "T001", "device_info", NOW, device=dev)
    assert not r and reason in r.reason
    assert store.audit_entries()[-1]["action"] == "AUTHORIZATION_DENIED"


def test_unbound_target_still_checks_serial(store):
    authorized(store)
    assert authorize_operation(store, "T001", "device_info", NOW, device=device(model="Any"))
    assert not authorize_operation(store, "T001", "device_info", NOW, device=device("OTHER"))


def test_identity_values_validated(store):
    with pytest.raises(TargetError, match="spaces"):
        store.add("S1", "x", device_model="SM T220", now=NOW)
    with pytest.raises(TargetError):
        store.add("S1", "x", device_product="p\x00", now=NOW)


def test_migration_from_v1_keeps_data(db):
    conn = sqlite3.connect(db)
    conn.executescript(MIGRATIONS[0] + "PRAGMA user_version = 1;")
    conn.execute("INSERT INTO targets (adb_serial, name, status, created_at, updated_at)"
                 " VALUES ('OLD1', 'Old', 'pending', ?, ?)", (NOW.isoformat(),) * 2)
    conn.commit()
    conn.close()
    with TargetStore(db) as s:
        t = s.get("T001", NOW)
        assert (t.adb_serial, t.device_model, t.device_product) == ("OLD1", "", "")
        assert s.conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)


# -- scope changes ------------------------------------------------------------

def test_set_scope_keeps_status_and_expiry(store):
    before = authorized(store)
    t = store.set_scope("T001", operations="apk_analysis", scope_statement="APK review only",
                        now=NOW)
    assert t.operations == {Operation.APK_ANALYSIS} and t.scope_statement == "APK review only"
    assert (t.status, t.expires_at) == (before.status, before.expires_at)
    assert not authorize_operation(store, "T001", "device_info", NOW)
    assert authorize_operation(store, "T001", "apk_analysis", NOW)
    entry = [e for e in store.audit_entries() if e["action"] == "TARGET_SCOPE_CHANGED"][0]
    assert entry["result"] == "ok" and "-> apk_analysis" in entry["reason"]


def test_set_scope_to_nothing_denies_everything(store):
    authorized(store)
    store.set_scope("T001", operations="", now=NOW)
    assert not any(authorize_operation(store, "T001", op, NOW) for op in Operation)


def test_set_scope_statement_only(store):
    enroll(store)
    t = store.set_scope("T001", scope_statement="new", now=NOW)
    assert t.scope_statement == "new"
    assert t.operations == {Operation.DEVICE_INFO, Operation.PACKAGE_ENUMERATION}


@pytest.mark.parametrize("kwargs, match", [
    ({}, "nothing to change"),
    ({"operations": "bogus"}, "unknown operation"),
    ({"scope_statement": "bad\x1b"}, "non-printable"),
])
def test_set_scope_validation(store, kwargs, match):
    enroll(store)
    with pytest.raises(TargetError, match=match):
        store.set_scope("T001", now=NOW, **kwargs)
    assert store.audit_entries()[-1]["result"] == "failed"


def test_set_scope_refused_when_revoked(store):
    enroll(store)
    store.revoke("T001", now=NOW)
    with pytest.raises(TargetError, match="revoked"):
        store.set_scope("T001", operations="device_info", now=NOW)
