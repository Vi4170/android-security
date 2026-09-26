import json
from datetime import datetime, timedelta, timezone

import pytest

from android_security_lab import cli, config
from android_security_lab.authorization import Status, TargetStore
from android_security_lab.device import AdbNotFoundError, parse_devices_output


@pytest.fixture
def db(tmp_path):
    return str(tmp_path / "cli.sqlite")


def run(db, *argv):
    return cli.main(["target", argv[0], "--db", db, *argv[1:]])


def add(db, serial="ABC123456"):
    return run(db, "add", "--serial", serial, "--name", "My Android Tablet",
               "--scope", "Security testing of this device", "--operations", "device_info")


def status(db, ref="T001"):
    with TargetStore(db) as s:
        return s.get(ref).status


@pytest.mark.parametrize("argv", [
    [], ["device"], ["device", "list"], ["device", "info"], ["package"], ["package", "list"], ["apk"], ["apk", "analyze"], ["target"], ["target", "list"], ["target", "add"],
    ["target", "show"], ["target", "authorize"], ["target", "revoke"], ["target", "check"],
    ["target", "audit"], ["target", "scope"],
])
def test_help_everywhere(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main([*argv, "--help"])
    assert exc.value.code == 0
    assert "usage:" in capsys.readouterr().out


def test_add_list_show(db, capsys):
    assert add(db) == 0
    out = capsys.readouterr().out
    assert "T001" in out and "NOT authorized" in out
    assert run(db, "list") == 0
    out = capsys.readouterr().out
    assert "T001" in out and "pending" in out and "ABC123456" in out
    assert run(db, "show", "T001") == 0
    out = capsys.readouterr().out
    assert "Authorization: PENDING" in out and "Operations:    device_info" in out
    assert run(db, "show", "T001", "--json") == 0
    assert json.loads(capsys.readouterr().out)["status"] == "pending"


def test_add_errors(db, capsys):
    assert add(db) == 0
    assert add(db) == cli.EXIT_ERROR
    assert "already enrolled" in capsys.readouterr().err
    assert run(db, "add", "--serial", "bad serial", "--name", "x") == cli.EXIT_ERROR
    assert run(db, "show", "T404") == cli.EXIT_ERROR
    assert "not found" in capsys.readouterr().err


def test_authorize_requires_typed_confirmation(db, monkeypatch, capsys):
    add(db)
    monkeypatch.setattr("builtins.input", lambda _: "y")
    assert run(db, "authorize", "T001", "--days", "7") == cli.EXIT_ERROR
    assert "aborted" in capsys.readouterr().err
    assert status(db) is Status.PENDING

    def eof(_):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)  # non-interactive: never authorizes silently
    assert run(db, "authorize", "T001", "--days", "7") == cli.EXIT_ERROR
    assert status(db) is Status.PENDING

    monkeypatch.setattr("builtins.input", lambda _: "t001")
    assert run(db, "authorize", "T001", "--days", "7") == 0
    assert status(db) is Status.AUTHORIZED


def test_authorize_options(db, monkeypatch, capsys):
    add(db)

    def never_prompt(_):
        raise AssertionError("invalid grants must fail before the confirmation prompt")
    monkeypatch.setattr("builtins.input", never_prompt)
    assert run(db, "authorize", "T001", "--until", "2099-01-01T00:00:00+00:00") == 1
    assert "exceed 365 days" in capsys.readouterr().err
    assert run(db, "authorize", "T001", "--until", "2020-01-01T00:00:00+00:00", "--yes") == 1
    assert "future" in capsys.readouterr().err
    assert run(db, "authorize", "T001", "--until", "2099-01-01T00:00:00", "--yes") == 1
    assert "timezone" in capsys.readouterr().err
    assert run(db, "authorize", "T001", "--until", "next tuesday", "--yes") == 1
    assert run(db, "authorize", "T001", "--days", "7", "--operations", "nope", "--yes") == 1
    assert status(db) is Status.PENDING
    with pytest.raises(SystemExit):
        run(db, "authorize", "T001", "--days", "0", "--yes")
    with pytest.raises(SystemExit):  # expiry is mandatory
        run(db, "authorize", "T001", "--yes")
    assert run(db, "authorize", "T001", "--days", "7", "--operations",
               "apk_analysis,device_info", "--yes") == 0
    with TargetStore(db) as s:
        assert {o.value for o in s.get("T001").operations} == {"apk_analysis", "device_info"}


def test_check_and_revoke_workflow(db, monkeypatch, capsys):
    add(db)
    assert run(db, "check", "T001", "--operation", "device_info") == cli.EXIT_DENIED
    assert "DENIED" in capsys.readouterr().out
    run(db, "authorize", "T001", "--days", "7", "--yes")
    capsys.readouterr()
    assert run(db, "check", "T001", "--operation", "device_info") == 0
    assert "AUTHORIZED" in capsys.readouterr().out
    assert run(db, "check", "T001", "--operation", "network_analysis") == cli.EXIT_DENIED
    assert run(db, "check", "T001") == 0  # at least one operation allowed
    capsys.readouterr()
    assert run(db, "check", "T001", "--json") == 0
    decisions = {r["operation"]: r["decision"] for r in json.loads(capsys.readouterr().out)}
    assert decisions["device_info"] == "AUTHORIZED"
    assert decisions["runtime_analysis"] == "DENIED"

    monkeypatch.setattr("builtins.input", lambda _: "no")
    assert run(db, "revoke", "T001") == cli.EXIT_ERROR
    assert status(db) is Status.AUTHORIZED
    assert run(db, "revoke", "T001", "--reason", "done", "--yes") == 0
    assert status(db) is Status.REVOKED
    assert run(db, "check", "T001", "--operation", "device_info") == cli.EXIT_DENIED
    assert run(db, "check", "T999") == cli.EXIT_DENIED

    capsys.readouterr()
    assert run(db, "audit", "T001") == 0
    out = capsys.readouterr().out
    for action in ["TARGET_CREATED", "TARGET_AUTHORIZED", "TARGET_REVOKED",
                   "AUTHORIZATION_CHECK", "AUTHORIZATION_DENIED"]:
        assert action in out


def test_default_db_lives_in_data_dir(isolated_data_dir, capsys):
    assert cli.main(["target", "add", "--serial", "S1", "--name", "x"]) == 0
    assert config.targets_db() == isolated_data_dir / "targets.sqlite"
    assert config.targets_db().is_file()


MOCK = "List of devices attached\nABC123456  device model:SM_T220\nNEWDEV  device model:X\n"


def test_device_list_shows_enrollment_but_never_enrolls(monkeypatch, capsys):
    monkeypatch.setattr(cli, "list_devices", lambda: parse_devices_output(MOCK))
    assert cli.main(["device", "list"]) == 0
    assert not config.targets_db().exists()  # listing devices creates no database
    assert "not enrolled" in capsys.readouterr().out

    cli.main(["target", "add", "--serial", "ABC123456", "--name", "Tablet"])
    capsys.readouterr()
    assert cli.main(["device", "list", "--json"]) == 0
    rows = {r["serial"]: r["target"] for r in json.loads(capsys.readouterr().out)}
    assert rows == {"ABC123456": "T001 (pending)", "NEWDEV": None}
    with TargetStore(config.targets_db()) as s:
        assert len(s.list_targets()) == 1  # NEWDEV was not enrolled


def test_until_accepts_z_suffix(db):
    add(db)
    assert run(db, "authorize", "T001", "--until", "2099-01-01T00:00:00Z", "--yes") == 1  # >365d
    until = (datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert run(db, "authorize", "T001", "--until", until, "--yes") == 0


def test_cancelled_confirmations_are_audited(db, monkeypatch):
    add(db)
    monkeypatch.setattr("builtins.input", lambda _: "")
    assert run(db, "authorize", "T001", "--days", "7") == cli.EXIT_ERROR
    run(db, "authorize", "T001", "--days", "7", "--yes")
    assert run(db, "scope", "T001", "--operations", "apk_analysis") == cli.EXIT_ERROR
    assert run(db, "revoke", "T001") == cli.EXIT_ERROR
    with TargetStore(db) as s:
        cancelled = [e["action"] for e in s.audit_entries() if e["result"] == "cancelled"]
        assert s.get("T001").status is Status.AUTHORIZED
        assert {o.value for o in s.get("T001").operations} == {"device_info"}
    assert cancelled == ["TARGET_AUTHORIZED", "TARGET_SCOPE_CHANGED", "TARGET_REVOKED"]


def test_scope_command(db, capsys):
    add(db)
    assert run(db, "scope", "T001") == cli.EXIT_ERROR
    assert "nothing to change" in capsys.readouterr().err
    assert run(db, "scope", "T001", "--operations", "apk_analysis,device_info",
               "--statement", "APK review", "--yes") == 0
    assert "device_info -> apk_analysis, device_info" in capsys.readouterr().out
    with TargetStore(db) as s:
        t = s.get("T001")
    assert t.status is Status.PENDING and t.scope_statement == "APK review"


TABLET = "List of devices attached\nABC123456  device product:gta7litewifi model:SM_T220\n"


def test_add_from_adb_binds_identity(db, monkeypatch, capsys):
    monkeypatch.setattr(cli, "list_devices", lambda: parse_devices_output(TABLET))
    assert run(db, "add", "--serial", "ABC123456", "--name", "Tablet", "--from-adb") == 0
    with TargetStore(db) as s:
        t = s.get("T001")
    assert (t.status, t.device_model, t.device_product) == (
        Status.PENDING, "SM_T220", "gta7litewifi")
    assert run(db, "show", "T001") == 0
    assert "model=SM_T220 product=gta7litewifi" in capsys.readouterr().out


def test_add_from_adb_errors(db, monkeypatch, capsys):
    monkeypatch.setattr(cli, "list_devices", lambda: parse_devices_output(
        "List of devices attached\nUNAUTH1  unauthorized transport_id:2\n"))
    assert run(db, "add", "--serial", "MISSING", "--name", "x", "--from-adb") == 1
    assert "not connected" in capsys.readouterr().err
    assert run(db, "add", "--serial", "UNAUTH1", "--name", "x", "--from-adb") == 1
    assert "no model/product" in capsys.readouterr().err
    assert run(db, "add", "--serial", "UNAUTH1", "--name", "x", "--from-adb",
               "--model", "M") == 1

    def no_adb():
        raise AdbNotFoundError("adb not found")
    monkeypatch.setattr(cli, "list_devices", no_adb)
    assert run(db, "add", "--serial", "S1", "--name", "x", "--from-adb") == 1
    with TargetStore(db) as s:
        assert s.list_targets() == []


def test_check_connected(db, monkeypatch, capsys):
    run(db, "add", "--serial", "ABC123456", "--name", "Tablet", "--operations", "device_info",
        "--model", "SM_T220")
    run(db, "authorize", "T001", "--days", "1", "--yes")
    monkeypatch.setattr(cli, "list_devices", lambda: parse_devices_output(TABLET))
    assert run(db, "check", "T001", "--operation", "device_info", "--connected") == 0
    swapped = TABLET.replace("SM_T220", "Pixel_7")
    monkeypatch.setattr(cli, "list_devices", lambda: parse_devices_output(swapped))
    capsys.readouterr()
    assert run(db, "check", "T001", "--operation", "device_info", "--connected") == 3
    assert "does not match enrolled model" in capsys.readouterr().out
    monkeypatch.setattr(cli, "list_devices", lambda: [])
    assert run(db, "check", "T001", "--connected") == 1
