"""Command-line entry point: python -m android_security_lab <command>."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta

from . import __version__, config
from .authorization import (
    MAX_AUTHORIZATION,
    Operation,
    TargetError,
    TargetStore,
    authorize_operation,
    parse_operations,
    utcnow,
)
from .authorization.store import parse_target_id, validate_grant
from .device import AdbError, AdbNotFoundError, DeviceState, list_devices

HINTS = {
    DeviceState.UNAUTHORIZED: "accept the USB debugging prompt on the device",
    DeviceState.OFFLINE: "reconnect the cable or run `adb kill-server`",
    DeviceState.NO_PERMISSIONS: "fix host USB permissions (udev rules on Linux)",
}

EXIT_ERROR = 1
EXIT_ADB_ERROR = 1
EXIT_ADB_NOT_FOUND = 2
EXIT_DENIED = 3

OPERATIONS = ", ".join(op.value for op in Operation)


def _enrollment(serials: list[str]) -> dict[str, str]:
    """serial -> 'T001 (authorized)' for enrolled serials. Read-only; never enrolls."""
    db = config.targets_db()
    if not db.exists():
        return {}
    try:
        with TargetStore(db) as store:
            found = {s: store.find_by_serial(s) for s in serials}
    except Exception as exc:  # enrollment info is a nicety here; discovery must still work
        print(f"warning: cannot read target database: {exc}", file=sys.stderr)
        return {}
    return {s: f"{t.target_id} ({t.status.value})" for s, t in found.items() if t}


def cmd_device_list(args: argparse.Namespace) -> int:
    try:
        devices = list_devices()
    except AdbNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ADB_NOT_FOUND
    except AdbError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ADB_ERROR

    targets = _enrollment([d.serial for d in devices])
    if args.json:
        rows = [
            {"serial": d.serial, "state": d.state.value, "raw_state": d.raw_state,
             "properties": d.properties, "target": targets.get(d.serial)}
            for d in devices
        ]
        print(json.dumps(rows, indent=2))
        return 0

    if not devices:
        print("No devices detected. Check the cable and that USB debugging is enabled.")
        return 0

    print(f"{'SERIAL':<24} {'STATE':<16} {'MODEL':<20} {'TARGET':<20} NOTE")
    for d in devices:
        target = targets.get(d.serial, "not enrolled")
        print(f"{d.serial:<24} {d.raw_state:<16} {d.model or '-':<20} {target:<20} "
              f"{HINTS.get(d.state, '')}")
    return 0


# -- target commands -------------------------------------------------------------

def _fmt(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "-"


def _confirm(args: argparse.Namespace, target_id: str, summary: str) -> bool:
    print(summary)
    if args.yes:
        return True
    try:
        answer = input(f"Type the target ID ({target_id}) to confirm: ")
    except EOFError:
        answer = ""
    if answer.strip().upper() != target_id:
        print("aborted: confirmation did not match; nothing changed", file=sys.stderr)
        return False
    return True


def cmd_target_list(args, store: TargetStore) -> int:
    targets = store.list_targets()
    if args.json:
        print(json.dumps([t.to_dict() for t in targets], indent=2))
        return 0
    if not targets:
        print("No targets enrolled. Add one with: target add --serial SERIAL --name NAME")
        return 0
    print(f"{'ID':<6} {'STATUS':<11} {'SERIAL':<24} {'EXPIRES':<21} NAME")
    for t in targets:
        print(f"{t.target_id:<6} {t.status.value:<11} {t.adb_serial:<24} "
              f"{_fmt(t.expires_at):<21} {t.name}")
    return 0


def _show(t) -> None:
    print(f"Target ID:     {t.target_id}")
    print(f"Name:          {t.name}")
    print(f"ADB serial:    {t.adb_serial}")
    print(f"Description:   {t.description or '-'}")
    print(f"Authorization: {t.status.value.upper()}")
    print(f"Authorized at: {_fmt(t.authorized_at)}")
    print(f"Expires at:    {_fmt(t.expires_at)}")
    print(f"Scope:         {t.scope_statement or '-'}")
    print(f"Operations:    {', '.join(sorted(o.value for o in t.operations)) or '(none)'}")
    print(f"Notes:         {t.notes or '-'}")
    print(f"Created:       {_fmt(t.created_at)}")
    print(f"Updated:       {_fmt(t.updated_at)}")


def cmd_target_show(args, store: TargetStore) -> int:
    t = store.get(args.target_id)
    if args.json:
        print(json.dumps(t.to_dict(), indent=2))
    else:
        _show(t)
    return 0


def cmd_target_add(args, store: TargetStore) -> int:
    t = store.add(args.serial, args.name, description=args.description,
                  scope_statement=args.scope, operations=args.operations, notes=args.notes)
    print(f"Enrolled {t.target_id} ({t.adb_serial}) as PENDING. It is NOT authorized.")
    print(f"Authorize it with: target authorize {t.target_id} --days N")
    return 0


def cmd_target_authorize(args, store: TargetStore) -> int:
    now = utcnow()
    if args.until:
        try:
            expires = datetime.fromisoformat(args.until)
        except ValueError:
            raise TargetError(f"--until is not an ISO 8601 time: {args.until!r}") from None
    else:
        expires = now + timedelta(days=args.days)
    t = store.get(args.target_id, now)
    ops = t.operations if args.operations is None else parse_operations(args.operations)
    expires = validate_grant(expires, ops, now)  # fail before asking, not after
    summary = (f"About to AUTHORIZE {t.target_id}: {t.name} (serial {t.adb_serial})\n"
               f"  operations: {', '.join(sorted(o.value for o in ops))}\n"
               f"  expires:    {_fmt(expires)}\n"
               "Only authorize devices you own or have written permission to test.")
    if not _confirm(args, t.target_id, summary):
        return EXIT_ERROR
    t = store.authorize(t.target_id, expires, operations=ops, now=now)
    print(f"{t.target_id} is AUTHORIZED until {_fmt(t.expires_at)}.")
    return 0


def cmd_target_revoke(args, store: TargetStore) -> int:
    t = store.get(args.target_id)
    summary = f"About to REVOKE {t.target_id}: {t.name} (serial {t.adb_serial}). This is final."
    if not _confirm(args, t.target_id, summary):
        return EXIT_ERROR
    t = store.revoke(t.target_id, reason=args.reason)
    print(f"{t.target_id} is REVOKED.")
    return 0


def cmd_target_check(args, store: TargetStore) -> int:
    ops = [args.operation] if args.operation else [op.value for op in Operation]
    results = [authorize_operation(store, args.target_id, op) for op in ops]
    if args.json:
        print(json.dumps([{"target": r.target_ref, "operation": r.operation,
                           "decision": r.decision.value, "reason": r.reason}
                          for r in results], indent=2))
    else:
        for r in results:
            print(f"{r.operation:<22} {r.decision.value:<10} reason: {r.reason}")
    return 0 if any(results) else EXIT_DENIED


def cmd_target_audit(args, store: TargetStore) -> int:
    ref = f"T{parse_target_id(args.target_id):03d}" if args.target_id else None
    entries = store.audit_entries(ref, args.limit)
    if args.json:
        print(json.dumps(entries, indent=2))
        return 0
    for e in entries:
        print(f"{e['timestamp'][:19]}Z  {e['target_ref']:<8} {e['action']:<22} "
              f"{e['result']:<8} {e['operation'] or '-':<22} {e['reason']}")
    return 0


def run_target(args: argparse.Namespace) -> int:
    try:
        with TargetStore(args.db or config.targets_db()) as store:
            return args.target_func(args, store)
    except TargetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _days(text: str) -> int:
    days = int(text)
    if not 1 <= days <= MAX_AUTHORIZATION.days:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_AUTHORIZATION.days}")
    return days


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="android_security_lab",
        description="Local Android security assessment platform (authorized testing only).",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    device = sub.add_parser("device", help="device discovery")
    device_sub = device.add_subparsers(dest="device_command", required=True)
    dlist = device_sub.add_parser("list", help="list devices visible to adb")
    dlist.add_argument("--json", action="store_true", help="machine-readable output")
    dlist.set_defaults(func=cmd_device_list)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", help=f"target database (default: {config.targets_db()})")
    as_json = argparse.ArgumentParser(add_help=False)
    as_json.add_argument("--json", action="store_true", help="machine-readable output")
    confirm = argparse.ArgumentParser(add_help=False)
    confirm.add_argument("--yes", action="store_true",
                         help="skip the interactive confirmation (you still take responsibility)")

    target = sub.add_parser(
        "target", help="enrolled targets and their authorization",
        description="Enroll targets and control their authorization and scope. A device seen "
                    "by adb is never a target until you enroll it, and never authorized until "
                    "you authorize it.")
    target.set_defaults(func=run_target)
    tsub = target.add_subparsers(dest="target_command", required=True)

    p = tsub.add_parser("list", parents=[common, as_json], help="list enrolled targets")
    p.set_defaults(target_func=cmd_target_list)

    p = tsub.add_parser("add", parents=[common], help="enroll a target (starts PENDING)",
                        description="Enroll a device by ADB serial. It is NOT authorized.")
    p.add_argument("--serial", required=True, help="ADB serial, as shown by `device list`")
    p.add_argument("--name", required=True, help="human-readable name")
    p.add_argument("--description", default="", help="device description")
    p.add_argument("--scope", default="", help="scope statement, e.g. what is being tested")
    p.add_argument("--operations", default="",
                   help=f"comma-separated operations in scope: {OPERATIONS}")
    p.add_argument("--notes", default="", help="free-text notes (do not put secrets here)")
    p.set_defaults(target_func=cmd_target_add)

    p = tsub.add_parser("show", parents=[common, as_json], help="show one target")
    p.add_argument("target_id", help="target ID, e.g. T001")
    p.set_defaults(target_func=cmd_target_show)

    p = tsub.add_parser("authorize", parents=[common, confirm],
                        help="authorize a target for a limited time (asks to confirm)")
    p.add_argument("target_id", help="target ID, e.g. T001")
    when = p.add_mutually_exclusive_group(required=True)
    when.add_argument("--days", type=_days,
                      help=f"authorize for N days (1-{MAX_AUTHORIZATION.days})")
    when.add_argument("--until", help="expiry as ISO 8601 with timezone, "
                                      "e.g. 2026-12-31T18:00:00+00:00")
    p.add_argument("--operations",
                   help=f"replace the operations in scope (comma-separated): {OPERATIONS}")
    p.set_defaults(target_func=cmd_target_authorize)

    p = tsub.add_parser("revoke", parents=[common, confirm],
                        help="revoke a target's authorization permanently (asks to confirm)")
    p.add_argument("target_id", help="target ID, e.g. T001")
    p.add_argument("--reason", default="", help="why it was revoked (recorded in the audit log)")
    p.set_defaults(target_func=cmd_target_revoke)

    p = tsub.add_parser("check", parents=[common, as_json],
                        help="run the authorization gate for a target",
                        description="Exit 0 if the operation (or, without --operation, any "
                                    "operation) is authorized, 3 if denied.")
    p.add_argument("target_id", help="target ID, e.g. T001")
    p.add_argument("--operation", help=f"one of: {OPERATIONS} (default: check all)")
    p.set_defaults(target_func=cmd_target_check)

    p = tsub.add_parser("audit", parents=[common, as_json], help="show the audit log")
    p.add_argument("target_id", nargs="?", help="only entries for this target ID")
    p.add_argument("--limit", type=int, default=50, help="most recent N entries (default 50)")
    p.set_defaults(target_func=cmd_target_audit)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
