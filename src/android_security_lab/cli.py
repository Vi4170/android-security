"""Command-line entry point: python -m android_security_lab <command>."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

from . import __version__, config, integrity, reporting
from .integrity import signing
from .integrity.policy import IntegrityPolicy
from .reporting import bundle
from .authorization import (
    MAX_AUTHORIZATION,
    Operation,
    TargetError,
    TargetStore,
    authorize_operation,
    parse_operations,
    utcnow,
)
from .acquisition.device_info import PROPERTIES, collect_device_info
from .acquisition.apk import analyze_apk
from .acquisition.packages import collect_packages
from .authorization.session import (
    AuthorizationDenied,
    SessionExpired,
    open_device_session,
    open_device_session_for_serial,
)
from .authorization.store import parse_target_id, validate_grant
from .device import AdbError, AdbNotFoundError, Device, DeviceState, list_devices

HINTS = {
    DeviceState.UNAUTHORIZED: "accept the USB debugging prompt on the device",
    DeviceState.OFFLINE: "reconnect the cable or run `adb kill-server`",
    DeviceState.NO_PERMISSIONS: "fix host USB permissions (udev rules on Linux)",
}

EXIT_ERROR = 1
EXIT_ADB_ERROR = 1
EXIT_ADB_NOT_FOUND = 2
EXIT_DENIED = 3
EXIT_INTEGRITY = 4

OPERATIONS = ", ".join(op.value for op in Operation)
INFO_LABELS = {"device": "Device codename", "sdk": "SDK level", "build_id": "Build ID"}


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


def _save(store: TargetStore, evidence, operation: Operation):
    """Save evidence and chain an EVIDENCE_SAVED record, so a later deletion is detectable."""
    path = evidence.save(datetime.fromisoformat(evidence.record["collected_at"]))
    store.record_audit(utcnow(), evidence.target_id, "EVIDENCE_SAVED", "ok",
                       f"file={path.relative_to(config.data_dir()).as_posix()}; "
                       f"sha256={evidence.sha256}", operation=operation.value)
    return path


def _acquire(args: argparse.Namespace, operation: Operation, collect):
    """Open a DeviceSession for args.target_id/--serial, run collect(session) and save the
    evidence unless --no-save. Returns (evidence, saved path or None), or an exit code."""
    try:
        with TargetStore(args.db or config.targets_db()) as store:
            if args.serial:
                session = open_device_session_for_serial(store, args.serial, operation)
            else:
                session = open_device_session(store, args.target_id, operation)
            evidence = collect(session)
            saved = None if args.no_save else _save(store, evidence, operation)
    except AuthorizationDenied as exc:
        print(f"DENIED\nreason: {exc.result.reason}", file=sys.stderr)
        if "not connected" in exc.result.reason:
            print("No authorized target device is currently connected.", file=sys.stderr)
        print("Nothing was collected.", file=sys.stderr)
        return EXIT_DENIED
    except AdbNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ADB_NOT_FOUND
    except (AdbError, TargetError, SessionExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.json:
        print(json.dumps({"sha256": evidence.sha256, "saved": str(saved) if saved else None,
                          "record": evidence.record}, indent=2))
    return evidence, saved


def cmd_device_info(args: argparse.Namespace) -> int:
    acquired = _acquire(args, Operation.DEVICE_INFO, collect_device_info)
    if isinstance(acquired, int):
        return acquired
    evidence, saved = acquired
    record = evidence.record
    if not args.json:
        observed = record["identity"]["observed"]
        rows = [
            ("Target", f"{record['target_id']}  (status {record['status']})"),
            ("Serial", f"{observed['serial']}  state={observed['state']}"),
            ("Identity", "serial, model and product match the enrolled target"),
            ("", "(as reported by adb; this is not proof against spoofing)"),
        ]
        for field, key in PROPERTIES.items():
            value = record["properties"][key]
            rows.append((INFO_LABELS.get(field, field.replace("_", " ").capitalize()),
                         value if value is not None else f"({record['problems'][key]})"))
        rows += [("Collected at", record["collected_at"]), ("SHA-256", evidence.sha256),
                 ("Saved to", str(saved) if saved else "(not saved: --no-save)")]
        for label, value in rows:
            print(f"{label + ':' if label else '':<20}{value}")
        for warning in record["warnings"]:
            print(f"WARNING: {warning}")
    return EXIT_ERROR if record["status"] == "inconsistent" else 0


def cmd_package_list(args: argparse.Namespace) -> int:
    acquired = _acquire(args, Operation.PACKAGE_ENUMERATION, collect_packages)
    if isinstance(acquired, int):
        return acquired
    evidence, saved = acquired
    if args.json:
        return 0
    record, summary = evidence.record, evidence.record["summary"]
    print(f"{'PACKAGE':<50} {'TYPE':<12} {'VERSION':<12} APK PATH")
    for p in record["packages"]:
        version = "-" if p["version_code"] is None else str(p["version_code"])
        print(f"{p['name']:<50} {p['type']:<12} {version:<12} {p['apk_path']}")
    print()
    rows = [
        ("Target", f"{record['target_id']}  (status {record['status']})"),
        ("Serial", record["identity"]["observed"]["serial"]),
        ("Identity", "serial, model and product match the enrolled target"),
        ("", "(as reported by adb; this is not proof against spoofing)"),
        ("Packages", f"{summary['total']} ({summary['system']} system, "
                     f"{summary['third_party']} third-party)"),
        ("Problems", str(summary["problems"])),
        ("Collected at", record["collected_at"]),
        ("SHA-256", evidence.sha256),
        ("Saved to", str(saved) if saved else "(not saved: --no-save)"),
    ]
    for label, value in rows:
        print(f"{label + ':' if label else '':<20}{value}")
    for problem in record["problems"]:  # device text only appears ascii()-escaped
        where = problem.get("package") or (f"line {problem['line']}" if "line" in problem else "")
        detail = f" {problem['excerpt']}" if "excerpt" in problem else ""
        print(f"WARNING: {problem['source']} {where}: {problem['problem']}{detail}")
    return 0


def _plain(value) -> str:
    """APK-derived text for the terminal: escaped unless plainly printable."""
    text = "-" if value is None else str(value)
    return text if text.isprintable() and len(text) <= 200 else ascii(text)[:200]


def _resource(value, refs: dict) -> str:
    """A manifest value, with its resource-table name when it is a resolved reference."""
    ref = refs.get(value) if isinstance(value, str) else None
    if ref is None:
        return _plain(value)
    if ref["status"] == "resolved":
        return f"{_plain(ref['reference'])} ({value})"
    return f"{value} ({ref['status']})"


def _declared(field: dict) -> str:
    if field["source"] == "declared":
        return _plain(field["value"])
    return f"{_plain(field['value'])} ({field['source']})" if field["value"] else f"({field['source']})"


def _print_rules(reference: str, f: dict) -> None:
    """Declared backup/data-extraction rules, as written in the XML (no verdicts)."""
    c = f["configuration"]
    print(f"{c['type']} ({_plain(reference)}, {_plain(f['member'])}): {c['status']}")
    for s in c["sections"]:
        attrs = " ".join(f"{_plain(k)}={_plain(v)}" for k, v in sorted(s["attributes"].items()))
        print(f"  {s['section']}{' ' + attrs if attrs else ''}:")
        for r in s["rules"]:
            extra = " ".join(f"{_plain(k)}={_plain(v)}" for k, v in sorted(r["attributes"].items()))
            print(f"    {r['rule']:<8} domain={_declared(r['domain'])} path={_declared(r['path'])}"
                  f"{' ' + extra if extra else ''}")
            for note in r["errors"] + r["warnings"]:
                print(f"             ! {_plain(note)}")
        if not s["rules"]:
            print("    (no rules declared)")
    for note in c["errors"] + c["warnings"]:
        print(f"  ! {_plain(note)}")


def _source(field: dict) -> str:
    """`declared = false`, `not_declared`, or `unknown (@0x...)`: always with its source."""
    if field["source"] == "declared":
        value = field["value"]
        return f"declared = {str(value).lower() if isinstance(value, bool) else _plain(value)}"
    return field["source"] + (f" ({_plain(field['value'])})" if field["value"] else "")


def _print_anchors(anchors, indent: str) -> None:
    if anchors is None:
        print(f"{indent}trust anchors: not_declared")
        return
    print(f"{indent}trust anchors:" + ("" if anchors["certificates"] else " (none listed)"))
    for cert in anchors["certificates"]:
        src = cert["src"]
        named = src.get("resource") or {}
        label = (f"{named['reference']} ({src['value']})" if named.get("status") == "resolved"
                 else f"{src['value']} (unresolved)" if src["kind"] == "resource"
                 else src["value"])
        print(f"{indent}  {src['kind'] or 'missing src'}: {_plain(label)}  "
              f"overridePins: {_source(cert['overridePins'])}")


def _print_network_security(reference: str, f: dict) -> None:
    """Declared network security configuration (no verdicts)."""
    c = f["configuration"]
    print(f"network-security-config ({_plain(reference)}, {_plain(f['member'])}): {c['status']}")
    base = c["base_config"]
    if base is None:
        print("  base-config: not_declared")
    else:
        print(f"  base-config cleartextTrafficPermitted: "
              f"{_source(base['cleartextTrafficPermitted'])}")
        _print_anchors(base["trust_anchors"], "    ")
    for dc in c["domain_configs"]:
        parent = "" if dc["parent"] is None else f" (inside domain-config[{dc['parent']}])"
        print(f"  domain-config[{dc['index']}]{parent}:")
        for d in dc["domains"]:
            print(f"    domain {_plain(d['name']['value'])}  includeSubdomains: "
                  f"{_source(d['includeSubdomains'])}")
        print(f"    cleartextTrafficPermitted: {_source(dc['cleartextTrafficPermitted'])}")
        if dc["trust_anchors"] is not None:
            _print_anchors(dc["trust_anchors"], "    ")
        pins = dc["pin_set"]
        if pins is not None:
            print(f"    pin-set: present, {len(pins['pins'])} pin(s), expiration: "
                  f"{_source(pins['expiration'])}")
            for pin in pins["pins"]:
                print(f"      pin digest: {_source(pin['digest'])}  value present: "
                      f"{str(pin['value_present']).lower()}")
        for key, source in dc["inherits_from"].items():
            print(f"    {key}: not declared here; inherits from {source or 'nothing in this file'}")
    overrides = c["debug_overrides"]
    print("  debug-overrides: " + ("present" if overrides else "not_declared"))
    if overrides:
        _print_anchors(overrides["trust_anchors"], "    ")
    for note in c["errors"] + c["warnings"]:
        print(f"  ! {_plain(note)}")


def cmd_apk_analyze(args: argparse.Namespace) -> int:
    policy = None
    if (args.public_key or args.checkpoint or args.key_id) and not args.require_signed_integrity:
        print("error: --public-key, --key-id and --checkpoint apply only with "
              "--require-signed-integrity", file=sys.stderr)
        return EXIT_ERROR
    if args.require_signed_integrity:
        try:  # loaded before any device or database access; a bad key stops everything
            keys = tuple(_public_keys(args.public_key, args.key_id).values())
        except (signing.SigningError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            print("Nothing was collected.", file=sys.stderr)
            return EXIT_ERROR
        policy = IntegrityPolicy(True, keys, tuple(args.checkpoint or ()))
    acquired = _acquire(args, Operation.APK_ANALYSIS,
                        lambda session: analyze_apk(session, args.package,
                                                    keep=not args.no_save, integrity=policy))
    if isinstance(acquired, int):
        return acquired
    evidence, saved = acquired
    record = evidence.record
    if not args.json:
        apk, manifest = record["apk"], record["manifest"] or {}
        resources = record["resources"] or {"table": {"status": "not read"}, "references": {}}
        table, refs = resources["table"], resources["references"]
        rows = [
            ("Target", f"{record['target_id']}  (status {record['status']})"),
            ("Package", record["package"]),
            ("Inventory", f"{record['inventory']['file']}  sha256={record['inventory']['sha256']}"),
            ("Remote APK", apk["remote_path"]),
            ("Integrity policy", "none required" if record["integrity"] is None else
             f"{record['integrity']['policy']}: {record['integrity']['result']} (key "
             f"{record['integrity']['key_id'][:16]}, fingerprint "
             f"{'pinned' if record['integrity'].get('key_fingerprint_pinned') else 'not pinned'}"
             f", chain positions "
             f"1-{record['integrity']['covered_chain_positions']})"),
            ("APK SHA-256", _plain(apk["sha256"])),
            ("APK size", _plain(apk["size"])),
            ("APK kept at", _plain(apk["local_path"] or "(not kept: --no-save or invalid)")),
        ]
        if record["manifest"]:
            rows += [
                ("Manifest package", _plain(manifest["package"])),
                ("Version", f"{_plain(manifest['version_name'])} "
                            f"(code {_plain(manifest['version_code'])})"),
                ("SDK", f"min {_plain(manifest['min_sdk'])}, target {_plain(manifest['target_sdk'])}"),
                ("Flags", ", ".join(f"{k}={_resource(v, refs)}" for k, v in record["flags"].items())
                 + "  (- = not declared)"),
            ("Resource table", f"{table['status']}, {len(refs)} references "
                               f"({sum(r['status'] == 'resolved' for r in refs.values())} resolved)"),
                ("Permissions", str(len(record["permissions"]))),
            ]
            rows += [(kind.capitalize(), f"{len(items)} ({sum(c['exported'] is True for c in items)}"
                                         " exported)")
                     for kind, items in record["components"].items()]
        rows += [("Evidence SHA-256", evidence.sha256),
                 ("Saved to", str(saved) if saved else "(not saved: --no-save)")]
        for label, value in rows:
            print(f"{label + ':':<20}{value}")
        for name in record["permissions"] or []:
            print(f"  permission  {_plain(name)}")
        for items in (record["components"] or {}).values():
            for c in items:
                if c["exported"] is not False:
                    print(f"  exported?   {c['element']:<14} {_plain(c['name'])}  "
                          f"exported={_plain(c['exported'])} ({c['exported_basis']})")
        for ref, x in (record.get("xml_resources") or {}).items():
            for f in x["files"] or [{"member": None, "sha256": None}]:
                print(f"  xml         {_plain(x['reference'])} ({ref})  {x['status']}  "
                      f"member={_plain(f['member'])}  sha256={_plain(f['sha256'])}")
        for x in (record.get("xml_resources") or {}).values():
            for f in x["files"]:
                if (f.get("configuration") or {}).get("type") == "network-security-config":
                    _print_network_security(x["reference"], f)
                elif f.get("configuration"):
                    _print_rules(x["reference"], f)
        for warning in record["warnings"]:
            print(f"WARNING: {_plain(warning)}")
        for error in record["errors"]:
            print(f"ERROR: {_plain(error)}")
    return EXIT_ERROR if record["status"] in ("failed", "inconsistent") else 0


def _summary(exam, require_signature: bool = False) -> None:
    counts = {s: sum(i.status is s for i in exam.items) for s in reporting.Status}
    print("Evidence: " + (", ".join(f"{n} {s.value}" for s, n in counts.items() if n)
                          or "none saved for this target"))
    chain = exam.chain
    print(f"Audit chain: {chain.status} ({chain.length} chained, {chain.legacy} legacy records); "
          f"checkpoints: {chain.checkpoint_status}")
    print(f"Checkpoint signatures: {chain.signature_summary}")
    for problem in exam.problems(require_signature):
        print(f"WARNING: {problem}", file=sys.stderr)


def cmd_report(args: argparse.Namespace) -> int:
    now = utcnow()
    try:
        keys = _public_keys(args.public_key, args.key_id)
        with TargetStore(args.db or config.targets_db(), readonly=True) as store:
            exam, text = reporting.generate(store, args.target_id, args.format, now, keys)
        path = reporting.save(text, exam.target.target_id, args.format, now, args.output)
    except (TargetError, reporting.ReportError, signing.SigningError, sqlite3.Error,
            OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Report written to {path}")
    _summary(exam)
    return 0


def _public_keys(paths: list[str] | None, key_ids: list[str] | None = None) -> dict:
    """{key_id: PublicKey} for the public keys the user explicitly trusts, each pinned to a
    --key-id fingerprint when any is given."""
    return signing.trust_anchors(paths or (), key_ids or ())


def cmd_integrity_verify(args: argparse.Namespace) -> int:
    try:
        keys = _public_keys(args.public_key, args.key_id)
        with TargetStore(args.db or config.targets_db(), readonly=True) as store:
            exam = reporting.examine(store, args.target_id, args.checkpoint or [], keys)
    except (TargetError, signing.SigningError, sqlite3.Error, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    for k in keys.values():
        print(f"trusted public key {k.key_id} ({k.source}; fingerprint "
              f"{'pinned' if k.pinned else 'not pinned'})")
    for c in exam.chain.checkpoints:
        signed = "" if c.signature == "-" else f"; signature {c.signature} ({c.signature_detail})"
        print(f"checkpoint {c.source}: {c.status} ({c.detail}){signed}")
    for i in exam.items:
        print(f"{i.file}: evidence hash {i.status.value}, audit linkage "
              f"{exam.linkage(i) or 'none'}"
              + (f"; {exam.chain.coverage(i.audit)}" if exam.linkage(i) == "CHAIN_VERIFIED" else ""))
    _summary(exam, args.require_signature)
    problems = exam.problems(args.require_signature)
    print("Result: " + ("integrity problems found" if problems else "no integrity problems found"))
    return EXIT_INTEGRITY if problems else 0


def cmd_integrity_checkpoint(args: argparse.Namespace) -> int:
    try:
        signer = None
        if args.sign or args.key:
            signer = signing.load_private(args.key or signing.default_private_key(),
                                          args.allow_open_key_permissions)
        keys = _public_keys(args.public_key, args.key_id)
        if signer:  # this key's own earlier checkpoints are checked with it too
            keys[signer.key_id] = signer.public
        with TargetStore(args.db or config.targets_db(), readonly=True) as store:
            chain = integrity.verify_chain(store, integrity.load_checkpoints(), keys)
        if chain.checkpoint_status == "INVALID":
            raise integrity.CheckpointRefused("an existing checkpoint is invalid; no checkpoint "
                                              "written")
        path = integrity.write_checkpoint(chain, utcnow(), signer)
    except (TargetError, signing.SigningError, sqlite3.Error, OSError) as exc:  # fail closed
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except integrity.CheckpointRefused as exc:  # never bless what did not verify
        print(f"error: {exc}", file=sys.stderr)
        for problem in chain.problems:
            print(f"WARNING: {problem}", file=sys.stderr)
        return EXIT_INTEGRITY
    print(f"Checkpoint written to {path}")
    print(f"Chain length {chain.length}, head {chain.head}")
    if signer:
        print(f"Signed with key {signer.key_id} (Ed25519)")
    print("Keep a copy somewhere else to check this machine's log against it later.")
    return 0


def cmd_key_generate(args: argparse.Namespace) -> int:
    try:
        kid, private, public = signing.generate(Path(args.dir) if args.dir else None)
    except (signing.SigningError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Key ID:      {kid}")
    print(f"Private key: {private}  (keep it private; it is never printed)")
    print(f"Public key:  {public}")
    if os.name != "posix":
        print("Note: on Windows the private key file's access is not restricted by this tool; "
              "keep it in a folder only you can read.")
    print("Export the public key and store it away from this computer; verifiers trust only "
          "the public keys they are given.")
    return 0


def cmd_bundle_export(args: argparse.Namespace) -> int:
    try:
        with TargetStore(args.db or config.targets_db(), readonly=True) as store:
            path, manifest, skipped, exam = bundle.export(store, args.target_id,
                                                          Path(args.output))
    except (TargetError, bundle.BundleError, sqlite3.Error, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Bundle written to {path}")
    print(f"Files:         {len(manifest['files'])} (+ {bundle.MANIFEST})")
    print(f"Bundle SHA-256: {manifest['bundle_sha256']}")
    for s in skipped:
        print(f"WARNING: not bundled: {s}", file=sys.stderr)
    _summary(exam)
    print("Record the bundle SHA-256 somewhere else to check it later (--expect-sha256).")
    return 0


def cmd_bundle_verify(args: argparse.Namespace) -> int:
    try:
        keys = _public_keys(args.public_key, args.key_id)
        if args.expect_sha256 is not None:
            bundle.parse_sha256(args.expect_sha256)
    except (signing.SigningError, bundle.BundleError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    result = bundle.verify(Path(args.bundle), keys, args.require_signature, args.expect_sha256)
    print(f"Bundle:         {args.bundle}")
    if result.target_id:
        print(f"Target:         {result.target_id}")
        print(f"Bundle SHA-256: {result.bundle_sha256} ({result.files} files, all present and "
              "matching the manifest)")
    for k in keys.values():
        print(f"trusted public key {k.key_id} (fingerprint "
              f"{'pinned' if k.pinned else 'not pinned'})")
    if result.exam:
        chain = result.exam.chain
        print(f"Audit chain:    {chain.status} ({chain.length} chained, {chain.legacy} legacy "
              f"records); checkpoints: {chain.checkpoint_status}")
        for c in chain.checkpoints:
            signed = "" if c.signature == "-" else f"; signature {c.signature}"
            print(f"checkpoint {c.source}: {c.status} ({c.detail}){signed}")
        for i in result.exam.items:
            link = result.exam.linkage(i)
            print(f"{i.file}: evidence hash {i.status.value}, audit linkage {link or 'none'}"
                  + (f"; {chain.coverage(i.audit)}" if link == "CHAIN_VERIFIED" else ""))
    for note in result.notes:
        print(f"NOTE: {note}")
    code = f"{result.failure.value}: " if result.failure else ""
    print(f"Result: {result.status} ({code}{result.detail})")
    return 0 if result.ok else EXIT_INTEGRITY


def cmd_key_import_public(args: argparse.Namespace) -> int:
    try:
        key, path = signing.import_public(Path(args.file), args.key_id,
                                          Path(args.output) if args.output else None)
    except (signing.SigningError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Key ID:      {key.key_id}  (matches the expected fingerprint)")
    print(f"Public key:  {path}")
    print("It is not trusted automatically. Use it with: --public-key "
          f"{path} --key-id {key.key_id}")
    return 0


def cmd_sign_checkpoint(args: argparse.Namespace) -> int:
    try:
        signer = signing.load_private(args.key or signing.default_private_key(),
                                      args.allow_open_key_permissions)
        path = integrity.sign_checkpoint_file(Path(args.file), signer, Path(args.output))
    except (signing.SigningError, integrity.CheckpointRefused, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Signed checkpoint written to {path}")
    print(f"Signed with key {signer.key_id} (Ed25519)")
    print("Copy it to the assessment machine's data/integrity/ (or pass it with --checkpoint).")
    return 0


def cmd_key_export_public(args: argparse.Namespace) -> int:
    try:
        signer = signing.load_private(args.key or signing.default_private_key(),
                                      args.allow_open_key_permissions)
        pem = signer.public.pem()
        if args.output:
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_BINARY", 0), 0o644)
            with os.fdopen(fd, "wb") as fh:
                fh.write(pem)
    except (signing.SigningError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Key ID: {signer.key_id}", file=sys.stderr)
    if args.output:
        print(f"Public key written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(pem.decode("ascii"))
    return 0

# -- target commands -------------------------------------------------------------

def _fmt(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "-"


def _confirm(args: argparse.Namespace, store: TargetStore, target_id: str, action: str,
             summary: str) -> bool:
    print(summary)
    if args.yes:
        return True
    try:
        answer = input(f"Type the target ID ({target_id}) to confirm: ")
    except EOFError:
        answer = ""
    if answer.strip().upper() != target_id:
        store.record_audit(utcnow(), target_id, action, "cancelled",
                           "confirmation did not match; nothing changed")
        print("aborted: confirmation did not match; nothing changed", file=sys.stderr)
        return False
    return True


def _connected(serial: str) -> Device:
    """The device adb currently reports for `serial`."""
    try:
        devices = list_devices()
    except (AdbNotFoundError, AdbError) as exc:
        raise TargetError(str(exc)) from None
    for d in devices:
        if d.serial == serial:
            return d
    raise TargetError(f"device {serial} is not connected (see `device list`)")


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
    print(f"Bound to:      model={t.device_model or '-'} product={t.device_product or '-'}")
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
    model, product = args.model, args.product
    if args.from_adb:
        if model or product:
            raise TargetError("use either --from-adb or --model/--product, not both")
        device = _connected(args.serial)
        model, product = device.properties.get("model", ""), device.properties.get("product", "")
        if not (model or product):
            raise TargetError(f"adb reports no model/product for {args.serial} "
                              f"(state: {device.raw_state}); is USB debugging authorized?")
    t = store.add(args.serial, args.name, description=args.description,
                  scope_statement=args.scope, operations=args.operations, notes=args.notes,
                  device_model=model, device_product=product)
    print(f"Enrolled {t.target_id} ({t.adb_serial}) as PENDING. It is NOT authorized.")
    if not (t.device_model or t.device_product):
        print("Note: not bound to a device model/product; only the serial identifies it.")
    print(f"Authorize it with: target authorize {t.target_id} --days N")
    return 0


def cmd_target_authorize(args, store: TargetStore) -> int:
    now = utcnow()
    if args.until:
        until = args.until[:-1] + "+00:00" if args.until.endswith(("Z", "z")) else args.until
        try:
            expires = datetime.fromisoformat(until)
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
    if not _confirm(args, store, t.target_id, "TARGET_AUTHORIZED", summary):
        return EXIT_ERROR
    t = store.authorize(t.target_id, expires, operations=ops, now=now)
    print(f"{t.target_id} is AUTHORIZED until {_fmt(t.expires_at)}.")
    return 0


def cmd_target_revoke(args, store: TargetStore) -> int:
    t = store.get(args.target_id)
    summary = f"About to REVOKE {t.target_id}: {t.name} (serial {t.adb_serial}). This is final."
    if not _confirm(args, store, t.target_id, "TARGET_REVOKED", summary):
        return EXIT_ERROR
    t = store.revoke(t.target_id, reason=args.reason)
    print(f"{t.target_id} is REVOKED.")
    return 0


def cmd_target_scope(args, store: TargetStore) -> int:
    if args.operations is None and args.statement is None:
        raise TargetError("nothing to change: pass --operations and/or --statement")
    t = store.get(args.target_id)
    old = ", ".join(sorted(o.value for o in t.operations)) or "(none)"
    new = old if args.operations is None else (
        ", ".join(sorted(o.value for o in parse_operations(args.operations))) or "(none)")
    summary = (f"About to CHANGE SCOPE of {t.target_id}: {t.name} ({t.status.value})\n"
               f"  operations: {old} -> {new}")
    if args.statement is not None:
        summary += f"\n  statement:  {args.statement}"
    if not _confirm(args, store, t.target_id, "TARGET_SCOPE_CHANGED", summary):
        return EXIT_ERROR
    t = store.set_scope(t.target_id, operations=args.operations,
                        scope_statement=args.statement)
    print(f"{t.target_id} scope updated. Status ({t.status.value}) and expiry are unchanged.")
    return 0


def cmd_target_check(args, store: TargetStore) -> int:
    ops = [args.operation] if args.operation else [op.value for op in Operation]
    device = _connected(store.get(args.target_id).adb_serial) if args.connected else None
    results = [authorize_operation(store, args.target_id, op, device=device) for op in ops]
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
    dinfo = device_sub.add_parser(
        "info", help="collect read-only device information from an authorized target",
        description="Collect read-only build/identity properties (fixed getprop allowlist) "
                    "from the connected device of an authorized target. The target must be "
                    "authorized for device_info, unexpired, and bound to a model/product that "
                    "the connected device matches; otherwise nothing is collected. The result "
                    "is hashed (SHA-256) and saved under data/evidence/. Exit codes: 0 "
                    "collected, 1 error or identity inconsistency, 2 adb not found, 3 denied.")
    which = dinfo.add_mutually_exclusive_group(required=True)
    which.add_argument("target_id", nargs="?", help="target ID, e.g. T001")
    which.add_argument("--serial", help="start from a connected device's serial instead")
    dinfo.add_argument("--db", help=f"target database (default: {config.targets_db()})")
    dinfo.add_argument("--json", action="store_true", help="machine-readable output")
    dinfo.add_argument("--no-save", action="store_true", help="do not write an evidence file")
    dinfo.set_defaults(func=cmd_device_info)

    package = sub.add_parser("package", help="read-only package inventory")
    package_sub = package.add_subparsers(dest="package_command", required=True)
    plist = package_sub.add_parser(
        "list", help="enumerate installed packages on an authorized target",
        description="List installed packages (name, system/third-party, APK path, version "
                    "code) on the connected device of an authorized target, using only the "
                    "fixed commands `pm list packages -f --show-versioncode -s` and `... -3`. "
                    "The target must be authorized for package_enumeration, unexpired, and "
                    "bound to a model/product that the connected device matches; otherwise "
                    "nothing is collected. Nothing on the device is changed. The inventory is "
                    "hashed (SHA-256) and saved under data/evidence/. Exit codes: 0 collected "
                    "(check WARNING lines for problems), 1 error, 2 adb not found, 3 denied.")
    which = plist.add_mutually_exclusive_group(required=True)
    which.add_argument("target_id", nargs="?", help="target ID, e.g. T001")
    which.add_argument("--serial", help="start from a connected device's serial instead")
    plist.add_argument("--db", help=f"target database (default: {config.targets_db()})")
    plist.add_argument("--json", action="store_true", help="machine-readable output")
    plist.add_argument("--no-save", action="store_true", help="do not write an evidence file")
    plist.set_defaults(func=cmd_package_list)

    apk = sub.add_parser("apk", help="read-only APK static analysis")
    apk_sub = apk.add_subparsers(dest="apk_command", required=True)
    aanalyze = apk_sub.add_parser(
        "analyze", help="acquire one inventoried package's APK and analyse it offline",
        description="Pull the APK of PACKAGE from the connected device of an authorized "
                    "target and analyse its AndroidManifest.xml locally (identity, version, "
                    "SDK levels, permissions, components and their exported state, "
                    "debuggable/backup flags). The target must be authorized for "
                    "apk_analysis and match the connected device, and PACKAGE must be in the "
                    "target's newest package inventory (from `package list`, at most 24 "
                    "hours old); the APK path comes from that inventory, never from you. "
                    "Only `adb pull` of that one base APK is run; nothing on the device is "
                    "changed and nothing from the APK is executed. The APK and a hashed "
                    "(SHA-256) record are saved under data/evidence/. With "
                    "--require-signed-integrity, nothing is pulled unless the audit chain is "
                    "intact and the inventory and all of the target's evidence are covered by "
                    "a checkpoint signed by a key given with --public-key. Exit codes: 0 "
                    "analysed, 1 error, failed analysis or manifest/package mismatch, 2 adb "
                    "not found, 3 denied (including by the integrity policy).")
    aanalyze.add_argument("target_id", help="target ID, e.g. T001")
    aanalyze.add_argument("package", help="package name as listed by `package list`")
    aanalyze.add_argument("--db", help=f"target database (default: {config.targets_db()})")
    aanalyze.add_argument("--json", action="store_true", help="machine-readable output")
    aanalyze.add_argument("--no-save", action="store_true",
                          help="keep neither the APK nor an evidence file")
    aanalyze.add_argument("--require-signed-integrity", action="store_true",
                          help="deny the pull unless a checkpoint signed by a --public-key "
                               "covers an intact audit chain, the inventory and all of the "
                               "target's evidence")
    aanalyze.add_argument("--public-key", action="append", metavar="FILE",
                          help="trusted Ed25519 public key (PEM) for "
                               "--require-signed-integrity; repeatable. No key is trusted "
                               "otherwise, and a private key is refused")
    aanalyze.add_argument("--key-id", action="append", metavar="HEX",
                          help="pin a --public-key to its SHA-256 fingerprint (64 hex digits, obtained out "
                          "of band); a key file with another fingerprint is refused; repeatable")
    aanalyze.add_argument("--checkpoint", action="append", metavar="FILE",
                          help="also check against this checkpoint file (e.g. a signed copy "
                               "kept elsewhere, to detect rollback); repeatable")
    aanalyze.set_defaults(func=cmd_apk_analyze, serial=None)

    rep = sub.add_parser(
        "report", help="write an offline report from a target's saved evidence",
        description="Build one report for a target from its saved evidence only: no device, "
                    "adb, process or network is used, and no evidence is changed. Each "
                    "evidence file is re-hashed and checked against the audit log, and its "
                    "verification status (VERIFIED, HASH MISMATCH, MISSING AUDIT RECORD, "
                    "UNVERIFIABLE) is shown with its facts. The report restates recorded "
                    "observations; it does not judge, score or rank them. Written to "
                    "data/reports/<target>/ unless --output is given; never overwrites. "
                    "Exit codes: 0 written (see WARNING lines for unverified evidence), 1 error.")
    rep.add_argument("target_id", help="target ID, e.g. T001")
    rep.add_argument("--format", choices=reporting.FORMATS, default="markdown",
                     help="report format (default: markdown)")
    rep.add_argument("--output", help="write to this new file instead (not inside data/evidence)")
    rep.add_argument("--public-key", action="append", metavar="FILE",
                     help="trust this Ed25519 public key (PEM) when showing checkpoint "
                          "signatures; repeatable")
    rep.add_argument("--key-id", action="append", metavar="HEX",
                          help="pin a --public-key to its SHA-256 fingerprint (64 hex digits, obtained out "
                          "of band); a key file with another fingerprint is refused; repeatable")
    rep.add_argument("--db", help=f"target database (default: {config.targets_db()})")
    rep.set_defaults(func=cmd_report)

    bnd = sub.add_parser(
        "bundle", help="portable evidence bundles, verifiable offline on another machine",
        description="Package a target's saved evidence, its APKs, the audit log, the "
                    "checkpoints and export-time results into a new directory with a "
                    "deterministic manifest (path, size, SHA-256, type of every file) and a "
                    "bundle SHA-256. Nothing is collected from any device; no key is "
                    "bundled.")
    bsub = bnd.add_subparsers(dest="bundle_command", required=True)
    bexp = bsub.add_parser(
        "export", help="write a new bundle directory for a target",
        description="Reads the target database (read-only), data/evidence/<target>/ and "
                    "data/integrity/ only. The whole audit log is included, because the hash "
                    "chain covers all targets. Refuses an existing directory. Exit codes: 0 "
                    "written, 1 error.")
    bexp.add_argument("target_id", help="target ID, e.g. T001")
    bexp.add_argument("--output", required=True, metavar="DIR", help="new directory to create")
    bexp.add_argument("--db", help=f"target database (default: {config.targets_db()})")
    bexp.set_defaults(func=cmd_bundle_export)
    bver = bsub.add_parser(
        "verify", help="verify a bundle offline (no database, device, adb or private key)",
        description="Checks the bundle's structure, manifest and bundle SHA-256, every file's "
                    "size and SHA-256, the evidence hashes and audit records, the audit hash "
                    "chain, the checkpoints, APKs against their analyses and target "
                    "consistency. With --public-key (or --require-signature), all evidence "
                    "must also be covered by a checkpoint signed by a supplied key. Results: "
                    "VERIFIED or SIGNATURE_VERIFIED (exit 0); UNVERIFIED, HASH MISMATCH, "
                    "CHAIN_BROKEN, CHECKPOINT_MISMATCH, SIGNATURE_INVALID or UNVERIFIABLE "
                    "(exit 4); 1 on a usage error.")
    bver.add_argument("bundle", help="bundle directory")
    bver.add_argument("--public-key", action="append", metavar="FILE",
                      help="trusted Ed25519 public key (PEM); repeatable. Requires signatures")
    bver.add_argument("--key-id", action="append", metavar="HEX",
                      help="pin a --public-key to its SHA-256 fingerprint; repeatable")
    bver.add_argument("--require-signature", action="store_true",
                      help="fail unless all evidence is covered by a checkpoint signed by a "
                           "--public-key (without one: UNVERIFIED)")
    bver.add_argument("--expect-sha256", metavar="HEX",
                      help="the bundle SHA-256 recorded elsewhere; fail if it differs")
    bver.set_defaults(func=cmd_bundle_verify)

    integ = sub.add_parser(
        "integrity", help="verify the audit hash chain and evidence offline",
        description="Tamper-evident checks, all offline and read-only: the audit log's hash "
                    "chain, the checkpoints in data/integrity/, and (for a target) each saved "
                    "evidence file's hash and audit linkage. Tamper-evident is not "
                    "tamper-proof: someone controlling this computer can rewrite everything "
                    "local consistently; a checkpoint copy kept elsewhere can reveal that.")
    isub = integ.add_subparsers(dest="integrity_command", required=True)
    iverify = isub.add_parser(
        "verify", help="verify the chain, checkpoints and a target's evidence",
        description="Exit codes: 0 no integrity problems (legacy records are reported, not "
                    "counted as problems), 1 error, 4 integrity problems found.")
    iverify.add_argument("target_id", help="target ID, e.g. T001")
    iverify.add_argument("--checkpoint", action="append",
                         help="also check against this checkpoint file (e.g. a copy kept "
                              "elsewhere); repeatable")
    iverify.add_argument("--public-key", action="append", metavar="FILE",
                         help="trust this Ed25519 public key (PEM) when checking checkpoint "
                              "signatures; repeatable. No key is trusted otherwise")
    iverify.add_argument("--require-signature", action="store_true",
                         help="also fail (exit 4) unless every evidence entry is covered by a "
                              "checkpoint whose signature verified with a --public-key")
    iverify.add_argument("--key-id", action="append", metavar="HEX",
                          help="pin a --public-key to its SHA-256 fingerprint (64 hex digits, obtained out "
                          "of band); a key file with another fingerprint is refused; repeatable")
    iverify.add_argument("--db", help=f"target database (default: {config.targets_db()})")
    iverify.set_defaults(func=cmd_integrity_verify)
    icheck = isub.add_parser(
        "checkpoint", help="record the verified chain head in data/integrity/",
        description="Write a new checkpoint (chain length, head and a digest of legacy "
                    "records) to data/integrity/<utc-time>-checkpoint.json. Refused (exit 4) "
                    "if the chain or an existing checkpoint does not verify: a checkpoint "
                    "never turns altered records into trusted ones. Never overwrites.")
    icheck.add_argument("--sign", action="store_true",
                        help="sign the checkpoint (Ed25519) with --key, or the only key in "
                             "data/keys/; fails, writing nothing, if no key can be used")
    icheck.add_argument("--key", metavar="FILE", help="private key to sign with (implies --sign)")
    icheck.add_argument("--allow-open-key-permissions", action="store_true",
                        help="POSIX: use a private key that other users can read")
    icheck.add_argument("--public-key", action="append", metavar="FILE",
                        help="also check existing checkpoints signed by this trusted public "
                             "key; any invalid signature refuses the new checkpoint")
    icheck.add_argument("--key-id", action="append", metavar="HEX",
                          help="pin a --public-key to its SHA-256 fingerprint (64 hex digits, obtained out "
                          "of band); a key file with another fingerprint is refused; repeatable")
    icheck.add_argument("--db", help=f"target database (default: {config.targets_db()})")
    icheck.set_defaults(func=cmd_integrity_checkpoint)

    isign = isub.add_parser(
        "sign-checkpoint", help="sign an unsigned checkpoint file (on a signing machine)",
        description="Sign a version-1 checkpoint file made by `integrity checkpoint` on the "
                    "assessment machine, writing a new signed (version-2) file. Reads no "
                    "database: the signature attests only that the key holder approved that "
                    "chain head; the assessment machine checks it against its own chain. The "
                    "private key never needs to be on the assessment machine.")
    isign.add_argument("file", help="unsigned checkpoint file")
    isign.add_argument("--output", required=True, metavar="FILE", help="new file to write")
    isign.add_argument("--key", metavar="FILE",
                       help="private key (default: the only key in data/keys/)")
    isign.add_argument("--allow-open-key-permissions", action="store_true",
                       help="POSIX: use a private key that other users can read")
    isign.set_defaults(func=cmd_sign_checkpoint)

    ikey = isub.add_parser(
        "key", help="checkpoint signing keys (Ed25519; needs the 'signing' extra)",
        description="A signature shows only that a checkpoint was signed by the private key "
                    "matching a public key. Verifiers trust only the public keys they are "
                    "given (--public-key); keep an exported copy away from this computer. The "
                    "private key is never printed.")
    ksub = ikey.add_subparsers(dest="key_command", required=True)
    kgen = ksub.add_parser("generate", help="create a new key pair (never overwrites)")
    kgen.add_argument("--dir", help="where to write it (default: data/keys/; never inside "
                                    "data/evidence/ or data/reports/)")
    kgen.set_defaults(func=cmd_key_generate)
    kimp = ksub.add_parser(
        "import-public", help="check an external public key against its fingerprint and keep it",
        description="On the assessment machine: check a public key file received from the "
                    "signing machine against the key ID (fingerprint) obtained out of band, "
                    "and keep a copy (default data/trust/). Refused unless the fingerprint "
                    "matches exactly. The copy is not trusted automatically: pass it with "
                    "--public-key and --key-id. No private key is needed or accepted.")
    kimp.add_argument("file", help="the public key file (PEM)")
    kimp.add_argument("--key-id", required=True, metavar="HEX",
                      help="expected SHA-256 fingerprint (64 hex digits)")
    kimp.add_argument("--output", metavar="FILE", help="new file to write (default: "
                                                       "data/trust/ed25519-<id>.pub)")
    kimp.set_defaults(func=cmd_key_import_public)
    kexp = ksub.add_parser("export-public", help="write or print the public key and its ID")
    kexp.add_argument("--key", metavar="FILE",
                      help="private key (default: the only key in data/keys/)")
    kexp.add_argument("--output", metavar="FILE", help="new file to write (default: stdout)")
    kexp.add_argument("--allow-open-key-permissions", action="store_true",
                      help="POSIX: use a private key that other users can read")
    kexp.set_defaults(func=cmd_key_export_public)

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
    p.add_argument("--model", default="", help="bind to this adb model (as in `device list`)")
    p.add_argument("--product", default="", help="bind to this adb product")
    p.add_argument("--from-adb", action="store_true",
                   help="bind to the model/product adb reports for the connected device "
                        "(reads `adb devices -l` only; still enrolls as PENDING)")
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

    p = tsub.add_parser("scope", parents=[common, confirm],
                        help="change a target's operations/scope statement (asks to confirm)",
                        description="Replace the operations in scope and/or the scope "
                                    "statement. Authorization status and expiry are unchanged.")
    p.add_argument("target_id", help="target ID, e.g. T001")
    p.add_argument("--operations",
                   help=f"new comma-separated operations ('' for none): {OPERATIONS}")
    p.add_argument("--statement", help="new scope statement")
    p.set_defaults(target_func=cmd_target_scope)

    p = tsub.add_parser("check", parents=[common, as_json],
                        help="run the authorization gate for a target",
                        description="Exit 0 if the operation (or, without --operation, any "
                                    "operation) is authorized, 3 if denied.")
    p.add_argument("target_id", help="target ID, e.g. T001")
    p.add_argument("--operation", help=f"one of: {OPERATIONS} (default: check all)")
    p.add_argument("--connected", action="store_true",
                   help="also verify the device adb sees under the target's serial matches "
                        "its enrolled model/product")
    p.set_defaults(target_func=cmd_target_check)

    p = tsub.add_parser("audit", parents=[common, as_json], help="show the audit log")
    p.add_argument("target_id", nargs="?", help="only entries for this target ID")
    p.add_argument("--limit", type=int, default=50, help="most recent N entries (default 50)")
    p.set_defaults(target_func=cmd_target_audit)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
