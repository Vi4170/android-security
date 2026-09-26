# Architecture

All code lives under `src/android_security_lab/`. Each package has one job.

| Package         | Role                                                          | Status      |
|-----------------|---------------------------------------------------------------|-------------|
| `device`        | Locate adb, discover devices, parse adb output                | implemented |
| `authorization` | Target enrollment, authorization state, scope, gate, audit    | implemented |
| `config`        | Paths and defaults (data directory)                           | implemented |
| `acquisition`   | Read-only collection: device info, package inventory          | partial     |
| `evidence`      | Evidence records: canonical JSON, SHA-256, local JSON files   | partial     |
| `analysis`      | Static/dynamic analysis modules                               | placeholder |
| `reporting`     | Structured assessment reports                                 | placeholder |
| `cli.py`        | argparse front end (`python -m android_security_lab ...`)     | implemented |

## Principles

- **Parsers are pure functions.** adb output is parsed without running adb, so
  parsers can be tested against recorded output with no device attached.
- **The adb boundary is narrow.** adb is only called with fixed argument lists,
  never through a shell and never with user-supplied commands, and always
  with a timeout. `device.adb.run_adb` has exactly two callers, device
  discovery and `DeviceSession`, and `tests/test_boundaries.py` fails if any
  other module runs adb or starts a process.
- **Authorization comes first, and the device is part of it.** A module that
  touches a device gets a `DeviceSession` from
  `authorization.session.open_device_session(store, target_id, operation)`.
  A session cannot be created any other way. `open_device_session()` looks up
  the device connected under the target's serial and runs the gate with
  `require_device=True`, so the module cannot leave the device out. The
  session exposes only allowlisted commands: `getprop <key>` for the keys in
  `ALLOWED_GETPROPS` (for `device_info` only), and the two fixed `pm list
  packages` listings in `PM_LISTS` (for `package_enumeration` only). Its
  internal runner also refuses any command line that is not in that frozen
  allowlist. It expires after 2
  minutes, and never outlives the authorization. A new kind of device command
  means adding a reviewed method to `DeviceSession`. Intrusive steps will also
  need explicit confirmation.
- **Discovered device != authorized target.** `device list` only reports
  whether a serial is enrolled; it never creates or authorizes a target.
- **Evidence stays local.** `data/` is git-ignored.

## Authorization model

`authorization/store.py` keeps targets in SQLite (`data/targets.sqlite`). The
schema is versioned with `PRAGMA user_version`, and migrations are append-only.

```
add --> pending --authorize--> authorized --(expires_at passes)--> expired
                                   ^                                  |
                                   +------ authorize (renew) ---------+
pending | authorized | expired --revoke--> revoked (final; re-enroll as a new target)
```

- Authorizing needs an expiry no more than 365 days away and at least one
  operation. The CLI asks you to type the target ID to confirm.
- All times are stored in UTC. Times without a timezone are rejected.
- Only one enrollment per serial can be active at a time (a partial unique
  index). Revoked rows stay in the table as history.
- `target scope` replaces a target's operations or scope statement without
  changing its status or expiry, and asks for confirmation.
- **Identity binding** (schema v2): a target can store the adb `model` and
  `product` it was enrolled with. Modules that act on a connected device must
  pass it as `authorize_operation(..., device=device)`. The gate then denies a
  mismatched serial, model or product, and treats a missing property as a
  mismatch. This protects against the wrong device being connected, not
  against a device that deliberately reports false values.
- **Device operations** (`open_device_session`) are denied unless the target
  is authorized, unexpired, and has the operation in scope; exactly one
  connected device reports the target's serial and is in the `device` state;
  the target has an enrolled model and product; and the device's model and
  product match them. adb is not contacted at all unless the target's status
  is `authorized`. The binding catches the wrong device being connected. It
  does not stop a device that deliberately reports false values, and the
  build fingerprint is collected as evidence only.
- `audit_log` is append-only: triggers reject UPDATE and DELETE. Values
  supplied by the caller are escaped before they are logged. Cancelled
  confirmations are logged with result `cancelled`.

## Evidence

`evidence.Evidence` holds a JSON record and the SHA-256 of its canonical
form: sorted keys, no whitespace, ASCII escapes. The same record always
produces the same hash, whatever order its keys are in and whichever
platform wrote it. `save()` writes
`data/evidence/<target>/<utc-time>-<kind>.json` with exclusive create, so a
file is never overwritten. A device-info record contains:

- the target ID and collection time (UTC);
- the status (`complete`, `partial` or `inconsistent`);
- the enrolled and observed identity;
- the raw properties, each keyed by its getprop name;
- any problems (missing or malformed values) and warnings;
- the exact adb argument lists that were run.

A package inventory (`kind: packages`) contains the same target, time, status
and identity fields, a summary of counts, one record per package (name,
`system`/`third_party`, APK path, version code or null) sorted by name, the
`problems` found (malformed lines with escaped excerpts, duplicates,
conflicts, and no system packages being reported), and the adb commands that
were run. Later stages should read package data from this evidence rather than
calling adb.

Device output is untrusted: values that are multi-line, contain control
characters, or are longer than 256 characters are recorded as `malformed`
rather than stored. Every collection, including failed ones, is written to
the audit log with its hash.
