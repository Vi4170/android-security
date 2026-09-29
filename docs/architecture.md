# Architecture

All code lives under `src/android_security_lab/`. Each package has one job.

| Package         | Role                                                          | Status      |
|-----------------|---------------------------------------------------------------|-------------|
| `device`        | Locate adb, discover devices, parse adb output                | implemented |
| `authorization` | Target enrollment, authorization state, scope, gate, audit    | implemented |
| `config`        | Paths and defaults (data directory)                           | implemented |
| `acquisition`   | Read-only collection: device info, package inventory, APKs    | partial     |
| `evidence`      | Evidence records: canonical JSON, SHA-256, local JSON files   | partial     |
| `analysis`      | Offline static analysis (APK manifest, resource-table names)  | partial     |
| `reporting`     | Offline reports from saved, re-verified evidence (MD/HTML)    | implemented |
| `integrity`     | Audit hash chain, checkpoints, offline verification           | implemented |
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
  packages` listings in `PM_LISTS` (for `package_enumeration` only), and
  `pull_apk(package)` (for `apk_analysis` only), which takes a package name
  rather than a path and pulls only the APK path recorded for it in a trusted
  inventory (`authorization/inventory.py`). Its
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

An APK analysis (`kind: apk-analysis`) records the target, package, time,
status and identity, the inventory it relied on (file, hash, time and the
package record), the remote path, local path, SHA-256 and size of the APK,
the ZIP facts, and the manifest, permissions, components, flags, warnings,
errors and commands. The pulled APK is kept next to it, with the same
timestamp and exclusive create.

**Package in inventory != arbitrary file path.** `authorization/inventory.py`
trusts only the newest `packages` evidence for the target, and only if its
hash verifies, the audit log recorded that hash, its identity matches, and it
is at most 24 hours old. `apk_path_problem()` then limits the path to `.apk`
files under the system and app install directories. The session checks the
path again before running `adb pull`, which uses adb's file-transfer protocol
rather than the device shell.

**Resource ID -> table -> name, or explicitly unresolved.**
`analysis/resources.py` takes bytes only. It reads the package and type chunks
of `resources.arsc` and their type and key string pools. It supports dense,
16-bit and sparse entry tables and compact entries, and refuses other type
flags. It checks every offset and count against the enclosing chunk, and caps
the number of packages, strings per pool, decoded text, named entries and
entry slots visited. An ID that the table doesn't name, or names differently
in different configurations, is reported unresolved, never guessed. For `xml` resources, the table also records the entry's string value,
which is an index into the global value pool naming the resource's file. That
string is decoded only when needed, and at most 4 KiB.

**APK resource -> APK ZIP member -> bounded parser.** The manifest-analysis
module (`analysis/manifest.py`) looks up each resolved `@xml` reference's
files by exact name in this APK's ZIP index. Unsafe names are refused before
any lookup, and each file is read into memory with its own limit and a shared
total. Files are hashed, and binary XML is parsed with the manifest's parser
(which also has element, depth, attribute and decode limits). No host path is
ever built, and nothing is extracted.

APK analysis evidence is schema 3. Schema 2 added `resources` (the table
status and every reference's result). Schema 3 adds `xml_resources`: for each
reference, its status, errors and files (member, size, SHA-256, format,
status, root element, element count, warnings and errors).

**Static rule != data access.** `analysis/backup_rules.py` is pure. It
receives the tree the manifest-analysis module already parsed, recognizes
`<full-backup-content>` and `<data-extraction-rules>` by root element only,
and reports each rule as declared (`declared`, `not_declared`, or `unknown`
for an unresolved reference). Its lists are capped: 1,000 rules, 100
unsupported elements, 16 sections. It never fills in defaults, infers
behavior or issues a verdict. Evidence schema 4 adds `purpose` and
`configuration` to each XML file result, and `referenced_by` to each XML
resource.

**Configuration != connection, and != a verdict.**
`analysis/network_security.py` is pure, like `backup_rules.py`. It receives
the parsed tree, plus a resolver backed by the resource table for `@0x...`
certificate sources. It recognizes `<network-security-config>` by its root
element, walks nested `domain-config` elements with an explicit stack, and
reports declarations with `declared`, `not_declared` or `unknown`.
Inheritance is recorded as `inherits_from`, and never merged into the
declared values. It stores no pin values, loads no certificates, and makes
no connections. The binary XML parser now keeps element text, capped at
MAX_TEXT per document. Evidence schema 5 adds this configuration and uses
the `not_declared` spelling everywhere. Schema 6 adds `integrity`: `null`, or
the integrity policy the acquisition passed (see `integrity/policy.py` below).
Reports render schemas 5 and 6.

**APK analysis != APK execution.** `analysis/manifest.py` reads one bounded
ZIP member into memory and decodes it with a bounds-checked AXML parser.
`tests/test_boundaries.py` fails if any module extracts archives,
dynamically imports or evaluates code, or runs `adb pull` outside
`authorization/session.py`.

**Report != device access.** `reporting/` turns saved evidence into one
report in this order:

```
data/evidence/<target>/*.json --verify.collect--> Items (hash + audit status)
    --model.build--> Report (sections of plain-text blocks)
    --render.markdown | render.to_html--> static text
```

`verify.py` reads each file as a regular file (with a size cap, and without
following symlinks). It recomputes the SHA-256 with `evidence.canonical_json`,
the same function that produced the stored hash, and looks for the
`DEVICE_INFO_COLLECTED`, `PACKAGES_ENUMERATED` or `APK_ANALYZED` audit entry
that records that hash. `model.py` is the only code that interprets evidence.
Both renderers consume the same model and escape every string. The target
database is opened with `TargetStore(path, readonly=True)` (SQLite `mode=ro`),
and `TargetStore.recorded()` reads a target without applying a due expiry.
`tests/test_boundaries.py` fails if `reporting/` imports a device,
acquisition, session or gate module, `subprocess` or `socket`. The output is
deterministic for the same evidence and report time.

**Matches the local database != cryptographically chained.** `integrity/` is
pure and offline. `TargetStore.record_audit()` appends every audit record to
a SHA-256 hash chain (schema v3 adds the columns `chain_seq`, `prev_hash` and
`record_hash`, with a unique index on `chain_seq`). It reads the last chained
row and inserts the new one in the same `BEGIN IMMEDIATE` transaction.

`integrity.verify_chain()` walks the log once. It is bounded by row count and
field length, never writes, and never repairs anything. It returns
`CHAIN_VERIFIED`, `CHAIN_BROKEN`, `LEGACY_UNCHAINED` or `UNVERIFIABLE`, and
checks every checkpoint in `data/integrity/` (or given explicitly) as a
prefix of the chain.

Rows from before schema v3 keep NULL chain values, are never back-filled, and
must come before the first chained row. `reporting.examine()` combines the
evidence-hash status (Stage 7) with the audit linkage of the matching entry
and with the `EVIDENCE_SAVED` records. It keeps them as separate properties
all the way to the rendered report.

Threat model:

- **Detected:** edits, deletions, insertions, reordering or duplication of
  audit records; edited, replaced or deleted evidence; wrong evidence-to-audit
  pairing; and, relative to a checkpoint, truncation, a rebuilt log, or
  changed legacy records.
- **Not detected:** correctly chained records appended by someone with write
  access (there is no key, so signing is future work); a machine controlled
  by the attacker; and rollback to an older consistent state, except against
  a checkpoint copy kept elsewhere.

**Signed != trusted.** `integrity/signing.py` loads the optional `cryptography`
package lazily. It handles Ed25519 keys (PEM files, bounded, symlinks
refused) and computes `key_id` as the SHA-256 of the raw public key.
`write_checkpoint(..., signer)` writes version 2, which signs
`canonical_json(payload)` with `payload` being everything except
`checkpoint_sha256` and `signature`.

`verify_chain(..., public_keys)` checks signatures only against the keys it is
given. It reports `SIGNATURE_VERIFIED`, `SIGNED_UNTRUSTED`,
`SIGNATURE_INVALID`, `UNSIGNED` or `UNVERIFIABLE` for each checkpoint,
separately from the chain status.

Coverage has three levels: signature-verified, not signature-verified, or
none. A checkpoint with an invalid signature covers nothing. The checkpoint
parser rejects duplicate JSON fields and any field set other than the exact
version-1 or version-2 fields.

A private key stored on this computer adds nothing against someone who
controls it. The value of a signature comes from keeping the key, the public
key and newer signed checkpoints elsewhere.

**Public key on hand != trusted, and the signer need not be here.**

- `signing.trust_anchors(paths, key_ids)` is the only way the CLI builds
  trusted keys. Each file is loaded with `load_public()`, which refuses
  private keys. With `--key-id`, every file must match a pinned full
  fingerprint and every pin must be supplied. `PublicKey.pinned` records
  which applied.
- `signing.import_public()` checks a received key against its out-of-band
  fingerprint before writing a canonical copy. Nothing reads `data/trust/`
  or `data/keys/` implicitly.
- `integrity.sign_checkpoint_file()` lets a separate signing machine turn a
  version-1 checkpoint file into a version-2 one. It reuses `_read_checkpoint`
  (strict parsing) and the same `_sign`/`_seal` as `write_checkpoint`, and it
  reads no database.

Verification, and the Stage 10 gate, need only the `PublicKey`, and
`IntegrityResult`/the APK evidence record whether it was pinned. Reports list
the supplied anchors and, per checkpoint, whether it was verified with one.
This is a manually carried anchor, not PKI: no certificates, revocation or
key discovery.

**Exported != trusted.** `reporting/bundle.py` writes and reads evidence
bundles. `export()` copies the saved evidence, the APKs that have an analysis
record, and `data/integrity/` byte for byte, and writes `target.json`, the
whole audit log and export-time results. It builds a manifest sorted by path
(path, size, SHA-256, type) and a `bundle_sha256` over its `canonical_json`,
with no timestamps, so it is deterministic. It never reads keys. It creates a
new directory and removes it again if any step fails.

`verify()` never trusts the bundle. It validates the manifest (an exact field
set, one allowed shape per type, sorting and size limits) and walks the
directory, refusing links, junctions and unexpected entries. It hashes every
member, rebuilds the `Target`, and loads the audit log into an in-memory,
affinity-free SQLite table so that the unchanged `integrity.verify_chain()`
checks it against the bundled checkpoints
(`load_checkpoints(folder=...)`). `reporting.verify.collect(..., root=...)`
checks the evidence.

It then applies `integrity.policy.evaluate()`: the Stage 10 rules, factored
out of the acquisition gate so both use one implementation, with signature
coverage required only when keys are supplied or required. Finally it
cross-checks APK bytes against their analyses. Anything unexpected is
`UNVERIFIABLE`, never verified.

The whole audit log is exported because the chain is global, and hash-only
records of other targets would make splicing undetectable. The module is
under `reporting/`, so `tests/test_boundaries.py` keeps device, session, gate,
process and network code out of it.

**Authorized operation != integrity established.** `integrity/policy.py` is
the explicit APK-acquisition policy. `IntegrityPolicy(require_signed_checkpoint,
trusted_keys, checkpoints)` accepts only `signing.PublicKey` objects whose
`key_id` is the SHA-256 of their bytes. `check()` is pure and read-only. It
reuses `reporting.examine()` (`verify_chain` plus `signing.check`, the same
examination `integrity verify` uses) and adds no cryptography of its own.

It returns an `IntegrityResult`: either a pass, or one precise `Failure`
state. Any exception becomes `VERIFICATION_ERROR`, and calling it without a
requirement never passes.

`DeviceSession.pull_apk(package, *, integrity=...)` runs it after the
inventory and path checks and before creating the work directory and running
`adb pull`. It is keyword-only and takes a policy, never a path.

- A failure is audited through `record_decision()` as `AUTHORIZATION_DENIED`
  and raised as `IntegrityDenied` (a subclass of `AuthorizationDenied`,
  carrying the `IntegrityResult`).
- A pass is audited as `AUTHORIZATION_CHECK`. The session's TTL is checked
  again before the pull.

The gate verifies the chain as it stands, including the session's own
authorization record, before appending its decision. Coverage is required
only for evidence (the inventory the path came from, and all of the target's
evidence files), never for records appended after the checkpoint. So there
is no circular dependency.

It binds to the exact inventory file and hash `find_package()` used. It does
not lock the database or files, and does not protect against a whole-machine
rollback unless a newer checkpoint copy kept elsewhere is supplied.
`tests/test_boundaries.py` already confines `integrity/` to no device,
session, gate, process or network imports. `tests/test_apk_integrity.py`
covers each failure state and the ordering: authorization and inventory
failures never reach the gate, and gate failures never reach `adb pull`.

`scripts/push_state.py` classifies whether a commit can be pushed as a plain
fast-forward. It never fetches or pushes.

Device output is untrusted: values that are multi-line, contain control
characters, or are longer than 256 characters are recorded as `malformed`
rather than stored. Every collection, including failed ones, is written to
the audit log with its hash.
