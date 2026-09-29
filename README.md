# android-security-lab

A local Android security assessment platform for **authorized testing only**.
The PC is the testing workstation. Targets are Android devices you own or are
explicitly authorized to test. There is no cloud component.

## Status

It discovers devices through `adb devices -l`, keeps a local register of
enrolled targets with their authorization, scope and an audit log, and
collects read-only device information (build and identity properties), a
read-only package inventory, and offline static analysis of one inventoried
package's APK from authorized targets as hashed evidence, and writes offline
Markdown/HTML reports from that saved evidence. There is no exploitation, credential
extraction, persistence, stealth, or arbitrary command execution. Any
intrusive operation added later must require explicit user confirmation.

## Requirements

- Python 3.10+
- Android SDK platform-tools (`adb`). The tool looks for it in this order:
  `ADB_PATH`, then `PATH`, then `ANDROID_HOME`/`ANDROID_SDK_ROOT`, then the
  default SDK location.

## Usage

```sh
python -m venv .venv && .venv\Scripts\activate    # Windows
pip install -e .[dev]
python -m android_security_lab device list
python -m android_security_lab device list --json
pytest
```

Exit codes for `device list`: `0` means OK, `1` means adb failed, and `2`
means adb was not found.

### Targets and authorization

A device that adb can see is **not** a target. It becomes one only when you
enroll it, and enrolled targets start as `pending`, which means nothing may
run against them until you authorize them explicitly. Every authorization has
an expiry date and a scope (the operations it allows).

```sh
python -m android_security_lab target add --serial ABC123456 --name "My Android Tablet" \
    --scope "Security testing of this device and its installed applications." \
    --operations device_info,package_enumeration --from-adb
python -m android_security_lab target authorize T001 --days 30   # type T001 to confirm
python -m android_security_lab target check T001 --operation device_info --connected
python -m android_security_lab target scope T001 --operations device_info   # asks to confirm
python -m android_security_lab target revoke T001 --reason "engagement ended"
python -m android_security_lab target list | show T001 | audit T001
```

`--from-adb` binds the target to the model and product that `adb devices -l`
reports for the device. You can also give them yourself with `--model` and
`--product`. Once a target is bound, the gate refuses any connected device
whose serial, model or product doesn't match. This catches a wrong device
being plugged in, but it is not proof of identity: a hostile device can
report any value it likes.

The possible states are `pending`, `authorized`, `expired` (set automatically
once the expiry time passes) and `revoked` (permanent: to test the device
again, enroll it as a new target). The operations a scope can include are
`device_info`, `package_enumeration`, `apk_analysis`, `evidence_acquisition`,
`runtime_analysis` and `network_analysis`. Authorization lasts at most 365
days. `target check` exits with `0` when authorized and `3` when denied.

Data is stored in `data/targets.sqlite` (git-ignored). To use a different
location, set `ANDROID_SECURITY_LAB_DATA` or pass `--db PATH`.

### Device information

```sh
python -m android_security_lab device info T001            # or: device info --serial ABC123456
python -m android_security_lab device info T001 --json --no-save
```

This only runs `adb devices -l` and `adb -s <serial> shell getprop <key>`,
and only for a fixed list of properties: model, product (`ro.product.name`),
device, manufacturer, Android release, SDK, build ID, build fingerprint and
security patch level. Nothing is collected unless all of the following hold:

- the target is authorized, unexpired, and has `device_info` in its scope;
- a device with the target's serial is connected and ready; and
- the target has an enrolled model and product, and the device matches them.

**What is used for matching:** serial, model and product, as `adb devices -l`
reports them. **What is only collected:** everything else, including the
build fingerprint, which is recorded as evidence and never used to decide
whether an operation is allowed. None of these values proves identity,
because a device can report whatever it likes.

Each collection is saved to `data/evidence/<target>/<utc-time>-device-info.json`
along with the SHA-256 of its canonical JSON. The hash is also written to the
audit log. Exit codes: `0` means collected, `1` means an error, or that
getprop disagreed with the identity adb reported (the evidence is still
saved), `2` means adb was not found, and `3` means denied (nothing collected).

### Package inventory

```sh
python -m android_security_lab package list T001            # or: package list --serial ABC123456
python -m android_security_lab package list T001 --json --no-save
```

This needs `package_enumeration` in the target's scope (a target authorized
only for `device_info` is denied), plus the same device checks as `device
info`. It runs only `adb devices -l` and two fixed, read-only listings:

    adb -s <serial> shell pm list packages -f --show-versioncode -s   # system
    adb -s <serial> shell pm list packages -f --show-versioncode -3   # third_party

Each package is recorded with its name, its type (`system` or `third_party`,
meaning whichever listing reported it; third-party means not flagged as system
and is usually user-installed), its APK path, and its version code (`null` if pm
does not report one). Output lines that are malformed, too long or contain
control characters, and duplicate or conflicting records, are listed under
`problems` with an escaped excerpt. They are never dropped silently, and they
make the status `partial`. Nothing on the device is changed.

Each inventory is saved to `data/evidence/<target>/<utc-time>-packages.json`
along with the SHA-256 of its canonical JSON, and the hash and counts (not
package names) go to the audit log. Exit codes: `0` means collected (check the
`WARNING` lines), `1` means an error, `2` means adb was not found, and `3` means
denied. Limitations: only the current Android user is covered, only the base
APK path is shown for split APKs, and `--show-versioncode` requires Android 9
or later.

### APK static analysis

```sh
python -m android_security_lab package list T001                 # inventory first
python -m android_security_lab apk analyze T001 com.example.app
python -m android_security_lab apk analyze T001 com.example.app --json --no-save
```

This needs `apk_analysis` in the target's scope. It is never granted
automatically, and `package_enumeration` does not imply it. The device checks
are the same as `device info`. **You name a package, never a path.** The APK
path is taken from the target's newest package inventory, and it is used only
if all of the following hold:

- the inventory's hash verifies, and the append-only audit log recorded that
  hash when the inventory was collected (so a hand-written file is refused);
- it was collected from the same enrolled and observed device identity;
- it is at most 24 hours old;
- the package appears exactly once, with no conflicting record;
- the path is a plain absolute `.apk` path under `/system/`, `/system_ext/`,
  `/product/`, `/vendor/`, `/odm/`, `/oem/`, `/apex/` or `/data/app/`, with no
  `.` or `..` segments. `/data/data`, `/data/user`, `/sdcard` and `/storage` are
  never permitted.

An older inventory is never used in place of a newer one that is invalid or
stale. The only new device command is `adb -s <serial> pull <that path>
<private work dir>/base.apk`. The pulled file must be a regular file of 1 byte
to 512 MiB. It is hashed (SHA-256) and saved as
`data/evidence/<target>/<utc-time>-apk-analysis.apk`. The device's file name is
never used.

The analysis is local and uses only the standard library. Only
`AndroidManifest.xml` (up to 4 MiB), `resources.arsc` (up to 64 MiB) and the
XML files named for referenced `@xml` resources (see below) are decompressed,
into memory. Nothing is
extracted to disk, and no code, native library or resource from the APK is
loaded or run. The manifest is decoded by a bounds-checked parser for
Android's binary XML format. The following are refused rather than guessed
at: an APK that is not a readable ZIP, one with no manifest or more than one
`AndroidManifest.xml`, a manifest that is malformed, a ZIP with more than
100,000 entries, and a string table that decodes to too much data.

The report covers:

- the manifest package, version, and minimum, target and maximum SDK;
- the requested permissions, as declared (none are labelled dangerous);
- activities (including aliases), services, receivers and providers, each with
  its exported state and why (`explicit`, or the platform default: whether it
  has an intent-filter, or for providers the target SDK);
- the `debuggable`, `allowBackup`, `fullBackupContent` and
  `dataExtractionRules` values as declared on `<application>`. `null` means not
  declared, so the platform default applies. A resource reference is shown as
  `@0x...` because `resources.arsc` is not resolved.

**Resource references.** If the APK has a `resources.arsc`, each `@0x...`
value found in the results is looked up in it and recorded under `resources`:

- `resolved`: the package, type and name are given, for example
  `@0x7f020000 -> @xml/data_extraction_rules`;
- `unresolved`: the ID isn't in the table (every framework `@0x01...` ID, for
  example), the table names it inconsistently across configurations, or the
  table is missing or couldn't be used;
- `invalid`: the ID itself is malformed (for example, type 0).

Names are only ever read from the table, never guessed. Raw values stay
unchanged in `flags`, and the CLI shows `@xml/name (@0x...)` or
`@0x... (unresolved)`.

The table is read in a bounded way (see `analysis/resources.py` for the
limits). A table that is malformed, oversized or duplicated is marked
`failed` with a warning, and the rest of the analysis carries on.

**Referenced XML resources.** Each resolved `@xml/...` reference is looked up
through the resource table. The table records the file inside the APK that
holds the resource (for example `res/xml/data_extraction_rules.xml`, or an
obfuscated name), with one file per configuration and at most 8.

That name is used only as an exact key into this APK's ZIP index. It never
becomes a host path, and nothing is extracted. Names that are absolute,
contain `..`, backslashes, a drive letter or control characters, or are
longer than 1024 characters are refused before any lookup.

Each file is read into memory: at most 1 MiB each, 8 MiB across all files,
and 32 resources. Its SHA-256 is recorded, and Android binary XML is parsed by
the same bounded parser as the manifest (at most 50,000 elements, a depth of
64, and 1,024 attributes per element). Text XML and other data are hashed but
reported `unsupported`, not parsed.

Each resource gets one of these statuses:

- `complete`;
- `missing`: the table gives no file, or the member isn't in the APK;
- `malformed`: an unsafe or duplicated name, a limit exceeded, or a parse
  error;
- `unsupported`: not binary XML.

Any status other than `complete` adds a warning. Only the structure is
recorded (root element and element count) for other files.

**Backup and data-extraction rules.** A parsed file is interpreted only if
its root element identifies it:

- `<full-backup-content>` becomes `backup-rules`, with one section;
- `<data-extraction-rules>` becomes `data-extraction-rules`, with its
  `cloud-backup` and `device-transfer` sections kept separate and in order.

Any other root gets purpose `unknown` and is not interpreted. Each resource
also lists the `<application>` attributes that reference it. If a file's
structure doesn't match the attribute that references it, that is reported
as a warning.

Every `<include>`/`<exclude>` is reported exactly as declared. `domain` and
`path` each carry a `source`:

- `declared`;
- `not_declared` when the attribute is absent;
- `unknown` for an unresolved `@0x...` reference, with the raw value kept.

Other attributes (such as `requireFlags`) and section attributes (such as
`disableIfNoEncryptionCapabilities`) are kept verbatim. The following are
flagged, never dropped, and make the configuration `partial`:

- a missing or non-string `domain`, or a non-string `path`;
- an unrecognized domain value or attribute;
- unexpected nested elements;
- duplicate rules, or the same domain and path both included and excluded;
- repeated sections;
- unsupported elements, which are recorded along with their parent.

Up to 1,000 rules, 100 unsupported elements and 16 sections are recorded;
anything beyond is counted. No defaults are filled in, and nothing is
inferred or judged. A rule is a declaration in the APK, not evidence that any
data is or isn't backed up or accessible.

**Network security configuration.** `android:networkSecurityConfig` is now
one of the reported `<application>` flags. The file it references is
interpreted only if its root element is `<network-security-config>`.

The report covers:

- `base-config`: `cleartextTrafficPermitted` and its trust anchors;
- each `domain-config`, including nested ones, with its index, parent and
  depth:
  - its domains, with the exact text and `includeSubdomains`;
  - `cleartextTrafficPermitted`;
  - its trust anchors;
  - its `pin-set`: `expiration`, and each pin's digest, whether a value is
    present, and its decoded length. The pin value itself is not stored;
- `debug-overrides`: whether it is present, and its trust anchors. This says
  nothing about whether the app is a debug build.

Each trust-anchor `<certificates src>` is classified as `system`, `user`,
`resource` or `other`, along with `overridePins`. A resource source is named
through the resource table (for example `@raw/my_ca`) or marked unresolved.
The certificate file is never read.

Every value carries `declared`, `not_declared` or `unknown`, and no platform
default is filled in. When a `domain-config` doesn't declare a setting,
`inherits_from` names where it would come from in this file (the nearest
declaring parent, or `base-config`, or null), without copying the value in.

These are recorded with their location and make the status `partial`:

- invalid booleans or dates;
- invalid or missing domains;
- a missing `src` or `digest`;
- a pin value that isn't base64;
- unrecognized digests or attributes;
- repeated sections, of which the first is used;
- unsupported elements, which are recorded along with their parent.

Up to 256 domain configs, 1,024 domains, 256 certificate sources, 1,024 pins
and 100 unsupported elements are recorded; anything beyond is counted.
Element text is capped at 64 KiB per document. Nothing is tested, connected
to, or judged.

ZIP entries with unsafe names (for example `..`, absolute paths or control
characters) are reported and never extracted. An attribute whose name claims
a known Android attribute under a different resource ID is reported, not
trusted. Nothing is labelled vulnerable.

The status is one of the following:

- `complete`;
- `partial`: there are warnings, such as a versionCode that differs from the
  inventory's;
- `inconsistent`: the manifest names a different package;
- `failed`: the APK is invalid. The evidence is still saved.

The audit log gets `APK_ACQUIRED` (with the package, APK hash and size) and
`APK_ANALYZED` (with the package and evidence hash), but never manifest
contents. Exit codes: `0` means analysed, `1` means an error, a `failed` or
`inconsistent` result, `2` means adb was not found, and `3` means denied
(including a package that isn't in the inventory).

Limitations: only the base APK is acquired (split APKs are not), APK
signatures are not verified, and only backup, data-extraction and network security configuration XML is interpreted.

### Offline reports

```sh
python -m android_security_lab report T001                    # Markdown (the default)
python -m android_security_lab report T001 --format html
python -m android_security_lab report T001 --format html --output report.html
```

A report is built only from the target's saved evidence and the target
database. No device, adb, process or network is used. The database is opened
read-only, so generating a report changes nothing, not even a due expiry. The
report is written to `data/reports/<target>/<utc-time>-report.md` (or `.html`),
or to the new file given with `--output`. A report never overwrites an
existing file and is never written inside `data/evidence/`.

Every `*.json` file in `data/evidence/<target>/` is checked first. Its record
is canonicalized exactly as when it was saved and hashed with SHA-256, and the
result is compared with the hash stored in the file and with the hash that the
append-only audit log recorded when the evidence was collected:

- `VERIFIED`: the file and the audit log agree;
- `HASH MISMATCH`: the record was changed, or the audit entry made at its
  collection time records a different hash;
- `MISSING AUDIT RECORD`: the hashes agree, but the audit log never recorded
  this one;
- `UNVERIFIABLE`: the file is unreadable or malformed, it belongs to another
  target, its kind doesn't match its name, or it was renamed away from its
  collection time. Such a file is listed but not rendered.

Evidence that failed verification is still shown, under a notice saying that
it is not verified. It is never dropped silently or rewritten.

The report contains:

- report information (generation time, evidence coverage, verification
  counts);
- the target (identity binding, recorded authorization status and scope);
- a table of every evidence file with its type, schema, collection time,
  SHA-256, audit record, status, and whether it was rendered;
- the device information;
- the package inventory;
- for each analyzed package, its newest APK analysis: the manifest,
  resources and XML resources, backup rules, data-extraction rules (with
  cloud-backup and device-transfer kept separate), and the network security
  configuration.

Each section names its source evidence file, collection time, SHA-256 and
verification status. Values are copied as recorded, keeping `declared`,
`not_declared` and `unknown`. Evidence that doesn't exist is reported as
"Not available". Nothing is judged, scored or ranked, and the report never
calls anything vulnerable or secure.

Evidence text is untrusted. Non-printable characters are shown in escaped
form, Markdown special characters are backslash-escaped, and HTML is
`html.escape`d. The HTML has no scripts and loads nothing external, and its
Content-Security-Policy allows only its own inline stylesheet (pinned by hash).
Exit codes: `0` means written (`WARNING` lines name any evidence that isn't
verified), and `1` means an error.

The report also shows each item's **audit linkage** (see below) as a
separate property. `VERIFIED` evidence whose audit entry is in a broken chain
is shown as `VERIFIED` + `CHAIN_BROKEN`, never as fully verified.

Limitations:

- `VERIFIED` means the evidence matches the local audit log, which is not an
  external signature. See "Tamper-evident integrity" for what the chain adds.
- Only the current evidence schemas are rendered (device-info 1, packages 1,
  apk-analysis 5). Older files are verified and listed, but not rendered.
- Markdown viewers may auto-link URLs or e-mail addresses that appear in
  evidence text.

### Tamper-evident integrity

```sh
python -m android_security_lab integrity verify T001
python -m android_security_lab integrity checkpoint        # then copy the file somewhere else
python -m android_security_lab integrity verify T001 --checkpoint E:\copies\20260927T...-checkpoint.json
```

This is **tamper-evident, not tamper-proof**. It makes unauthorized changes
to the local records detectable. It does not make them impossible, and it
proves nothing against someone who controls this computer.

**Hash chain.** Every audit record written from schema v3 on is chained. For
the record at position `n`:

    record_hash = SHA-256(canonical_json({"chain": 1, "seq": n, "previous_hash": h(n-1),
                  "record": {timestamp, target_ref, action, operation, result, reason}}))
    h(0) = GENESIS = SHA-256("android-security-lab/audit-chain/v1/genesis")

`canonical_json` is the evidence canonicalization (sorted keys, no
whitespace, ASCII escapes). The stored field text is hashed exactly. SQLite
row IDs are only used for ordering and are never hashed. A unique index
refuses a duplicate chain position.

**Checks.** `integrity verify` (and every `report`) walks the whole log once
and reports one of four statuses:

- `CHAIN_VERIFIED`;
- `CHAIN_BROKEN`: a record, its position or its previous hash was changed, a
  record was deleted, inserted, duplicated or reordered, an unchained record
  appears after the chain started, or a checkpoint disagrees;
- `LEGACY_UNCHAINED`: only records written before the chain existed;
- `UNVERIFIABLE`: more than 100,000 records.

Fields are read at most 4,096 characters at a time. Nothing is ever repaired
or rewritten. A broken chain stays broken, and new records keep chaining
after it.

**Evidence linkage.** A report and `integrity verify` show two separate
properties for each evidence file:

- the **evidence hash** (`VERIFIED`, `HASH MISMATCH`, `MISSING AUDIT RECORD`
  or `UNVERIFIABLE`);
- the **audit linkage** of the audit entry that recorded it (`CHAIN_VERIFIED`,
  `CHAIN_BROKEN`, `LEGACY_UNCHAINED` or `UNVERIFIABLE`), together with whether
  a checkpoint covers that entry.

Saving evidence through the CLI also chains an `EVIDENCE_SAVED` record (the
file and its SHA-256). A saved file that later disappears, or is replaced by
another file, is reported.

**Legacy records.** Upgrading to schema v3 adds the chain columns and leaves
existing records exactly as they were. They are never back-filled, and they
stay `LEGACY_UNCHAINED`, which means they match the local database only.
They must all come before the first chained record.

**Checkpoints.** `integrity checkpoint` writes
`data/integrity/<utc-time>-checkpoint.json` and never overwrites. The
checkpoint holds its format and version, the genesis value, the chain length
and head, the number of legacy records and a digest of them, and its creation
time, all sealed with `checkpoint_sha256`.

It is kept beside `data/evidence/` and `data/reports/`, not inside either,
so replacing evidence doesn't replace the reference. Every checkpoint must
still match the chain up to its own length, so a stale checkpoint still
checks everything it covers. A checkpoint is refused if the chain or an
existing checkpoint doesn't verify, so altered records are never blessed.
Exit codes: `0` means no integrity problems (legacy records are reported, but
not counted as problems), `1` means an error, and `4` means integrity
problems were found.

What this detects:

- evidence that was edited, replaced or deleted;
- audit records that were edited, deleted, inserted, reordered or
  duplicated;
- an evidence file paired with the wrong audit entry;
- relative to a checkpoint, records deleted from the end of the log, a log
  rebuilt from scratch, or legacy records changed.

What it does **not** protect against:

- **Appended records.** The chain has no secret key, so anyone who can write
  the database can append new, correctly chained records. The report marks
  entries appended after the newest checkpoint as "not covered by any
  checkpoint".
- **A fully compromised machine.** Someone who controls this computer can
  rewrite the database, the evidence and the local checkpoints together.
- **Rollback.** Replacing everything with an older state that is fully
  consistent goes unnoticed.

Only a checkpoint copy kept somewhere else (`--checkpoint FILE`) can reveal
the last two. A local checkpoint is not an external trust anchor.

### Signed checkpoints (optional)

```sh
pip install -e .[signing]                                  # Ed25519 via the `cryptography` package
python -m android_security_lab integrity key generate      # data/keys/ed25519-<id>.key + .pub
python -m android_security_lab integrity key export-public --output E:\keys\lab.pub
python -m android_security_lab integrity checkpoint --sign # or --key E:\keys\lab.key
python -m android_security_lab integrity verify T001 --public-key E:\keys\lab.pub --require-signature
python -m android_security_lab report T001 --public-key E:\keys\lab.pub
```

The standard library has no public-key signatures, so signing uses the
optional `cryptography` package (Ed25519). Everything else works without it.
Signing commands fail closed when it is missing: nothing is written, not even
an unsigned checkpoint.

**What a signature means.** A verified signature shows only that the
checkpoint was signed by the private key matching a public key you supplied.
It does not show who holds that key, that this computer is trustworthy, that
the device is genuine, or that any evidence is true.

Nothing is trusted by default. Only public keys passed with `--public-key`
count, and a key found in `data/keys/` is never trusted just because it is
there. Each checkpoint gets one of these signature statuses, reported
separately from the chain status:

- `SIGNATURE_VERIFIED`;
- `SIGNED_UNTRUSTED`: no matching public key was supplied, including a key ID
  mismatch;
- `SIGNATURE_INVALID`: the checkpoint covers nothing, is counted as an
  integrity problem (exit `4`), and blocks new checkpoints;
- `UNSIGNED`: a version-1 checkpoint;
- `UNVERIFIABLE`: `cryptography` is missing.

`--require-signature` fails unless every evidence entry is covered by a
checkpoint whose signature verified. This closes the Stage 8 gap of appended
records for everything before the newest signed checkpoint.

**Format.** Version-2 checkpoints add `key_id`, `signature_algorithm`
(`ed25519`) and `signature` to the version-1 fields. The signature is
Ed25519 over `canonical_json` of every field except `checkpoint_sha256` and
`signature`: the format, version, chain length and head, legacy digest,
creation time, key ID and algorithm.

`key_id` is the SHA-256 of the raw 32-byte public key. It identifies a key,
not a person. Version-1 checkpoints still verify unchanged. Parsing is
strict. The following are refused:

- duplicate JSON fields;
- unexpected or missing fields;
- other versions or algorithms;
- non-canonical base64;
- signatures that aren't 64 bytes.

Size limits: key files 4 KiB, checkpoints 64 KiB, signatures 128 characters.
Symlinked files are refused. Signing never writes to the audit chain.

**Keys.** The private key is written as an unencrypted PKCS#8 PEM file (mode
0600, never overwritten), and the public key as a SubjectPublicKeyInfo PEM
file. The private key is never printed, logged, audited or reported. On
POSIX, a private key that other users can read is refused unless
`--allow-open-key-permissions` is given. On Windows the tool does not
restrict or check file access, so keep the key in a folder only you can read.

`*.key` and `data/` are git-ignored, and keys are refused inside
`data/evidence/` or `data/reports/`.

**Rotation.** Generate a new key and it gets a new file and a new key ID; it
never replaces the old one. Old checkpoints keep verifying with the old public
key, and never with the new one. You choose which public keys to pass.

Limitations:

- **A private key kept on this computer** can be used by anyone who controls
  this computer to sign forged checkpoints. Keep it elsewhere, for example
  with `integrity key generate --dir E:\keys` and `--key E:\keys\...`, and
  verify with a public key kept elsewhere too.
- **Rollback** to an older, correctly signed state is only revealed by a
  newer signed checkpoint copy kept elsewhere (`--checkpoint FILE`).
- **Signing adds evidence of tampering, not prevention.** It is not
  tamper-proof.

### External trust anchor (signing on another machine)

The private key does not need to be on the assessment machine. The
assessment machine needs only the public key and its fingerprint (key ID).

```sh
# signing machine (the private key never leaves it)
python -m android_security_lab integrity key generate --dir E:\keys
python -m android_security_lab integrity key export-public --key E:\keys\ed25519-<id>.key --output F:\lab.pub
#   note the printed Key ID and carry it separately (paper, phone, a second channel)

# assessment machine: checkpoint the audit chain, unsigned
python -m android_security_lab integrity checkpoint
#   copy data\integrity\<time>-checkpoint.json to F:\unsigned.json

# signing machine: sign that file (it reads no database)
python -m android_security_lab integrity sign-checkpoint F:\unsigned.json --key E:\keys\ed25519-<id>.key --output F:\signed.json

# assessment machine: import the public key against its fingerprint, bring the signed checkpoint back
python -m android_security_lab integrity key import-public F:\lab.pub --key-id <64-hex key ID>
copy F:\signed.json data\integrity\<time>-checkpoint-signed.json
python -m android_security_lab integrity verify T001 --public-key data\trust\ed25519-<id>.pub --key-id <key ID> --require-signature
python -m android_security_lab apk analyze T001 com.example.app --require-signed-integrity --public-key data\trust\ed25519-<id>.pub --key-id <key ID>
python -m android_security_lab report T001 --public-key data\trust\ed25519-<id>.pub --key-id <key ID>
```

**Fingerprint pinning.** `--key-id` pins each `--public-key` to its full
SHA-256 fingerprint: 64 hex digits, the same `key_id` as Stage 9, computed
from the raw key rather than the file's bytes. It works on `integrity verify`,
`integrity checkpoint`, `report` and `apk analyze`. When given, every key file
must match one of the pinned IDs and every pinned ID must be supplied, or the
command stops before any device or database access.

A swapped or modified public key file is therefore refused outright, rather
than quietly becoming the anchor. Without `--key-id` the old behaviour
remains: the key is trusted as given and reported as "not pinned".

**Import.** `integrity key import-public FILE --key-id ID` refuses a key whose
fingerprint differs, and refuses a private key. It writes a canonical copy
(default `data/trust/`, never overwriting, never into `data/evidence/` or
`data/reports/`). An imported key is **not** trusted automatically: nothing in
`data/trust/` or `data/keys/` is ever loaded unless you name it with
`--public-key`.

**Signing elsewhere.** `integrity sign-checkpoint` accepts only a
well-formed, self-consistent version-1 checkpoint, and turns it into the
Stage 9 version-2 format (same fields, same Ed25519 signature). It does not
read the audit log, so the signature means "the key holder approved this
chain head". The assessment machine still checks the signed checkpoint
against its own chain, so a checkpoint forged before signing is a
`CHECKPOINT_MISMATCH`.

**Reports** list the trust anchors supplied (key ID, whether the fingerprint
was pinned, the file). For each checkpoint they show whether it was "verified
with the supplied trust anchor", was "supplied, but the signature did not
verify", or had its key "not supplied". Gated APK evidence records
`key_fingerprint_pinned`.

**Limitations.** The trust anchor is only as good as the channel the key ID
came through. The signing machine signs what it is given, and does not
re-verify the log. Rollback is still revealed only by a newer signed
checkpoint copy kept off the assessment machine (`--checkpoint`). There are
no certificates, revocation, key servers or expiry: rotation means passing a
different `--public-key`/`--key-id`.

### Portable evidence bundles

```sh
python -m android_security_lab bundle export T001 --output E:\T001-bundle
#   prints the bundle SHA-256: record it somewhere else
python -m android_security_lab bundle verify E:\T001-bundle --public-key lab.pub --key-id <key ID> --expect-sha256 <bundle SHA-256>
```

`bundle export` packages one target's saved evidence, so that another machine
can check it offline with only this project, the bundle and a public key. No
database, device, adb, private key or network is needed there. Nothing is
collected from a device.

The bundle is a new directory, never merged or overwritten, containing:

| File | Contents |
| --- | --- |
| `bundle.json` | the manifest: format and version, target ID, every other file's path, size, SHA-256 and type (sorted by path), and `bundle_sha256` = SHA-256 of the canonical manifest |
| `target.json` | the target as recorded |
| `audit/audit-log.json` | the **whole** audit log, with every hash-chain column |
| `evidence/<target>/*.json` | the saved evidence, byte for byte |
| `evidence/<target>/*-apk-analysis.apk` | each pulled APK whose analysis record is bundled |
| `integrity/*.json` | the checkpoints, byte for byte |
| `verification.json` | export-time results, informational only; `verify` recomputes everything |

No key, trust store, report, work file or unknown file is ever included.
Files in the evidence directory that are not saved evidence are listed as
"not bundled". No export time is recorded, so the same evidence state always
produces the same manifest and `bundle_sha256`.

The whole audit log is included because the hash chain runs over all
targets. A record can only be checked against the one before it by
re-hashing its content. Omitting other targets' records, or replacing them
with hashes, would let an altered record be spliced in without breaking the
chain. So a bundle does carry other targets' audit records (actions, results,
reasons), though none of their evidence.

`bundle verify` checks, in order:

1. the structure;
2. the manifest and its `bundle_sha256` (and `--expect-sha256`, if given);
3. every file's size and SHA-256;
4. the target's consistency;
5. the audit chain and checkpoints;
6. each evidence file's hash and audit record;
7. each APK against the SHA-256 in its analysis;
8. with `--public-key` (optionally pinned with `--key-id`) or
   `--require-signature`, that all evidence is covered by a checkpoint signed
   by a supplied key.

The checks reuse the Stage 8–11 code and the Stage 10 policy rules.

| Result | Meaning | Exit |
| --- | --- | --- |
| `SIGNATURE_VERIFIED` | all of the above, and all evidence is under a checkpoint verified with a supplied key | 0 |
| `VERIFIED` | internally consistent, but no key was supplied, so it shows consistency only (said explicitly) | 0 |
| `UNVERIFIED` | a required signature or coverage is not established (no key, unsigned, untrusted or wrong key, not covered), or evidence has no audit record | 4 |
| `HASH MISMATCH` | a file differs from the manifest, a listed file is missing, evidence differs from its recorded hash, an APK differs from its analysis, or the bundle SHA-256 is not the expected one | 4 |
| `CHAIN_BROKEN` | the audit chain does not verify | 4 |
| `CHECKPOINT_MISMATCH` | a checkpoint disagrees with the bundled log (truncated, rebuilt, rolled back) | 4 |
| `SIGNATURE_INVALID` | a checkpoint's signature fails under a supplied key | 4 |
| `UNVERIFIABLE` | malformed or unexpected content, a link, or something that could not be checked | 4 |

The precise Stage 10 state (for example `SIGNED_UNTRUSTED` or
`EVIDENCE_MISMATCH`) is printed with the result. A bad `--public-key` or
`--key-id` mismatch is a usage error (exit 1), before the bundle is read.

**Safe reading.** It is a directory, not an archive, so nothing is ever
extracted. Every manifest path must match the exact shape of its type, which
rules out absolute paths, drive letters, `\`, `..`, `.`, empty segments,
duplicates (including by case), out-of-order entries and unknown types. Every
type has a size limit (APK 512 MiB, evidence 64 MiB, audit log 256 MiB,
checkpoint 64 KiB, manifest 8 MiB, 10,000 files).

Links and junctions anywhere, special files, and unexpected files or
directories are refused. Files are read without following links and are
bounded by their listed size. JSON with duplicate fields is refused. The
audit log is checked in a private in-memory SQLite table: values must be
text, integers or null, and the table has no type conversion.

**Limitations.** Without a trust anchor or an `--expect-sha256` value recorded
elsewhere, a verified bundle shows only internal consistency: anyone can
rebuild a consistent bundle. With a signed checkpoint, tampering with covered
evidence is detected. Evidence newer than the newest signed checkpoint is only
chain-verified (`UNVERIFIED` when a signature is required), so sign a
checkpoint before exporting. Rollback is detected only against a newer signed
checkpoint that is in the bundle. Files are hashed, then read again for
parsing; a concurrent writer on the verifying machine is not defended against.

### Signed integrity for APK acquisition (optional policy)

```sh
python -m android_security_lab package list T001
python -m android_security_lab integrity checkpoint --key E:\keys\lab.key
python -m android_security_lab apk analyze T001 com.example.app --require-signed-integrity --public-key E:\keys\lab.pub
python -m android_security_lab apk analyze T001 com.example.app --require-signed-integrity --public-key E:\keys\lab.pub --checkpoint E:\keys\newest-checkpoint.json
```

**Why.** Stage 9 can *report* whether evidence is covered by a signed
checkpoint. The APK path to pull comes from the package inventory evidence.
With `--require-signed-integrity`, that path is used only if its provenance is
covered by a signed checkpoint. If the integrity state the policy requires
cannot be established, nothing is pulled.

**When it applies.** Only when you pass the flag. Without it, `apk analyze`
behaves exactly as before, and the evidence records `"integrity": null`.
`integrity verify`, `integrity checkpoint` and `report` are unchanged and never
need a key to read evidence. No key is generated, and none is picked up from
`data/keys/`.

**Order of checks.** Every earlier check still comes first and still denies
on its own:

```
target authorized, unexpired, apk_analysis in scope, device identity matches   (session)
  -> package in the newest, verified, audited, fresh, same-device inventory      (inventory)
  -> APK path rules                                                              (path)
  -> integrity policy                                                            (this stage)
  -> adb pull
```

The policy `require_signed_checkpoint` passes only if all of these hold:

- at least one trusted public key was given with `--public-key`;
- `cryptography` is available;
- no checkpoint is malformed or disagrees with the log;
- the whole audit chain is `CHAIN_VERIFIED`;
- no checkpoint has an invalid or unverifiable signature;
- a checkpoint is `MATCHED` and `SIGNATURE_VERIFIED` with one of those keys;
- the inventory the path came from, and every other evidence file of the
  target, is `VERIFIED`, chain-linked, and within that checkpoint's chain
  positions.

`SIGNED_UNTRUSTED`, `UNSIGNED` and `UNVERIFIABLE` never satisfy it. A
signature that verifies never excuses a broken chain.

**What a denial means.** Nothing is pulled, no work directory is created, and
the command exits `3`. The denial is audited as `AUTHORIZATION_DENIED` with a
bounded reason, `integrity policy require_signed_checkpoint: <STATE>; ...`,
that holds the checkpoint name, key ID and chain positions, never key
material. The states are:

| State | Meaning |
| --- | --- |
| `MISSING_PUBLIC_KEY` | `--require-signed-integrity` without `--public-key` |
| `CRYPTO_UNAVAILABLE` | `cryptography` is missing, so no signature can be verified |
| `CHECKPOINT_MALFORMED` | a checkpoint is unreadable or its own hash does not match |
| `CHECKPOINT_MISMATCH` | a checkpoint disagrees with the log: truncation, rollback below it, another database state |
| `CHAIN_BROKEN` / `CHAIN_UNVERIFIABLE` | the audit chain did not verify |
| `SIGNATURE_INVALID` | a checkpoint's signature does not verify, including a relabelled key ID |
| `NO_CHECKPOINT` / `UNSIGNED` | no checkpoint, or none is signed |
| `SIGNED_UNTRUSTED` | signed, but not by any supplied key (a wrong key) |
| `EVIDENCE_MISMATCH` | evidence hash mismatch, a saved file missing or changed, or the inventory differs from the one the path came from |
| `AUDIT_MISMATCH` | evidence whose hash no audit entry records |
| `NOT_COVERED` | the inventory or other evidence is newer than the signed checkpoint |
| `VERIFICATION_ERROR` | verification raised an error (fail closed) |
| `INTEGRITY_PROBLEM` | anything else `integrity verify --require-signature` reports |

A pass is audited as `AUTHORIZATION_CHECK` with `PASSED`, before the pull.
The APK evidence (schema 6) records the policy, checkpoint, key ID and chain
positions in `integrity`. Reports show this per analysis, plus every audited
policy decision.

**Ordering and circularity.** The session's own authorization check is
written before the gate runs. The gate's decision is written after it has
verified the chain. Records after the checkpoint must be correctly chained
but need not be covered, so the check never depends on a record it writes
itself.

**Workflow consequence.** Each saved analysis is new evidence that no
checkpoint covers yet. Sign a new checkpoint before the next gated
acquisition; until then, it is denied with `NOT_COVERED`.

**Trusted key.** It is only a public key you pass explicitly. A private key
given as `--public-key` is refused, as is a key whose `key_id` is not the
SHA-256 of its bytes. A key that cannot be loaded (including without
`cryptography`) stops the command before any device or database access.

Verification needs only the public key. The private key is used only by
`integrity checkpoint` to sign. Key rotation works as in Stage 9: pass the
public keys you trust (repeatable). Checkpoints signed by a key you did not
pass count as `SIGNED_UNTRUSTED`, and nothing rotates trust automatically.

Limitations:

- **A local key is not an external trust anchor.** If the private key is on
  this computer, anyone who controls it can sign whatever they write. The
  policy then shows only consistency with that key.
- **Rollback.** Restoring an older database together with its older
  checkpoints, and deleting newer ones, passes locally. Only a newer
  checkpoint copy kept elsewhere reveals it: pass it with `--checkpoint`.
- **Snapshot, not a lock.** The gate verifies the state at one moment. It is
  bound to the exact inventory file and hash the path came from, and the path
  is fixed in memory before the pull. Nothing locks the database or files
  against a concurrent writer.
- **Evidence created after the pull** is new and uncovered by definition.
- **A signed checkpoint is not proof that the device was honest**, that the
  APK is genuine, or that the computer is trustworthy. Tamper-evident is not
  tamper-proof.

## Layout

See [docs/architecture.md](docs/architecture.md).
