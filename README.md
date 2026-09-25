# android-security-lab

A local Android security assessment platform for **authorized testing only**.
The PC is the testing workstation. Targets are Android devices you own or are
explicitly authorized to test. There is no cloud component.

## Status

It discovers devices through `adb devices -l`, keeps a local register of
enrolled targets with their authorization, scope and an audit log, and
collects read-only device information (build and identity properties) from
authorized targets as hashed evidence. There is no exploitation, credential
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

## Layout

See [docs/architecture.md](docs/architecture.md).
