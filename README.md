# android-security-lab

A local Android security assessment platform for **authorized testing only**.
The PC is the testing workstation. Targets are Android devices you own or are
explicitly authorized to test. There is no cloud component.

## Status

It discovers devices through `adb devices -l` and keeps a local register of
enrolled targets with their authorization, scope, and an audit log. It does
not yet run any assessment operation. There is no exploitation, credential extraction, persistence, stealth, or arbitrary
command execution. Any intrusive operation added later must require explicit
user confirmation.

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

## Layout

See [docs/architecture.md](docs/architecture.md).
