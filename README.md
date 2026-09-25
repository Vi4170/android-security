# android-security-lab

A local Android security assessment platform for **authorized testing only**.
The PC is the testing workstation. Targets are Android devices you own or are
explicitly authorized to test. There is no cloud component.

## Status

Foundation only: it discovers devices through `adb devices -l`. There is no
exploitation, credential extraction, persistence, stealth, or arbitrary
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

## Layout

See [docs/architecture.md](docs/architecture.md).
