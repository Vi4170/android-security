"""Locate adb and list connected Android devices.

Read-only: the only adb invocation here is the fixed command `adb devices -l`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

ADB_EXE = "adb.exe" if sys.platform == "win32" else "adb"


class AdbNotFoundError(RuntimeError):
    """adb could not be located."""


class AdbError(RuntimeError):
    """adb was found but the command failed."""


class DeviceState(str, Enum):
    DEVICE = "device"  # connected and authorized
    UNAUTHORIZED = "unauthorized"  # USB debugging prompt not yet accepted
    OFFLINE = "offline"
    NO_PERMISSIONS = "no permissions"  # host lacks USB permissions (udev on Linux)
    AUTHORIZING = "authorizing"
    CONNECTING = "connecting"
    RECOVERY = "recovery"
    SIDELOAD = "sideload"
    BOOTLOADER = "bootloader"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Device:
    serial: str
    state: DeviceState
    raw_state: str
    properties: dict[str, str] = field(default_factory=dict)

    @property
    def is_ready(self) -> bool:
        return self.state is DeviceState.DEVICE

    @property
    def model(self) -> str | None:
        return self.properties.get("model")


def find_adb() -> Path:
    """Return the adb path: $ADB_PATH, then PATH, then standard SDK locations."""
    override = os.environ.get("ADB_PATH")
    if override:
        path = Path(override)
        if path.is_file():
            return path
        raise AdbNotFoundError(f"ADB_PATH is set but is not a file: {override}")

    on_path = shutil.which("adb")
    if on_path:
        return Path(on_path)

    roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    if os.environ.get("LOCALAPPDATA"):
        roots.append(str(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk"))
    roots += [str(Path.home() / "Android" / "Sdk"), str(Path.home() / "Library" / "Android" / "sdk")]
    for root in filter(None, roots):
        candidate = Path(root) / "platform-tools" / ADB_EXE
        if candidate.is_file():
            return candidate

    raise AdbNotFoundError(
        "adb not found. Install Android SDK platform-tools and add it to PATH, "
        "or set ADB_PATH to the adb executable."
    )


def parse_devices_output(output: str) -> list[Device]:
    """Parse `adb devices [-l]` output into Device objects. Never raises on odd input."""
    devices = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("*") or line.startswith("List of devices"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        serial, rest = parts

        if rest.startswith("no permissions"):
            raw_state, extras = "no permissions", ""
        else:
            raw_state, _, extras = rest.partition(" ")

        try:
            state = DeviceState(raw_state)
        except ValueError:
            state = DeviceState.UNKNOWN

        props = {}
        for token in extras.split():
            key, sep, value = token.partition(":")
            if sep and key:
                props[key] = value

        devices.append(Device(serial, state, raw_state, props))
    return devices


def run_adb(adb: Path, args: list[str], timeout: float = 15.0) -> str:
    """Run adb with a fixed argument list: no shell, always a timeout.

    Only two callers are sanctioned (enforced by tests/test_boundaries.py): device
    discovery below, and authorization.session.DeviceSession, which runs device commands
    only after the authorization gate has passed.
    """
    try:
        result = subprocess.run(
            [str(adb), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise AdbError(f"adb {' '.join(args)} timed out after {timeout}s") from exc
    except OSError as exc:
        raise AdbError(f"failed to run {adb}: {exc}") from exc
    if result.returncode != 0:
        raise AdbError(f"adb {' '.join(args)} exited {result.returncode}: {result.stderr.strip()}")
    return result.stdout


def run_adb_devices(adb: Path, timeout: float = 15.0) -> str:
    return run_adb(adb, ["devices", "-l"], timeout)


def list_devices(adb: Path | None = None) -> list[Device]:
    return parse_devices_output(run_adb_devices(adb or find_adb()))
