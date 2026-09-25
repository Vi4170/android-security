"""Command-line entry point: python -m android_security_lab <command>."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .device import AdbError, AdbNotFoundError, DeviceState, list_devices

HINTS = {
    DeviceState.UNAUTHORIZED: "accept the USB debugging prompt on the device",
    DeviceState.OFFLINE: "reconnect the cable or run `adb kill-server`",
    DeviceState.NO_PERMISSIONS: "fix host USB permissions (udev rules on Linux)",
}

EXIT_ADB_ERROR = 1
EXIT_ADB_NOT_FOUND = 2


def cmd_device_list(args: argparse.Namespace) -> int:
    try:
        devices = list_devices()
    except AdbNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ADB_NOT_FOUND
    except AdbError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ADB_ERROR

    if args.json:
        rows = [
            {"serial": d.serial, "state": d.state.value, "raw_state": d.raw_state,
             "properties": d.properties}
            for d in devices
        ]
        print(json.dumps(rows, indent=2))
        return 0

    if not devices:
        print("No devices detected. Check the cable and that USB debugging is enabled.")
        return 0

    print(f"{'SERIAL':<24} {'STATE':<16} {'MODEL':<20} NOTE")
    for d in devices:
        print(f"{d.serial:<24} {d.raw_state:<16} {d.model or '-':<20} {HINTS.get(d.state, '')}")
    return 0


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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
