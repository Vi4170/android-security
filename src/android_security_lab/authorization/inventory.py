"""Which APK path may be acquired: only one taken from a trusted package inventory.

A package inventory (Stage 4 `packages` evidence) is trusted only if it is the newest one
saved for the target, its hash verifies, the append-only audit log recorded that hash when
it was collected, it was collected from the same enrolled and observed device identity,
and it is at most MAX_INVENTORY_AGE old. An older inventory is never used as a fallback.
The package must appear in it exactly once, without a conflict, and its APK path must pass
apk_path_problem(). A caller never supplies a path.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta

from .. import config
from ..device import Device
from ..evidence import load
from .store import Target

MAX_INVENTORY_AGE = timedelta(hours=24)

# Where installed APKs live. /data/data, /data/user, /sdcard, /storage etc. are not here.
APK_ROOTS = ("/system/", "/system_ext/", "/product/", "/vendor/", "/odm/", "/oem/", "/apex/",
             "/data/app/")
APK_PATH_RE = re.compile(r"/[A-Za-z0-9._~=+@/-]{1,1023}")


class InventoryError(ValueError):
    """The package cannot be acquired on the strength of the inventory."""


def apk_path_problem(path) -> str | None:
    """Why `path` may not be pulled as an APK, or None if it may."""
    if not isinstance(path, str) or not APK_PATH_RE.fullmatch(path):
        return "APK path is not an absolute path of permitted characters"
    if any(seg in ("", ".", "..") for seg in path[1:].split("/")):
        return "APK path contains empty, '.' or '..' segments"
    if not path.startswith(APK_ROOTS):
        return "APK path is outside the permitted APK locations"
    if not path.endswith(".apk"):
        return "APK path does not name an .apk file"
    return None


def find_package(store, target: Target, device: Device, package: str,
                 now: datetime) -> tuple[dict, dict]:
    """(inventory package record, inventory provenance) for `package`, or InventoryError."""
    if not isinstance(package, str) or not 0 < len(package) <= 255 or not package.isprintable():
        raise InventoryError("invalid package name")
    files = sorted((config.data_dir() / "evidence" / target.target_id).glob("*-packages.json"))
    if not files:
        raise InventoryError(f"no package inventory for {target.target_id}; "
                             "run `package list` first")
    newest = files[-1]
    try:  # read everything first: any shape surprise is "malformed", never a crash
        evidence = load(newest)
        record = evidence.record
        ok = (evidence.verify() and record["kind"] == "packages" and record["schema"] == 1
              and record["target_id"] == target.target_id)
        enrolled, observed = record["identity"]["enrolled"], record["identity"]["observed"]
        same_device = (
            enrolled == {"serial": target.adb_serial, "model": target.device_model,
                         "product": target.device_product}
            and [observed[k] for k in ("serial", "model", "product")]
            == [device.serial, device.properties.get("model"), device.properties.get("product")])
        collected_at = datetime.fromisoformat(record["collected_at"])
        matches = [p for p in record["packages"] if p["name"] == package]
        conflicted = any(p.get("package") == package for p in record["problems"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise InventoryError(f"package inventory {newest.name} is malformed: "
                             f"{type(exc).__name__}") from None
    if not ok:
        raise InventoryError(f"package inventory {newest.name} failed verification")
    if not store.has_audit(target.target_id, "PACKAGES_ENUMERATED",
                           f"sha256={evidence.sha256};"):
        raise InventoryError(f"package inventory {newest.name} is not in the audit log")
    if not same_device:
        raise InventoryError("package inventory was collected from a different device identity")
    if collected_at.tzinfo is None or not now - MAX_INVENTORY_AGE <= collected_at <= now:
        raise InventoryError(f"package inventory {newest.name} is stale or not yet valid; "
                             "run `package list` again")
    if not matches:
        raise InventoryError(f"package {package!r} is not in the package inventory")
    if len(matches) > 1 or conflicted:
        raise InventoryError(f"package inventory has conflicting records for {package!r}")
    entry = matches[0]
    if problem := apk_path_problem(entry.get("apk_path")):
        raise InventoryError(f"inventory record for {package!r}: {problem}")
    return entry, {"file": newest.relative_to(config.data_dir()).as_posix(),
                   "sha256": evidence.sha256, "collected_at": record["collected_at"]}
