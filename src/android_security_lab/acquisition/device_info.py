"""Read-only device information, collected through an authorized DeviceSession.

What is used for target matching (by the gate, before anything is collected):
    serial, model, product as reported by `adb devices -l`.
What is only collected as evidence (never used to authorize):
    everything in PROPERTIES, including the build fingerprint.
"""

from __future__ import annotations

from datetime import timezone

from .. import __version__
from ..authorization import Operation
from ..authorization.session import DeviceSession, UnsupportedOperation
from ..device import AdbError
from ..evidence import Evidence

KIND = "device-info"
MAX_VALUE = 256

# field -> getprop key; every key must be in session.ALLOWED_GETPROPS
PROPERTIES = {
    "model": "ro.product.model",
    "product": "ro.product.name",
    "device": "ro.product.device",
    "manufacturer": "ro.product.manufacturer",
    "android_release": "ro.build.version.release",
    "sdk": "ro.build.version.sdk",
    "build_id": "ro.build.id",
    "build_fingerprint": "ro.build.fingerprint",
    "security_patch": "ro.build.version.security_patch",
}


def parse_getprop(raw: str) -> tuple[str | None, str | None]:
    """(value, problem) for one `getprop <key>` output. Device output is untrusted."""
    value = raw.strip()
    if not value:
        return None, "missing"
    if len(value) > MAX_VALUE or not value.isprintable():  # multi-line, control chars, ...
        return None, "malformed"
    return value, None


def adb_form(value: str) -> str:
    """How `adb devices -l` shows a property: every non-alphanumeric char becomes '_'."""
    return "".join(c if c.isascii() and c.isalnum() else "_" for c in value)


def collect_device_info(session: DeviceSession) -> Evidence:
    """Collect PROPERTIES from the session's device and return hashed evidence.

    Status: "complete"; "partial" if some properties are missing or malformed;
    "inconsistent" if getprop disagrees with the identity adb reported (and the gate
    matched), which is recorded rather than hidden. The collection is audited either way.
    """
    if not isinstance(session, DeviceSession) or session.operation is not Operation.DEVICE_INFO:
        raise UnsupportedOperation("device info needs a device_info DeviceSession")
    target, device = session.target, session.device
    try:
        values, problems = {}, {}
        for field, key in PROPERTIES.items():
            values[field], problem = parse_getprop(session.getprop(key))
            if problem:
                problems[key] = problem
        collected_at = session.now()
    except (AdbError, ValueError, RuntimeError) as exc:
        session.store.record_audit(session.clock(), target.target_id, "DEVICE_INFO_COLLECTED",
                                   "failed", str(exc), operation=Operation.DEVICE_INFO.value)
        raise

    warnings = []
    adb_model, adb_product = device.properties.get("model"), device.properties.get("product")
    for field, reported in (("model", adb_model), ("product", adb_product)):
        if values[field] and adb_form(values[field]) != reported:
            warnings.append(f"getprop {field} {values[field]!r} != adb {field} {reported!r}")
    status = "inconsistent" if warnings else "partial" if problems else "complete"

    record = {
        "kind": KIND,
        "schema": 1,
        "target_id": target.target_id,
        "collected_at": collected_at.astimezone(timezone.utc).isoformat("T", "microseconds"),
        "status": status,
        "identity": {
            "matched_on": ["serial", "model", "product"],
            "source": "adb devices -l (reported by the device; not proof against spoofing)",
            "enrolled": {"serial": target.adb_serial, "model": target.device_model,
                         "product": target.device_product},
            "observed": {"serial": device.serial, "state": device.raw_state,
                         "model": adb_model, "product": adb_product},
        },
        "properties": {key: values[field] for field, key in PROPERTIES.items()},
        "problems": problems,
        "warnings": warnings,
        "source": {"tool": "android-security-lab", "version": __version__,
                   "commands": session.commands},
    }
    evidence = Evidence.create(KIND, target.target_id, record)
    session.store.record_audit(collected_at, target.target_id, "DEVICE_INFO_COLLECTED", status,
                               f"sha256={evidence.sha256}", operation=Operation.DEVICE_INFO.value)
    return evidence
