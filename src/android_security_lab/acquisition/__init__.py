"""Read-only collection from authorized devices."""

from __future__ import annotations


def identity(session) -> dict:
    """The evidence block recording which device a DeviceSession matched, and on what."""
    target, device = session.target, session.device
    return {
        "matched_on": ["serial", "model", "product"],
        "source": "adb devices -l (reported by the device; not proof against spoofing)",
        "enrolled": {"serial": target.adb_serial, "model": target.device_model,
                     "product": target.device_product},
        "observed": {"serial": device.serial, "state": device.raw_state,
                     "model": device.properties.get("model"),
                     "product": device.properties.get("product")},
    }
