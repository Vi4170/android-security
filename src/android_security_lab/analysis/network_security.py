"""Declared Network Security Configuration from an already-parsed XML resource.

Input is the Element tree analysis.manifest built from a referenced XML resource (plus a
resolver for @0x references backed by the resource table); this module reads nothing
itself, never loads a certificate, and never connects anywhere. It is recognized by its
root element only (<network-security-config>) and reports what the XML declares:

    <base-config cleartextTrafficPermitted>      <trust-anchors>
    <domain-config cleartextTrafficPermitted>    <domain includeSubdomains>text</domain>
        <trust-anchors> <pin-set expiration> <pin digest>text</pin> <domain-config>...
    <debug-overrides>                            <trust-anchors>
    <trust-anchors>                              <certificates src overridePins>

Every value is {"value", "source"} with source "declared", "not_declared" (absent) or
"unknown" (an unresolved @0x reference). No platform default is filled in. A nested
<domain-config> that does not declare a setting records where it would inherit it from
("inherits_from"), without copying the value in as if it were its own. Pin values are
not stored, only whether one is present and its decoded length. Nothing is judged.
"""

from __future__ import annotations

import base64
import binascii
import re
from datetime import date

ROOT = PURPOSE = "network-security-config"
MAX_DOMAIN_CONFIGS = 256
MAX_DOMAINS = 1024  # across all domain configs
MAX_CERTIFICATES = 256  # certificate sources across all trust anchors
MAX_PINS = 1024  # across all pin sets
MAX_UNSUPPORTED = 100
MAX_DOMAIN = 253

REFERENCE_RE = re.compile(r"@0x[0-9a-f]{8}")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
ATTRIBUTES = {  # the attributes this interpreter understands, per element
    "network-security-config": frozenset(), "base-config": frozenset({"cleartextTrafficPermitted"}),
    "domain-config": frozenset({"cleartextTrafficPermitted"}),
    "domain": frozenset({"includeSubdomains"}), "debug-overrides": frozenset(),
    "trust-anchors": frozenset(), "certificates": frozenset({"src", "overridePins"}),
    "pin-set": frozenset({"expiration"}), "pin": frozenset({"digest"}),
}
INHERITED = ("cleartextTrafficPermitted", "trust_anchors", "pin_set")


def _show(value) -> str:
    return ascii(value)[:80]


class _Interpretation:
    def __init__(self, resolve):
        self.resolve = resolve
        self.config = {"type": PURPOSE, "base_config": None, "domain_configs": [],
                       "debug_overrides": None, "counts": dict.fromkeys(
                           ("domain_configs", "domains", "certificates", "pins"), 0),
                       "unsupported": [], "unsupported_count": 0, "warnings": [], "errors": []}

    # -- notes -------------------------------------------------------------------

    def warn(self, where: str, message: str) -> None:
        self.config["warnings"].append(f"{where}: {message}")

    def error(self, where: str, message: str) -> None:
        self.config["errors"].append(f"{where}: {message}")

    def unsupported(self, element, where: str) -> None:
        self.config["unsupported_count"] += 1
        if self.config["unsupported_count"] <= MAX_UNSUPPORTED:
            self.config["unsupported"].append({"element": element.tag, "parent": where})
            self.warn(where, f"unsupported element {_show(element.tag)} (not interpreted)")

    def count(self, kind: str, limit: int, where: str) -> bool:
        """Count one more `kind`; False (and a single warning) once past `limit`."""
        self.config["counts"][kind] += 1
        if self.config["counts"][kind] == limit + 1:
            self.warn(where, f"more than {limit} {kind.replace('_', ' ')}; the rest are "
                             "counted but not recorded")
        return self.config["counts"][kind] <= limit

    def other_attributes(self, element, where: str) -> dict:
        other = {k: v for k, v in element.attrs.items() if k not in ATTRIBUTES[element.tag]}
        if other:
            self.warn(where, f"unrecognized attributes {_show(sorted(other))}")
        return other

    def text(self, element, where: str) -> tuple[str, str]:
        """(exact text as declared, text without surrounding whitespace for checking)."""
        if element.children:
            self.warn(where, f"{len(element.children)} unexpected nested element(s) ignored")
        if element.text != element.text.strip():
            self.warn(where, "text has surrounding whitespace (recorded exactly)")
        return element.text, element.text.strip()

    # -- values ------------------------------------------------------------------

    def value(self, element, name: str) -> dict:
        if name not in element.attrs:
            return {"value": None, "source": "not_declared"}
        v = element.attrs[name]
        if isinstance(v, str) and REFERENCE_RE.fullmatch(v):
            return {"value": v, "source": "unknown"}
        return {"value": v, "source": "declared"}

    def boolean(self, element, name: str, where: str) -> dict:
        out = self.value(element, name)
        v = out["value"]
        if out["source"] == "declared":
            if isinstance(v, str) and v in ("true", "false"):
                out["value"] = v == "true"
            elif not isinstance(v, bool):
                self.error(where, f"{name} is not true or false: {_show(v)}")
        return out

    # -- structures ------------------------------------------------------------------

    def trust_anchors(self, parent, where: str) -> dict | None:
        found = parent.all("trust-anchors")
        if not found:
            return None
        if len(found) > 1:
            self.warn(where, f"{len(found)} <trust-anchors>; only the first is used")
        anchors, here = found[0], f"{where}/trust-anchors"
        out = {"certificates": [], "other_attributes": self.other_attributes(anchors, here)}
        for i, child in enumerate(anchors.children):
            at = f"{here}/certificates[{i}]"
            if child.tag != "certificates":
                self.unsupported(child, here)
                continue
            if not self.count("certificates", MAX_CERTIFICATES, here):
                continue
            src = self.value(child, "src")
            if src["source"] == "not_declared":
                self.error(at, "missing required attribute src")
                src["kind"] = None
            elif src["source"] == "unknown":  # a resource: named via the table, never read
                src["kind"] = "resource"
                src["resource"] = self.resolve(src["value"])
            elif src["value"] in ("system", "user"):
                src["kind"] = src["value"]
            else:
                src["kind"] = "other"
                self.warn(at, f"unrecognized certificate source {_show(src['value'])}")
            if child.children:
                self.warn(at, f"{len(child.children)} unexpected nested element(s) ignored")
            out["certificates"].append({"src": src,
                                        "overridePins": self.boolean(child, "overridePins", at),
                                        "other_attributes": self.other_attributes(child, at)})
        return out

    def pin_set(self, parent, where: str) -> dict | None:
        found = parent.all("pin-set")
        if not found:
            return None
        if len(found) > 1:
            self.warn(where, f"{len(found)} <pin-set>; only the first is used")
        pins, here = found[0], f"{where}/pin-set"
        expiration = self.value(pins, "expiration")
        if expiration["source"] == "declared":
            v = expiration["value"]
            valid = isinstance(v, str) and DATE_RE.fullmatch(v)
            try:
                valid = valid and date.fromisoformat(v)
            except ValueError:
                valid = False
            if not valid:
                self.error(here, f"expiration is not a yyyy-MM-dd date: {_show(v)}")
        out = {"expiration": expiration, "pins": [],
               "other_attributes": self.other_attributes(pins, here)}
        for i, child in enumerate(pins.children):
            at = f"{here}/pin[{i}]"
            if child.tag != "pin":
                self.unsupported(child, here)
                continue
            if not self.count("pins", MAX_PINS, here):
                continue
            digest = self.value(child, "digest")
            if digest["source"] == "not_declared":
                self.error(at, "missing required attribute digest")
            elif digest["source"] == "declared" and digest["value"] != "SHA-256":
                self.warn(at, f"unrecognized digest {_show(digest['value'])}")
            _exact, value = self.text(child, at)  # the pin value itself is not stored
            decoded = None
            if not value:
                self.error(at, "pin has no value")
            else:
                try:
                    decoded = len(base64.b64decode(value, validate=True))
                except (binascii.Error, ValueError):
                    self.error(at, "pin value is not base64")
            out["pins"].append({"digest": digest, "value_present": bool(value),
                                "decoded_length": decoded,
                                "other_attributes": self.other_attributes(child, at)})
        return out

    def domains(self, dc, where: str) -> list[dict]:
        out = []
        for i, child in enumerate(dc.all("domain")):
            at = f"{where}/domain[{i}]"
            if not self.count("domains", MAX_DOMAINS, where):
                continue
            exact, name = self.text(child, at)
            if not name:
                self.error(at, "domain has no name")
            elif (len(name) > MAX_DOMAIN or not name.isprintable()
                  or any(c.isspace() for c in name)):
                self.error(at, f"domain is not a valid host name: {_show(name)}")
            out.append({"name": {"value": exact if name else None,
                                 "source": "declared" if name else "not_declared"},
                        "includeSubdomains": self.boolean(child, "includeSubdomains", at),
                        "other_attributes": self.other_attributes(child, at)})
        if not dc.all("domain"):
            self.error(where, "domain-config declares no <domain>")
        return out

    def check_children(self, element, allowed: set[str], where: str) -> None:
        for child in element.children:
            if child.tag not in allowed:
                self.unsupported(child, where)

    # -- whole file ------------------------------------------------------------------

    def run(self, root) -> dict:
        c = self.config
        self.other_attributes(root, ROOT)
        self.check_children(root, {"base-config", "domain-config", "debug-overrides"}, ROOT)
        bases = root.all("base-config")
        if bases:
            if len(bases) > 1:
                self.warn(ROOT, f"{len(bases)} <base-config>; only the first is used")
            base = bases[0]
            self.check_children(base, {"trust-anchors"}, "base-config")
            c["base_config"] = {
                "cleartextTrafficPermitted": self.boolean(base, "cleartextTrafficPermitted",
                                                          "base-config"),
                "trust_anchors": self.trust_anchors(base, "base-config"),
                "other_attributes": self.other_attributes(base, "base-config")}
        overrides = root.all("debug-overrides")
        if overrides:
            if len(overrides) > 1:
                self.warn(ROOT, f"{len(overrides)} <debug-overrides>; only the first is used")
            self.check_children(overrides[0], {"trust-anchors"}, "debug-overrides")
            c["debug_overrides"] = {
                "present": True,
                "trust_anchors": self.trust_anchors(overrides[0], "debug-overrides"),
                "other_attributes": self.other_attributes(overrides[0], "debug-overrides")}
        # domain-configs, nested ones included: an explicit stack, never recursion
        stack = [(dc, None, 0) for dc in reversed(root.all("domain-config"))]
        while stack:
            dc, parent, depth = stack.pop()
            if not self.count("domain_configs", MAX_DOMAIN_CONFIGS, "domain-config"):
                continue
            index = len(c["domain_configs"])
            where = f"domain-config[{index}]"
            self.check_children(dc, {"domain", "trust-anchors", "pin-set", "domain-config"},
                                where)
            c["domain_configs"].append({
                "index": index, "parent": parent, "depth": depth,
                "domains": self.domains(dc, where),
                "cleartextTrafficPermitted": self.boolean(dc, "cleartextTrafficPermitted", where),
                "trust_anchors": self.trust_anchors(dc, where),
                "pin_set": self.pin_set(dc, where),
                "other_attributes": self.other_attributes(dc, where)})
            stack.extend((child, index, depth + 1)
                         for child in reversed(dc.all("domain-config")))
        for dc in c["domain_configs"]:
            dc["inherits_from"] = {key: self.inherits(dc, key) for key in INHERITED
                                   if not self.declares(dc, key)}
        c["status"] = "partial" if c["warnings"] or c["errors"] else "complete"
        return c

    @staticmethod
    def declares(section: dict, key: str) -> bool:
        if key == "cleartextTrafficPermitted":
            return section[key]["source"] != "not_declared"
        return section.get(key) is not None

    def inherits(self, dc: dict, key: str) -> str | None:
        """Where a setting this domain-config does not declare would come from in this file:
        the nearest declaring ancestor, else base-config (not for pin-set), else None."""
        parent = dc["parent"]
        while parent is not None:  # parents always precede children: bounded by the count
            ancestor = self.config["domain_configs"][parent]
            if self.declares(ancestor, key):
                return f"domain-config[{parent}]"
            parent = ancestor["parent"]
        base = self.config["base_config"]
        if key != "pin_set" and base is not None and self.declares(base, key):
            return "base-config"
        return None


def interpret(root, resolve=lambda ref: {"id": ref, "status": "unresolved",
                                         "reason": "no resource table"}) -> dict | None:
    """The declared configuration if `root` is <network-security-config>, else None.
    `resolve` names a @0x reference through the resource table (never reads it)."""
    if root.tag != ROOT:
        return None
    return _Interpretation(resolve).run(root)
