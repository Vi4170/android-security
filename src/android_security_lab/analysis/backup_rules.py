"""Declared backup and data-extraction rules from an already-parsed XML resource.

Input is the Element tree analysis.manifest built from a referenced XML resource; this
module reads nothing itself. A file is recognized by its root element only:

    <full-backup-content>     -> "backup-rules"           (one section: the root)
    <data-extraction-rules>   -> "data-extraction-rules"  (<cloud-backup>, <device-transfer>)

Anything else has purpose "unknown" and is not interpreted. Every <include>/<exclude> is
reported as declared: domain and path are {"value", "source"} where source is "declared",
"not_declared" (absent) or "unknown" (an unresolved @0x resource reference). No defaults
are filled in, nothing is inferred about what data is or is not backed up, and nothing is
judged: a rule is an observed declaration, not evidence of data access.
"""

from __future__ import annotations

import re

MAX_RULES = 1000  # recorded per configuration; more are counted only
MAX_UNSUPPORTED = 100  # unsupported elements recorded per configuration
MAX_SECTIONS = 16  # <cloud-backup>/<device-transfer> sections recorded (real files: <= 2)

PURPOSES = {"full-backup-content": "backup-rules", "data-extraction-rules": "data-extraction-rules"}
SECTIONS = {"cloud-backup", "device-transfer"}  # inside <data-extraction-rules>
SECTION_ATTRIBUTES = {"full-backup-content": frozenset(), "device-transfer": frozenset(),
                      "cloud-backup": frozenset({"disableIfNoEncryptionCapabilities"})}
RULES = ("include", "exclude")
RULE_ATTRIBUTES = frozenset({"domain", "path", "requireFlags"})
DOMAINS = frozenset({"root", "file", "database", "sharedpref", "external", "device_root",
                     "device_file", "device_database", "device_sharedpref"})
REFERENCE_RE = re.compile(r"@0x[0-9a-f]{8}")


def purpose(root) -> str:
    return PURPOSES.get(root.tag, "unknown")


def _show(value) -> str:
    return ascii(value)[:80]


def _declared(attrs: dict, name: str) -> dict:
    if name not in attrs:
        return {"value": None, "source": "not_declared"}
    value = attrs[name]
    if isinstance(value, str) and REFERENCE_RE.fullmatch(value):
        return {"value": value, "source": "unknown"}  # unresolved resource reference
    return {"value": value, "source": "declared"}


def interpret(root) -> dict | None:
    """The declared configuration of a recognized root, else None (purpose unknown)."""
    kind = purpose(root)
    if kind == "unknown":
        return None
    config = {"type": kind, "attributes": dict(root.attrs), "sections": [], "rule_count": 0,
              "unsupported": [], "unsupported_count": 0, "warnings": [], "errors": []}
    if kind == "backup-rules":
        sections = [root]
    else:
        if root.attrs:
            config["warnings"].append(f"unrecognized attributes on <{root.tag}>: "
                                      f"{_show(sorted(root.attrs))}")
        sections = []
        for child in root.children:
            if child.tag in SECTIONS:
                sections.append(child)
            else:
                _unsupported(config, child, root.tag)
        for tag in sorted(SECTIONS):
            if sum(s.tag == tag for s in sections) > 1:
                config["warnings"].append(f"<{tag}> is declared more than once")
        if len(sections) > MAX_SECTIONS:
            config["warnings"].append(f"{len(sections) - MAX_SECTIONS} sections beyond the "
                                      f"first {MAX_SECTIONS} were not recorded")
            sections = sections[:MAX_SECTIONS]
    for section in sections:
        config["sections"].append(_section(config, section))
    if config["rule_count"] > MAX_RULES:
        config["warnings"].append(f"{config['rule_count'] - MAX_RULES} rules beyond the first "
                                  f"{MAX_RULES} were counted but not recorded")
    if config["unsupported_count"] > MAX_UNSUPPORTED:
        config["warnings"].append(f"only the first {MAX_UNSUPPORTED} unsupported elements "
                                  "are recorded")
    flagged = any(r["warnings"] or r["errors"] for s in config["sections"] for r in s["rules"])
    config["status"] = ("partial" if config["warnings"] or config["errors"] or flagged
                        else "complete")
    return config


def _unsupported(config: dict, element, parent: str) -> None:
    config["unsupported_count"] += 1
    if config["unsupported_count"] <= MAX_UNSUPPORTED:
        config["unsupported"].append({"element": element.tag, "parent": parent})
        config["warnings"].append(f"unsupported element {_show(element.tag)} in <{parent}> "
                                  "(not interpreted)")


def _section(config: dict, section) -> dict:
    out = {"section": section.tag, "attributes": dict(section.attrs), "rules": []}
    unknown = sorted(set(section.attrs) - SECTION_ATTRIBUTES[section.tag])
    if unknown:
        config["warnings"].append(f"unrecognized attributes on <{section.tag}>: {_show(unknown)}")
    seen: set[tuple] = set()
    for child in section.children:
        if child.tag not in RULES:
            _unsupported(config, child, section.tag)
            continue
        config["rule_count"] += 1
        if config["rule_count"] > MAX_RULES:
            continue
        rule = _rule(child)
        key = (repr(rule["domain"]["value"]), repr(rule["path"]["value"]))
        if (child.tag, key) in seen:
            rule["warnings"].append("duplicate of an earlier rule in this section")
        other = "exclude" if child.tag == "include" else "include"
        if (other, key) in seen:
            rule["warnings"].append(f"the same domain and path are also declared as {other}")
        seen.add((child.tag, key))
        out["rules"].append(rule)
    return out


def _rule(element) -> dict:
    attrs = element.attrs
    rule = {"rule": element.tag, "domain": _declared(attrs, "domain"),
            "path": _declared(attrs, "path"),
            "attributes": {k: v for k, v in attrs.items() if k not in ("domain", "path")},
            "warnings": [], "errors": []}
    domain = rule["domain"]
    if domain["source"] == "not_declared":
        rule["errors"].append("missing required attribute domain")
    elif domain["source"] == "declared":
        if not isinstance(domain["value"], str):
            rule["errors"].append(f"domain is not a string: {_show(domain['value'])}")
        elif domain["value"] not in DOMAINS:
            rule["warnings"].append(f"unrecognized domain value {_show(domain['value'])}")
    path = rule["path"]
    if path["source"] == "declared" and not isinstance(path["value"], str):
        rule["errors"].append(f"path is not a string: {_show(path['value'])}")
    unknown = sorted(set(attrs) - RULE_ATTRIBUTES)
    if unknown:
        rule["warnings"].append(f"unrecognized attributes: {_show(unknown)}")
    if element.children:
        rule["warnings"].append(f"{len(element.children)} unexpected nested element(s) ignored")
    return rule
