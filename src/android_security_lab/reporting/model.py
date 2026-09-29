"""The report model: one tree of sections built from verified saved evidence.

This is the only place evidence is interpreted; render.py turns the tree into Markdown or
HTML without looking at evidence. Every string here is plain text (renderers escape it).
Findings are restated as recorded: values are copied, sources ("declared", "not_declared",
"unknown") kept, and nothing is judged, scored or ranked.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .. import __version__
from ..analysis.manifest import FLAGS
from ..authorization.store import Target
from ..integrity import CHAIN_BROKEN, CHAIN_VERIFIED, LEGACY_UNCHAINED, UNVERIFIABLE
from ..integrity.signing import SIGNATURE_VERIFIED
from .verify import Item, Status

# Evidence hash (does the file match the hash its audit entry recorded?) and audit linkage
# (is that audit entry part of an intact hash chain?) are separate properties.
HASH_TEXT = {Status.VERIFIED: "Evidence hash verified against its recorded audit entry."}
LINKAGE_TEXT = {
    CHAIN_VERIFIED: "The audit chain containing that entry is intact.",
    CHAIN_BROKEN: "The audit chain containing that entry is broken, so this evidence should "
                  "not be treated as chain-verified.",
    LEGACY_UNCHAINED: "That entry was written before the audit chain existed: it matches the "
                      "local database only and is not chain-verified.",
    UNVERIFIABLE: "The audit chain could not be verified.",
    None: "No audit entry records this evidence's hash, so there is no audit linkage.",
}


@dataclass
class Para:
    text: str


@dataclass
class Notice:  # verification status and other things a reader must not miss
    text: str


@dataclass
class Fields:
    rows: list[tuple[str, str]]


@dataclass
class Table:
    headers: list[str]
    rows: list[list[str]]


@dataclass
class Bullets:
    items: list[str]


@dataclass
class Section:
    title: str
    blocks: list = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)

    def add(self, *blocks) -> Section:
        self.blocks.extend(blocks)
        return self

    def sub(self, title: str) -> Section:
        self.sections.append(Section(title))
        return self.sections[-1]


@dataclass
class Report:
    title: str
    sections: list[Section]


KIND_TITLES = {"device-info": "Device information", "packages": "Package inventory",
               "apk-analysis": "APK analysis"}
PROPERTIES = [("ro.product.model", "Model"), ("ro.product.name", "Product"),
              ("ro.product.device", "Device"), ("ro.product.manufacturer", "Manufacturer"),
              ("ro.build.version.release", "Android release"), ("ro.build.version.sdk", "SDK"),
              ("ro.build.id", "Build ID"), ("ro.build.fingerprint", "Build fingerprint"),
              ("ro.build.version.security_patch", "Security patch")]
COMPONENT_KINDS = ["activities", "services", "receivers", "providers"]
COMPONENT_EXTRA = ["target_activity", "authorities", "readPermission", "writePermission",
                   "grantUriPermissions"]


# -- values ---------------------------------------------------------------------

def show(value) -> str:
    """An observed value as recorded: strings verbatim, anything else as a JSON literal."""
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def opt(value, absent: str = "not declared") -> str:
    return absent if value is None else show(value)


def declared(f: dict) -> str:
    """A {"value", "source"} field, always with its source."""
    if f["source"] == "declared":
        return f"declared as {show(f['value'])}"
    if f["source"] == "not_declared":
        return "not declared"
    if f["source"] == "unknown":
        return f"unknown (unresolved reference {show(f['value'])})"
    return f"{show(f['source'])}: {show(f['value'])}"


def attrs(values: dict) -> str:
    return "; ".join(f"{k}={show(v)}" for k, v in sorted(values.items())) or "-"


def notes(title: str, *lists) -> list:
    items = [show(n) for lst in lists for n in lst or []]
    return [Para(title), Bullets(items)] if items else []


def table(headers: list[str], rows: list[list[str]], empty: str) -> Table | Para:
    return Table(headers, rows) if rows else Para(empty)


# -- provenance -----------------------------------------------------------------

def audit_text(item: Item) -> str:
    a = item.audit
    if not a:
        return "none found"
    where = f", chain position {a['chain_seq']}" if a.get("chain_seq") is not None else ""
    return f"{a['timestamp']} {a['action']} (result {a['result']}{where})"


def provenance(item: Item, exam) -> list:
    linkage = exam.linkage(item)
    blocks = [Fields([
        ("Source evidence", f"{KIND_TITLES[item.kind]} ({item.kind}, schema {show(item.schema)})"),
        ("Evidence file", item.file),
        ("Collected at", item.collected_at or "not recorded"),
        ("SHA-256", item.sha256),
        ("Audit record", audit_text(item)),
        ("Evidence hash", item.status.value),
        ("Audit linkage", linkage or "none"),
        ("Checkpoint coverage", exam.chain.coverage(item.audit) if item.audit else "-")])]
    if item.status is not Status.VERIFIED:
        blocks.append(Notice(f"{item.status.value}: {item.detail}. The facts below are shown "
                             "exactly as this file records them, but they are NOT verified."))
    explained = f"{HASH_TEXT.get(item.status, '')} {LINKAGE_TEXT[linkage]}".strip()
    blocks.append(Notice(explained) if linkage in (CHAIN_BROKEN, UNVERIFIABLE)
                  else Para(explained))
    return blocks


def guarded(section: Section, item: Item, exam, build) -> None:
    """build(section, record); evidence of an unexpected shape is reported, not guessed at."""
    try:
        build(section, item.record)
    except (KeyError, TypeError, AttributeError, ValueError, IndexError) as exc:
        section.blocks = provenance(item, exam) + [Notice(
            f"This evidence could not be rendered: its content does not have the expected "
            f"structure ({type(exc).__name__}). See Evidence Integrity.")]
        section.sections = []


def not_available(section: Section, items: list[Item], kind: str, target_id: str) -> None:
    present = [i for i in items if i.kind == kind]
    if present:
        section.add(Para(f"Not available — {len(present)} {kind} evidence file(s) exist but "
                         "none could be rendered; see Evidence Integrity."))
    else:
        section.add(Para(f"Not available — no {kind} evidence exists for {target_id}."))


# -- sections -------------------------------------------------------------------

def target_section(target: Target, now: datetime) -> Section:
    s = Section("Target")
    t = target.to_dict()
    s.add(Fields([
        ("Target ID", t["target_id"]), ("Name", t["name"]),
        ("Description", t["description"] or "-"), ("ADB serial", t["adb_serial"]),
        ("Enrolled identity binding", f"model={t['device_model'] or '-'}, "
                                      f"product={t['device_product'] or '-'}"),
        ("Authorization status (as recorded)", t["status"]),
        ("Authorized at", t["authorized_at"] or "-"), ("Expires at", t["expires_at"] or "-"),
        ("Operations in scope", ", ".join(t["operations"]) or "(none)"),
        ("Scope statement", t["scope_statement"] or "-"), ("Enrolled at", t["created_at"])]))
    if t["status"] == "authorized" and target.expires_at and target.expires_at <= now:
        s.add(Para("The recorded expiry time has passed as of report generation."))
    s.add(Para("Source: the local target database, read-only."))
    return s


def integrity_section(exam, used: set[str]) -> Section:
    items = exam.items
    s = Section("Evidence Integrity")
    s.add(Para("Two separate properties are checked. Evidence hash: each file's record is "
               "canonicalized as when it was created (sorted keys, no whitespace, ASCII "
               "escapes), hashed with SHA-256, and compared with the hash stored in the file "
               "and the hash an audit entry recorded. Audit linkage: whether that audit entry "
               "is part of an intact hash chain over the whole audit log."))
    rows = []
    for i in items:
        state = ("rendered" if i.file in used else "superseded by newer evidence"
                 if i.record is not None else "not rendered")
        rows.append([i.file, i.kind or "-", opt(i.schema, "-"), i.collected_at or "-",
                     i.sha256 or "-", audit_text(i), i.status.value,
                     exam.linkage(i) or "none", state])
    s.add(table(["Evidence file", "Type", "Schema", "Collected at", "SHA-256 (stored)",
                 "Audit record", "Evidence hash", "Audit linkage", "In this report"], rows,
                "No evidence files exist for this target."))
    details = [f"{i.file}: {i.status.value} — {i.detail}" for i in items
               if i.status is not Status.VERIFIED or i.record is None]
    if details:
        s.add(Para("Items that are not verified or not rendered:"), Bullets(details))
    if exam.saved:
        s.add(Notice("The audit log records evidence files as saved that are now missing or "
                     "different:"), Bullets(exam.saved))
    s.sections.append(chain_section(exam.chain, exam.anchors))
    s.sections.append(policy_section(exam))
    return s


def policy_section(exam) -> Section:
    s = Section("APK Acquisition Integrity Policy")
    s.add(Para("With `apk analyze --require-signed-integrity`, an APK is pulled only if the "
               "audit chain is intact and the package inventory, and every other evidence file "
               "of the target, is covered by a checkpoint whose Ed25519 signature verified with "
               "an explicitly supplied public key. Each decision is recorded in the audit log "
               "before the APK is pulled, or instead of pulling it. Listed as recorded; the "
               "audit entries themselves are covered by the Audit Chain status above."),
          table(["Time", "Decision", "Recorded reason"],
                [[e["timestamp"], e["result"], e["reason"]] for e in exam.policy_decisions],
                "No APK acquisition for this target has been subject to an integrity policy."))
    return s


def acquisition_policy(r: dict) -> str:
    if "integrity" not in r:
        return f"not recorded (evidence schema {show(r.get('schema'))})"
    p = r["integrity"]
    if p is None:
        return "none required: acquired without an integrity policy"
    pinned = {True: ", fingerprint pinned", False: ", fingerprint not pinned"}.get(
        p.get("key_fingerprint_pinned"), "")
    return (f"{show(p['policy'])}: {show(p['result'])} (checkpoint {show(p['checkpoint'])}, "
            f"key {show(p['key_id'])}{pinned}, chain positions "
            f"1-{show(p['covered_chain_positions'])} of {show(p['chain_length'])})")


CHAIN_TEXT = {
    CHAIN_VERIFIED: "Every chained audit record matches its hash and follows the record "
                    "before it, and no checkpoint disagrees with the chain.",
    CHAIN_BROKEN: "The audit chain is broken: the problems below were found. Records are "
                  "reported as they are; nothing was repaired.",
    LEGACY_UNCHAINED: "The audit log only holds records written before the audit chain "
                      "existed; they match the local database only.",
    UNVERIFIABLE: "The audit chain could not be verified.",
}
CHECKPOINT_TEXT = {
    "NONE": "No checkpoint exists, so records removed from the end of the audit log, or a "
            "rebuilt log, would not be noticed. Create one with `integrity checkpoint`.",
    "MATCHED": "Every checkpoint agrees with the current audit chain.",
    "MISMATCH": "At least one checkpoint does not agree with the current audit log.",
    "INVALID": "At least one checkpoint file could not be read or its own hash does not match.",
}


def anchor_text(c) -> str:
    """Whether a signed checkpoint was verified with a supplied trust anchor."""
    if not c.key_id:
        return "-"
    if c.signature == SIGNATURE_VERIFIED:
        return "verified with the supplied trust anchor"
    return "supplied, but the signature did not verify" if c.key_supplied else "not supplied"


def chain_section(chain, anchors=()) -> Section:
    s = Section("Audit Chain")
    s.add(Fields([("Audit chain", chain.status), ("Chained records", str(chain.length)),
                  ("Legacy (unchained) records", str(chain.legacy)),
                  ("Chain head", chain.head), ("Checkpoints", chain.checkpoint_status),
                  ("Checkpoint signatures", chain.signature_summary)]),
          Para(CHAIN_TEXT[chain.status]), Para(CHECKPOINT_TEXT[chain.checkpoint_status]))
    if chain.problems:
        more = chain.problem_count - len(chain.problems)
        s.add(Bullets(chain.problems + ([f"... and {more} more"] if more else [])))
    if chain.checkpoints:
        s.add(Table(["Checkpoint", "Status", "Chain length", "Created at", "Signature",
                     "Key ID", "Trust anchor", "Detail"],
                    [[c.source, c.status, opt(c.length, "-"), c.created_at or "-", c.signature,
                      c.key_id or "-", anchor_text(c),
                      c.detail if c.signature_detail == "-" else
                      f"{c.detail}; {c.signature_detail}"] for c in chain.checkpoints]))
    s.add(Para("Trust anchors: the public keys supplied for this report (--public-key). No "
               "key is trusted otherwise. A pinned fingerprint means the key file's SHA-256 key "
               "ID matched the --key-id given out of band; the private key is not needed."),
          table(["Key ID (SHA-256 fingerprint)", "Fingerprint pinned", "Public key file"],
                [[k.key_id, "yes" if k.pinned else "no", k.source] for k in anchors],
                "No trust anchor was supplied, so no checkpoint signature was verified."))
    s.add(Para("Checkpoint signatures (Ed25519): SIGNATURE_VERIFIED means the checkpoint was "
               "signed by the private key matching a public key supplied for this report. It "
               "does not show who holds that key, that this computer is trustworthy, that the "
               "device is genuine, or that the evidence is true. SIGNED_UNTRUSTED means no "
               "matching public key was supplied, so the signature was not checked; "
               "SIGNATURE_INVALID means it did not verify, and that checkpoint covers nothing; "
               "UNSIGNED means a version-1 checkpoint without a signature."))
    s.add(Para("The chain and its checkpoints are tamper-evident, not tamper-proof. "
               "CHAIN_VERIFIED means consistent with the local hash chain and checkpoints; it "
               "is not a digital signature. The chain uses no secret key, so anyone able to "
               "write the database can append new, correctly chained records: a checkpoint "
               "fixes only the records it covers, and records appended after the newest "
               "checkpoint are chain-verified but not checkpoint-covered. A checkpoint stored on "
               "this computer can reveal "
               "changes that are inconsistent with it, but cannot show that the checkpoint "
               "itself was not replaced by someone with control of this computer. A copy kept "
               "elsewhere can be checked with `integrity verify --checkpoint FILE`."))
    return s


def device_section(s: Section, r: dict) -> None:
    props, problems = r["properties"], r["problems"]
    known = [key for key, _ in PROPERTIES]
    rows = []
    for key, label in PROPERTIES + [(k, k) for k in sorted(props) if k not in known]:
        if key not in props:
            value = "not part of this evidence"
        elif props[key] is None:
            value = f"no value recorded (getprop output was {show(problems.get(key, 'absent'))})"
        else:
            value = show(props[key])
        rows.append([label, key, value])
    ident = r["identity"]
    enrolled, observed = ident["enrolled"], ident["observed"]
    s.add(Fields([("Collection status (as recorded)", show(r["status"]))]),
          Table(["Property", "getprop key", "Recorded value"], rows),
          Fields([("Enrolled identity", f"serial={opt(enrolled['serial'], '-')}, "
                                        f"model={opt(enrolled['model'], '-')}, "
                                        f"product={opt(enrolled['product'], '-')}"),
                  ("Observed identity", f"serial={opt(observed['serial'], '-')}, "
                                        f"state={opt(observed['state'], '-')}, "
                                        f"model={opt(observed['model'], '-')}, "
                                        f"product={opt(observed['product'], '-')}"),
                  ("Identity source (quoted from evidence)", show(ident["source"]))]),
          *notes("Warnings recorded in the evidence:", r["warnings"]))


def packages_section(s: Section, r: dict, apk_hashes: dict) -> None:
    summary = r["summary"]
    s.add(Fields([("Collection status (as recorded)", show(r["status"])),
                  ("Packages", show(summary["total"])),
                  ("From the system listing", opt(summary.get("system"), "-")),
                  ("From the third-party listing", opt(summary.get("third_party"), "-")),
                  ("Problems", show(summary["problems"]))]))
    rows = [[show(p["name"]), show(p["type"]), opt(p["version_code"], "not reported"),
             show(p["apk_path"]), apk_hashes.get(p["name"], "-")]
            for p in sorted(r["packages"], key=lambda p: show(p["name"]))]
    s.add(Para("The APK SHA-256 column is filled from a rendered, VERIFIED APK analysis that "
               "used this inventory; the inventory itself records no APK hashes."),
          table(["Package", "Listing", "Version code", "APK path", "APK SHA-256"], rows,
                "The inventory lists no packages."),
          *notes("Problems recorded in the evidence:", [attrs(p) for p in r["problems"]]))


def _flag(value, refs: dict) -> tuple[str, str]:
    if value is None:
        return "not_declared", "not declared on <application>"
    ref = refs.get(value) if isinstance(value, str) else None
    if ref is not None and ref["status"] != "resolved":
        return "unknown", _named(value, refs)
    return "declared", f"declared as {_named(value, refs)}"


def _named(value, refs: dict, absent: str = "not declared") -> str:
    """A manifest value; a @0x resource reference also shows its resolution."""
    ref = refs.get(value) if isinstance(value, str) else None
    if ref is None:
        return opt(value, absent)
    if ref["status"] == "resolved":
        return f"{show(ref['reference'])} ({value})"
    return f"{value} ({show(ref['status'])}: {opt(ref.get('reason'), '-')})"


def _manifest(s: Section, r: dict, refs: dict) -> None:
    m = r["manifest"]
    s.add(Fields([(label, _named(m[key], refs)) for label, key in (
        ("Package", "package"), ("Version name", "version_name"),
        ("Version code", "version_code"), ("minSdkVersion", "min_sdk"),
        ("targetSdkVersion", "target_sdk"), ("maxSdkVersion", "max_sdk"))]))
    flags = r["flags"]
    s.add(Para("Application attributes:"),
          Table(["Attribute", "Source", "Recorded value"],
                [[name, *_flag(flags.get(name), refs)] for name in FLAGS]))
    s.add(Para("Permissions requested (uses-permission):"),
          Bullets([show(p) for p in r["permissions"]]) if r["permissions"] else Para("None."))
    for kind in COMPONENT_KINDS:
        rows = [[_named(c["name"], refs, "(no name)"), show(c["element"]),
                 "undetermined" if c["exported"] is None else show(c["exported"]),
                 show(c["exported_basis"]), _named(c["enabled"], refs),
                 _named(c["permission"], refs), show(c["intent_filters"]),
                 "; ".join(f"{k}={_named(c[k], refs)}" for k in COMPONENT_EXTRA
                           if c.get(k) is not None) or "-"]
                for c in r["components"].get(kind, [])]
        s.add(Para(f"{kind.capitalize()}:"),
              table(["Name", "Element", "Exported", "Exported basis", "Enabled", "Permission",
                     "Intent filters", "Other attributes"], rows, "None declared."))


def _resources(s: Section, r: dict) -> None:
    res = r["resources"]
    tbl = res["table"]
    s.add(Fields([("resources.arsc", show(tbl["status"]) + (
        f" ({show(tbl['error'])})" if tbl.get("error") else ""))]))
    rows = [[ref, show(x["status"]),
             show(x["reference"]) if x["status"] == "resolved" else opt(x.get("reason"), "-")]
            for ref, x in sorted(res["references"].items())]
    s.add(table(["Reference", "Resolution", "Resource name or reason"], rows,
                "The manifest values contain no resource references."))
    xml = r["xml_resources"] or {}
    rows = []
    for ref, x in sorted(xml.items()):
        for f in x["files"] or [{}]:
            rows.append([show(x["reference"]), ref, show(x["status"]),
                         ", ".join(show(b) for b in x["referenced_by"]) or "-",
                         opt(f.get("member"), "-"), opt(f.get("size"), "-"),
                         opt(f.get("sha256"), "-"), opt(f.get("purpose"), "-")])
    s.add(Para("XML resources examined:"),
          table(["Resource", "Reference", "Status", "Referenced by", "APK member", "Size",
                 "SHA-256", "Purpose (by root element)"], rows, "None."),
          *notes("XML resource errors and warnings recorded in the evidence:",
                 [f"{x['reference']}: {show(e)}" for _, x in sorted(xml.items())
                  for e in x["errors"]],
                 [f"{x['reference']} ({show(f['member'])}): {show(e)}"
                  for _, x in sorted(xml.items()) for f in x["files"]
                  for e in f["errors"] + f["warnings"]]))


def _configs(r: dict, kind: str) -> list[tuple[str, dict, dict]]:
    return [(ref, x, f) for ref, x in sorted((r["xml_resources"] or {}).items())
            for f in x["files"] if (f.get("configuration") or {}).get("type") == kind]


def _config_source(s: Section, ref: str, x: dict, f: dict) -> None:
    c = f["configuration"]
    s.add(Fields([("Source XML resource", f"{show(x['reference'])} ({ref})"),
                  ("APK member", show(f["member"])), ("File SHA-256", show(f["sha256"])),
                  ("Referenced by", ", ".join(show(b) for b in x["referenced_by"]) or "-"),
                  ("Interpretation status", show(c["status"]))]))


def _rules(section: dict) -> Table | Para:
    rows = [[show(r["rule"]), declared(r["domain"]), declared(r["path"]), attrs(r["attributes"]),
             "; ".join(show(n) for n in r["errors"] + r["warnings"]) or "-"]
            for r in section["rules"]]
    return table(["Rule", "domain", "path", "Other attributes", "Notes recorded"], rows,
                 "No include or exclude rules are declared.")


def _backup(s: Section, r: dict) -> None:
    found = _configs(r, "backup-rules")
    if not found:
        s.add(Para("No backup-rules (<full-backup-content>) configuration was interpreted in "
                   "this analysis. See the fullBackupContent attribute above."))
    for ref, x, f in found:
        sub = s.sub(f"{x['reference']} ({f['member']})")
        _config_source(sub, ref, x, f)
        c = f["configuration"]
        for section in c["sections"]:
            sub.add(Fields([("Attributes", attrs(section["attributes"]))]), _rules(section))
        sub.add(*notes("Errors and warnings recorded in the evidence:", c["errors"],
                       c["warnings"]))


def _extraction(s: Section, r: dict) -> None:
    found = _configs(r, "data-extraction-rules")
    if not found:
        s.add(Para("No data-extraction-rules configuration was interpreted in this analysis. "
                   "See the dataExtractionRules attribute above."))
    for ref, x, f in found:
        sub = s.sub(f"{x['reference']} ({f['member']})")
        _config_source(sub, ref, x, f)
        c = f["configuration"]
        for name in ("cloud-backup", "device-transfer"):
            sections = [sec for sec in c["sections"] if sec["section"] == name]
            part = sub.sub(f"<{name}>")
            if not sections:
                part.add(Para(f"<{name}> is not declared."))
            for section in sections:
                part.add(Fields([("Attributes", attrs(section["attributes"]))]),
                         _rules(section))
        sub.add(*notes("Errors and warnings recorded in the evidence:", c["errors"],
                       c["warnings"]))


def _cleartext(f: dict) -> str:
    return f"cleartextTrafficPermitted is {declared(f)}."


def _anchors(s: Section, anchors: dict | None) -> None:
    if anchors is None:
        s.add(Para("No <trust-anchors> are declared here."))
        return
    items = []
    for cert in anchors["certificates"]:
        src = cert["src"]
        if src["kind"] == "resource":
            named = src.get("resource") or {}
            where = (f"{show(named['reference'])} ({show(src['value'])})"
                     if named.get("status") == "resolved"
                     else f"{show(src['value'])} (unresolved)")
            text = f"A resource trust anchor is declared: {where}"
        elif src["kind"] in ("system", "user"):
            text = f"A {src['kind']} trust anchor is declared"
        elif src["kind"] is None:
            text = "A <certificates> element without src is declared"
        else:
            text = f"A trust anchor with src {show(src['value'])} (not recognized) is declared"
        items.append(f"{text}; overridePins is {declared(cert['overridePins'])}.")
    s.add(Para("Trust anchors:"), Bullets(items) if items else Para("<trust-anchors> lists no "
                                                                    "certificates."))


def _network(s: Section, r: dict) -> None:
    found = _configs(r, "network-security-config")
    if not found:
        s.add(Para("No network-security-config was interpreted in this analysis. See the "
                   "networkSecurityConfig attribute above."))
    for ref, x, f in found:
        sub = s.sub(f"{x['reference']} ({f['member']})")
        _config_source(sub, ref, x, f)
        c = f["configuration"]
        base = sub.sub("base-config")
        if c["base_config"] is None:
            base.add(Para("<base-config> is not declared."))
        else:
            b = c["base_config"]
            base.add(Para(_cleartext(b["cleartextTrafficPermitted"])))
            _anchors(base, b["trust_anchors"])
            if b["other_attributes"]:
                base.add(Fields([("Other attributes", attrs(b["other_attributes"]))]))
        if not c["domain_configs"]:
            sub.add(Para("No <domain-config> is declared."))
        for dc in c["domain_configs"]:
            title = f"domain-config[{dc['index']}]" + (
                "" if dc["parent"] is None else f" (inside domain-config[{dc['parent']}])")
            d = sub.sub(title)
            d.add(table(["Domain (exact text)", "includeSubdomains"],
                        [[opt(dom["name"]["value"], "(no name)"),
                          declared(dom["includeSubdomains"])] for dom in dc["domains"]],
                        "No <domain> is declared."),
                  Para(_cleartext(dc["cleartextTrafficPermitted"])))
            if dc["trust_anchors"] is not None:
                _anchors(d, dc["trust_anchors"])
            pins = dc["pin_set"]
            if pins is None:
                d.add(Para("No <pin-set> is declared here."))
            else:
                d.add(Para(f"A certificate pin-set is present with {len(pins['pins'])} pin(s); "
                           f"expiration is {declared(pins['expiration'])}. Pin values are not "
                           "retained in the evidence."),
                      table(["Digest", "Value present", "Decoded length (bytes)"],
                            [[declared(p["digest"]), show(p["value_present"]),
                              opt(p["decoded_length"], "-")] for p in pins["pins"]],
                            "The pin-set lists no pins."))
            if dc["inherits_from"]:
                d.add(Bullets([f"{key} is not declared here; it would inherit from "
                               f"{source or 'nothing declared in this file'}."
                               for key, source in sorted(dc["inherits_from"].items())]))
            if dc["other_attributes"]:
                d.add(Fields([("Other attributes", attrs(dc["other_attributes"]))]))
        debug = sub.sub("debug-overrides")
        if c["debug_overrides"] is None:
            debug.add(Para("<debug-overrides> is not declared."))
        else:
            debug.add(Para("<debug-overrides> is declared."))
            _anchors(debug, c["debug_overrides"]["trust_anchors"])
        sub.add(*notes("Errors and warnings recorded in the evidence:", c["errors"],
                       c["warnings"]))


def apk_section(s: Section, r: dict) -> None:
    apk, inv = r["apk"], r["inventory"]
    s.add(Fields([("Analysis status (as recorded)", show(r["status"])),
                  ("Package", show(r["package"])),
                  ("Inventory used", f"{show(inv['file'])} (SHA-256 {show(inv['sha256'])}, "
                                     f"collected {show(inv['collected_at'])})"),
                  ("Acquisition integrity policy", acquisition_policy(r)),
                  ("Remote APK path", show(apk["remote_path"])),
                  ("APK SHA-256", opt(apk["sha256"], "not recorded")),
                  ("APK size (bytes)", opt(apk["size"], "not recorded")),
                  ("APK kept at", opt(apk["local_path"], "not kept"))]),
          *notes("Warnings recorded in the evidence:", r["warnings"]),
          *notes("Errors recorded in the evidence:", r["errors"]))
    if r["manifest"] is None:
        s.add(Para(f"Manifest: not available — this analysis recorded no manifest findings "
                   f"(status {show(r['status'])})."))
        return
    refs = r["resources"]["references"] if r["resources"] else {}
    _manifest(s.sub("Manifest"), r, refs)
    _resources(s.sub("Resources"), r)
    _backup(s.sub("Backup Configuration"), r)
    _extraction(s.sub("Data Extraction Configuration"), r)
    _network(s.sub("Network Security Configuration"), r)


# -- the whole report -----------------------------------------------------------------

def _newest(items: list[Item], kind: str) -> Item | None:
    found = [i for i in items if i.kind == kind and i.record is not None]
    return found[-1] if found else None  # items are in file-name (collection time) order


def build(exam, now: datetime) -> Report:
    """The report for an Examination (see reporting.examine)."""
    target, items = exam.target, exam.items
    now = now.astimezone(timezone.utc)
    tid = target.target_id
    device, inventory = _newest(items, "device-info"), _newest(items, "packages")
    apks: dict[str, Item] = {}
    for i in items:
        if i.kind == "apk-analysis" and i.record is not None:
            apks[show(i.record.get("package"))] = i  # later (newer) files replace earlier
    used = {i.file for i in [device, inventory, *apks.values()] if i}

    hashes = {s: sum(i.status is s for i in items) for s in Status}
    links = [exam.linkage(i) for i in items if i.audit]
    info = Section("Report Information").add(
        Fields([("Target ID", tid),
                ("Report generated at", now.isoformat("T", "microseconds")),
                ("Generated by", f"android-security-lab {__version__}"),
                ("Evidence hashes", ", ".join(f"{n} {s.value}" for s, n in hashes.items())),
                ("Audit linkage", ", ".join(f"{links.count(s)} {s}" for s in (
                    CHAIN_VERIFIED, CHAIN_BROKEN, LEGACY_UNCHAINED, UNVERIFIABLE))),
                ("Audit chain", f"{exam.chain.status}; checkpoints: "
                                f"{exam.chain.checkpoint_status}; signatures: "
                                f"{exam.chain.signature_summary}")]),
        Para("Report generation time is when this document was produced. Each evidence item "
             "lists its own collection time."),
        Table(["Evidence type", "Files", "Rendered"],
              [[kind, str(sum(i.kind == kind for i in items)),
                str(sum(i.kind == kind and i.file in used for i in items))]
               for kind in KIND_TITLES]),
        Para("This report restates observations recorded in saved local evidence. It makes "
             "no assessments and assigns no scores or rankings. Generating it read saved "
             "files, checkpoints and the target database only; no device was contacted."))

    dev = Section("Device Information")
    if device:
        dev.add(*provenance(device, exam))
        guarded(dev, device, exam, device_section)
    else:
        not_available(dev, items, "device-info", tid)

    pkg = Section("Package Inventory")
    if inventory:
        apk_hashes = {
            name: show(i.record["apk"]["sha256"]) for name, i in apks.items()
            if i.status is Status.VERIFIED and exam.linkage(i) in (CHAIN_VERIFIED, LEGACY_UNCHAINED)
            and isinstance(i.record.get("inventory"), dict)
            and i.record["inventory"].get("sha256") == inventory.sha256
            and isinstance(i.record.get("apk"), dict) and i.record["apk"].get("sha256")}
        pkg.add(*provenance(inventory, exam))
        guarded(pkg, inventory, exam, lambda s, r: packages_section(s, r, apk_hashes))
    else:
        not_available(pkg, items, "packages", tid)

    analyses = Section("APK Analyses")
    if apks:
        analyses.add(Para(f"{len(apks)} package(s); the newest analysis of each is shown."))
        for name, item in sorted(apks.items()):
            s = analyses.sub(name)
            s.add(*provenance(item, exam))
            guarded(s, item, exam, apk_section)
    else:
        not_available(analyses, items, "apk-analysis", tid)

    return Report(f"Android Security Assessment Report — {tid}",
                  [info, target_section(target, now), integrity_section(exam, used), dev, pkg,
                   analyses])