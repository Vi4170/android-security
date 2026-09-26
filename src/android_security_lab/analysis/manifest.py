"""Offline static analysis of an APK's AndroidManifest.xml. The APK is untrusted input.

Only `AndroidManifest.xml`, `resources.arsc` and the XML resource files that the resource
table names for resolved @xml references are ever decompressed (each bounded, read into
memory, looked up by exact name in the ZIP index); nothing is extracted to disk and no
APK code, native library or resource is loaded or run. The manifest is Android binary XML (AXML), decoded by the small bounds-
checked parser below; any structural problem is an ApkError, never a guess.

Attributes are identified by their Android resource ID where it is known (ATTR_IDS), as
Android itself does; a name string that claims a known attribute under another ID is not
trusted and is reported. Findings are observed facts: nothing is labelled vulnerable.
"""

from __future__ import annotations

import hashlib
import struct
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import network_security
from .backup_rules import interpret, purpose
from .resources import MAX_TABLE, ApkError, resolve_references, string_pool

MAX_MANIFEST = 4 * 1024 * 1024  # bytes decompressed; real manifests are KBs
MAX_ENTRIES = 100_000
MAX_ELEMENTS = 50_000
MAX_DEPTH = 64
MAX_ATTRIBUTES = 1024  # per element
MAX_TEXT = 64 * 1024  # characters of element text kept per document
MAX_XML = 1024 * 1024  # bytes per referenced XML resource file
MAX_XML_TOTAL = 8 * 1024 * 1024  # bytes read across all referenced XML resource files
MAX_XML_RESOURCES = 32  # referenced XML resources examined per APK
MAX_MEMBER_NAME = 1024
ANDROID_NS = "http://schemas.android.com/apk/res/android"
MANIFEST = "AndroidManifest.xml"
TABLE = "resources.arsc"

RES_STRING_POOL, RES_XML, RES_XML_START_ELEMENT, RES_XML_END_ELEMENT, RES_XML_RESOURCE_MAP = (
    0x0001, 0x0003, 0x0102, 0x0103, 0x0180)
RES_XML_CDATA = 0x0104
NO_INDEX = 0xFFFFFFFF
TYPE_NULL, TYPE_REFERENCE, TYPE_STRING = 0x00, 0x01, 0x03
TYPE_INT_DEC, TYPE_INT_HEX, TYPE_INT_BOOLEAN = 0x10, 0x11, 0x12

# android.R.attr IDs for the attributes whose meaning matters here.
ATTR_IDS = {
    0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission",
    0x01010008: "writePermission", 0x0101000E: "enabled", 0x0101000F: "debuggable",
    0x01010010: "exported", 0x01010018: "authorities", 0x0101001B: "grantUriPermissions",
    0x0101020C: "minSdkVersion", 0x0101021B: "versionCode", 0x0101021C: "versionName",
    0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion", 0x01010280: "allowBackup",
}
KNOWN_NAMES = frozenset(ATTR_IDS.values())
COMPONENTS = {"activity": "activities", "activity-alias": "activities", "service": "services",
              "receiver": "receivers", "provider": "providers"}
FLAGS = ("debuggable", "allowBackup", "fullBackupContent", "dataExtractionRules",
         "networkSecurityConfig")


@dataclass
class Element:
    tag: str
    attrs: dict = field(default_factory=dict)
    children: list = field(default_factory=list)
    text: str = ""  # character data directly inside the element (bounded by MAX_TEXT)

    def all(self, tag: str) -> list[Element]:
        return [c for c in self.children if c.tag == tag]


# -- ZIP ------------------------------------------------------------------------

def _unsafe_name(name: str) -> bool:
    return (name.startswith(("/", "\\")) or "\\" in name or ".." in name.split("/")
            or (len(name) > 1 and name[1] == ":") or not name.isprintable())


def _read_member(zf: zipfile.ZipFile, infos: list, name: str,
                 limit: int) -> tuple[bytes | None, str | None]:
    """(bytes of archive member `name`, or None if absent, or an error): an exact lookup in
    the ZIP index, read into memory, at most `limit` bytes. Never extracts, never fatal."""
    members = [i for i in infos if i.filename == name]
    if not members:
        return None, None
    if len(members) > 1:
        return None, f"APK has more than one {name} entry"
    if members[0].is_dir():
        return None, f"{name} is a directory entry"
    if members[0].file_size > limit:
        return None, f"{name} is larger than {limit} bytes"
    try:
        with zf.open(members[0]) as fh:
            data = fh.read(limit + 1)
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError,
            NotImplementedError, ValueError) as exc:
        return None, f"{name} is unreadable: {type(exc).__name__}: {exc}"
    if len(data) > limit:
        return None, f"{name} decompresses to more than {limit} bytes"
    return data, None


def read_manifest(path: Path) -> tuple[bytes, dict, tuple[bytes | None, str | None]]:
    """(AndroidManifest.xml bytes, ZIP facts, (resources.arsc bytes, error)). Reads those
    two members only, bounded; the resource table is optional."""
    try:
        # ZipFile() builds an object per central-directory entry, so read the declared count
        # from the end record first (zipfile's own reader of it) and refuse before that.
        # ponytail: private zipfile API (unchanged for 15+ years); parse the EOCD record
        # ourselves if it ever goes away (tests fail loudly if it does).
        with open(path, "rb") as fh:
            end_record = zipfile._EndRecData(fh)
        if end_record is None:
            raise zipfile.BadZipFile("no end of central directory record")
        if end_record[zipfile._ECD_ENTRIES_TOTAL] > MAX_ENTRIES:
            raise ApkError(f"APK has more than {MAX_ENTRIES} entries")
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ENTRIES:
                raise ApkError(f"APK has more than {MAX_ENTRIES} entries")
            names = [i.filename for i in infos]
            unsafe = sorted({n for n in names if _unsafe_name(n)})
            duplicates = sorted(n for n, c in Counter(names).items() if c > 1)
            manifests = [i for i in infos if i.filename == MANIFEST]
            if not manifests:
                raise ApkError("APK has no AndroidManifest.xml")
            if len(manifests) > 1:  # which one wins differs between readers: refuse
                raise ApkError("APK has more than one AndroidManifest.xml entry")
            if manifests[0].file_size > MAX_MANIFEST:
                raise ApkError(f"AndroidManifest.xml is larger than {MAX_MANIFEST} bytes")
            with zf.open(manifests[0]) as fh:
                data = fh.read(MAX_MANIFEST + 1)  # the declared size may lie
            table = _read_member(zf, infos, TABLE, MAX_TABLE)
    except ApkError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, OSError,
            RuntimeError, NotImplementedError, ValueError) as exc:  # RuntimeError: encrypted
        raise ApkError(f"APK is not a readable ZIP archive: {type(exc).__name__}: {exc}") from None
    if len(data) > MAX_MANIFEST:
        raise ApkError(f"AndroidManifest.xml decompresses to more than {MAX_MANIFEST} bytes")
    facts = {"entries": len(infos),
             "unsafe_names": [ascii(n)[:120] for n in unsafe[:20]], "unsafe_name_count": len(unsafe),
             "duplicate_names": [ascii(n)[:120] for n in duplicates[:20]]}
    return data, facts, table


# -- binary XML -----------------------------------------------------------------

def _value(dtype: int, data: int, raw: int, s) -> object:
    if dtype == TYPE_STRING:
        return s(raw if raw != NO_INDEX else data)
    if dtype == TYPE_INT_BOOLEAN:
        return data != 0
    if dtype == TYPE_INT_DEC:
        return data - (1 << 32) if data & 0x80000000 else data
    if dtype == TYPE_INT_HEX:
        return data
    if dtype == TYPE_REFERENCE:
        return f"@0x{data:08x}"  # a resource reference; resources.arsc is not resolved
    if dtype == TYPE_NULL:
        return None
    return f"0x{data:08x} (value type 0x{dtype:02x})"


def parse_axml(buf: bytes, warnings: list[str] | None = None,
               name: str = MANIFEST) -> Element:
    """Decode Android binary XML into an Element tree. Raises ApkError if malformed;
    `name` only labels the messages."""
    warnings = [] if warnings is None else warnings
    try:
        return _parse_axml(buf, warnings, name)
    except (struct.error, IndexError) as exc:
        raise ApkError(f"{name} is malformed: {exc}") from None
    except ApkError as exc:  # every message names the file it is about
        raise ApkError(str(exc) if str(exc).startswith(name) else f"{name}: {exc}") from None


def _parse_axml(buf: bytes, warnings: list[str], label: str) -> Element:
    if len(buf) < 8:
        raise ApkError(f"{label} is too short to be binary XML")
    ctype, header, size = struct.unpack_from("<HHI", buf, 0)
    if ctype != RES_XML or header < 8 or size < 8:
        raise ApkError(f"{label} is not Android binary XML")
    if size > len(buf):
        raise ApkError(f"{label} is malformed: truncated")
    strings: list[str] | None = None
    resmap: tuple = ()
    stack: list[Element] = []
    root = None
    elements = 0
    text_left = MAX_TEXT

    def s(i: int) -> str | None:
        if i == NO_INDEX:
            return None
        if strings is None or i >= len(strings):
            raise ApkError(f"string index {i} out of range")
        return strings[i]

    off = header
    while off < size:
        ctype, header, csize = struct.unpack_from("<HHI", buf, off)
        end = off + csize
        if header < 8 or csize < header or end > size:
            raise ApkError(f"malformed chunk at offset {off}")
        if ctype == RES_STRING_POOL:
            if strings is not None:
                raise ApkError("more than one string pool")
            strings = string_pool(buf, off, header, end, 2 * len(buf))
        elif ctype == RES_XML_RESOURCE_MAP:
            resmap = struct.unpack_from(f"<{(csize - header) // 4}I", buf, off + header)
        elif ctype == RES_XML_START_ELEMENT:
            elements += 1
            if elements > MAX_ELEMENTS or len(stack) >= MAX_DEPTH:
                raise ApkError("exceeds element count or depth limits")
            _ns, name, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", buf, off + header)
            first = off + header + attr_start
            if attr_count > MAX_ATTRIBUTES:
                raise ApkError(f"element has more than {MAX_ATTRIBUTES} attributes")
            if attr_size < 20 or first + attr_count * attr_size > end:
                raise ApkError("attributes run past their element")
            el = Element(s(name) or "")
            for i in range(attr_count):
                a_ns, a_name, raw, _vsize, _res0, dtype, data = struct.unpack_from(
                    "<IIIHBBI", buf, first + i * attr_size)
                key = _attr_key(s(a_ns), s(a_name) or "",
                                resmap[a_name] if a_name < len(resmap) else None, warnings)
                if key in el.attrs:
                    warnings.append(f"<{el.tag}> repeats attribute {key}; first kept")
                    continue
                el.attrs[key] = _value(dtype, data, raw, s)
            if stack:
                stack[-1].children.append(el)
            elif root is None:
                root = el
            else:
                raise ApkError("more than one root element")
            stack.append(el)
        elif ctype == RES_XML_END_ELEMENT:
            _ns, name = struct.unpack_from("<II", buf, off + header)
            if not stack or stack[-1].tag != (s(name) or ""):
                raise ApkError("unbalanced end element")
            stack.pop()
        elif ctype == RES_XML_CDATA and stack:  # text inside the current element
            if off + header + 4 > end:
                raise ApkError("text chunk runs past its end")
            text = s(struct.unpack_from("<I", buf, off + header)[0]) or ""
            text_left -= len(text)
            if text_left < 0:
                raise ApkError(f"element text exceeds {MAX_TEXT} characters")
            stack[-1].text += text
        off = end  # namespaces and unknown chunks are skipped
    if root is None or stack:
        raise ApkError("no complete root element")
    return root


def _attr_key(ns: str | None, name: str, rid: int | None, warnings: list[str]) -> str:
    known = ATTR_IDS.get(rid)
    if known:
        if name != known:
            warnings.append(f"attribute named {name!r} has the resource ID of {known!r}")
        return known
    if name in KNOWN_NAMES and rid is not None:  # claims a known attribute, wrong ID
        warnings.append(f"attribute named {name!r} has resource ID 0x{rid:08x}; not trusted")
        return f"{name}@0x{rid:08x}"
    if ns and ns != ANDROID_NS:
        return f"{{{ns}}}{name}"
    return name


# -- findings ------------------------------------------------------------------

def _full_name(name, package):
    if not isinstance(name, str) or not isinstance(package, str):
        return name
    if name.startswith("."):
        return package + name
    return name if "." in name else f"{package}.{name}"


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None


def exported_state(tag: str, attrs: dict, has_filter: bool, target_sdk) -> tuple:
    """(exported: bool | None, basis) from the manifest alone."""
    if "exported" in attrs:
        value = _as_bool(attrs["exported"])
        return (value, "explicit") if value is not None else (
            None, f"explicit but unresolved ({attrs['exported']!r})")
    if tag == "provider":
        if not isinstance(target_sdk, int):
            return None, "undetermined: provider default depends on targetSdkVersion"
        return (target_sdk <= 16,
                f"default for providers with targetSdkVersion {target_sdk} (true only <= 16)")
    if has_filter:
        return True, "default: has an intent-filter"
    return False, "default: no intent-filter"


def analyze_manifest(root: Element, warnings: list[str]) -> dict:
    if root.tag != "manifest":
        raise ApkError(f"root element is <{root.tag}>, not <manifest>")
    package = root.attrs.get("package")
    uses_sdk = (root.all("uses-sdk") or [Element("uses-sdk")])[0]
    apps = root.all("application")
    if len(apps) != 1:
        warnings.append(f"manifest has {len(apps)} <application> elements")
    app = apps[0] if apps else Element("application")
    target_sdk = uses_sdk.attrs.get("targetSdkVersion")

    permissions = set()
    for el in root.children:
        if el.tag in ("uses-permission", "uses-permission-sdk-23"):
            name = el.attrs.get("name")
            if isinstance(name, str):
                permissions.add(name)
            else:
                warnings.append(f"<{el.tag}> without a usable android:name")

    components = {kind: [] for kind in dict.fromkeys(COMPONENTS.values())}
    for el in app.children:
        if el.tag not in COMPONENTS:
            continue
        filters = len(el.all("intent-filter"))
        exported, basis = exported_state(el.tag, el.attrs, filters > 0, target_sdk)
        entry = {"name": _full_name(el.attrs.get("name"), package), "element": el.tag,
                 "exported": exported, "exported_basis": basis,
                 "enabled": el.attrs.get("enabled"), "permission": el.attrs.get("permission"),
                 "intent_filters": filters}
        if el.tag == "provider":
            entry.update({k: el.attrs.get(k) for k in (
                "authorities", "readPermission", "writePermission", "grantUriPermissions")})
        if el.tag == "activity-alias":
            entry["target_activity"] = _full_name(el.attrs.get("targetActivity"), package)
        if entry["name"] is None:
            warnings.append(f"<{el.tag}> without android:name")
        components[COMPONENTS[el.tag]].append(entry)
    for entries in components.values():
        entries.sort(key=lambda e: (str(e["name"]), e["element"]))

    return {
        "manifest": {"package": package, "version_code": root.attrs.get("versionCode"),
                     "version_name": root.attrs.get("versionName"),
                     "min_sdk": uses_sdk.attrs.get("minSdkVersion"), "target_sdk": target_sdk,
                     "max_sdk": uses_sdk.attrs.get("maxSdkVersion")},
        "permissions": sorted(permissions),
        "components": components,
        # As declared on <application>; null = not declared (the platform default applies).
        "flags": {flag: app.attrs.get(flag) for flag in FLAGS},
    }


# -- referenced XML resources -----------------------------------------------------

def _unresolved(ref: str) -> dict:
    return {"id": ref, "status": "unresolved", "reason": "no resource table"}


def _xml_format(data: bytes) -> str:
    if data[:2] == b"\x03\x00":
        return "binary-xml"
    if data.removeprefix(b"\xef\xbb\xbf").lstrip()[:1] == b"<":
        return "text-xml"
    return "unknown"


def _count(root: Element) -> int:
    count, stack = 0, [root]
    while stack:
        el = stack.pop()
        count += 1
        stack.extend(el.children)
    return count


def _interpret(root: Element, resolve) -> tuple[str, dict | None]:
    """(purpose, declared configuration) by root element; ("unknown", None) otherwise."""
    if root.tag == network_security.ROOT:
        return network_security.PURPOSE, network_security.interpret(root, resolve)
    return purpose(root), interpret(root)


def examine_xml_file(zf: zipfile.ZipFile, infos: list, member: str,
                     budget: int, resolve=None) -> tuple[dict, int]:
    """(result, bytes read) for the XML resource file named `member` by the resource table;
    `infos` are the archive entries (at least those) carrying that name.
    `member` is only ever an exact key into this APK's ZIP index: never a host path."""
    safe = (isinstance(member, str) and 0 < len(member) <= MAX_MEMBER_NAME
            and not _unsafe_name(member))
    result = {"member": member if safe else ascii(member)[:120], "size": None, "sha256": None,
              "format": None, "status": "malformed", "root": None, "elements": None,
              "purpose": None, "configuration": None, "warnings": [], "errors": []}
    if not safe:
        result["errors"].append("unsafe or overlong archive member name; not looked up")
        return result, 0
    data, error = _read_member(zf, infos, member, min(MAX_XML, budget))
    if error:
        result["errors"].append(error)
        return result, 0
    if data is None:
        result.update(status="missing", errors=["no such member in the APK"])
        return result, 0
    result.update(size=len(data), sha256=hashlib.sha256(data).hexdigest(),
                  format=_xml_format(data))
    if result["format"] != "binary-xml":
        result.update(status="unsupported",
                      errors=[f"{result['format']} is not parsed (only Android binary XML)"])
        return result, len(data)
    try:
        root = parse_axml(data, result["warnings"], name=member)
    except ApkError as exc:
        result["errors"].append(str(exc))
        return result, len(data)
    kind, configuration = _interpret(root, resolve or _unresolved)
    result.update(status="complete", root=root.tag, elements=_count(root), purpose=kind,
                  configuration=configuration)
    return result, len(data)


def examine_xml_resources(path: Path, table, references: dict, warnings: list[str]) -> dict:
    """Locate and parse the files of the resolved @xml references, inside this APK only.
    Structure only: nothing here interprets what the XML configures."""
    refs = [(ref, r) for ref, r in sorted(references.items())
            if r["status"] == "resolved" and r["type"] == "xml"]
    if len(refs) > MAX_XML_RESOURCES:
        warnings.append(f"only the first {MAX_XML_RESOURCES} of {len(refs)} XML resources examined")
        refs = refs[:MAX_XML_RESOURCES]
    out: dict = {}
    if not refs:
        return out
    budget = MAX_XML_TOTAL
    try:
        with zipfile.ZipFile(path) as zf:  # the APK read_manifest() already validated
            by_name: dict[str, list] = {}  # one pass over the index, then O(1) lookups
            for info in zf.infolist():
                by_name.setdefault(info.filename, []).append(info)
            for ref, r in refs:
                entry = {"reference": r["reference"], "status": "complete", "files": [],
                         "referenced_by": [], "errors": []}
                try:
                    members = table.file_paths(int(ref[3:], 16))
                except ApkError as exc:
                    members, entry["errors"] = [], [str(exc)]
                if not members:
                    entry["status"] = "malformed" if entry["errors"] else "missing"
                    entry["errors"] = entry["errors"] or ["the resource table gives no file"]
                for member in members:
                    result, used = examine_xml_file(
                        zf, by_name.get(member, []), member, budget,
                        lambda ref: table.resolve(int(ref[3:], 16)))
                    budget -= used
                    entry["files"].append(result)
                    if entry["status"] == "complete" and result["status"] != "complete":
                        entry["status"] = result["status"]
                if entry["status"] != "complete":
                    warnings.append(f"XML resource {r['reference']} ({ref}): {entry['status']}")
                out[ref] = entry
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        warnings.append(f"XML resources not examined: {type(exc).__name__}")
    return out


# Which configuration each <application> attribute refers to (by the file's root element).
EXPECTED_PURPOSE = {"fullBackupContent": "backup-rules",
                    "dataExtractionRules": "data-extraction-rules",
                    "networkSecurityConfig": network_security.PURPOSE}


def _associate(findings: dict, warnings: list[str]) -> None:
    """Record which <application> attributes reference each XML resource, warn when a
    referenced file's structure is not the configuration that attribute expects, and
    surface configurations that were only partly understood."""
    xml = findings["xml_resources"]
    for flag, value in findings["flags"].items():
        if isinstance(value, str) and value in xml:
            xml[value]["referenced_by"].append(f"application.{flag}")
            expected = EXPECTED_PURPOSE.get(flag)
            for f in xml[value]["files"]:
                if expected and f["status"] == "complete" and f["purpose"] != expected:
                    warnings.append(f"{xml[value]['reference']} is referenced by {flag} but "
                                    f"its <{f['root']}> root is not {expected}; not treated "
                                    "as one")
    for ref, entry in xml.items():
        for f in entry["files"]:
            if f["configuration"] and f["configuration"]["status"] != "complete":
                warnings.append(f"{entry['reference']} ({f['member']}): {f['purpose']} "
                                "only partly understood; see its warnings/errors")


def parse_apk(path: Path) -> dict:
    """ZIP facts plus manifest findings and warnings. Raises ApkError if unanalysable."""
    data, facts, (table, table_error) = read_manifest(path)
    warnings: list[str] = []
    findings = analyze_manifest(parse_axml(data, warnings), warnings)
    findings["resources"], parsed_table = resolve_references(findings, table, table_error,
                                                             warnings)
    findings["xml_resources"] = examine_xml_resources(
        path, parsed_table, findings["resources"]["references"], warnings)
    _associate(findings, warnings)
    if facts["unsafe_name_count"]:
        warnings.append(f"{facts['unsafe_name_count']} ZIP entries have unsafe names "
                        "(never extracted)")
    if facts["duplicate_names"]:
        warnings.append("ZIP has duplicate entry names")
    return {"zip": facts, **findings, "warnings": warnings}
