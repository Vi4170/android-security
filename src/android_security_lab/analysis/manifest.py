"""Offline static analysis of an APK's AndroidManifest.xml. The APK is untrusted input.

Only `AndroidManifest.xml` is ever decompressed (at most MAX_MANIFEST bytes, read into
memory); nothing is extracted to disk and no APK code, native library or resource is
loaded or run. The manifest is Android binary XML (AXML), decoded by the small bounds-
checked parser below; any structural problem is an ApkError, never a guess.

Attributes are identified by their Android resource ID where it is known (ATTR_IDS), as
Android itself does; a name string that claims a known attribute under another ID is not
trusted and is reported. Findings are observed facts: nothing is labelled vulnerable.
"""

from __future__ import annotations

import struct
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

MAX_MANIFEST = 4 * 1024 * 1024  # bytes decompressed; real manifests are KBs
MAX_ENTRIES = 100_000
MAX_ELEMENTS = 50_000
MAX_DEPTH = 64
ANDROID_NS = "http://schemas.android.com/apk/res/android"
MANIFEST = "AndroidManifest.xml"

RES_STRING_POOL, RES_XML, RES_XML_START_ELEMENT, RES_XML_END_ELEMENT, RES_XML_RESOURCE_MAP = (
    0x0001, 0x0003, 0x0102, 0x0103, 0x0180)
UTF8_FLAG = 0x100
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
FLAGS = ("debuggable", "allowBackup", "fullBackupContent", "dataExtractionRules")


class ApkError(ValueError):
    """The APK or its manifest cannot be analysed."""


@dataclass
class Element:
    tag: str
    attrs: dict = field(default_factory=dict)
    children: list = field(default_factory=list)

    def all(self, tag: str) -> list[Element]:
        return [c for c in self.children if c.tag == tag]


# -- ZIP ------------------------------------------------------------------------

def _unsafe_name(name: str) -> bool:
    return (name.startswith(("/", "\\")) or "\\" in name or ".." in name.split("/")
            or (len(name) > 1 and name[1] == ":") or not name.isprintable())


def read_manifest(path: Path) -> tuple[bytes, dict]:
    """(AndroidManifest.xml bytes, ZIP facts). Reads that one member only, bounded."""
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
    return data, facts


# -- binary XML -----------------------------------------------------------------

def _string_pool(buf: bytes, start: int, header: int, end: int) -> list[str]:
    count, _styles, flags, strings_start = struct.unpack_from("<IIII", buf, start + 8)
    if count > (end - start - header) // 4:
        raise ApkError("string pool count exceeds its chunk")
    offsets = struct.unpack_from(f"<{count}I", buf, start + header)
    base, utf8, out, budget = start + strings_start, flags & UTF8_FLAG, [], 2 * MAX_MANIFEST
    for off in offsets:
        p = base + off
        if utf8:
            for _ in range(2):  # UTF-16 length (skipped), then UTF-8 byte length
                n = buf[p]
                n, p = ((n & 0x7F) << 8 | buf[p + 1], p + 2) if n & 0x80 else (n, p + 1)
            raw, enc = buf[p:p + n], "utf-8"
        else:
            n = struct.unpack_from("<H", buf, p)[0]
            if n & 0x8000:
                n, p = (n & 0x7FFF) << 16 | struct.unpack_from("<H", buf, p + 2)[0], p + 4
            else:
                p += 2
            n *= 2
            raw, enc = buf[p:p + n], "utf-16-le"
        if p + n > end:
            raise ApkError("string runs past the string pool")
        budget -= n  # offsets may all point at one long string: bound the total decoded
        if budget < 0:
            raise ApkError("string pool decodes to too much data")
        out.append(raw.decode(enc, "replace"))
    return out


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


def parse_axml(buf: bytes, warnings: list[str] | None = None) -> Element:
    """Decode Android binary XML into an Element tree. Raises ApkError if malformed."""
    warnings = [] if warnings is None else warnings
    try:
        return _parse_axml(buf, warnings)
    except (struct.error, IndexError) as exc:
        raise ApkError(f"AndroidManifest.xml is malformed: {exc}") from None


def _parse_axml(buf: bytes, warnings: list[str]) -> Element:
    if len(buf) < 8:
        raise ApkError("AndroidManifest.xml is too short to be binary XML")
    ctype, header, size = struct.unpack_from("<HHI", buf, 0)
    if ctype != RES_XML or header < 8 or size < 8:
        raise ApkError("AndroidManifest.xml is not Android binary XML")
    if size > len(buf):
        raise ApkError("AndroidManifest.xml is malformed: truncated")
    strings: list[str] | None = None
    resmap: tuple = ()
    stack: list[Element] = []
    root = None
    elements = 0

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
            strings = _string_pool(buf, off, header, end)
        elif ctype == RES_XML_RESOURCE_MAP:
            resmap = struct.unpack_from(f"<{(csize - header) // 4}I", buf, off + header)
        elif ctype == RES_XML_START_ELEMENT:
            elements += 1
            if elements > MAX_ELEMENTS or len(stack) >= MAX_DEPTH:
                raise ApkError("manifest exceeds element count or depth limits")
            _ns, name, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", buf, off + header)
            first = off + header + attr_start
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
        off = end  # namespaces, CDATA and unknown chunks are skipped
    if root is None or stack:
        raise ApkError("manifest has no complete root element")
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


def parse_apk(path: Path) -> dict:
    """ZIP facts plus manifest findings and warnings. Raises ApkError if unanalysable."""
    data, facts = read_manifest(path)
    warnings: list[str] = []
    findings = analyze_manifest(parse_axml(data, warnings), warnings)
    if facts["unsafe_name_count"]:
        warnings.append(f"{facts['unsafe_name_count']} ZIP entries have unsafe names "
                        "(never extracted)")
    if facts["duplicate_names"]:
        warnings.append("ZIP has duplicate entry names")
    return {"zip": facts, **findings, "warnings": warnings}
