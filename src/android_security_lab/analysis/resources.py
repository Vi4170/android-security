"""Offline reader for an APK's resources.arsc: resource ID -> @type/name. Untrusted input.

Works on bytes only (the APK layer reads the member); it never touches a device, runs a
process, or uses the network or the filesystem. It reads just enough of the table to name
resources and never interprets resource values:

    table (0x0002) -> package (0x0200): id, name, type-name and key-name string pools
                   -> type (0x0201): type id, entry offsets, entries (key index)

A resource ID is 0xPPTTEEEE: package id PP, type id TT (1-based into the type-name pool),
entry index EEEE. Dense 32-bit, 16-bit (FLAG_OFFSET16) and sparse (FLAG_SPARSE) offset
tables and compact entries are read; any other type flag is refused. For `xml` resources
the entry's string value (an index into the table's global value pool) is kept too: it is
the name of the resource's file inside the APK, decoded only when asked for. Every offset and count
is checked against its enclosing chunk before it is used; anything malformed is an
ApkError. An ID the table does not name, or names inconsistently, is reported unresolved:
names are never guessed.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

MAX_TABLE = 64 * 1024 * 1024  # bytes read from resources.arsc
MAX_PACKAGES = 256
MAX_ENTRIES = 500_000  # distinct named resource IDs (large real apps: ~100k)
MAX_SLOTS = 8_000_000  # entry-table slots visited across all type chunks (bounds CPU)
# ponytail: worst case ~5 s for a hostile ~32 MiB table of live slots; lower MAX_SLOTS
# (real apps stay under ~3M) if analysis must be faster.
MAX_STRINGS = 500_000  # per string pool, checked before its offsets are unpacked
MAX_POOL_TEXT = 16 * 1024 * 1024  # decoded bytes per string pool
MAX_FILES = 8  # distinct file values (configurations) per xml resource
MAX_FILE_REFS = 50_000  # xml file values across the table
MAX_VALUE_STRING = 4096  # encoded bytes of a single value string decoded on demand

RES_STRING_POOL, RES_TABLE, RES_TABLE_PACKAGE, RES_TABLE_TYPE = 0x0001, 0x0002, 0x0200, 0x0201
UTF8_FLAG = 0x100
FLAG_SPARSE, FLAG_OFFSET16, ENTRY_FLAG_COMPLEX, ENTRY_FLAG_COMPACT = 0x01, 0x02, 0x0001, 0x0008
TYPE_STRING = 0x03
NO_ENTRY32, NO_ENTRY16 = 0xFFFFFFFF, 0xFFFF
REFERENCE_RE = re.compile(r"@0x[0-9a-f]{8}")


class ApkError(ValueError):
    """An APK, or a structure inside it, cannot be read."""


def chunk(buf: bytes, off: int, end: int) -> tuple[int, int, int]:
    """(type, header size, size) of the chunk at `off`, which must fit before `end`."""
    if off + 8 > end:
        raise ApkError(f"truncated chunk header at offset {off}")
    ctype, header, size = struct.unpack_from("<HHI", buf, off)
    if header < 8 or size < header or off + size > end:
        raise ApkError(f"malformed chunk at offset {off}")
    return ctype, header, size


def string_pool(buf: bytes, start: int, header: int, end: int, budget: int) -> list[str]:
    """Decode a ResStringPool chunk spanning [start, end). At most `budget` bytes of text."""
    if header < 28:
        raise ApkError("string pool header too small")
    count, _styles, flags, strings_start = struct.unpack_from("<IIII", buf, start + 8)
    if count > (end - start - header) // 4:
        raise ApkError("string pool count exceeds its chunk")
    if count > MAX_STRINGS:
        raise ApkError(f"string pool declares more than {MAX_STRINGS} strings")
    offsets = struct.unpack_from(f"<{count}I", buf, start + header)
    base, utf8, out = start + strings_start, flags & UTF8_FLAG, []
    for off in offsets:
        text, n = _string_at(buf, base + off, utf8, end)
        budget -= n  # offsets may all point at one long string: bound the total decoded
        if budget < 0:
            raise ApkError("string pool decodes to too much data")
        out.append(text)
    return out


def _string_at(buf: bytes, p: int, utf8: int, end: int,
               limit: int | None = None) -> tuple[str, int]:
    """(string, encoded byte length) at `p`, which with its data must lie before `end`;
    refused before decoding if longer than `limit` encoded bytes."""
    if p >= end:
        raise ApkError("string offset outside the string pool")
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
    if limit is not None and n > limit:
        raise ApkError(f"string longer than {limit} bytes")
    return raw.decode(enc, "replace"), n


def pool_string(buf: bytes, start: int, header: int, end: int, index: int,
                limit: int = MAX_VALUE_STRING) -> str:
    """Decode only string `index` of the ResStringPool chunk spanning [start, end), at most
    `limit` encoded bytes."""
    if header < 28:
        raise ApkError("string pool header too small")
    count, _styles, flags, strings_start = struct.unpack_from("<IIII", buf, start + 8)
    if count > (end - start - header) // 4 or not 0 <= index < count:
        raise ApkError(f"string index {index} out of range")
    off = struct.unpack_from("<I", buf, start + header + 4 * index)[0]
    return _string_at(buf, start + strings_start + off, flags & UTF8_FLAG, end, limit)[0]


@dataclass
class ResourceTable:
    packages: dict[int, str] = field(default_factory=dict)  # package id -> name
    names: dict[int, tuple[str, str]] = field(default_factory=dict)  # id -> (type, entry)
    conflicts: set[int] = field(default_factory=set)  # ids named differently by two configs
    slots: int = 0  # parse budget: entry-table slots still allowed
    # xml resources only: id -> indexes into the global value string pool (their file names)
    files: dict[int, set[int]] = field(default_factory=dict)
    file_refs: int = 0
    buf: bytes = field(default=b"", repr=False)
    value_pool: tuple[int, int, int] | None = None  # (start, header, end) in buf

    def file_paths(self, res_id: int) -> list[str]:
        """The APK member names the table gives as the file of xml resource `res_id`
        (one per distinct configuration value), decoded on demand. [] if none."""
        indexes = sorted(self.files.get(res_id, ()))
        if indexes and self.value_pool is None:
            raise ApkError("resource table has no value string pool")
        try:
            return [pool_string(self.buf, *self.value_pool, i) for i in indexes]
        except (struct.error, IndexError) as exc:
            raise ApkError(f"resources.arsc value pool is malformed: {exc}") from None

    def resolve(self, res_id) -> dict:
        """{"id", "status": resolved | unresolved | invalid, ...}; never a guessed name."""
        if not isinstance(res_id, int) or isinstance(res_id, bool) or not 0 < res_id <= 0xFFFFFFFF:
            return {"id": repr(res_id)[:40], "status": "invalid", "reason": "not a 32-bit resource ID"}
        ref = f"@0x{res_id:08x}"
        if not res_id >> 16 & 0xFF:
            return {"id": ref, "status": "invalid", "reason": "type id 0"}
        if res_id in self.conflicts:
            return {"id": ref, "status": "unresolved",
                    "reason": "resource table names this ID inconsistently"}
        if res_id not in self.names:
            return {"id": ref, "status": "unresolved", "reason": "not in the resource table"}
        rtype, name = self.names[res_id]
        return {"id": ref, "status": "resolved", "package": self.packages.get(res_id >> 24),
                "type": rtype, "name": name, "reference": f"@{rtype}/{name}"}


def parse_table(buf: bytes) -> ResourceTable:
    """Read resource names from resources.arsc bytes. Raises ApkError if malformed."""
    try:
        return _parse_table(bytes(buf))
    except (struct.error, IndexError) as exc:
        raise ApkError(f"resources.arsc is malformed: {exc}") from None


def _parse_table(buf: bytes) -> ResourceTable:
    ctype, header, size = chunk(buf, 0, len(buf))
    if ctype != RES_TABLE or header < 12:
        raise ApkError("not an Android resource table")
    table, off = ResourceTable(buf=buf), header
    table.slots = MAX_SLOTS
    while off < size:
        ctype, cheader, csize = chunk(buf, off, size)
        if ctype == RES_STRING_POOL:
            if table.value_pool is not None:
                raise ApkError("more than one global string pool")
            table.value_pool = (off, cheader, off + csize)
        elif ctype == RES_TABLE_PACKAGE:
            if len(table.packages) >= MAX_PACKAGES:
                raise ApkError(f"more than {MAX_PACKAGES} packages")
            _package(buf, off, cheader, off + csize, table)
        off += csize  # anything else is not needed
    return table


def _pool_at(buf: bytes, start: int, lo: int, end: int) -> list[str]:
    if not lo <= start < end:
        raise ApkError("string pool offset outside its package")
    ctype, header, size = chunk(buf, start, end)
    if ctype != RES_STRING_POOL:
        raise ApkError("expected a string pool")
    return string_pool(buf, start, header, start + size, MAX_POOL_TEXT)


def _package(buf: bytes, off: int, header: int, end: int, table: ResourceTable) -> None:
    if header < 284:
        raise ApkError("package header too small")
    pid = struct.unpack_from("<I", buf, off + 8)[0]
    if not 0 <= pid <= 0xFF:
        raise ApkError(f"package id {pid} out of range")
    if pid in table.packages:
        raise ApkError(f"package id 0x{pid:02x} appears twice")
    name = buf[off + 12:off + 268].decode("utf-16-le", "replace").split("\0", 1)[0]
    type_strings, _last_type, key_strings, _last_key = struct.unpack_from("<IIII", buf, off + 268)
    id_offset = struct.unpack_from("<I", buf, off + 284)[0] if header >= 288 else 0
    types = _pool_at(buf, off + type_strings, off + header, end)
    keys = _pool_at(buf, off + key_strings, off + header, end)
    table.packages[pid] = name
    child = off + header
    while child < end:
        ctype, cheader, csize = chunk(buf, child, end)
        if ctype == RES_TABLE_TYPE:
            _type(buf, child, cheader, child + csize, pid, types, keys, id_offset, table)
        child += csize  # string pools, type specs, libraries...


def _type(buf: bytes, off: int, header: int, end: int, pid: int, types: list[str],
          keys: list[str], id_offset: int, table: ResourceTable) -> None:
    if header < 20:
        raise ApkError("type chunk header too small")
    tid, flags, _reserved, count, entries_start = struct.unpack_from("<BBHII", buf, off + 8)
    if tid == 0 or not 0 <= tid - 1 - id_offset < len(types):
        raise ApkError(f"type id {tid} has no type name")
    if flags & ~(FLAG_SPARSE | FLAG_OFFSET16):
        raise ApkError(f"unsupported type chunk flags 0x{flags:02x}")
    if count > 0x10000:
        raise ApkError(f"type chunk declares {count} entries")
    width = 4 if flags & FLAG_SPARSE or not flags & FLAG_OFFSET16 else 2
    if header + count * width > entries_start or off + entries_start > end:
        raise ApkError("type chunk entry table outside its chunk")
    table.slots -= count
    if table.slots < 0:
        raise ApkError(f"type chunks declare more than {MAX_SLOTS} entry slots in total")
    rtype = types[tid - 1 - id_offset]
    # One unpack per table (at most 0x10000 values), and empty slots dropped in bulk.
    if flags & FLAG_SPARSE:
        raw = struct.unpack_from(f"<{2 * count}H", buf, off + header)
        slots = zip(raw[0::2], (o * 4 for o in raw[1::2]))
    elif flags & FLAG_OFFSET16:
        raw = struct.unpack_from(f"<{count}H", buf, off + header)
        slots = ((i, o * 4) for i, o in enumerate(raw) if o != NO_ENTRY16)
    else:
        raw = struct.unpack_from(f"<{count}I", buf, off + header)
        slots = ((i, o) for i, o in enumerate(raw) if o != NO_ENTRY32)
    for index, offset in slots:
        entry = off + entries_start + offset
        if entry + 8 > end:
            raise ApkError("resource entry outside its type chunk")
        esize, eflags, key = struct.unpack_from("<HHI", buf, entry)
        if eflags & ENTRY_FLAG_COMPACT:
            key = esize  # compact entry: {u16 key, u16 flags, u32 data}
        elif esize < 8:
            raise ApkError("resource entry too small")
        if key >= len(keys):
            raise ApkError(f"resource entry key {key} out of range")
        res_id = pid << 24 | tid << 16 | index
        name = (rtype, keys[key])
        if res_id not in table.names:
            if len(table.names) >= MAX_ENTRIES:
                raise ApkError(f"more than {MAX_ENTRIES} resource entries")
            table.names[res_id] = name
        elif table.names[res_id] != name:
            table.conflicts.add(res_id)
        if rtype == "xml":  # its value names the resource's file inside the APK
            if eflags & ENTRY_FLAG_COMPACT:
                dtype, data = eflags >> 8, struct.unpack_from("<I", buf, entry + 4)[0]
            elif eflags & ENTRY_FLAG_COMPLEX:
                continue
            else:
                if entry + esize + 8 > end:
                    raise ApkError("resource value outside its type chunk")
                _vsize, _res0, dtype, data = struct.unpack_from("<HBBI", buf, entry + esize)
            if dtype == TYPE_STRING and data not in table.files.setdefault(res_id, set()):
                table.file_refs += 1
                if len(table.files[res_id]) >= MAX_FILES or table.file_refs > MAX_FILE_REFS:
                    raise ApkError("too many xml file values in the resource table")
                table.files[res_id].add(data)


def references(value) -> set[str]:
    """Every "@0x........" resource reference string inside nested findings."""
    if isinstance(value, str):
        return {value} if REFERENCE_RE.fullmatch(value) else set()
    items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return set().union(*(references(v) for v in items)) if items else set()


def resolve_references(findings: dict, data: bytes | None, error: str | None,
                       warnings: list[str]) -> tuple[dict, ResourceTable | None]:
    """(the evidence "resources" section: table status and each reference's resolution,
    the parsed table or None)."""
    table = None
    if error:
        status = {"status": "failed", "error": error}
    elif data is None:
        status = {"status": "missing"}
    else:
        try:
            table = parse_table(data)
            status = {"status": "parsed", "packages": {f"0x{k:02x}": v for k, v in
                                                       sorted(table.packages.items())},
                      "entries": len(table.names), "conflicts": len(table.conflicts)}
        except ApkError as exc:
            status = {"status": "failed", "error": str(exc)}
    if status["status"] == "failed":
        warnings.append(f"resources.arsc not used: {status['error']}")
    resolved = {}
    for ref in sorted(references(findings)):
        resolved[ref] = (table.resolve(int(ref[3:], 16)) if table else
                         {"id": ref, "status": "unresolved",
                          "reason": f"resource table {status['status']}"})
    return {"table": status, "references": resolved}, table
