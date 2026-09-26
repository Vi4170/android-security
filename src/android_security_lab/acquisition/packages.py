"""Read-only package inventory, collected through an authorized DeviceSession.

The only device commands are the two fixed listings in session.PM_LISTS:
    pm list packages -f --show-versioncode -s     -> type "system"
    pm list packages -f --show-versioncode -3     -> type "third_party" (not flagged system;
                                                     usually user-installed)
The package type is which listing reported it, never a guess from the name. Later stages
should consume the saved evidence ("packages"), not call adb themselves.

pm output is untrusted: every line must match the expected format and limits, and anything
that does not is recorded in "problems" (with an escaped excerpt), never silently dropped.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import timezone

from .. import __version__
from . import identity
from ..authorization import Operation
from ..authorization.session import PM_LISTS, DeviceSession, UnsupportedOperation
from ..device import AdbError
from ..evidence import Evidence

KIND = "packages"
MAX_LINES = 10_000  # per listing; a real device has a few hundred packages
MAX_LINE = 2048
MAX_NAME = 255
MAX_PATH = 1024
MAX_VERSION_DIGITS = 19  # versionCode is a Java long

# `package:<apk path>=<name>[ versionCode:<n>]`; the path may itself contain '=' (Android 11+
# /data/app/~~<base64>==/...), so the name is what follows the *last* '='.
LINE_RE = re.compile(r"package:(?P<path>/.*)=(?P<name>[^=\s]+)(?:\s+versionCode:(?P<version>\S+))?")
# Android's rule: dot-separated segments, each a letter followed by letters, digits or '_'.
NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*")


@dataclass(frozen=True)
class Package:
    name: str
    type: str  # "system" | "third_party": the PM_LISTS listing that reported it
    apk_path: str
    version_code: int | None  # None when pm did not report one


def _problem(which: str, line_no: int, problem: str, line: str) -> dict:
    return {"source": which, "line": line_no, "problem": problem, "excerpt": ascii(line[:80])}


def parse_package_list(output: str, which: str) -> tuple[list[Package], list[dict]]:
    """Parse one PM_LISTS listing. Returns (packages, problems); never raises on odd output."""
    packages, problems = [], []
    lines = output.splitlines()
    if len(lines) > MAX_LINES:
        problems.append({"source": which, "problem": f"output truncated after {MAX_LINES} lines"})
        lines = lines[:MAX_LINES]
    for line_no, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        if len(line) > MAX_LINE:
            problems.append(_problem(which, line_no, "line too long", line))
            continue
        if not line.isprintable():
            problems.append(_problem(which, line_no, "control characters", line))
            continue
        m = LINE_RE.fullmatch(line)
        if not m:
            problems.append(_problem(which, line_no, "unrecognized format", line))
            continue
        name, path, version = m["name"], m["path"], m["version"]
        if len(name) > MAX_NAME or not NAME_RE.fullmatch(name):
            problems.append(_problem(which, line_no, "invalid package name", line))
        elif len(path) > MAX_PATH:
            problems.append(_problem(which, line_no, "apk path too long", line))
        elif version is not None and not (version.isascii() and version.isdigit()
                                          and len(version) <= MAX_VERSION_DIGITS):
            problems.append(_problem(which, line_no, "invalid versionCode", line))
        else:
            packages.append(Package(name, which, path, int(version) if version else None))
    return packages, problems


def merge_package_lists(lists: dict[str, list[Package]]) -> tuple[list[Package], list[dict]]:
    """One record per package name, sorted by name. Repeats are reported, not dropped:
    an identical repeat as "duplicate record", a differing one (including a package in both
    listings) as "conflicting record" with the values that were not kept."""
    seen: dict[str, Package] = {}
    problems = []
    for which, packages in lists.items():
        for p in packages:
            first = seen.get(p.name)
            if first is None:
                seen[p.name] = p
                continue
            problem = {"source": which, "package": p.name}
            if first == p:
                problem["problem"] = "duplicate record"
            else:
                problem.update(problem="conflicting record; first kept", discarded=asdict(p))
            problems.append(problem)
    return sorted(seen.values(), key=lambda p: p.name), problems


def collect_packages(session: DeviceSession) -> Evidence:
    """Enumerate packages on the session's device and return hashed evidence.

    Status: "complete", or "partial" if anything was malformed, repeated, conflicting, or
    no system packages were reported (every Android device has some). Audited either way.
    """
    if (not isinstance(session, DeviceSession)
            or session.operation is not Operation.PACKAGE_ENUMERATION):
        raise UnsupportedOperation("package enumeration needs a package_enumeration DeviceSession")
    target = session.target
    try:
        outputs = {which: session.list_packages(which) for which in PM_LISTS}
        collected_at = session.now()
    except (AdbError, ValueError, RuntimeError) as exc:
        session.store.record_audit(session.clock(), target.target_id, "PACKAGES_ENUMERATED",
                                   "failed", str(exc),
                                   operation=Operation.PACKAGE_ENUMERATION.value)
        raise

    parsed, problems = {}, []
    for which, output in outputs.items():
        parsed[which], found = parse_package_list(output, which)
        problems += found
    packages, repeats = merge_package_lists(parsed)
    problems += repeats
    if not parsed["system"]:
        problems.append({"source": "system", "problem": "no system packages reported"})
    status = "partial" if problems else "complete"

    record = {
        "kind": KIND,
        "schema": 1,
        "target_id": target.target_id,
        "collected_at": collected_at.astimezone(timezone.utc).isoformat("T", "microseconds"),
        "status": status,
        "identity": identity(session),
        "summary": {"total": len(packages),
                    **{which: sum(p.type == which for p in packages) for which in PM_LISTS},
                    "problems": len(problems)},
        "packages": [asdict(p) for p in packages],
        "problems": problems,
        "source": {"tool": "android-security-lab", "version": __version__,
                   "commands": session.commands},
    }
    evidence = Evidence.create(KIND, target.target_id, record)
    session.store.record_audit(
        collected_at, target.target_id, "PACKAGES_ENUMERATED", status,
        f"sha256={evidence.sha256}; packages={len(packages)}; problems={len(problems)}",
        operation=Operation.PACKAGE_ENUMERATION.value)
    return evidence
