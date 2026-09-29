"""Read-only APK acquisition and static analysis for one inventoried package.

    session = open_device_session(store, "T001", Operation.APK_ANALYSIS)
    evidence = analyze_apk(session, "com.example.app")

The APK is pulled by DeviceSession.pull_apk(), which takes the remote path from the
trusted package inventory only. The local copy is untrusted: it must be a regular file of
1 byte to MAX_APK_SIZE, is hashed and (unless keep=False) copied into the evidence
directory under a name of our choosing, then analysed offline by analysis.manifest.
"""

from __future__ import annotations

import hashlib
import os
import stat
from datetime import timezone
from pathlib import Path

from .. import __version__, config
from . import identity
from ..analysis.manifest import ApkError, parse_apk
from ..authorization import Operation
from ..authorization.session import DeviceSession, UnsupportedOperation
from ..device import AdbError
from ..integrity.policy import IntegrityPolicy
from ..evidence import Evidence, path_for

KIND = "apk-analysis"
MAX_APK_SIZE = 512 * 1024 * 1024  # bytes; far above real base APKs, bounds disk and time
_BINARY = getattr(os, "O_BINARY", 0)  # Windows: no newline translation
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _hash_and_copy(local: Path, dest: Path | None) -> tuple[str, int]:
    """(sha256, size) of `local`, read once through a no-follow descriptor and copied to
    `dest` (exclusive create) while hashing."""
    fd = os.open(local, os.O_RDONLY | _BINARY | _NOFOLLOW)
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ApkError("pulled object is not a regular file")
        out = None
        if dest is not None:
            dest.parent.mkdir(parents=True, exist_ok=True)
            out = os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600),
                            "wb")
        digest, size = hashlib.sha256(), 0
        try:
            while chunk := src.read(1 << 20):
                size += len(chunk)
                if size > MAX_APK_SIZE:
                    raise ApkError(f"APK is larger than {MAX_APK_SIZE} bytes")
                digest.update(chunk)
                if out:
                    out.write(chunk)
        except BaseException:
            if out:
                out.close()
                dest.unlink(missing_ok=True)
            raise
        if out:
            out.close()
    return digest.hexdigest(), size


def validate_apk_file(local: Path, dest: Path | None) -> tuple[dict, list[str]]:
    """({"sha256", "size", "local_path"}, errors) for a pulled file; keeps it at `dest`."""
    apk = {"sha256": None, "size": None, "local_path": None}
    try:
        st = os.lstat(local)
    except OSError:
        return apk, ["adb reported success but no APK file was written"]
    if not stat.S_ISREG(st.st_mode):  # symlink, directory, device node...
        return apk, ["pulled object is not a regular file"]
    apk["size"] = st.st_size
    if st.st_size == 0:
        return apk, ["APK is empty"]
    if st.st_size > MAX_APK_SIZE:
        return apk, [f"APK is larger than {MAX_APK_SIZE} bytes; not analysed or kept"]
    try:
        apk["sha256"], apk["size"] = _hash_and_copy(local, dest)
    except ApkError as exc:
        return apk, [str(exc)]
    if dest is not None:
        apk["local_path"] = dest.relative_to(config.data_dir()).as_posix()
    return apk, []


def analyze_apk(session: DeviceSession, package: str, *, keep: bool = True,
                integrity: IntegrityPolicy | None = None) -> Evidence:
    """Acquire and analyse the APK of `package`; return hashed evidence (also on failure).

    Status: "complete"; "partial" with warnings; "inconsistent" if the manifest names a
    different package; "failed" if the APK is invalid or its manifest unreadable.
    Denials (scope, inventory, `integrity` policy) raise AuthorizationDenied and are
    audited by the session; see DeviceSession.pull_apk for the order of the checks.
    """
    if not isinstance(session, DeviceSession) or session.operation is not Operation.APK_ANALYSIS:
        raise UnsupportedOperation("APK analysis needs an apk_analysis DeviceSession")
    target, op = session.target, Operation.APK_ANALYSIS.value

    def audit(when, action, result, reason):
        session.store.record_audit(when, target.target_id, action, result, reason, operation=op)

    try:
        acquired = session.pull_apk(package, integrity=integrity)
    except (AdbError, ValueError, RuntimeError) as exc:
        audit(session.clock(), "APK_ACQUIRED", "failed", f"package={package}; {exc}")
        raise

    with acquired:
        at = acquired.acquired_at
        try:
            apk, errors = validate_apk_file(
                acquired.local, path_for(target.target_id, at, KIND, ".apk") if keep else None)
        except OSError as exc:
            audit(at, "APK_ACQUIRED", "failed", f"package={package}; {exc}")
            raise
        audit(at, "APK_ACQUIRED", "rejected" if errors else "ok",
              f"package={package}; sha256={apk['sha256']}; size={apk['size']}"
              + (f"; {errors[0]}" if errors else ""))
        findings = None
        if not errors:
            try:
                findings = parse_apk(acquired.local)
            except ApkError as exc:
                errors.append(str(exc))

    warnings, inconsistent = list(findings["warnings"]) if findings else [], False
    if findings:
        manifest, listed = findings["manifest"], acquired.inventory_record.get("version_code")
        if manifest["package"] != package:
            inconsistent = True
            warnings.append(f"manifest package {manifest['package']!r} is not {package!r}")
        if listed is not None and manifest["version_code"] != listed:
            warnings.append(f"manifest versionCode {manifest['version_code']!r} differs from "
                            f"the inventory's {listed!r} (updated since?)")
    status = ("failed" if errors else "inconsistent" if inconsistent
              else "partial" if warnings else "complete")

    record = {
        "kind": KIND,
        "schema": 6,  # 2: "resources"; 3: "xml_resources"; 4: backup/data-extraction
        # rules; 5: network security config, "not_declared" spelling; 6: "integrity"
        "target_id": target.target_id,
        "package": package,
        "collected_at": at.astimezone(timezone.utc).isoformat("T", "microseconds"),
        "status": status,
        "identity": identity(session),
        "inventory": {**acquired.inventory, "record": acquired.inventory_record},
        "integrity": acquired.integrity,  # None: no integrity policy was required
        "apk": {"remote_path": acquired.remote_path, **apk, "max_size": MAX_APK_SIZE},
        **{key: findings[key] if findings else None
           for key in ("zip", "manifest", "permissions", "components", "flags", "resources",
                            "xml_resources")},
        "warnings": warnings,
        "errors": errors,
        "source": {"tool": "android-security-lab", "version": __version__,
                   "commands": session.commands},
    }
    evidence = Evidence.create(KIND, target.target_id, record)
    audit(at, "APK_ANALYZED", status, f"package={package}; sha256={evidence.sha256}")
    return evidence
