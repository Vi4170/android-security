"""DeviceSession: the only sanctioned way to run a command against a device.

    session = open_device_session(store, "T001", Operation.DEVICE_INFO)   # or raises
    session.getprop("ro.build.fingerprint")
    # or, for Operation.PACKAGE_ENUMERATION: session.list_packages("system")
    # or, for Operation.APK_ANALYSIS: with session.pull_apk("com.example.app") as apk: ...

open_device_session() finds the connected device under the target's serial and runs the
authorization gate with require_device=True: the target must be authorized, unexpired,
have the operation in scope, and be bound to a model/product that the connected device
matches. A session cannot be constructed any other way, expires after SESSION_TTL (and
never outlives the authorization), and exposes only fixed, allowlisted commands.

Identity is what adb reports (serial, model, product). That catches the wrong device
being connected; it does not stop a device that deliberately reports false values.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from types import MappingProxyType

from .. import config
from ..device import Device, find_adb, list_devices
from ..device.adb import run_adb
from ..integrity import policy as integrity_policy
from ..integrity.policy import IntegrityPolicy, IntegrityResult
from .gate import AuthorizationResult, Decision, authorize_operation, record_decision
from .inventory import InventoryError, apk_path_problem, find_package
from .store import Operation, Status, Target, TargetError, TargetStore, require_aware, utcnow

SESSION_TTL = timedelta(minutes=2)
APK_PULL_TIMEOUT = 300.0  # seconds; a large APK over USB 2

# `adb shell` joins its arguments into a shell command line on the device, so only these
# constants may ever follow `getprop`. Nothing user-supplied reaches the device shell.
ALLOWED_GETPROPS = frozenset({
    "ro.product.model",
    "ro.product.name",
    "ro.product.device",
    "ro.product.manufacturer",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.id",
    "ro.build.fingerprint",
    "ro.build.version.security_patch",
})

# The only package-manager commands a session can run (package_enumeration only), as fixed
# argument lists: -f adds the APK path, --show-versioncode the version code, and -s / -3
# select system / non-system packages, so the package type comes from pm, not a guess.
PM_LISTS = MappingProxyType({
    "system": ("pm", "list", "packages", "-f", "--show-versioncode", "-s"),
    "third_party": ("pm", "list", "packages", "-f", "--show-versioncode", "-3"),
})

# Every exact `adb shell` command line a session can ever run, frozen at import.
_ALLOWED_COMMANDS = frozenset({("getprop", p) for p in ALLOWED_GETPROPS} | set(PM_LISTS.values()))

_TOKEN = object()


class AuthorizationDenied(Exception):
    def __init__(self, result: AuthorizationResult):
        super().__init__(result.reason)
        self.result = result


class IntegrityDenied(AuthorizationDenied):
    """The integrity policy did not hold; `.integrity` has the precise failure."""

    def __init__(self, result: AuthorizationResult, integrity: IntegrityResult):
        super().__init__(result)
        self.integrity = integrity


class UnsupportedOperation(ValueError):
    """A command outside the session's allowlist was requested."""


class SessionExpired(RuntimeError):
    pass


@dataclass(frozen=True)
class AcquiredApk:
    """An APK pulled by DeviceSession.pull_apk(); `local` is untrusted until validated."""

    package: str
    inventory_record: dict
    inventory: dict  # provenance: evidence file, sha256, collected_at
    remote_path: str
    local: Path
    workdir: Path
    acquired_at: datetime
    integrity: dict | None = None  # the policy that passed, or None if none was required

    def __enter__(self) -> AcquiredApk:
        return self

    def __exit__(self, *exc) -> None:
        shutil.rmtree(self.workdir, ignore_errors=True)


class DeviceSession:
    def __init__(self, token: object, *, store: TargetStore, target: Target, device: Device,
                 operation: Operation, adb: Path, clock: Callable[[], datetime],
                 timeout: float):
        if token is not _TOKEN:
            raise TypeError("DeviceSession is only created by open_device_session()")
        self.store = store
        self.target = target
        self.device = device
        self.operation = operation
        self.adb = adb
        self.clock = clock
        self.timeout = timeout
        self.opened_at = require_aware(clock())
        self.commands: list[list[str]] = [["adb", "devices", "-l"]]  # provenance

    def now(self) -> datetime:
        now = require_aware(self.clock())
        if now - self.opened_at > SESSION_TTL or now >= self.target.expires_at:
            raise SessionExpired("device session expired; open a new one")
        return now

    def getprop(self, prop: str) -> str:
        """Raw `getprop <prop>` output for an allowlisted property (device_info only)."""
        if self.operation is not Operation.DEVICE_INFO:
            raise UnsupportedOperation(f"getprop is not permitted for {self.operation.value}")
        if prop not in ALLOWED_GETPROPS:
            raise UnsupportedOperation(f"property {prop!r} is not on the allowlist")
        return self._run("getprop", prop)

    def list_packages(self, which: str) -> str:
        """Raw output of the fixed PM_LISTS[which] listing (package_enumeration only)."""
        if self.operation is not Operation.PACKAGE_ENUMERATION:
            raise UnsupportedOperation(f"pm is not permitted for {self.operation.value}")
        if not isinstance(which, str) or which not in PM_LISTS:
            raise UnsupportedOperation(f"package listing {which!r} is not on the allowlist")
        return self._run(*PM_LISTS[which])

    def pull_apk(self, package: str, *,
                 integrity: IntegrityPolicy | None = None) -> AcquiredApk:
        """Pull the APK of an inventoried `package` (apk_analysis only) into a fresh private
        work directory. There is no path parameter: the remote path is the one the trusted
        package inventory records (see authorization.inventory), and must pass
        apk_path_problem(). Use as `with session.pull_apk(name) as apk:`; the work
        directory is removed on exit. A denial is audited and raised as AuthorizationDenied.

        Order: session authorization (at open) -> trusted inventory -> path rules ->
        `integrity` policy, if it requires anything -> adb pull. The integrity check reads
        the audit chain before its own decision is recorded; an IntegrityDenied means
        nothing was pulled and no work directory was made.
        """
        if self.operation is not Operation.APK_ANALYSIS:
            raise UnsupportedOperation(f"pull is not permitted for {self.operation.value}")
        now = self.now()
        try:
            entry, provenance = find_package(self.store, self.target, self.device, package, now)
        except InventoryError as exc:
            raise _deny(self.store, now, self.target.target_id, self.operation, str(exc),
                        self.target) from None
        remote = entry["apk_path"]
        if problem := apk_path_problem(remote):  # find_package checked; never rely on one check
            raise _deny(self.store, now, self.target.target_id, self.operation, problem,
                        self.target)
        passed = None
        if integrity is not None and integrity.require_signed_checkpoint:
            result = integrity_policy.check(self.store, self.target.target_id, provenance,
                                            integrity)
            if not result:
                raise IntegrityDenied(record_decision(
                    self.store, now, self.target.target_id, self.operation.value,
                    Decision.DENIED, result.reason, self.target), result)
            record_decision(self.store, now, self.target.target_id, self.operation.value,
                            Decision.AUTHORIZED, result.reason, self.target)
            passed = result.record()
            self.now()  # verification took time: the session must still be valid to pull
        work = config.data_dir() / "work"
        work.mkdir(parents=True, exist_ok=True)
        workdir = Path(tempfile.mkdtemp(prefix="apk-", dir=work))  # new, private (0700)
        local = workdir / "base.apk"
        self.commands.append(["adb", "-s", self.device.serial, "pull", remote, "<work>/base.apk"])
        try:
            run_adb(self.adb, ["-s", self.device.serial, "pull", remote, str(local)],
                    max(self.timeout, APK_PULL_TIMEOUT))
        except BaseException:
            shutil.rmtree(workdir, ignore_errors=True)
            raise
        return AcquiredApk(package, entry, provenance, remote, local, workdir, now, passed)

    def _run(self, *command: str) -> str:
        """`adb -s <session serial> shell <command>`, only for an exact allowlisted command."""
        if command not in _ALLOWED_COMMANDS:
            raise UnsupportedOperation(f"command {command!r} is not on the allowlist")
        self.now()
        args = ["-s", self.device.serial, "shell", *command]
        self.commands.append(["adb", *args])
        return run_adb(self.adb, args, self.timeout)


def _operation(operation: str | Operation) -> Operation:
    try:
        return Operation(operation)
    except ValueError:
        raise UnsupportedOperation(f"unknown operation {operation!r}") from None


def _deny(store: TargetStore, now: datetime, ref: str, op: Operation, reason: str,
          target: Target | None = None) -> AuthorizationDenied:
    return AuthorizationDenied(
        record_decision(store, now, ref, op.value, Decision.DENIED, reason, target))


def open_device_session(store: TargetStore, target_ref: str, operation: Operation, *,
                        adb: Path | None = None, clock: Callable[[], datetime] = utcnow,
                        timeout: float = 15.0) -> DeviceSession:
    """Authorize `operation` on the connected device of `target_ref`, or raise.

    Raises AuthorizationDenied (audited), or AdbError/AdbNotFoundError if adb fails.
    """
    operation = _operation(operation)
    now = require_aware(clock())
    try:
        target = store.get(target_ref, now)
    except TargetError:  # unknown/malformed target: the gate denies and audits it
        target = None
    matches: list[Device] = []
    # Only talk to adb for a target that could pass; the gate below makes the decision.
    if target is not None and target.status is Status.AUTHORIZED:
        adb = adb or find_adb()
        serial = target.adb_serial
        matches = [d for d in list_devices(adb) if d.serial == serial]
    if len(matches) > 1:
        raise _deny(store, now, str(target_ref), operation,
                    f"{len(matches)} connected devices report serial {serial}; "
                    "connect only the target")
    result = authorize_operation(store, target_ref, operation, now,
                                 device=matches[0] if matches else None, require_device=True)
    if not result:
        raise AuthorizationDenied(result)
    return DeviceSession(_TOKEN, store=store, target=result.target, device=matches[0],
                         operation=operation, adb=adb, clock=clock, timeout=timeout)


def open_device_session_for_serial(store: TargetStore, serial: str, operation: Operation,
                                   **kwargs) -> DeviceSession:
    """As open_device_session(), starting from a device serial instead of a target ID."""
    now = require_aware(kwargs.get("clock", utcnow)())
    target = store.find_by_serial(serial, now)
    if target is None:
        raise _deny(store, now, serial, _operation(operation),
                    f"device {serial!r} is not enrolled")
    return open_device_session(store, target.target_id, operation, **kwargs)
