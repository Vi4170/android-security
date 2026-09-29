"""The integrity policy an APK acquisition must satisfy before `adb pull` runs.

    policy = IntegrityPolicy(require_signed_checkpoint=True, trusted_keys=(public_key,))
    result = check(store, "T001", inventory_provenance, policy)
    if not result:
        deny(result.failure, result.reason)

require_signed_checkpoint means, all checked here, offline, against the state as it is now:
  - at least one public key was given explicitly (nothing is trusted by default; a key in
    data/keys/ is never picked up, and a private key is not accepted as a trust anchor);
  - the `cryptography` package can verify signatures;
  - no checkpoint is INVALID or disagrees with the log (MISMATCH: truncation, rollback below
    it, a rebuilt log), and the whole audit chain is CHAIN_VERIFIED;
  - no checkpoint has an invalid or unverifiable signature;
  - a MATCHED checkpoint's Ed25519 signature verified with a trusted key (SIGNED_UNTRUSTED,
    UNSIGNED and UNVERIFIABLE never count);
  - the inventory the APK path comes from, and every other evidence file of the target, is
    VERIFIED, chain-linked and within that checkpoint's chain positions.

Audit records appended after the checkpoint (including the session's own authorization
check) must be correctly chained but need not be covered, so checking never depends on a
record that checking itself writes. Verification reads a snapshot: it does not lock the
database or files, and says nothing about the device. Reads only; writes nothing.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from . import CHAIN_BROKEN, CHAIN_VERIFIED, LEGACY_UNCHAINED, signing

REQUIRE_SIGNED_CHECKPOINT = "require_signed_checkpoint"
REASON_PREFIX = f"integrity policy {REQUIRE_SIGNED_CHECKPOINT}: "  # on every audited decision
PASSED = "PASSED"


class Failure(str, Enum):
    MISSING_PUBLIC_KEY = "MISSING_PUBLIC_KEY"
    CRYPTO_UNAVAILABLE = "CRYPTO_UNAVAILABLE"
    VERIFICATION_ERROR = "VERIFICATION_ERROR"  # verification raised: fail closed
    CHECKPOINT_MALFORMED = "CHECKPOINT_MALFORMED"
    CHECKPOINT_MISMATCH = "CHECKPOINT_MISMATCH"  # rollback/truncation/another audit state
    CHAIN_BROKEN = "CHAIN_BROKEN"
    CHAIN_UNVERIFIABLE = "CHAIN_UNVERIFIABLE"
    SIGNATURE_INVALID = "SIGNATURE_INVALID"
    NO_CHECKPOINT = "NO_CHECKPOINT"
    UNSIGNED = "UNSIGNED"
    SIGNED_UNTRUSTED = "SIGNED_UNTRUSTED"  # signed, but by no trusted key (a wrong key)
    EVIDENCE_MISMATCH = "EVIDENCE_MISMATCH"
    AUDIT_MISMATCH = "AUDIT_MISMATCH"
    NOT_COVERED = "NOT_COVERED"
    INTEGRITY_PROBLEM = "INTEGRITY_PROBLEM"  # anything `integrity verify --require-signature`
    # reports that the checks above did not name


@dataclass(frozen=True)
class IntegrityPolicy:
    require_signed_checkpoint: bool = False
    trusted_keys: tuple = ()  # signing.PublicKey only, chosen explicitly by the caller
    checkpoints: tuple = ()  # extra checkpoint files, e.g. signed copies kept elsewhere

    def __post_init__(self):
        if any(type(k) is not signing.PublicKey for k in self.trusted_keys):
            raise TypeError("trusted keys must be signing.PublicKey objects (public keys only)")
        if any(k.key_id != signing.key_id(k.raw) for k in self.trusted_keys):
            raise ValueError("a trusted key's key_id is not the SHA-256 of its public key")


@dataclass(frozen=True)
class IntegrityResult:
    failure: Failure | None
    detail: str
    checkpoint: str | None = None
    key_id: str | None = None
    covered: int = 0  # chain positions fixed by that signature-verified checkpoint
    chain_length: int = 0
    pinned: bool = False  # the trust anchor's fingerprint was pinned (--key-id)
    pinned: bool = False  # the trust anchor's fingerprint was pinned (--key-id)

    def __bool__(self) -> bool:  # only an explicit pass is truthy
        return self.failure is None

    @property
    def reason(self) -> str:
        """Bounded, key-material-free text for the audit log and the terminal."""
        status = PASSED if self.failure is None else self.failure.value
        where = (f"; checkpoint={self.checkpoint}; key_id={self.key_id} (fingerprint "
                 f"{'pinned' if self.pinned else 'not pinned'}); covers 1-{self.covered}"
                 f" of {self.chain_length}") if self.checkpoint else ""
        return f"{REASON_PREFIX}{status}; {self.detail[:300]}{where}"

    def record(self) -> dict:
        """The evidence block of an acquisition that passed."""
        return {"policy": REQUIRE_SIGNED_CHECKPOINT, "result": PASSED, "checkpoint": self.checkpoint,
                "key_id": self.key_id, "key_fingerprint_pinned": self.pinned,
                "covered_chain_positions": self.covered,
                "chain_length": self.chain_length}


def check(store, target_id: str, inventory: dict, policy: IntegrityPolicy) -> IntegrityResult:
    """Whether `policy` holds for `target_id` and the inventory ({"file", "sha256"}) the APK
    path was taken from. Never raises: any error is a VERIFICATION_ERROR (fail closed)."""
    try:
        return _check(store, target_id, inventory, policy)
    except Exception as exc:  # noqa: BLE001 - a crash must never read as a pass
        return IntegrityResult(Failure.VERIFICATION_ERROR,
                               f"integrity verification failed ({type(exc).__name__})")


def _check(store, target_id: str, inventory: dict, policy: IntegrityPolicy) -> IntegrityResult:
    from .. import reporting  # reporting imports integrity; resolved at call time

    if not policy.require_signed_checkpoint:
        raise ValueError("no integrity requirement to check")  # callers skip; never a pass
    keys = {k.key_id: k for k in policy.trusted_keys}
    if not keys:  # checked before reading anything
        return IntegrityResult(Failure.MISSING_PUBLIC_KEY, "no trusted public key was supplied")
    try:
        signing._crypto()
    except signing.SigningError:
        return IntegrityResult(Failure.CRYPTO_UNAVAILABLE, "the 'cryptography' package is not "
                                                           "available, so no signature can be "
                                                           "verified")
    exam = reporting.examine(store, target_id, list(policy.checkpoints), keys)
    return evaluate(exam, keys, True, inventory)


def evaluate(exam, keys: dict, require_signature: bool,
             inventory: dict | None = None) -> IntegrityResult:
    """The first thing short of verified in an Examination (from reporting.examine, or from
    an evidence bundle), as one precise Failure; a pass only if there is none. Without
    require_signature, signature coverage is not required but everything else is, and an
    invalid signature under a supplied key still fails. `inventory` ({"file", "sha256"}) is
    the evidence an APK path was taken from: it must be present and unchanged."""
    from .. import reporting

    def fail(failure: Failure, detail: str) -> IntegrityResult:
        return IntegrityResult(failure, detail)

    if require_signature:
        if not keys:
            return fail(Failure.MISSING_PUBLIC_KEY, "no trusted public key was supplied")
        try:
            signing._crypto()
        except signing.SigningError:
            return fail(Failure.CRYPTO_UNAVAILABLE, "the 'cryptography' package is not "
                                                    "available, so no signature can be verified")
    chain = exam.chain
    for c in chain.checkpoints:
        if c.status == "INVALID":
            return fail(Failure.CHECKPOINT_MALFORMED, f"checkpoint {c.source}: {c.detail}")
    for c in chain.checkpoints:
        if c.status != "MATCHED":
            return fail(Failure.CHECKPOINT_MISMATCH, f"checkpoint {c.source}: {c.detail}")
    if chain.status == CHAIN_BROKEN:
        return fail(Failure.CHAIN_BROKEN, (chain.problems or ["audit chain is broken"])[0])
    if chain.status != CHAIN_VERIFIED:
        return fail(Failure.CHAIN_UNVERIFIABLE, f"audit chain is {chain.status}")
    for c in chain.checkpoints:
        if c.signature == signing.SIGNATURE_UNVERIFIABLE:
            return fail(Failure.CRYPTO_UNAVAILABLE, f"checkpoint {c.source}: {c.signature_detail}")
        if c.signature == signing.SIGNATURE_INVALID:
            return fail(Failure.SIGNATURE_INVALID, f"checkpoint {c.source}: {c.signature_detail}")
    best = None
    if require_signature:
        if not chain.checkpoints:
            return fail(Failure.NO_CHECKPOINT,
                        "no checkpoint exists (`integrity checkpoint --sign`)")
        verified = [c for c in chain.checkpoints
                    if c.status == "MATCHED" and c.signature == signing.SIGNATURE_VERIFIED]
        if not verified:
            if any(c.signature == signing.SIGNED_UNTRUSTED for c in chain.checkpoints):
                return fail(Failure.SIGNED_UNTRUSTED, "no checkpoint is signed by a trusted "
                                                      "public key (signed by another key ID)")
            return fail(Failure.UNSIGNED, "no checkpoint is signed")
        best = max(verified, key=lambda c: c.length)

    def covered(failure_detail: str, item) -> IntegrityResult | None:
        """None if `item` is verified evidence (covered by `best` when required)."""
        if item.status is reporting.Status.MISSING_AUDIT_RECORD:
            return fail(Failure.AUDIT_MISMATCH, f"{failure_detail}{item.file}: no audit entry "
                                                "records its hash")
        if item.status is not reporting.Status.VERIFIED:
            return fail(Failure.EVIDENCE_MISMATCH, f"{failure_detail}{item.file}: evidence "
                                                   f"hash {item.status.value}")
        if exam.linkage(item) not in (CHAIN_VERIFIED, LEGACY_UNCHAINED):
            return fail(Failure.AUDIT_MISMATCH, f"{failure_detail}{item.file}: audit linkage "
                                                f"{exam.linkage(item)}")
        if best is not None and not (exam.linkage(item) == CHAIN_VERIFIED
                                     and item.audit["chain_seq"] <= best.length):
            return fail(Failure.NOT_COVERED, f"{failure_detail}{item.file}: not covered by the "
                                             f"signature-verified checkpoint (positions "
                                             f"1-{best.length})")
        return None

    checked = [("", i) for i in exam.items]
    if inventory is not None:
        inv = next((i for i in exam.items if i.file == inventory.get("file")), None)
        if inv is None or inv.computed_sha256 != inventory.get("sha256"):
            return fail(Failure.EVIDENCE_MISMATCH, "the package inventory used is not the one "
                                                   "found on disk now")
        checked.insert(0, ("package inventory ", inv))
    for label, item in checked:
        if (failure := covered(label, item)) is not None:
            return failure
    if exam.saved:
        return fail(Failure.EVIDENCE_MISMATCH, exam.saved[0])
    if problems := exam.problems(require_signature):  # same rule as `integrity verify`
        return fail(Failure.INTEGRITY_PROBLEM, problems[0])
    if best is None:
        return IntegrityResult(None, "audit chain and evidence verified; signature not "
                                     "required", chain_length=chain.length)
    return IntegrityResult(None, "signed integrity checkpoint verified", best.source,
                           best.key_id, best.length, chain.length, keys[best.key_id].pinned)
