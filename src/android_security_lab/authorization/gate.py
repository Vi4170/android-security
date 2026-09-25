"""The authorization gate every assessment module must pass before touching a target.

    result = authorize_operation(store, "T001", Operation.DEVICE_INFO)
    if not result:
        refuse(result.reason)

Every decision, allowed or denied, is written to the audit log.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from .store import Operation, Status, Target, TargetError, TargetStore, require_aware, utcnow

DENY_REASONS = {
    Status.PENDING: "target is pending authorization",
    Status.EXPIRED: "target authorization has expired",
    Status.REVOKED: "target authorization has been revoked",
}


class Decision(str, Enum):
    AUTHORIZED = "AUTHORIZED"
    DENIED = "DENIED"


@dataclass(frozen=True)
class AuthorizationResult:
    decision: Decision
    reason: str
    target_ref: str
    operation: str
    target: Target | None = None

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.AUTHORIZED

    def __bool__(self) -> bool:  # `if result:` must never be truthy for a denial
        return self.allowed

    def __str__(self) -> str:
        return f"{self.decision.value}\nreason: {self.reason}"


def authorize_operation(store: TargetStore, target: str | Target, operation: str | Operation,
                        now: datetime | None = None) -> AuthorizationResult:
    """Allow only if the target exists, is authorized, unexpired, and the operation is in scope.

    A Target object is re-read from the store, never trusted as passed.
    """
    now = require_aware(now or utcnow())
    ref = target.target_id if isinstance(target, Target) else str(target)
    op = operation.value if isinstance(operation, Operation) else str(operation)

    def decide(decision: Decision, reason: str, tgt: Target | None = None) -> AuthorizationResult:
        allowed = decision is Decision.AUTHORIZED
        store.record_audit(now, tgt.target_id if tgt else ref,
                           "AUTHORIZATION_CHECK" if allowed else "AUTHORIZATION_DENIED",
                           "allowed" if allowed else "denied", reason, operation=op)
        return AuthorizationResult(decision, reason, ref, op, tgt)

    try:
        requested = Operation(op)
    except ValueError:
        return decide(Decision.DENIED, f"unknown operation {op!r}")
    try:
        t = store.get(ref, now)
    except TargetError as exc:  # malformed ID or not found
        return decide(Decision.DENIED, str(exc))

    if t.status is not Status.AUTHORIZED:
        return decide(Decision.DENIED, DENY_REASONS.get(t.status, f"status is {t.status.value}"), t)
    if t.authorized_at is None or t.expires_at is None or now < t.authorized_at:
        return decide(Decision.DENIED, "authorization is not yet valid", t)
    if now >= t.expires_at:
        return decide(Decision.DENIED, DENY_REASONS[Status.EXPIRED], t)
    if requested not in t.operations:
        return decide(Decision.DENIED, f"operation {op} is outside the target's scope", t)
    return decide(Decision.AUTHORIZED, "target is authorized and operation is within scope", t)
