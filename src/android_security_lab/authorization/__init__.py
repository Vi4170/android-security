"""Target enrollment, authorization state, scope, and the authorization gate."""

from .gate import AuthorizationResult, Decision, authorize_operation, identity_mismatch
from .store import (
    MAX_AUTHORIZATION,
    Operation,
    Status,
    Target,
    TargetError,
    TargetNotFound,
    TargetStore,
    parse_operations,
    utcnow,
)

__all__ = [
    "MAX_AUTHORIZATION",
    "AuthorizationResult",
    "Decision",
    "Operation",
    "Status",
    "Target",
    "TargetError",
    "TargetNotFound",
    "TargetStore",
    "authorize_operation",
    "identity_mismatch",
    "parse_operations",
    "utcnow",
]
