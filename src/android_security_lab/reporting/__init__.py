"""Offline assessment reports from saved evidence.

    saved evidence -> verify.collect (hash + audit log) --+
    audit log -> integrity.verify_chain (chain + checkpoints) --+--> Examination
    -> model.build -> render (static text)

Reads data/evidence/<target>/, data/integrity/ and the target database (opened read-only
by the caller); never contacts a device, runs a process or uses the network. The only
write is the report file itself: exclusive create, never inside the evidence directory,
never overwriting.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .. import config, integrity
from ..authorization.store import Target, TargetStore
from ..integrity import CHAIN_VERIFIED, LEGACY_UNCHAINED, ChainResult, signing
from ..integrity.policy import REASON_PREFIX
from .model import build
from .render import RENDERERS, SUFFIXES
from .verify import MAX_AUDIT_ENTRIES, Item, Status, collect

FORMATS = tuple(RENDERERS)
SAVED_RE = re.compile(r"file=(\S+); sha256=([0-9a-f]{64})")
_BINARY = getattr(os, "O_BINARY", 0)


class ReportError(ValueError):
    """The report cannot be written where asked."""


@dataclass
class Examination:
    """Everything the integrity checks found for one target."""
    target: Target
    items: list[Item]
    chain: ChainResult
    saved: list[str]  # EVIDENCE_SAVED records whose file is missing or now differs
    policy_decisions: list[dict] = field(default_factory=list)  # APK integrity policy, audited
    anchors: list = field(default_factory=list)  # the supplied public keys (signing.PublicKey)
    anchors: list = field(default_factory=list)  # the supplied public keys (signing.PublicKey)

    def linkage(self, item: Item) -> str | None:
        """The audit-chain status of the entry that recorded this evidence's hash."""
        return self.chain.linkage(item.audit) if item.audit else None

    def problems(self, require_signature: bool = False) -> list[str]:
        """Everything short of fully verified; legacy (pre-chain) entries are not problems.
        require_signature: every evidence entry must be covered by a checkpoint whose
        signature verified with a supplied public key."""
        chain = self.chain  # its problems include checkpoint mismatches
        more = chain.problem_count - len(chain.problems)
        out = chain.problems + ([f"... and {more} more audit chain problems"] if more else [])
        out += [f"checkpoint {c.source}: INVALID ({c.detail})" for c in chain.checkpoints
                if c.status == "INVALID"]
        out += [f"checkpoint {c.source}: {c.signature} ({c.signature_detail})"
                for c in chain.checkpoints
                if c.signature in (signing.SIGNATURE_INVALID, signing.SIGNATURE_UNVERIFIABLE)]
        if require_signature and not chain.signed_covered[0]:
            out.append("no checkpoint signature verified with a supplied public key")
        for i in self.items:
            if i.status is not Status.VERIFIED:
                out.append(f"{i.file}: evidence hash {i.status.value}")
            elif self.linkage(i) not in (CHAIN_VERIFIED, LEGACY_UNCHAINED):
                out.append(f"{i.file}: audit linkage {self.linkage(i)}")
            elif require_signature and not chain.signature_covered(i.audit):
                out.append(f"{i.file}: not covered by a signature-verified checkpoint")
        return out + self.saved


def _saved(items: list[Item], audit: list[dict]) -> list[str]:
    files = {i.file: i for i in items}
    out = []
    for e in audit:
        m = SAVED_RE.fullmatch(e["reason"] or "") if e["action"] == "EVIDENCE_SAVED" else None
        if not m:
            continue
        item = files.get(m[1])
        if item is None:
            out.append(f"{m[1]}: recorded as saved (sha256={m[2]}) but not found")
        elif item.computed_sha256 != m[2]:
            out.append(f"{m[1]}: recorded as saved with sha256={m[2]}, but its record now "
                       f"hashes to {item.computed_sha256}")
    return out


def examine(store: TargetStore, target_ref: str, checkpoints: list[str] = (),
            public_keys: dict | None = None) -> Examination:
    """public_keys: {key_id: signing.PublicKey}, the only keys whose signatures count."""
    target = store.recorded(target_ref)
    chain = integrity.verify_chain(store, integrity.load_checkpoints(checkpoints), public_keys)
    audit = store.audit_entries(target.target_id, limit=MAX_AUDIT_ENTRIES)
    items = collect(target.target_id, audit)
    decisions = [e for e in audit if (e["reason"] or "").startswith(REASON_PREFIX)
                 and e["action"] in ("AUTHORIZATION_CHECK", "AUTHORIZATION_DENIED")]
    anchors = sorted((public_keys or {}).values(), key=lambda k: k.key_id)
    return Examination(target, items, chain, _saved(items, audit), decisions, anchors)


def generate(store: TargetStore, target_ref: str, fmt: str = "markdown",
             now: datetime | None = None, public_keys: dict | None = None
             ) -> tuple[Examination, str]:
    """(examination, report text). Same evidence, audit log, keys and `now` -> same text."""
    exam = examine(store, target_ref, public_keys=public_keys)
    return exam, RENDERERS[fmt](build(exam, now or datetime.now(timezone.utc)))


def save(text: str, target_id: str, fmt: str, now: datetime, output: str | None = None) -> Path:
    """Write the report to `output`, else data/reports/<target>/<utc-time>-report<suffix>."""
    evidence = (config.data_dir() / "evidence").resolve()
    if output is None:
        stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        path = config.data_dir() / "reports" / target_id / f"{stamp}-report{SUFFIXES[fmt]}"
        path.parent.mkdir(parents=True, exist_ok=True)
    else:
        path = Path(output)
    resolved = path.resolve()
    if resolved == evidence or evidence in resolved.parents:
        raise ReportError("refusing to write a report inside the evidence directory")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


__all__ = ["FORMATS", "Examination", "Item", "ReportError", "Status", "examine", "generate",
           "save"]
