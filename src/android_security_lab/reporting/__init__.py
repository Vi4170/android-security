"""Offline assessment reports from saved evidence.

    saved evidence -> verify.collect (hash + audit log) -> model.build -> render (static text)

Reads data/evidence/<target>/ and the target database (opened read-only by the caller);
never contacts a device, runs a process or uses the network. The only write is the report
file itself: exclusive create, never inside the evidence directory, never overwriting.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from .. import config
from ..authorization.store import TargetStore
from .model import build
from .render import RENDERERS, SUFFIXES
from .verify import Item, Status, collect

FORMATS = tuple(RENDERERS)
_BINARY = getattr(os, "O_BINARY", 0)


class ReportError(ValueError):
    """The report cannot be written where asked."""


def generate(store: TargetStore, target_ref: str, fmt: str = "markdown",
             now: datetime | None = None) -> tuple[str, str, list[Item]]:
    """(target ID, report text, evidence items). Same evidence and `now` -> same text."""
    target = store.recorded(target_ref)
    now = now or datetime.now(timezone.utc)
    items = collect(target.target_id, store.audit_entries(target.target_id, limit=None))
    return target.target_id, RENDERERS[fmt](build(target, items, now)), items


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


__all__ = ["FORMATS", "Item", "ReportError", "Status", "generate", "save"]
