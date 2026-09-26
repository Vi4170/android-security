"""Local evidence: a JSON record plus the SHA-256 of its canonical form.

Canonical form is JSON with sorted keys, no whitespace, and ASCII escapes, so the same
record always hashes the same regardless of dict order or platform.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .. import config


def canonical_json(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def path_for(target_id: str, collected_at: datetime, kind: str, suffix: str,
             root: Path | None = None) -> Path:
    """<data>/evidence/<target>/<utc-time>-<kind><suffix>"""
    stamp = collected_at.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return (root or config.data_dir() / "evidence") / target_id / f"{stamp}-{kind}{suffix}"


@dataclass(frozen=True)
class Evidence:
    kind: str
    target_id: str
    record: dict
    sha256: str

    @classmethod
    def create(cls, kind: str, target_id: str, record: dict) -> Evidence:
        return cls(kind, target_id, record, hashlib.sha256(canonical_json(record)).hexdigest())

    def verify(self) -> bool:
        return hashlib.sha256(canonical_json(self.record)).hexdigest() == self.sha256

    def save(self, collected_at: datetime, root: Path | None = None) -> Path:
        """Write to <data>/evidence/<target>/<utc-time>-<kind>.json; never overwrites."""
        path = path_for(self.target_id, collected_at, self.kind, ".json", root)
        path.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps({"sha256": self.sha256, "record": self.record}, indent=2,
                          sort_keys=True, ensure_ascii=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as fh:
            fh.write(body + "\n")
        return path


def load(path: Path) -> Evidence:
    data = json.loads(Path(path).read_text(encoding="ascii"))
    record = data["record"]
    return Evidence(record["kind"], record["target_id"], record, data["sha256"])
