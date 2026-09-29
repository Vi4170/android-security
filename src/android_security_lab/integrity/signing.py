"""Ed25519 signatures for audit checkpoints (the optional `cryptography` package).

A valid signature shows only that the checkpoint was signed by the private key matching a
public key: not who holds that key, that this computer is trustworthy, that the device is
genuine, or that any evidence is true. Nothing is trusted by default: a verifier is given
the public keys it trusts (`--public-key`), and a key found on this computer is never
trusted just because it is there.

External trust anchor: the private key can live on another (signing) machine. The
assessment machine holds only a public key file, ideally pinned to the fingerprint (key_id)
obtained out of band (`--key-id`), so a swapped or modified public key file is refused
rather than silently becoming the anchor.

    key_id    = SHA-256(raw 32-byte Ed25519 public key), hex
    signature = Ed25519(private key, canonical_json(checkpoint payload))

Keys are PEM files: PKCS#8 (unencrypted) for the private key, SubjectPublicKeyInfo for the
public key. Private key material is never printed, logged, audited or put in a report or
an error message.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .. import config

ALGORITHM = "ed25519"
MAX_KEY_FILE = 4096  # bytes; an Ed25519 PEM key is ~120
SIGNATURE_BYTES = 64
MAX_SIGNATURE_TEXT = 128  # characters of base64 accepted before decoding

UNSIGNED = "UNSIGNED"
SIGNED_UNTRUSTED = "SIGNED_UNTRUSTED"
SIGNATURE_INVALID = "SIGNATURE_INVALID"
SIGNATURE_VERIFIED = "SIGNATURE_VERIFIED"
SIGNATURE_UNVERIFIABLE = "UNVERIFIABLE"
KEY_ID_RE = re.compile(r"[0-9a-f]{64}")

_BINARY = getattr(os, "O_BINARY", 0)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class SigningError(ValueError):
    """A key or signature cannot be used. Messages never contain key material."""


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError:
        raise SigningError("signing needs the optional 'cryptography' package "
                           "(pip install -e .[signing])") from None
    return ed25519, serialization, InvalidSignature, UnsupportedAlgorithm


def key_id(raw_public: bytes) -> str:
    return hashlib.sha256(raw_public).hexdigest()


def key_dir() -> Path:
    """data/keys/: git-ignored, and never inside data/evidence/ or data/reports/."""
    return config.data_dir() / "keys"


def _read_key_file(path: Path) -> tuple[bytes, int]:
    """(bytes, st_mode) of a small regular file; symlinks refused."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise SigningError(f"{path} is not a regular file")
        fd = os.open(path, os.O_RDONLY | _BINARY | _NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(MAX_KEY_FILE + 1)
    except OSError as exc:
        raise SigningError(f"cannot read key file {path}: {exc.strerror or exc}") from None
    if len(data) > MAX_KEY_FILE:
        raise SigningError(f"key file {path} is larger than {MAX_KEY_FILE} bytes")
    return data, st.st_mode


def open_mode_problem(mode: int) -> str | None:
    """Why a private key file's POSIX permissions are too open, or None."""
    if mode & 0o077:
        return f"permissions {oct(mode & 0o777)} let other users read it (use chmod 600)"
    return None


@dataclass(frozen=True)
class PublicKey:
    key_id: str
    raw: bytes
    source: str
    pinned: bool = False  # its key_id matched a fingerprint the user gave (--key-id)

    def pem(self) -> bytes:
        ed25519, serialization, *_ = _crypto()
        return ed25519.Ed25519PublicKey.from_public_bytes(self.raw).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


class Signer:
    """A loaded private key. Its material stays inside the cryptography object."""

    def __init__(self, private, source: str):
        _, serialization, *_ = _crypto()
        self._private = private
        raw = private.public_key().public_bytes(serialization.Encoding.Raw,
                                                serialization.PublicFormat.Raw)
        self.public = PublicKey(key_id(raw), raw, source)
        self.key_id = self.public.key_id

    def sign(self, message: bytes) -> bytes:
        return self._private.sign(message)

    def __repr__(self) -> str:  # never shows the key
        return f"Signer(key_id={self.key_id[:16]}...)"


def load_private(path: Path, allow_open_permissions: bool = False) -> Signer:
    ed25519, serialization, _, unsupported = _crypto()
    data, mode = _read_key_file(Path(path))
    if os.name == "posix" and not allow_open_permissions and (problem := open_mode_problem(mode)):
        raise SigningError(f"refusing private key {path}: {problem}")
    try:
        private = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError, unsupported):
        raise SigningError(f"{path} is not an unencrypted PKCS#8 PEM private key") from None
    if not isinstance(private, ed25519.Ed25519PrivateKey):
        raise SigningError(f"{path} is not an Ed25519 private key")
    return Signer(private, str(path))


def parse_key_id(text) -> str:
    """A full key fingerprint: 64 hex digits (case-insensitive), returned lowercase."""
    kid = text.strip().lower() if isinstance(text, str) else None
    if kid is None or not KEY_ID_RE.fullmatch(kid):
        raise SigningError("a key ID is the full 64-hex-digit SHA-256 fingerprint of a key")
    return kid


def load_public(path: Path, expected_key_id: str | None = None) -> PublicKey:
    """An Ed25519 public key; with `expected_key_id`, refused unless its fingerprint
    matches exactly (and then marked pinned)."""
    expected = None if expected_key_id is None else parse_key_id(expected_key_id)
    ed25519, serialization, _, unsupported = _crypto()
    data, _ = _read_key_file(Path(path))
    if b"PRIVATE KEY" in data:
        raise SigningError(f"{path} holds a private key; give the public key file instead")
    try:
        public = serialization.load_pem_public_key(data)
    except (ValueError, TypeError, unsupported):
        raise SigningError(f"{path} is not a SubjectPublicKeyInfo PEM public key") from None
    if not isinstance(public, ed25519.Ed25519PublicKey):
        raise SigningError(f"{path} is not an Ed25519 public key")
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    kid = key_id(raw)
    if expected is not None and kid != expected:
        raise SigningError(f"public key {path} has key ID {kid}, not the expected {expected}; "
                           "refusing it as a trust anchor")
    return PublicKey(kid, raw, str(path), pinned=expected is not None)


def trust_anchors(paths=(), key_ids=()) -> dict[str, PublicKey]:
    """{key_id: PublicKey} for the public key files the user named. With key IDs, every file
    must have one of them and every key ID must be supplied by a file: both, exactly."""
    pins = {parse_key_id(k) for k in key_ids or ()}
    if pins and not paths:
        raise SigningError("--key-id pins the fingerprint of a --public-key; none was given")
    keys = {}
    for path in paths or ():
        key = load_public(path)
        if pins:
            if key.key_id not in pins:
                raise SigningError(f"public key {path} has key ID {key.key_id}, which is not a "
                                   "pinned --key-id; refusing it as a trust anchor")
            key = PublicKey(key.key_id, key.raw, key.source, pinned=True)
        keys[key.key_id] = key
    if missing := sorted(pins - set(keys)):
        raise SigningError(f"no --public-key has the pinned key ID {missing[0]}")
    return keys


def import_public(path: Path, expected_key_id: str, output: Path | None = None) -> tuple:
    """(PublicKey, written path): check an externally supplied public key against the
    fingerprint obtained out of band, and keep a canonical copy (never overwriting). The copy
    is trusted by nothing until it is named with --public-key."""
    key = load_public(path, expected_key_id)
    output = Path(output) if output else config.data_dir() / "trust" / f"ed25519-{key.key_id[:16]}.pub"
    _refuse_evidence_area(output.parent)
    output.parent.mkdir(parents=True, exist_ok=True)
    _write_new(output, key.pem(), 0o644)
    return key, output


def _refuse_evidence_area(folder: Path) -> None:
    resolved = folder.resolve()
    for area in ("evidence", "reports"):
        root = (config.data_dir() / area).resolve()
        if resolved == root or root in resolved.parents:
            raise SigningError(f"refusing to keep keys inside data/{area}/")


def _write_new(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def generate(folder: Path | None = None) -> tuple[str, Path, Path]:
    """(key_id, private key path, public key path): a new pair, never overwriting a key."""
    ed25519, serialization, *_ = _crypto()
    folder = Path(folder) if folder else key_dir()
    _refuse_evidence_area(folder)
    folder.mkdir(parents=True, exist_ok=True)
    private = ed25519.Ed25519PrivateKey.generate()
    signer = Signer(private, "")
    stem = folder / f"ed25519-{signer.key_id[:16]}"
    priv_path, pub_path = stem.with_suffix(".key"), stem.with_suffix(".pub")
    _write_new(priv_path, private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()), 0o600)
    _write_new(pub_path, signer.public.pem(), 0o644)
    return signer.key_id, priv_path, pub_path


def default_private_key() -> Path:
    """The only *.key file in data/keys/, else an error naming what to do."""
    found = sorted(key_dir().glob("*.key")) if key_dir().is_dir() else []
    if len(found) != 1:
        raise SigningError("no private key in data/keys/ (run `integrity key generate`)"
                           if not found else "several keys in data/keys/; choose one with --key")
    return found[0]


def encode_signature(signature: bytes) -> str:
    return base64.b64encode(signature).decode("ascii")


def check(payload_bytes: bytes, key: str, signature: str,
          trusted: dict[str, PublicKey]) -> tuple[str, str]:
    """(signature status, detail) for a checkpoint payload signed by key `key`."""
    if not isinstance(signature, str) or len(signature) > MAX_SIGNATURE_TEXT:
        return SIGNATURE_INVALID, "the signature is not a base64 Ed25519 signature"
    try:
        raw = base64.b64decode(signature, validate=True)
    except ValueError:
        raw = b""
    if len(raw) != SIGNATURE_BYTES or encode_signature(raw) != signature:  # one encoding only
        return SIGNATURE_INVALID, "the signature is not a canonical base64 Ed25519 signature"
    public = trusted.get(key)
    if public is None:
        return SIGNED_UNTRUSTED, (f"signed by key {key[:16]}; the supplied public key(s) have "
                                  "a different key ID" if trusted else
                                  f"signed by key {key[:16]}; public key not supplied")
    try:
        ed25519, _, invalid, _ = _crypto()
    except SigningError as exc:
        return SIGNATURE_UNVERIFIABLE, str(exc)
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public.raw).verify(raw, payload_bytes)
    except invalid:
        return SIGNATURE_INVALID, f"the signature does not verify with public key {key[:16]}"
    return SIGNATURE_VERIFIED, f"verified with public key {key[:16]} ({public.source})"
