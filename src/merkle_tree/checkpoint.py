"""Signed checkpoints in the C2SP formats.

A checkpoint commits to a log's Merkle tree at one size:
https://c2sp.org/tlog-checkpoint. It travels as a signed note
(https://c2sp.org/signed-note) with an Ed25519 log signature, so any C2SP
verifier (for example Go's ``golang.org/x/mod/sumdb/note``) can check it.

Parsing and formatting need nothing beyond the standard library. Signing and
verifying need the ``cryptography`` package: ``pip install
"lokryn-merkle-tree[sign]"``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass

from .hasher import Hasher, _require_digest

ED25519 = 0x01
"""C2SP signed-note signature type for Ed25519."""

EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
"""RFC 9162 root of the empty tree, used for size-0 checkpoints."""

_MAX_SIGNATURES = 16


class CheckpointError(ValueError):
    """A checkpoint or signed note is malformed, or no trusted signature verifies."""


def _b64decode(text: str) -> bytes:
    try:
        raw = base64.b64decode(text, validate=True)
    except binascii.Error as exc:
        raise CheckpointError(f"invalid base64: {text!r}") from exc
    if base64.b64encode(raw).decode() != text:
        raise CheckpointError(f"non-canonical base64: {text!r}")
    return raw


def _check_key_name(name: str) -> None:
    if not name or any(c.isspace() or c == "+" for c in name):
        raise CheckpointError(f"invalid key name: {name!r}")


def _key_id(name: str, public_key: bytes) -> bytes:
    return hashlib.sha256(name.encode() + b"\n" + bytes([ED25519]) + public_key).digest()[:4]


@dataclass(frozen=True)
class Checkpoint:
    """A log's tree head: who it is, how many records, and the Merkle root."""

    origin: str
    size: int
    root: str
    """Lowercase hex, as elsewhere in this package."""

    def __post_init__(self) -> None:
        if not self.origin or "\n" in self.origin or self.origin != self.origin.strip():
            raise CheckpointError(f"invalid origin: {self.origin!r}")
        if not isinstance(self.size, int) or isinstance(self.size, bool) or self.size < 0:
            raise CheckpointError(f"invalid size: {self.size!r}")
        try:
            _require_digest(self.root, "root")
        except ValueError as exc:
            raise CheckpointError(str(exc)) from exc

    @classmethod
    def from_hashes(cls, origin: str, hashes: list[str]) -> Checkpoint:
        """Checkpoint of the tree over ``hashes`` (record hashes, in log order)."""
        root = Hasher.compute_merkle_root(hashes) if hashes else EMPTY_ROOT
        return cls(origin, len(hashes), root)

    def text(self) -> str:
        """The C2SP note text: origin, size and base64 root, each on its own line."""
        root = base64.b64encode(bytes.fromhex(self.root)).decode()
        return f"{self.origin}\n{self.size}\n{root}\n"

    @classmethod
    def parse(cls, text: str) -> Checkpoint:
        """Parse checkpoint note text. Extension lines are rejected."""
        if not text.endswith("\n"):
            raise CheckpointError("checkpoint text must end with a newline")
        lines = text[:-1].split("\n")
        if len(lines) != 3:
            raise CheckpointError(f"expected 3 lines, got {len(lines)}")
        origin, size, root = lines
        if not size.isdigit() or (size != "0" and size.startswith("0")):
            raise CheckpointError(f"invalid size: {size!r}")
        raw = _b64decode(root)
        if len(raw) != 32:
            raise CheckpointError("root is not 32 bytes")
        return cls(origin, int(size), raw.hex())


class Signer:
    """An Ed25519 log key that signs checkpoints as C2SP signed notes."""

    def __init__(self, name: str, private_key: bytes) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        _check_key_name(name)
        self.name = name
        self._key = Ed25519PrivateKey.from_private_bytes(private_key)
        self.public_key = self._key.public_key().public_bytes_raw()
        self.key_id = _key_id(name, self.public_key)

    @classmethod
    def generate(cls, name: str) -> Signer:
        """A signer with a fresh random key. Keep ``private_key_bytes()`` secret."""
        import os

        return cls(name, os.urandom(32))

    def private_key_bytes(self) -> bytes:
        return self._key.private_bytes_raw()

    def verifier_key(self) -> str:
        """The vkey string verifiers configure: ``name+keyid+base64(0x01||pubkey)``."""
        material = base64.b64encode(bytes([ED25519]) + self.public_key).decode()
        return f"{self.name}+{self.key_id.hex()}+{material}"

    def sign(self, checkpoint: Checkpoint) -> str:
        """The checkpoint as a signed note."""
        text = checkpoint.text()
        sig = base64.b64encode(self.key_id + self._key.sign(text.encode())).decode()
        return f"{text}\n— {self.name} {sig}\n"


class Verifier:
    """A trusted Ed25519 key, from its vkey string."""

    def __init__(self, vkey: str) -> None:
        parts = vkey.split("+", 2)
        if len(parts) != 3:
            raise CheckpointError(f"invalid verifier key: {vkey!r}")
        name, key_id_hex, material = parts
        _check_key_name(name)
        raw = _b64decode(material)
        if len(key_id_hex) != 8 or len(raw) != 33 or raw[0] != ED25519:
            raise CheckpointError("only Ed25519 verifier keys are supported")
        try:
            key_id = bytes.fromhex(key_id_hex)
        except ValueError as exc:
            raise CheckpointError(f"invalid key id: {key_id_hex!r}") from exc
        if key_id != _key_id(name, raw[1:]):
            raise CheckpointError("key id does not match the key name and public key")
        self.name = name
        self.key_id = key_id
        self.public_key = raw[1:]

    def verify(self, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        try:
            Ed25519PublicKey.from_public_bytes(self.public_key).verify(signature, message)
        except InvalidSignature:
            return False
        return True


def open_checkpoint(note: str, verifiers: list[Verifier]) -> Checkpoint:
    """Verify a signed checkpoint note and return its checkpoint."""
    return Checkpoint.parse(open_note(note, verifiers))


def open_note(note: str, verifiers: list[Verifier]) -> str:
    """Verify any C2SP signed note and return its text.

    Follows the signed-note rules: signatures from unknown keys are ignored,
    any failing signature from a known key rejects the note, and at least one
    known key must have signed it. Raises ``CheckpointError`` otherwise.
    """
    if any(ord(c) < 0x20 and c != "\n" for c in note):
        raise CheckpointError("note contains control characters")
    if not note.endswith("\n"):
        raise CheckpointError("note must end with a newline")
    split = note.rfind("\n\n")
    if split < 0:
        raise CheckpointError("note has no signature block")
    text, sig_block = note[: split + 1], note[split + 2 :]
    sig_lines = sig_block[:-1].split("\n")
    if not sig_lines or len(sig_lines) > _MAX_SIGNATURES:
        raise CheckpointError("note must carry 1 to 16 signatures")

    known = {(v.name, v.key_id): v for v in verifiers}
    verified = False
    for line in sig_lines:
        if not line.startswith("— "):
            raise CheckpointError(f"malformed signature line: {line!r}")
        fields = line[2:].split(" ")
        if len(fields) != 2:
            raise CheckpointError(f"malformed signature line: {line!r}")
        name, b64 = fields
        _check_key_name(name)
        raw = _b64decode(b64)
        if len(raw) < 5:
            raise CheckpointError("signature too short")
        verifier = known.get((name, raw[:4]))
        if verifier is None:
            continue
        if not verifier.verify(text.encode(), raw[4:]):
            raise CheckpointError(f"signature by {name} does not verify")
        verified = True
    if not verified:
        raise CheckpointError("no signature from a trusted key")
    return text
