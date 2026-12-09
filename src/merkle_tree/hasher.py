"""SHA256 hashing, Merkle tree computation, and hash chain management."""

import hashlib
import re
import uuid
from typing import TypeVar

from .protocols import HashableRecord

T = TypeVar("T", bound=HashableRecord)

_HEX64 = re.compile(r"[0-9a-f]{64}")


def _require_hex_digests(hashes: list[str]) -> None:
    # Nodes are built by concatenating hex strings, so anything other than a
    # fixed-width digest makes concatenation ambiguous: ["ab", "c"] and
    # ["a", "bc"] would produce the same root.
    for i, h in enumerate(hashes):
        if not isinstance(h, str) or not _HEX64.fullmatch(h):
            raise ValueError(
                f"hashes[{i}] is not a lowercase 64-character hex SHA-256 digest: {h!r}"
            )


class Hasher:
    """Manages record hashing, hash chains, and Merkle tree computation."""

    def __init__(self, last_hash: str = "") -> None:
        self._last_hash: str = last_hash
        self._is_first_record: bool = last_hash == ""

    @property
    def last_hash(self) -> str:
        return self._last_hash

    def set_last_hash(self, last_hash: str) -> None:
        self._last_hash = last_hash
        self._is_first_record = last_hash == ""

    def hash_record(self, record: T) -> str:
        """Hash a record and link it to the chain."""
        content = record.get_hash_content()
        record_hash = hashlib.sha256(content).hexdigest()
        record.record_hash = record_hash

        if self._is_first_record:
            record.prev_hash = record_hash
            self._is_first_record = False
        else:
            record.prev_hash = self._last_hash

        self._last_hash = record_hash
        return record_hash

    def hash_batch(self, records: list[T]) -> str:
        """Hash a batch and compute Merkle root."""
        if not records:
            return ""

        batch_id = str(uuid.uuid4())
        hashes: list[str] = []

        for i, record in enumerate(records):
            record.batch_id = batch_id
            record.batch_sequence = i
            hashes.append(self.hash_record(record))

        merkle_root = self.compute_merkle_root(hashes)
        records[-1].batch_merkle_root = merkle_root
        return merkle_root

    @staticmethod
    def compute_merkle_root(hashes: list[str]) -> str:
        """Compute Merkle root from a list of hashes.

        Each hash must be a lowercase 64-character hex SHA-256 digest, as
        returned by ``hash_record`` or ``content_hash``; anything else raises
        ``ValueError``.
        """
        if not hashes:
            return ""
        _require_hex_digests(hashes)
        if len(hashes) == 1:
            return hashes[0]

        current_level = list(hashes)
        while len(current_level) > 1:
            next_level: list[str] = []
            for i in range(0, len(current_level), 2):
                if i + 1 < len(current_level):
                    combined = current_level[i] + current_level[i + 1]
                    next_level.append(hashlib.sha256(combined.encode()).hexdigest())
                else:
                    next_level.append(current_level[i])
            current_level = next_level
        return current_level[0]

    @staticmethod
    def content_hash(record: HashableRecord) -> str:
        """Recompute the SHA-256 of a record's current content."""
        return hashlib.sha256(record.get_hash_content()).hexdigest()

    @staticmethod
    def verify_chain(
        records: list[T], verify_content: bool = True, anchor: str | None = None
    ) -> tuple[bool, list[dict]]:
        """Verify hash chain continuity and, by default, each record's content.

        Every break has a ``reason``:

        * ``"content_mismatch"``: the record's content no longer hashes to its
          stored ``record_hash`` (the record was edited after hashing).
        * ``"prev_hash_mismatch"``: ``prev_hash`` does not point at the previous
          record's ``record_hash`` (a record was removed, reordered or inserted).

        Pass ``verify_content=False`` to check only the links, which was the
        only check before 0.2.0.

        ``anchor`` is the ``record_hash`` the first record must link to. Pass
        it when verifying a segment that continues an earlier chain (a
        ``Hasher(last_hash=...)`` resume), or to detect records removed from
        the front of a chain. Without it, the first record must be a genesis
        record, whose ``prev_hash`` equals its own ``record_hash``.
        """
        if not records:
            return True, []

        breaks: list[dict] = []
        for i, record in enumerate(records):
            if verify_content:
                actual = Hasher.content_hash(record)
                if actual != record.record_hash:
                    breaks.append(
                        {
                            "record_index": i,
                            "reason": "content_mismatch",
                            "expected_record_hash": record.record_hash,
                            "actual_record_hash": actual,
                        }
                    )
            if i > 0:
                expected = records[i - 1].record_hash
            elif anchor is not None:
                expected = anchor
            else:
                expected = record.record_hash
            if record.prev_hash != expected:
                breaks.append(
                    {
                        "record_index": i,
                        "reason": "prev_hash_mismatch",
                        "expected_prev_hash": expected,
                        "actual_prev_hash": record.prev_hash,
                    }
                )
        return len(breaks) == 0, breaks

    @staticmethod
    def verify_batch(records: list[T]) -> tuple[bool, str, str]:
        """Verify a batch's Merkle root against the records' current content.

        The computed root is built from freshly recomputed content hashes, so
        editing any record's content (even without touching its stored
        ``record_hash``) makes the batch fail verification.
        """
        if not records:
            return True, "", ""

        stored_root = ""
        for record in reversed(records):
            if record.batch_merkle_root:
                stored_root = record.batch_merkle_root
                break

        hashes = [Hasher.content_hash(r) for r in records]
        computed_root = Hasher.compute_merkle_root(hashes)
        # A stored record_hash that no longer matches its content is tampering
        # too, even when the root itself still lines up.
        stored_hashes_ok = all(r.record_hash == h for r, h in zip(records, hashes, strict=True))
        return stored_root == computed_root and stored_hashes_ok, stored_root, computed_root
