"""SHA-256 hash chains, Merkle trees and inclusion proofs (hash format 1).

Format 1:

* ``record_hash = SHA-256(0x00 || prev_hash || content)``, where ``prev_hash``
  is the 32 raw bytes of the previous record's hash (``GENESIS``, 32 zero
  bytes, for the first record) and ``content`` is ``get_hash_content()``.
  Binding ``prev_hash`` into the hash makes each record commit to the whole
  history before it, so the chain head pins the entire log.
* Merkle interior node ``= SHA-256(0x01 || left || right)`` over raw 32-byte
  children. The 0x00/0x01 prefixes separate leaves from nodes (RFC 9162
  section 2.1.1), so an interior node can't be passed off as a leaf.
* Tree shape is RFC 9162's left-complete tree: split at the largest power of
  two smaller than n. A single leaf is its own root; an empty tree has root
  ``""``.

Hashes are lowercase 64-character hex strings throughout the API.
"""

import hashlib
import re
import uuid
from typing import TypeVar

from .protocols import HashableRecord

T = TypeVar("T", bound=HashableRecord)

HASH_FORMAT = 1
"""Version of the hashing scheme described in this module's docstring."""

GENESIS = "0" * 64
"""``prev_hash`` of the first record in a chain."""

_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _require_digest(value: object, name: str) -> bytes:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ValueError(f"{name} is not a lowercase 64-character hex SHA-256 digest: {value!r}")
    return bytes.fromhex(value)


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


def _root(leaves: list[bytes]) -> bytes:
    # Bottom-up, carrying an unpaired last node up a level. This builds the
    # same left-complete tree as the recursive RFC 9162 definition.
    level = leaves
    while len(level) > 1:
        nxt = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


class Hasher:
    """Hashes records into a chain and computes and verifies Merkle trees."""

    def __init__(self, last_hash: str = "") -> None:
        self._last_hash = ""
        self.set_last_hash(last_hash)

    @property
    def last_hash(self) -> str:
        """``record_hash`` of the most recent record, or ``""`` before the first."""
        return self._last_hash

    def set_last_hash(self, last_hash: str) -> None:
        """Continue an existing chain from ``last_hash`` (``""`` starts a new chain)."""
        if last_hash != "":
            _require_digest(last_hash, "last_hash")
        self._last_hash = last_hash

    @staticmethod
    def leaf_hash(prev_hash: str, content: bytes) -> str:
        """``SHA-256(0x00 || prev_hash || content)`` as hex."""
        prev = _require_digest(prev_hash, "prev_hash")
        return hashlib.sha256(_LEAF_PREFIX + prev + content).hexdigest()

    @staticmethod
    def content_hash(record: HashableRecord) -> str:
        """Recompute a record's hash from its stored ``prev_hash`` and current content."""
        return Hasher.leaf_hash(record.prev_hash, record.get_hash_content())

    def hash_record(self, record: T) -> str:
        """Link a record to the chain: set its ``prev_hash`` and ``record_hash``."""
        prev = self._last_hash or GENESIS
        record_hash = Hasher.leaf_hash(prev, record.get_hash_content())
        record.prev_hash = prev
        record.record_hash = record_hash
        self._last_hash = record_hash
        return record_hash

    def hash_batch(self, records: list[T]) -> str:
        """Hash a batch into the chain and return its Merkle root.

        Sets ``batch_id`` and ``batch_sequence`` on every record and
        ``batch_merkle_root`` on the last one.
        """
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
        """Merkle root of leaf hashes (``record_hash`` values); ``""`` if empty."""
        if not hashes:
            return ""
        leaves = [_require_digest(h, f"hashes[{i}]") for i, h in enumerate(hashes)]
        return _root(leaves).hex()

    @staticmethod
    def inclusion_proof(hashes: list[str], index: int) -> list[str]:
        """Audit path proving ``hashes[index]`` is in the tree over ``hashes``.

        The path is ordered leaf to root, as in RFC 9162 section 2.1.3.1. Give
        it to a verifier with the leaf, ``index``, ``len(hashes)`` and the root.
        """
        if not 0 <= index < len(hashes):
            raise IndexError(f"index {index} out of range for {len(hashes)} leaves")
        leaves = [_require_digest(h, f"hashes[{i}]") for i, h in enumerate(hashes)]

        path: list[bytes] = []
        lo, hi, m = 0, len(leaves), index
        # Walk root to leaf, collecting the sibling subtree at each split.
        while hi - lo > 1:
            k = _split(hi - lo)
            if m < k:
                path.append(_root(leaves[lo + k : hi]))
                hi = lo + k
            else:
                path.append(_root(leaves[lo : lo + k]))
                lo, m = lo + k, m - k
        return [p.hex() for p in reversed(path)]

    @staticmethod
    def verify_inclusion(
        leaf_hash: str, index: int, tree_size: int, proof: list[str], root: str
    ) -> bool:
        """Check an inclusion proof (RFC 9162 section 2.1.3.2). Never raises on bad input.

        ``root`` and ``tree_size`` must come from the same trusted checkpoint:
        a path can also verify against the same root at a different size.
        """
        try:
            leaf = _require_digest(leaf_hash, "leaf_hash")
            expected = _require_digest(root, "root")
            path = [_require_digest(p, "proof") for p in proof]
        except ValueError:
            return False
        if not isinstance(index, int) or not isinstance(tree_size, int):
            return False
        if not 0 <= index < tree_size:
            return False

        fn, sn, r = index, tree_size - 1, leaf
        for p in path:
            if sn == 0:
                return False
            if fn & 1 or fn == sn:
                r = _node(p, r)
                if not fn & 1:
                    while fn and not fn & 1:
                        fn >>= 1
                        sn >>= 1
            else:
                r = _node(r, p)
            fn >>= 1
            sn >>= 1
        return sn == 0 and r == expected

    @staticmethod
    def consistency_proof(hashes: list[str], old_size: int) -> list[str]:
        """Proof that the tree over ``hashes[:old_size]`` is a prefix of the tree over ``hashes``.

        RFC 9162 section 2.1.4.1. Lets a verifier holding an old checkpoint
        confirm that a newer one only appended records. Empty when
        ``old_size`` is 0 or equals ``len(hashes)``.
        """
        n = len(hashes)
        if not 0 <= old_size <= n:
            raise IndexError(f"old_size {old_size} out of range for {n} leaves")
        leaves = [_require_digest(h, f"hashes[{i}]") for i, h in enumerate(hashes)]
        if old_size in (0, n):
            return []

        def subproof(m: int, lo: int, hi: int, whole: bool) -> list[bytes]:
            size = hi - lo
            if m == size:
                return [] if whole else [_root(leaves[lo:hi])]
            k = _split(size)
            if m <= k:
                return subproof(m, lo, lo + k, whole) + [_root(leaves[lo + k : hi])]
            return subproof(m - k, lo + k, hi, False) + [_root(leaves[lo : lo + k])]

        return [p.hex() for p in subproof(old_size, 0, n, True)]

    @staticmethod
    def verify_consistency(
        old_size: int, new_size: int, old_root: str, new_root: str, proof: list[str]
    ) -> bool:
        """Check a consistency proof (RFC 9162 section 2.1.4.2). Never raises on bad input.

        An empty tree (``old_size`` 0) is consistent with any tree.
        """
        if not isinstance(old_size, int) or not isinstance(new_size, int):
            return False
        if not 0 <= old_size <= new_size:
            return False
        try:
            path = [_require_digest(p, "proof") for p in proof]
            new = _require_digest(new_root, "new_root")
            if old_size == 0:
                return not path
            old = _require_digest(old_root, "old_root")
        except ValueError:
            return False
        if old_size == new_size:
            return not path and old == new
        if not path:
            return False

        if old_size & (old_size - 1) == 0:  # exact power of two
            path = [old, *path]
        fn, sn = old_size - 1, new_size - 1
        while fn & 1:
            fn >>= 1
            sn >>= 1
        fr = sr = path[0]
        for c in path[1:]:
            if sn == 0:
                return False
            if fn & 1 or fn == sn:
                fr = _node(c, fr)
                sr = _node(c, sr)
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = _node(sr, c)
            fn >>= 1
            sn >>= 1
        return sn == 0 and fr == old and sr == new

    @staticmethod
    def verify_record_inclusion(
        record: HashableRecord, index: int, tree_size: int, proof: list[str], root: str
    ) -> bool:
        """Check that ``record``, as it is now, is leaf ``index`` of the tree with ``root``.

        Prefer this to ``verify_inclusion`` when you have the record: the leaf
        hash is recomputed from its content and ``prev_hash`` rather than
        trusted from its stored ``record_hash``.
        """
        try:
            leaf = Hasher.content_hash(record)
        except ValueError:
            return False
        return Hasher.verify_inclusion(leaf, index, tree_size, proof, root)

    @staticmethod
    def verify_chain(
        records: list[T], verify_content: bool = True, anchor: str = GENESIS
    ) -> tuple[bool, list[dict]]:
        """Verify hash chain links and, by default, each record's hash.

        Every break has a ``reason``:

        * ``"content_mismatch"``: the record no longer hashes to its stored
          ``record_hash`` (its content or ``prev_hash`` was edited).
        * ``"prev_hash_mismatch"``: ``prev_hash`` does not point at the previous
          record's ``record_hash`` (or at ``anchor`` for the first record).

        ``anchor`` is what the first record must link to: ``GENESIS`` for a
        whole chain, or the ``record_hash`` a segment continues from.

        Because each hash covers the one before it, a writer who edits,
        removes or reorders records and then rehashes everything after can
        pass this check; the chain head (``last_hash``) changes, though, so
        compare it with a copy kept somewhere the writer can't modify.
        """
        breaks: list[dict] = []
        for i, record in enumerate(records):
            if verify_content:
                try:
                    actual = Hasher.content_hash(record)
                except ValueError:
                    actual = ""
                if actual != record.record_hash:
                    breaks.append(
                        {
                            "record_index": i,
                            "reason": "content_mismatch",
                            "expected_record_hash": record.record_hash,
                            "actual_record_hash": actual,
                        }
                    )
            expected = anchor if i == 0 else records[i - 1].record_hash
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
        """Verify a batch's stored Merkle root against its records' current hashes.

        Returns ``(ok, stored_root, computed_root)``. The computed root uses
        hashes recomputed from content, and every stored ``record_hash`` must
        match its record too.
        """
        if not records:
            return True, "", ""

        stored_root = ""
        for record in reversed(records):
            if record.batch_merkle_root:
                stored_root = record.batch_merkle_root
                break

        try:
            hashes = [Hasher.content_hash(r) for r in records]
        except ValueError:
            return False, stored_root, ""
        computed_root = Hasher.compute_merkle_root(hashes)
        stored_hashes_ok = all(r.record_hash == h for r, h in zip(records, hashes, strict=True))
        return stored_root == computed_root and stored_hashes_ok, stored_root, computed_root
