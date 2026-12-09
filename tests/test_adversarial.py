"""Adversarial end-to-end tests: what an attacker with write access can and can't do.

Tests marked ``xfail(strict=True)`` are known weaknesses of the current hash
format. They document the attack and fail the suite if the weakness is ever
fixed without updating the test, so the README's security model can't drift
from the code.
"""

import hashlib
import time

import pytest

from merkle_tree import Hasher

from .conftest import SampleRecord

KNOWN_WEAKNESS = pytest.mark.xfail(strict=True, reason="known weakness of hash format 0")


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def chain(*contents: str) -> list[SampleRecord]:
    hasher = Hasher()
    records = [SampleRecord(data=c) for c in contents]
    for r in records:
        hasher.hash_record(r)
    return records


class TestTreeEdgeCases:
    def test_empty_tree(self) -> None:
        assert Hasher.compute_merkle_root([]) == ""
        assert Hasher().hash_batch([]) == ""

    def test_single_leaf_root_is_the_leaf(self) -> None:
        a = sha("a")
        assert Hasher.compute_merkle_root([a]) == a

    def test_duplicate_leaves_are_distinct_positions(self) -> None:
        a = sha("a")
        roots = {Hasher.compute_merkle_root([a] * n) for n in range(1, 18)}
        assert len(roots) == 17

    @pytest.mark.parametrize("n", [1, 2, 3, 5, 7, 8, 9, 15, 16, 17, 31, 33, 1023, 1025])
    def test_odd_and_boundary_sizes_build(self, n: int) -> None:
        leaves = [sha(str(i)) for i in range(n)]
        root = Hasher.compute_merkle_root(leaves)
        assert len(root) == 64
        assert root != Hasher.compute_merkle_root(leaves[:-1] or [sha("x")])

    def test_concatenation_ambiguity_is_rejected(self) -> None:
        # Before input validation, ["ab", "c"] and ["a", "bc"] had the same root.
        with pytest.raises(ValueError):
            Hasher.compute_merkle_root(["ab", "c"])
        with pytest.raises(ValueError):
            Hasher.compute_merkle_root([sha("a").upper(), sha("b")])

    def test_large_tree(self) -> None:
        leaves = [sha(str(i)) for i in range(100_000)]
        start = time.perf_counter()
        root = Hasher.compute_merkle_root(leaves)
        elapsed = time.perf_counter() - start
        assert len(root) == 64
        assert elapsed < 5, f"100k-leaf root took {elapsed:.2f}s"
        leaves[54_321] = sha("tampered")
        assert Hasher.compute_merkle_root(leaves) != root


class TestDetectedTampering:
    def test_edit_without_rehash(self) -> None:
        records = chain("a", "b", "c")
        records[1].data = "B"
        ok, breaks = Hasher.verify_chain(records)
        assert not ok and breaks[0]["reason"] == "content_mismatch"

    def test_edit_and_rehash_breaks_next_link(self) -> None:
        records = chain("a", "b", "c")
        records[1].data = "B"
        records[1].record_hash = Hasher.content_hash(records[1])
        ok, breaks = Hasher.verify_chain(records)
        assert not ok
        assert breaks == [
            {
                "record_index": 2,
                "reason": "prev_hash_mismatch",
                "expected_prev_hash": records[1].record_hash,
                "actual_prev_hash": sha("b"),
            }
        ]

    def test_forged_root_with_wrong_content_fails_batch(self) -> None:
        records = [SampleRecord(data=c) for c in "abcd"]
        Hasher().hash_batch(records)
        records[0].data = "evil"
        records[-1].batch_merkle_root = Hasher.compute_merkle_root([r.record_hash for r in records])
        assert not Hasher.verify_batch(records)[0]

    def test_records_from_another_batch_fail(self) -> None:
        hasher = Hasher()
        b1 = [SampleRecord(data=c) for c in "ab"]
        b2 = [SampleRecord(data=c) for c in "cd"]
        hasher.hash_batch(b1)
        hasher.hash_batch(b2)
        assert not Hasher.verify_batch([b1[0], b2[1]])[0]

    def test_truncated_batch_without_new_root_fails(self) -> None:
        records = [SampleRecord(data=c) for c in "abcd"]
        Hasher().hash_batch(records)
        assert not Hasher.verify_batch(records[:3])[0]


class TestKnownWeaknesses:
    """Attacks the current format can't detect without an external anchor."""

    @KNOWN_WEAKNESS
    def test_second_preimage_interior_node_as_leaf(self) -> None:
        # No leaf/node domain separation: an interior node can be presented
        # as a leaf, so two different leaf lists share a root.
        a, b, c = sha("a"), sha("b"), sha("c")
        interior = hashlib.sha256((a + b).encode()).hexdigest()
        assert Hasher.compute_merkle_root([a, b, c]) != Hasher.compute_merkle_root([interior, c])

    @KNOWN_WEAKNESS
    def test_two_records_replaced_by_one_keep_the_anchored_root(self) -> None:
        # End-to-end version of the above against verify_batch. A record whose
        # content is the hex of two leaf hashes hashes to their parent node,
        # so the batch keeps its root, even one anchored externally.
        records = [SampleRecord(data=c) for c in "abcd"]
        anchored_root = Hasher().hash_batch(records)
        forged = SampleRecord(data=records[2].record_hash + records[3].record_hash)
        forged.record_hash = Hasher.content_hash(forged)
        forged.batch_merkle_root = anchored_root
        tampered = [records[0], records[1], forged]
        ok, stored, computed = Hasher.verify_batch(tampered)
        assert computed != anchored_root
        assert not ok

    @KNOWN_WEAKNESS
    def test_delete_one_of_two_identical_consecutive_records(self) -> None:
        # record_hash covers content only, so identical records have identical
        # hashes and deleting one needs no other edit at all.
        records = chain("start", "heartbeat", "heartbeat", "end")
        assert not Hasher.verify_chain(records[:2] + records[3:])[0]

    @KNOWN_WEAKNESS
    def test_delete_and_relink(self) -> None:
        # prev_hash is not inside the hash, so fixing one pointer hides a delete.
        records = chain("a", "b", "c", "d")
        tampered = [records[0], records[1], records[3]]
        records[3].prev_hash = records[1].record_hash
        assert not Hasher.verify_chain(tampered)[0]

    @KNOWN_WEAKNESS
    def test_front_truncation_without_anchor(self) -> None:
        records = chain("a", "b", "c")
        tail = records[1:]
        tail[0].prev_hash = tail[0].record_hash
        assert not Hasher.verify_chain(tail)[0]

    @KNOWN_WEAKNESS
    def test_chain_head_commits_to_history(self) -> None:
        # Anchoring last_hash should be enough to pin the whole log, but it
        # is only the hash of the last record's content.
        honest = chain("a", "b", "c")
        rewritten = chain("x", "y", "c")
        assert honest[-1].record_hash != rewritten[-1].record_hash

    @KNOWN_WEAKNESS
    def test_truncate_batch_and_recompute_root(self) -> None:
        records = [SampleRecord(data=c) for c in "abcd"]
        Hasher().hash_batch(records)
        kept = records[:3]
        kept[-1].batch_merkle_root = Hasher.compute_merkle_root([r.record_hash for r in kept])
        assert not Hasher.verify_batch(kept)[0]

    def test_anchor_catches_forged_genesis_in_a_segment(self) -> None:
        records = chain("a", "b", "c")
        genesis = records[0].record_hash
        tail = records[1:]
        tail[0].prev_hash = tail[0].record_hash
        ok, breaks = Hasher.verify_chain(tail, anchor=genesis)
        assert not ok and breaks[0]["record_index"] == 0
