"""Adversarial end-to-end tests: what an attacker with write access can and can't do.

``TestFixedInFormat1`` holds attacks that passed under hash format 0;
``TestNeedsAnExternalAnchor`` holds what no keyless format can stop, so the
README's security model can't drift from the code.
"""

import hashlib
import time

import pytest

from merkle_tree import GENESIS, Hasher

from .conftest import SampleRecord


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
        honest_b_hash = records[1].record_hash
        records[1].data = "B"
        records[1].record_hash = Hasher.content_hash(records[1])
        ok, breaks = Hasher.verify_chain(records)
        assert not ok
        assert breaks == [
            {
                "record_index": 2,
                "reason": "prev_hash_mismatch",
                "expected_prev_hash": records[1].record_hash,
                "actual_prev_hash": honest_b_hash,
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


class TestFixedInFormat1:
    """Attacks that passed verification under hash format 0 (0.1.x)."""

    def test_second_preimage_interior_node_as_leaf(self) -> None:
        # Format 0 had no leaf/node domain separation: a record whose content
        # was two child hashes concatenated hashed to their parent node.
        records = chain("a", "b", "c", "d")
        a, b = records[0].record_hash, records[1].record_hash
        node = hashlib.sha256(b"\x01" + bytes.fromhex(a) + bytes.fromhex(b)).hexdigest()
        for prefix in (b"", b"\x01"):
            payload = prefix + bytes.fromhex(a) + bytes.fromhex(b)
            for prev in (GENESIS, records[1].record_hash):
                assert Hasher.leaf_hash(prev, payload) != node
                assert Hasher.leaf_hash(prev, (a + b).encode()) != node

    def test_compute_merkle_root_trusts_its_leaf_hashes(self) -> None:
        # compute_merkle_root takes leaf hashes, so it can't tell an interior
        # node from a leaf. That's why verifiers must recompute leaves from
        # records (verify_batch, verify_record_inclusion) rather than accept
        # leaf hashes from the party being audited.
        a, b, c = sha("a"), sha("b"), sha("c")
        node = hashlib.sha256(b"\x01" + bytes.fromhex(a) + bytes.fromhex(b)).hexdigest()
        assert Hasher.compute_merkle_root([a, b, c]) == Hasher.compute_merkle_root([node, c])

    def test_two_records_replaced_by_one_keep_the_anchored_root(self) -> None:
        # Format 0: a record whose content was the hex of two leaf hashes
        # hashed to their parent node, so the batch kept its anchored root.
        records = [SampleRecord(data=c) for c in "abcd"]
        anchored_root = Hasher().hash_batch(records)
        for content in (
            records[2].record_hash + records[3].record_hash,
            bytes.fromhex(records[2].record_hash + records[3].record_hash).decode("latin-1"),
        ):
            forged = SampleRecord(data=content, prev_hash=records[1].record_hash)
            forged.record_hash = Hasher.content_hash(forged)
            forged.batch_merkle_root = anchored_root
            ok, _, computed = Hasher.verify_batch([records[0], records[1], forged])
            assert computed != anchored_root
            assert not ok

    def test_delete_one_of_two_identical_consecutive_records(self) -> None:
        # Format 0: identical records had identical hashes, so deleting one
        # needed no other edit.
        records = chain("start", "heartbeat", "heartbeat", "end")
        assert records[1].record_hash != records[2].record_hash
        assert not Hasher.verify_chain(records[:2] + records[3:])[0]

    def test_delete_and_relink(self) -> None:
        # Format 0: prev_hash was outside the hash, so fixing one pointer hid
        # a delete.
        records = chain("a", "b", "c", "d")
        records[3].prev_hash = records[1].record_hash
        ok, breaks = Hasher.verify_chain([records[0], records[1], records[3]])
        assert not ok
        assert breaks[0]["record_index"] == 2
        assert breaks[0]["reason"] == "content_mismatch"

    def test_front_truncation_with_forged_genesis_link(self) -> None:
        records = chain("a", "b", "c")
        tail = records[1:]
        tail[0].prev_hash = tail[0].record_hash
        assert not Hasher.verify_chain(tail)[0]
        tail[0].prev_hash = GENESIS
        assert not Hasher.verify_chain(tail)[0]

    def test_chain_head_commits_to_history(self) -> None:
        # Format 0: last_hash was the hash of the last record's content only.
        honest = chain("a", "b", "c")
        rewritten = chain("x", "y", "c")
        assert honest[-1].record_hash != rewritten[-1].record_hash


class TestNeedsAnExternalAnchor:
    """A writer who rehashes everything after an edit passes local checks.

    No keyless scheme can stop that. What format 1 guarantees is that the
    chain head and every batch root change, so a copy kept out of the
    writer's reach (signed checkpoint, WORM bucket, transparency log)
    catches it.
    """

    def test_full_rewrite_passes_locally_but_moves_the_head(self) -> None:
        honest = chain("a", "b", "c", "d")
        rewritten = chain("a", "c", "d")  # "b" deleted, rest rehashed
        assert Hasher.verify_chain(rewritten) == (True, [])
        assert rewritten[-1].record_hash != honest[-1].record_hash

    def test_truncate_batch_and_recompute_root_moves_the_root(self) -> None:
        records = [SampleRecord(data=c) for c in "abcd"]
        anchored_root = Hasher().hash_batch(records)
        kept = records[:3]
        kept[-1].batch_merkle_root = Hasher.compute_merkle_root([r.record_hash for r in kept])
        ok, _, computed = Hasher.verify_batch(kept)
        assert ok
        assert computed != anchored_root

    def test_segment_verifies_only_against_its_real_predecessor(self) -> None:
        records = chain("a", "b", "c")
        assert Hasher.verify_chain(records[1:], anchor=records[0].record_hash)[0]
        assert not Hasher.verify_chain(records[2:], anchor=records[0].record_hash)[0]
