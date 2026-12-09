"""Property-based tests (Hypothesis) for Merkle roots, hash chains and batches.

Each property is checked against many generated inputs, including the edge
cases example tests tend to miss: odd and prime leaf counts, duplicate leaves,
empty content, and non-ASCII content.
"""

import hashlib

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from merkle_tree import GENESIS, Hasher

from .conftest import SampleRecord

settings.register_profile("default", max_examples=200, suppress_health_check=[HealthCheck.too_slow])
settings.load_profile("default")

digests = st.binary(min_size=1, max_size=16).map(lambda b: hashlib.sha256(b).hexdigest())
leaf_lists = st.lists(digests, min_size=1, max_size=70)
contents = st.text(max_size=40)
content_lists = st.lists(contents, min_size=1, max_size=30)


def _node(left: str, right: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def reference_root(hashes: list[str]) -> str:
    """Independent model: RFC 6962 shape (split at the largest power of two < n).

    If the library's bottom-up "carry the odd node up" loop agrees with this
    for every n, the tree is the left-complete shape that RFC 6962 / 9162
    inclusion and consistency proofs are defined over.
    """
    n = len(hashes)
    if n == 1:
        return hashes[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return _node(reference_root(hashes[:k]), reference_root(hashes[k:]))


def build_chain(contents_: list[str], last_hash: str = "") -> list[SampleRecord]:
    hasher = Hasher(last_hash=last_hash)
    records = [SampleRecord(data=c) for c in contents_]
    for r in records:
        hasher.hash_record(r)
    return records


class TestMerkleRootProperties:
    @given(leaf_lists)
    def test_matches_rfc6962_shaped_reference(self, leaves: list[str]) -> None:
        assert Hasher.compute_merkle_root(leaves) == reference_root(leaves)

    @given(leaf_lists)
    def test_root_is_a_digest_and_deterministic(self, leaves: list[str]) -> None:
        root = Hasher.compute_merkle_root(leaves)
        assert len(root) == 64 and int(root, 16) >= 0
        assert Hasher.compute_merkle_root(list(leaves)) == root

    @given(leaf_lists)
    def test_does_not_mutate_input(self, leaves: list[str]) -> None:
        before = list(leaves)
        Hasher.compute_merkle_root(leaves)
        assert leaves == before

    @given(leaf_lists, st.data())
    def test_changing_any_leaf_changes_root(self, leaves: list[str], data: st.DataObject) -> None:
        i = data.draw(st.integers(0, len(leaves) - 1))
        new = data.draw(digests)
        assume(new != leaves[i])
        changed = leaves[:i] + [new] + leaves[i + 1 :]
        assert Hasher.compute_merkle_root(changed) != Hasher.compute_merkle_root(leaves)

    @given(st.lists(digests, min_size=2, max_size=40, unique=True), st.data())
    def test_swapping_two_leaves_changes_root(self, leaves: list[str], data: st.DataObject) -> None:
        i = data.draw(st.integers(0, len(leaves) - 1))
        j = data.draw(st.integers(0, len(leaves) - 1))
        assume(i != j)
        swapped = list(leaves)
        swapped[i], swapped[j] = swapped[j], swapped[i]
        assert Hasher.compute_merkle_root(swapped) != Hasher.compute_merkle_root(leaves)

    @given(st.lists(digests, min_size=2, max_size=40), st.data())
    def test_dropping_or_duplicating_a_leaf_changes_root(
        self, leaves: list[str], data: st.DataObject
    ) -> None:
        # Guards against the CVE-2012-2459 class of bug, where duplicating the
        # last odd leaf yields the same root as the original list.
        root = Hasher.compute_merkle_root(leaves)
        i = data.draw(st.integers(0, len(leaves) - 1))
        assert Hasher.compute_merkle_root(leaves[:i] + leaves[i + 1 :]) != root
        assert Hasher.compute_merkle_root(leaves + [leaves[-1]]) != root
        assert Hasher.compute_merkle_root(leaves[:i] + [leaves[i]] + leaves[i:]) != root

    @given(st.lists(st.text(max_size=70), min_size=1, max_size=5))
    def test_rejects_anything_but_lowercase_hex_digests(self, junk: list[str]) -> None:
        assume(not all(len(h) == 64 and h == h.lower() and _is_hex(h) for h in junk))
        with pytest.raises(ValueError):
            Hasher.compute_merkle_root(junk)


def _is_hex(s: str) -> bool:
    return all(c in "0123456789abcdef" for c in s)


class TestChainProperties:
    @given(content_lists)
    def test_honest_chain_verifies(self, contents_: list[str]) -> None:
        records = build_chain(contents_)
        assert Hasher.verify_chain(records) == (True, [])

    @given(content_lists, st.data())
    def test_any_content_edit_is_reported_at_its_index(
        self, contents_: list[str], data: st.DataObject
    ) -> None:
        records = build_chain(contents_)
        i = data.draw(st.integers(0, len(records) - 1))
        new = data.draw(contents)
        assume(new != records[i].data)
        records[i].data = new
        ok, breaks = Hasher.verify_chain(records)
        assert not ok
        assert {"record_index": i, "reason": "content_mismatch"}.items() <= breaks[0].items()

    @given(st.lists(contents, min_size=3, max_size=30, unique=True), st.data())
    def test_naive_delete_is_detected(self, contents_: list[str], data: st.DataObject) -> None:
        records = build_chain(contents_)
        i = data.draw(st.integers(1, len(records) - 2))
        ok, breaks = Hasher.verify_chain(records[:i] + records[i + 1 :])
        assert not ok
        assert breaks[0]["record_index"] == i
        assert breaks[0]["reason"] == "prev_hash_mismatch"

    @given(st.lists(contents, min_size=2, max_size=30, unique=True), st.data())
    def test_naive_reorder_is_detected(self, contents_: list[str], data: st.DataObject) -> None:
        records = build_chain(contents_)
        perm = data.draw(st.permutations(records))
        assume([r.data for r in perm] != [r.data for r in records])
        assert not Hasher.verify_chain(perm)[0]

    @given(content_lists, content_lists)
    def test_resumed_segment_verifies_against_its_anchor(
        self, first: list[str], second: list[str]
    ) -> None:
        head = build_chain(first)
        tail = build_chain(second, last_hash=head[-1].record_hash)
        assert Hasher.verify_chain(head + tail)[0]
        assert Hasher.verify_chain(tail, anchor=head[-1].record_hash) == (True, [])
        # Without the anchor (GENESIS) a continuation is not a whole chain.
        assert not Hasher.verify_chain(tail)[0]

    @given(st.lists(contents, min_size=2, max_size=30, unique=True), st.data())
    def test_forged_genesis_detected_with_anchor(
        self, contents_: list[str], data: st.DataObject
    ) -> None:
        records = build_chain(contents_)
        cut = data.draw(st.integers(2, len(records) - 1)) if len(records) > 2 else 1
        tail = records[cut:]
        genesis = records[0].record_hash
        assume(cut > 1)
        # Relinking tail[0] to the real predecessor without rehashing fails.
        tail[0].prev_hash = genesis
        assert not Hasher.verify_chain(tail, anchor=genesis)[0]
        tail[0].prev_hash = GENESIS
        assert not Hasher.verify_chain(tail)[0]

    @given(content_lists, st.data())
    def test_head_commits_to_every_record(self, contents_: list[str], data: st.DataObject) -> None:
        honest = build_chain(contents_)
        i = data.draw(st.integers(0, len(contents_) - 1))
        edit = data.draw(st.sampled_from(["change", "delete", "duplicate"]))
        changed = list(contents_)
        if edit == "change":
            new = data.draw(contents)
            assume(new != changed[i])
            changed[i] = new
        elif edit == "delete":
            assume(len(changed) > 1)
            del changed[i]
        else:
            changed.insert(i, changed[i])
        # Rehashing everything after the edit is the strongest keyless attack;
        # it passes verify_chain but can't reproduce the chain head.
        rewritten = build_chain(changed)
        assert Hasher.verify_chain(rewritten)[0]
        assert rewritten[-1].record_hash != honest[-1].record_hash


class TestBatchProperties:
    @given(content_lists)
    def test_batch_root_equals_root_of_record_hashes(self, contents_: list[str]) -> None:
        records = [SampleRecord(data=c) for c in contents_]
        root = Hasher().hash_batch(records)
        assert root == Hasher.compute_merkle_root([r.record_hash for r in records])
        assert records[-1].batch_merkle_root == root
        assert all(r.batch_merkle_root == "" for r in records[:-1])
        assert [r.batch_sequence for r in records] == list(range(len(records)))
        assert len({r.batch_id for r in records}) == 1
        assert Hasher.verify_batch(records)[0]

    @given(st.lists(content_lists, min_size=1, max_size=5))
    def test_consecutive_batches_form_one_chain(self, batches: list[list[str]]) -> None:
        hasher = Hasher()
        all_records: list[SampleRecord] = []
        for batch in batches:
            records = [SampleRecord(data=c) for c in batch]
            hasher.hash_batch(records)
            assert Hasher.verify_batch(records)[0]
            all_records += records
        assert Hasher.verify_chain(all_records) == (True, [])
        assert hasher.last_hash == all_records[-1].record_hash

    @given(content_lists, st.data())
    def test_any_edit_fails_batch(self, contents_: list[str], data: st.DataObject) -> None:
        records = [SampleRecord(data=c) for c in contents_]
        Hasher().hash_batch(records)
        i = data.draw(st.integers(0, len(records) - 1))
        new = data.draw(contents)
        assume(new != records[i].data)
        records[i].data = new
        assert not Hasher.verify_batch(records)[0]

    @given(st.lists(contents, min_size=2, max_size=30), st.data())
    def test_dropping_a_record_fails_batch(self, contents_: list[str], data: st.DataObject) -> None:
        records = [SampleRecord(data=c) for c in contents_]
        Hasher().hash_batch(records)
        i = data.draw(st.integers(0, len(records) - 1))
        assert not Hasher.verify_batch(records[:i] + records[i + 1 :])[0]


class TestInclusionProofProperties:
    @given(leaf_lists, st.data())
    def test_every_leaf_has_a_valid_proof(self, leaves: list[str], data: st.DataObject) -> None:
        root = Hasher.compute_merkle_root(leaves)
        i = data.draw(st.integers(0, len(leaves) - 1))
        proof = Hasher.inclusion_proof(leaves, i)
        assert len(proof) <= (len(leaves) - 1).bit_length()
        assert Hasher.verify_inclusion(leaves[i], i, len(leaves), proof, root)

    @given(st.integers(1, 70))
    def test_all_leaves_all_sizes(self, n: int) -> None:
        leaves = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(n)]
        root = Hasher.compute_merkle_root(leaves)
        for i in range(n):
            assert Hasher.verify_inclusion(leaves[i], i, n, Hasher.inclusion_proof(leaves, i), root)

    @given(st.lists(digests, min_size=2, max_size=70, unique=True), st.data())
    def test_tampered_proofs_fail(self, leaves: list[str], data: st.DataObject) -> None:
        n = len(leaves)
        root = Hasher.compute_merkle_root(leaves)
        i = data.draw(st.integers(0, n - 1))
        proof = Hasher.inclusion_proof(leaves, i)
        other = data.draw(st.integers(0, n - 1).filter(lambda j: j != i))

        assert not Hasher.verify_inclusion(leaves[other], i, n, proof, root)
        assert not Hasher.verify_inclusion(leaves[i], other, n, proof, root)
        assert not Hasher.verify_inclusion(leaves[i], i, n, proof, leaves[other])
        if proof:
            k = data.draw(st.integers(0, len(proof) - 1))
            bad = proof[:k] + [data.draw(digests.filter(lambda d: d != proof[k]))] + proof[k + 1 :]
            assert not Hasher.verify_inclusion(leaves[i], i, n, bad, root)
            assert not Hasher.verify_inclusion(leaves[i], i, n, proof[:-1], root)
        assert not Hasher.verify_inclusion(leaves[i], i, n, proof + [leaves[other]], root)

    def test_tree_size_is_only_as_trusted_as_the_root(self) -> None:
        # RFC 9162 paths don't bind tree_size on their own: leaf 0's path in a
        # 4-leaf tree also checks out against the same root at size 3. That's
        # fine because the root already fixes the tree, but it means the
        # (root, tree_size) pair must come from one trusted checkpoint.
        leaves = [hashlib.sha256(bytes([i])).hexdigest() for i in range(4)]
        root = Hasher.compute_merkle_root(leaves)
        proof = Hasher.inclusion_proof(leaves, 0)
        assert Hasher.verify_inclusion(leaves[0], 0, 4, proof, root)
        assert Hasher.verify_inclusion(leaves[0], 0, 3, proof, root)
        assert not Hasher.verify_inclusion(leaves[0], 0, 5, proof, root)

    @given(content_lists, st.data())
    def test_record_inclusion_recomputes_the_leaf(
        self, contents_: list[str], data: st.DataObject
    ) -> None:
        records = [SampleRecord(data=c) for c in contents_]
        root = Hasher().hash_batch(records)
        hashes = [r.record_hash for r in records]
        i = data.draw(st.integers(0, len(records) - 1))
        proof = Hasher.inclusion_proof(hashes, i)
        assert Hasher.verify_record_inclusion(records[i], i, len(records), proof, root)
        new = data.draw(contents)
        assume(new != records[i].data)
        records[i].data = new  # stored record_hash left as it was
        assert Hasher.verify_inclusion(records[i].record_hash, i, len(records), proof, root)
        assert not Hasher.verify_record_inclusion(records[i], i, len(records), proof, root)

    @given(st.lists(digests, min_size=1, max_size=8), st.data())
    def test_verify_inclusion_never_raises(self, leaves: list[str], data: st.DataObject) -> None:
        junk = st.one_of(st.text(max_size=70), st.integers(), st.none())
        Hasher.verify_inclusion(
            data.draw(st.one_of(digests, junk)),
            data.draw(st.one_of(st.integers(-3, 10), junk)),
            data.draw(st.one_of(st.integers(-3, 10), junk)),
            data.draw(st.lists(st.one_of(digests, junk), max_size=5)),
            data.draw(st.one_of(digests, junk)),
        )
