"""Signed checkpoints (C2SP tlog-checkpoint + signed-note) and consistency proofs."""

import base64
import hashlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from merkle_tree import (
    Checkpoint,
    CheckpointError,
    Hasher,
    Signer,
    Verifier,
    open_checkpoint,
    open_note,
)
from merkle_tree.checkpoint import EMPTY_ROOT

from .conftest import SampleRecord

# Example from https://c2sp.org/signed-note ("Verifier keys" section).
SPEC_VKEY = "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k"
SPEC_NOTE = (
    "This is an example message.\n\n"
    "— example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ER"
    "YNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n"
)

ORIGIN = "lokryn.com/test-log"
KEY = hashlib.sha256(b"lokryn merkle-tree test key, never use for real logs").digest()


def digest(i: int) -> str:
    return hashlib.sha256(i.to_bytes(4, "big")).hexdigest()


def log(n: int) -> list[str]:
    return [digest(i) for i in range(n)]


@pytest.fixture
def signer() -> Signer:
    return Signer(ORIGIN, KEY)


@pytest.fixture
def verifier(signer: Signer) -> Verifier:
    return Verifier(signer.verifier_key())


class TestSpecExample:
    def test_spec_note_verifies(self) -> None:
        assert open_note(SPEC_NOTE, [Verifier(SPEC_VKEY)]) == "This is an example message.\n"

    def test_spec_note_with_edited_text_is_rejected(self) -> None:
        with pytest.raises(CheckpointError, match="does not verify"):
            open_note(SPEC_NOTE.replace("example", "exemplary", 1), [Verifier(SPEC_VKEY)])

    def test_spec_note_without_a_trusted_key_is_rejected(self, verifier: Verifier) -> None:
        with pytest.raises(CheckpointError, match="no signature from a trusted key"):
            open_note(SPEC_NOTE, [verifier])


class TestCheckpointText:
    def test_format(self) -> None:
        cp = Checkpoint(ORIGIN, 3, "00" * 32)
        assert cp.text() == f"{ORIGIN}\n3\n{base64.b64encode(bytes(32)).decode()}\n"
        assert Checkpoint.parse(cp.text()) == cp

    def test_empty_log(self) -> None:
        cp = Checkpoint.from_hashes(ORIGIN, [])
        assert (cp.size, cp.root) == (0, EMPTY_ROOT)

    @pytest.mark.parametrize(
        "text",
        [
            f"{ORIGIN}\n3\n{base64.b64encode(bytes(32)).decode()}",  # no final newline
            f"{ORIGIN}\n03\n{base64.b64encode(bytes(32)).decode()}\n",  # leading zero
            f"{ORIGIN}\n-1\n{base64.b64encode(bytes(32)).decode()}\n",
            f"{ORIGIN}\n3\n{base64.b64encode(bytes(31)).decode()}\n",  # short root
            f"{ORIGIN}\n3\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=\n",  # non-canonical
            f"{ORIGIN}\n3\n{base64.b64encode(bytes(32)).decode()}\nextension\n",
            f"\n3\n{base64.b64encode(bytes(32)).decode()}\n",
        ],
    )
    def test_rejects_malformed(self, text: str) -> None:
        with pytest.raises(CheckpointError):
            Checkpoint.parse(text)


class TestSignedCheckpoints:
    def test_round_trip(self, signer: Signer, verifier: Verifier) -> None:
        cp = Checkpoint.from_hashes(ORIGIN, log(10))
        note = signer.sign(cp)
        assert note.startswith(cp.text() + "\n— " + ORIGIN + " ")
        assert open_checkpoint(note, [verifier]) == cp

    def test_signature_is_deterministic(self, signer: Signer) -> None:
        cp = Checkpoint.from_hashes(ORIGIN, log(10))
        assert signer.sign(cp) == Signer(ORIGIN, KEY).sign(cp)

    def test_vkey_round_trip(self, signer: Signer) -> None:
        v = Verifier(signer.verifier_key())
        assert (v.name, v.key_id, v.public_key) == (signer.name, signer.key_id, signer.public_key)

    def test_vkey_with_wrong_key_id_is_rejected(self, signer: Signer) -> None:
        name, _, material = signer.verifier_key().split("+", 2)
        with pytest.raises(CheckpointError, match="key id"):
            Verifier(f"{name}+00000000+{material}")

    def test_edited_checkpoint_is_rejected(self, signer: Signer, verifier: Verifier) -> None:
        note = signer.sign(Checkpoint.from_hashes(ORIGIN, log(10)))
        forged = note.replace(f"{ORIGIN}\n10\n", f"{ORIGIN}\n9\n", 1)
        with pytest.raises(CheckpointError, match="does not verify"):
            open_checkpoint(forged, [verifier])

    def test_unknown_signatures_are_ignored(self, signer: Signer, verifier: Verifier) -> None:
        other = Signer("example.com/witness", hashlib.sha256(b"other").digest())
        cp = Checkpoint.from_hashes(ORIGIN, log(4))
        note = signer.sign(cp)
        extra = other.sign(cp).splitlines()[-1]
        assert open_checkpoint(note + extra + "\n", [verifier]) == cp

    def test_bad_signature_from_known_key_rejects_note(
        self, signer: Signer, verifier: Verifier
    ) -> None:
        cp = Checkpoint.from_hashes(ORIGIN, log(4))
        good = signer.sign(cp)
        wrong = signer.sign(Checkpoint.from_hashes(ORIGIN, log(5))).splitlines()[-1]
        with pytest.raises(CheckpointError, match="does not verify"):
            open_checkpoint(good + wrong + "\n", [verifier])

    def test_impostor_key_with_same_name_is_ignored(self, verifier: Verifier) -> None:
        impostor = Signer(ORIGIN, hashlib.sha256(b"impostor").digest())
        with pytest.raises(CheckpointError, match="no signature from a trusted key"):
            open_checkpoint(impostor.sign(Checkpoint.from_hashes(ORIGIN, log(3))), [verifier])

    @pytest.mark.parametrize("bad", ["no separator\n", "a\n\n— x\n", "a\n\nx y\n", "a\x01\n\n"])
    def test_malformed_notes(self, bad: str, verifier: Verifier) -> None:
        with pytest.raises(CheckpointError):
            open_note(bad, [verifier])


class TestConsistencyProofs:
    @given(st.integers(1, 80), st.data())
    def test_every_prefix_is_consistent(self, n: int, data: st.DataObject) -> None:
        hashes = log(n)
        m = data.draw(st.integers(0, n))
        proof = Hasher.consistency_proof(hashes, m)
        old = Hasher.compute_merkle_root(hashes[:m]) if m else EMPTY_ROOT
        assert Hasher.verify_consistency(m, n, old, Hasher.compute_merkle_root(hashes), proof)

    @given(st.integers(2, 80), st.data())
    def test_tampered_proofs_fail(self, n: int, data: st.DataObject) -> None:
        hashes = log(n)
        m = data.draw(st.integers(1, n - 1))
        proof = Hasher.consistency_proof(hashes, m)
        old, new = Hasher.compute_merkle_root(hashes[:m]), Hasher.compute_merkle_root(hashes)
        assert proof
        k = data.draw(st.integers(0, len(proof) - 1))
        bad = proof[:k] + [digest(10_000 + k)] + proof[k + 1 :]
        assert not Hasher.verify_consistency(m, n, old, new, bad)
        assert not Hasher.verify_consistency(m, n, old, new, proof[:-1])
        assert not Hasher.verify_consistency(m, n, old, new, proof + [digest(9)])
        assert not Hasher.verify_consistency(m, n, new, new, proof)
        assert not Hasher.verify_consistency(m, n, old, old, proof)

    @given(st.integers(2, 60), st.data())
    def test_rewritten_history_is_inconsistent(self, n: int, data: st.DataObject) -> None:
        hashes = log(n)
        m = data.draw(st.integers(1, n - 1))
        old = Hasher.compute_merkle_root(hashes[:m])
        i = data.draw(st.integers(0, m - 1))
        rewritten = list(hashes)
        rewritten[i] = digest(50_000 + i)
        proof = Hasher.consistency_proof(rewritten, m)
        assert not Hasher.verify_consistency(
            m, n, old, Hasher.compute_merkle_root(rewritten), proof
        )

    def test_never_raises_on_junk(self) -> None:
        for args in [
            (-1, 3, "", "", []),
            (3, 2, "", "", []),
            ("a", 2, "", "", []),
            (1, 2, 1, 2, [3]),
        ]:
            assert Hasher.verify_consistency(*args) is False  # type: ignore[arg-type]

    def test_out_of_range(self) -> None:
        with pytest.raises(IndexError):
            Hasher.consistency_proof(log(3), 4)


class TestDailySealWorkflow:
    """Pipe Audit's use case: seal each day, prove an entry, prove append-only."""

    def test_end_to_end(self, signer: Signer, verifier: Verifier) -> None:
        hasher = Hasher()
        records: list[SampleRecord] = []

        def append(day: int, count: int) -> str:
            for j in range(count):
                r = SampleRecord(data=f"day {day} event {j}")
                hasher.hash_record(r)
                records.append(r)
            return signer.sign(Checkpoint.from_hashes(ORIGIN, [r.record_hash for r in records]))

        day1_note = append(1, 1_300)
        day2_note = append(2, 900)

        # An auditor holds only the two signed notes and the verifier key.
        day1 = open_checkpoint(day1_note, [verifier])
        day2 = open_checkpoint(day2_note, [verifier])
        hashes = [r.record_hash for r in records]

        # Entry 1,204 is in the day-1 seal.
        proof = Hasher.inclusion_proof(hashes[: day1.size], 1_204)
        assert Hasher.verify_record_inclusion(records[1_204], 1_204, day1.size, proof, day1.root)

        # Day 2 only appended to day 1.
        cproof = Hasher.consistency_proof(hashes, day1.size)
        assert Hasher.verify_consistency(day1.size, day2.size, day1.root, day2.root, cproof)

        # Editing a day-1 record breaks its inclusion proof against the seal...
        records[1_204].data = "edited"
        assert not Hasher.verify_record_inclusion(
            records[1_204], 1_204, day1.size, proof, day1.root
        )
        # ...and a log rebuilt around the edit can't prove consistency with it.
        rebuilt = Hasher()
        for r in records:
            rebuilt.hash_record(r)
        new_hashes = [r.record_hash for r in records]
        assert new_hashes != hashes
        assert not Hasher.verify_consistency(
            day1.size,
            len(new_hashes),
            day1.root,
            Hasher.compute_merkle_root(new_hashes),
            Hasher.consistency_proof(new_hashes, day1.size),
        )
