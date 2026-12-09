"""Interop vectors: the tree matches RFC 6962 / 9162 (Certificate Transparency).

Leaves here are RFC leaf hashes SHA-256(0x00 || data) over the reference
inputs used by the Certificate Transparency implementations. Our record
leaves put ``prev_hash`` between the prefix and the content, but the tree
above the leaves is byte-for-byte the RFC tree, so any RFC 9162 verifier can
check our inclusion proofs.
"""

import hashlib

import pytest

from merkle_tree import Hasher

INPUTS = [
    b"",
    b"\x00",
    b"\x10",
    b"\x20\x21",
    b"\x30\x31",
    b"\x40\x41\x42\x43",
    bytes(range(0x50, 0x58)),
    bytes(range(0x60, 0x70)),
]
LEAVES = [hashlib.sha256(b"\x00" + d).hexdigest() for d in INPUTS]

ROOTS = {
    1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    4: "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    5: "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    6: "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}

PATHS = [
    # (leaf index, tree size, audit path)
    (0, 1, []),
    (
        0,
        8,
        [
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
        ],
    ),
    (
        5,
        8,
        [
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
            "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        ],
    ),
    (
        2,
        3,
        ["fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"],
    ),
    (
        1,
        5,
        [
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
        ],
    ),
]


@pytest.mark.parametrize("size", sorted(ROOTS))
def test_rfc_roots(size: int) -> None:
    assert Hasher.compute_merkle_root(LEAVES[:size]) == ROOTS[size]


@pytest.mark.parametrize(("index", "size", "path"), PATHS)
def test_rfc_inclusion_paths(index: int, size: int, path: list[str]) -> None:
    assert Hasher.inclusion_proof(LEAVES[:size], index) == path
    assert Hasher.verify_inclusion(LEAVES[index], index, size, path, ROOTS[size])


class TestSpecVectors:
    """spec/vectors.json is current and verifies (Go cross-check: spec/interop)."""

    @staticmethod
    def _load() -> dict:
        import json
        from pathlib import Path

        return json.loads(Path(__file__).parents[1].joinpath("spec/vectors.json").read_text())

    def test_file_matches_generator(self) -> None:
        import importlib.util
        from pathlib import Path

        path = Path(__file__).parents[1] / "spec" / "generate_vectors.py"
        spec = importlib.util.spec_from_file_location("generate_vectors", path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert path.with_name("vectors.json").read_text(encoding="utf-8") == module.render()

    def test_vectors_verify(self) -> None:
        from merkle_tree import GENESIS, Verifier, open_checkpoint

        v = self._load()
        prev = GENESIS
        for r in v["records"]:
            assert r["prev_hash"] == prev
            assert Hasher.leaf_hash(prev, bytes.fromhex(r["content_hex"])) == r["record_hash"]
            prev = r["record_hash"]
        hashes = [r["record_hash"] for r in v["records"]]
        for size, root in v["roots"].items():
            assert Hasher.compute_merkle_root(hashes[: int(size)]) == root
        for p in v["inclusion"]:
            root = v["roots"][str(p["tree_size"])]
            leaf = hashes[p["index"]]
            assert Hasher.verify_inclusion(leaf, p["index"], p["tree_size"], p["path"], root)
        for p in v["consistency"]:
            old, new = v["roots"][str(p["old_size"])], v["roots"][str(p["new_size"])]
            assert Hasher.verify_consistency(p["old_size"], p["new_size"], old, new, p["path"])
        verifier = Verifier(v["signer"]["vkey"])
        for c in v["checkpoints"]:
            cp = open_checkpoint(c["note"], [verifier])
            assert (cp.origin, cp.size, cp.root) == (v["signer"]["origin"], c["size"], c["root"])
