"""Regenerate spec/vectors.json: `uv run python spec/generate_vectors.py`.

Other implementations (the Rust one in pipe-audit-core) test against this
file. tests/test_vectors.py fails if it drifts from what this script writes.
"""

import hashlib
import json
from pathlib import Path

from merkle_tree import GENESIS, HASH_FORMAT, Checkpoint, Hasher, Signer

ORIGIN = "lokryn.com/spec-vectors"
SEED = hashlib.sha256(b"lokryn ledger spec test key, never use for real logs").digest()
CONTENTS = [f"entry {i}".encode() for i in range(10)] + [b"", b"entry 0"]


def build() -> dict:
    hasher = Hasher()
    records = []
    hashes = []
    for content in CONTENTS:
        prev = hasher.last_hash or GENESIS
        h = Hasher.leaf_hash(prev, content)
        hasher.set_last_hash(h)
        hashes.append(h)
        records.append({"content_hex": content.hex(), "prev_hash": prev, "record_hash": h})

    n = len(hashes)
    signer = Signer(ORIGIN, SEED)
    checkpoints = []
    for size in (0, 7, n):
        cp = Checkpoint.from_hashes(ORIGIN, hashes[:size])
        checkpoints.append({"size": size, "root": cp.root, "note": signer.sign(cp)})

    return {
        "format": HASH_FORMAT,
        "description": "Lokryn ledger format test vectors; see SPEC.md",
        "records": records,
        "roots": {str(size): Hasher.compute_merkle_root(hashes[:size]) for size in range(1, n + 1)},
        "inclusion": [
            {"index": i, "tree_size": size, "path": Hasher.inclusion_proof(hashes[:size], i)}
            for i, size in [(0, 1), (0, 12), (5, 12), (11, 12), (6, 7), (3, 5)]
        ],
        "consistency": [
            {"old_size": m, "new_size": size, "path": Hasher.consistency_proof(hashes[:size], m)}
            for m, size in [(1, 12), (4, 12), (6, 12), (7, 12), (3, 7), (5, 5)]
        ],
        "signer": {
            "origin": ORIGIN,
            "ed25519_private_key_hex": SEED.hex(),
            "vkey": signer.verifier_key(),
        },
        "checkpoints": checkpoints,
    }


def render() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    Path(__file__).with_name("vectors.json").write_text(render(), encoding="utf-8")
