# merkle-tree

Merkle tree and hash chain utilities for immutable audit logs.

## Features

- **Hash Chaining**: Link records together with SHA-256 hashes to create tamper-evident chains
- **Merkle Trees**: RFC 9162 (Certificate Transparency) trees with leaf/node domain separation
- **Inclusion and Consistency Proofs**: Prove one record is in a sealed log, and that a log only grew by appending
- **Signed Checkpoints**: C2SP tlog-checkpoint notes with Ed25519, verifiable by standard transparency-log tools
- **Batch Processing**: Process multiple records as a batch with automatic sequencing
- **Chain Verification**: Detect tampering by verifying hash chain integrity
- **Protocol-Based**: Flexible design using Python protocols for easy integration

## Installation

```bash
pip install lokryn-merkle-tree
```

Or with uv:

```bash
uv add lokryn-merkle-tree
```

## Quick Start

### 1. Define Your Record Type

Any class can be hashed as long as it implements the `HashableRecord` protocol. You control exactly what data is included in the hash by implementing `get_hash_content()`:

```python
from dataclasses import dataclass
from merkle_tree import HashableRecord, Hasher


@dataclass
class AuditEntry:
    """An audit log entry."""

    timestamp: str
    user_id: str
    action: str
    details: str

    # Required protocol fields
    record_hash: str = ""
    prev_hash: str = ""
    batch_id: str = ""
    batch_sequence: int = 0
    batch_merkle_root: str = ""

    def get_hash_content(self) -> bytes:
        """Define what data is included in the hash."""
        return f"{self.timestamp}|{self.user_id}|{self.action}|{self.details}".encode()
```

### 2. Hash Individual Records

```python
hasher = Hasher()

entry1 = AuditEntry(
    timestamp="2024-01-15T10:30:00Z",
    user_id="user_123",
    action="LOGIN",
    details="Successful login from 192.168.1.1"
)

entry2 = AuditEntry(
    timestamp="2024-01-15T10:31:00Z",
    user_id="user_123",
    action="VIEW",
    details="Viewed document doc_456"
)

hasher.hash_record(entry1)
hasher.hash_record(entry2)

# Records are now chained
print(entry1.prev_hash)    # GENESIS (64 zeros)
print(entry1.record_hash)  # covers GENESIS + entry1's content
print(entry2.prev_hash)    # entry1's hash, which entry2's hash covers
```

### 3. Process Batches with Merkle Roots

```python
hasher = Hasher()

entries = [
    AuditEntry(timestamp="2024-01-15T10:30:00Z", user_id="user_1", action="CREATE", details="..."),
    AuditEntry(timestamp="2024-01-15T10:30:01Z", user_id="user_2", action="UPDATE", details="..."),
    AuditEntry(timestamp="2024-01-15T10:30:02Z", user_id="user_1", action="DELETE", details="..."),
]

merkle_root = hasher.hash_batch(entries)

# All entries share the same batch_id
# The last entry contains the merkle_root
print(entries[-1].batch_merkle_root)
```

### 4. Verify Integrity

```python
# Verify hash chain continuity
is_valid, breaks = Hasher.verify_chain(entries)
if not is_valid:
    print(f"Chain broken at indices: {[b['record_index'] for b in breaks]}")

# Verify batch Merkle root
is_valid, stored_root, computed_root = Hasher.verify_batch(entries)
if not is_valid:
    print(f"Merkle root mismatch: stored={stored_root}, computed={computed_root}")
```

## API Reference

### `HashableRecord` Protocol

A protocol defining the interface for hashable records:

| Attribute | Type | Description |
|-----------|------|-------------|
| `record_hash` | `str` | `SHA-256(0x00 \|\| prev_hash \|\| content)` as hex |
| `prev_hash` | `str` | `record_hash` of the previous record (`GENESIS` for the first) |
| `batch_id` | `str` | UUID identifying the batch this record belongs to |
| `batch_sequence` | `int` | Zero-indexed position within the batch |
| `batch_merkle_root` | `str` | Merkle root (set only on the last record of a batch) |

| Method | Returns | Description |
|--------|---------|-------------|
| `get_hash_content()` | `bytes` | The bytes to be hashed for this record |

### `Hasher` Class

#### Constructor

```python
Hasher(last_hash: str = "")
```

Create a new hasher. Optionally provide the last hash from an existing chain to continue it (must be a lowercase 64-char hex digest).

#### Properties

| Property | Type | Description |
|----------|------|-------------|
| `last_hash` | `str` | The hash of the most recently processed record |

#### Methods

| Method | Returns | Description |
|--------|---------|-------------|
| `set_last_hash(last_hash: str)` | `None` | Update the chain state |
| `hash_record(record: T)` | `str` | Hash a record and link it to the chain |
| `hash_batch(records: list[T])` | `str` | Hash a batch and compute Merkle root |
| `compute_merkle_root(hashes: list[str])` | `str` | Static: Merkle root of leaf hashes (lowercase 64-char hex; `ValueError` otherwise) |
| `inclusion_proof(hashes, index)` | `list[str]` | Static: RFC 9162 audit path for `hashes[index]` |
| `verify_inclusion(leaf_hash, index, tree_size, proof, root)` | `bool` | Static: check an audit path for a trusted leaf hash |
| `verify_record_inclusion(record, index, tree_size, proof, root)` | `bool` | Static: same, recomputing the leaf from the record |
| `consistency_proof(hashes, old_size)` | `list[str]` | Static: RFC 9162 proof that the first `old_size` leaves are a prefix |
| `verify_consistency(old_size, new_size, old_root, new_root, proof)` | `bool` | Static: check a consistency proof |
| `leaf_hash(prev_hash, content)` | `str` | Static: `SHA-256(0x00 \|\| prev_hash \|\| content)` |
| `content_hash(record)` | `str` | Static: recompute a record's hash from its stored `prev_hash` and current content |
| `verify_chain(records: list[T], verify_content=True, anchor=GENESIS)` | `tuple[bool, list[dict]]` | Static: recompute each record's hash and check the links. Each break has a `reason` (`content_mismatch` or `prev_hash_mismatch`). `anchor` is the hash the first record must link to: `GENESIS` for a whole chain, or the hash a segment continues from |
| `verify_batch(records: list[T])` | `tuple[bool, str, str]` | Static: recompute the Merkle root from current content and compare it with the stored root |

## Flexible Record Types

The protocol-based design means you can hash any data structure. Here are a few examples:

```python
# A simple log entry
@dataclass
class LogEntry:
    message: str
    level: str
    # ... protocol fields ...

    def get_hash_content(self) -> bytes:
        return f"{self.level}:{self.message}".encode()


# A financial transaction
@dataclass
class Transaction:
    from_account: str
    to_account: str
    amount: Decimal
    currency: str
    # ... protocol fields ...

    def get_hash_content(self) -> bytes:
        return f"{self.from_account}>{self.to_account}:{self.amount}{self.currency}".encode()


# A file with binary content
@dataclass
class FileRecord:
    filename: str
    content: bytes
    # ... protocol fields ...

    def get_hash_content(self) -> bytes:
        return self.filename.encode() + self.content
```

The `get_hash_content()` method gives you full control over what data contributes to the hash. Include fields that should be immutable; exclude fields that may change (like status or metadata).

## How It Works

This is hash format 1 (`merkle_tree.HASH_FORMAT`). Format 0 (0.1.x) hashed
content only; see the CHANGELOG before upgrading.

### Hash Chaining

Each record's hash covers the previous record's hash, so every record commits
to the entire history before it:

```
record_hash = SHA-256(0x00 || prev_hash || content)
```

`prev_hash` is the previous record's `record_hash` as 32 raw bytes, or
`GENESIS` (32 zero bytes) for the first record. `content` is
`get_hash_content()`.

```
Record 1               Record 2               Record 3
┌──────────────────┐   ┌──────────────────┐   ┌──────────────────┐
│ prev_hash  0…0   │   │ prev_hash  A     │   │ prev_hash  B     │
│ record_hash A ───┼──►│ record_hash B ───┼──►│ record_hash C    │
└──────────────────┘   └──────────────────┘   └──────────────────┘
```

Because of that, `last_hash` (the chain head) pins the whole log: change,
remove, reorder or insert any record and the head changes.

### Merkle Tree

A batch's Merkle root is built over its records' `record_hash` values using
the RFC 9162 (Certificate Transparency) tree:

```
                    Root = SHA-256(0x01 || H(AB) || H(CD))
                   /    \
               H(AB)    H(CD)        H(AB) = SHA-256(0x01 || A || B)
               /  \      /  \
              A    B    C    D       A, B, C, D = record hashes
```

The 0x00 (leaf) and 0x01 (node) prefixes mean a record can never hash to an
interior node. For sizes that aren't a power of two, the tree splits at the
largest power of two below the size (so `[A, B, C]` is `H(H(AB), C)`). Above
the leaves, the tree is byte-for-byte RFC 9162; `tests/test_vectors.py`
checks it against the Certificate Transparency reference vectors.

### Inclusion Proofs

Prove one record is in a batch without handing over the rest:

```python
hashes = [e.record_hash for e in entries]
root = Hasher.compute_merkle_root(hashes)

proof = Hasher.inclusion_proof(hashes, index=1)  # list of sibling hashes

# The verifier needs the record, its index, the batch size and the root.
assert Hasher.verify_record_inclusion(entries[1], 1, len(hashes), proof, root)
```

A proof is at most `ceil(log2(n))` hashes (17 for a 100,000-record batch).
`verify_record_inclusion` recomputes the leaf from the record's content and
`prev_hash`; `verify_inclusion` takes a leaf hash you already trust. Take the
root and the batch size from the same trusted place: a proof can also check
out against the same root at a different size.

## Signed Checkpoints

A checkpoint commits to the whole log at one size, signed in the
[C2SP](https://c2sp.org/tlog-checkpoint) format that transparency-log tools
already verify. Signing needs the `sign` extra:

```bash
pip install "lokryn-merkle-tree[sign]"
```

```python
from merkle_tree import Checkpoint, Hasher, Signer, Verifier, open_checkpoint

signer = Signer("lokryn.com/pipe-audit/acme/orders", private_key_bytes)  # 32-byte Ed25519 seed
note = signer.sign(Checkpoint.from_hashes(signer.name, hashes))           # publish this
vkey = signer.verifier_key()                                              # give this to auditors

# An auditor with yesterday's and today's notes:
v = Verifier(vkey)
day1, day2 = open_checkpoint(note1, [v]), open_checkpoint(note2, [v])

# Entry 1,204 is in yesterday's seal
proof = Hasher.inclusion_proof(hashes[: day1.size], 1204)
assert Hasher.verify_record_inclusion(record_1204, 1204, day1.size, proof, day1.root)

# Today's log only appended to yesterday's
proof = Hasher.consistency_proof(hashes, day1.size)
assert Hasher.verify_consistency(day1.size, day2.size, day1.root, day2.root, proof)
```

The full format, with test vectors for other implementations, is in
[SPEC.md](SPEC.md).

## Security model

What verification catches on its own:

- **Edited records.** Both verify functions recompute hashes from the
  record's content and `prev_hash`, so an edit is a `content_mismatch`.
- **Removed, inserted, reordered or relinked records**, unless every record
  after the change is rehashed too.

What it can't catch on its own: someone with write access who changes a
record and rehashes everything after it (and recomputes the batch roots)
produces a log that verifies. No keyless scheme can prevent that. What this
format guarantees is that doing so changes the chain head and every affected
batch root.

So keep a copy of the chain head, or of each batch's Merkle root and record
count, somewhere the log writer can't modify (a separate system, a signed
timestamp, a WORM bucket, or a transparency log) and compare against it:

```python
ok, breaks = Hasher.verify_chain(records)
ok = ok and records[-1].record_hash == trusted_head
```

`tests/test_adversarial.py` has a test for each attack above.

## Continuing an Existing Chain

To append to an existing chain, initialize `Hasher` with the last known hash:

```python
# Get the last hash from your database
last_hash = db.get_last_record_hash()

# Continue the chain
hasher = Hasher(last_hash=last_hash)
hasher.hash_record(new_entry)  # Links to existing chain

# Verify just the new segment against the record it continues from
ok, breaks = Hasher.verify_chain(new_entries, anchor=last_hash)
```

## Use Cases

- **Audit Logs**: Create tamper-evident logs for compliance and security
- **Data Integrity**: Verify that historical data hasn't been modified
- **Blockchain-like Structures**: Build lightweight chain structures without full blockchain overhead
- **Document Versioning**: Track document changes with cryptographic proof
- **Event Sourcing**: Ensure event stream integrity

## Development

### Setup

```bash
# Clone the repository
git clone https://github.com/lokryn-llc/merkle-tree.git
cd merkle-tree

# Install dependencies with uv
uv sync
```

### Running Tests

```bash
# Run all tests
uv run pytest

# Run with verbose output
uv run pytest -v

# Run only unit tests
uv run pytest tests/test_hasher.py

# Run only integration tests
uv run pytest tests/test_integration.py
```

### Linting

```bash
uv run ruff check .
uv run ruff format .
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
