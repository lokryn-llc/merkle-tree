# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-10

### Changed

- Supports Python 3.10 and 3.11 (was 3.12+). No code changes were needed; CI
  now tests 3.10 to 3.13. This lets lokryn-mcp-log, which supports 3.10, depend
  on it for its tamper-evident `LedgerSink`.

## [0.2.0] - 2026-12-09

### Hash format 1 (breaking)

Hashes produced by 0.1.x (format 0) don't verify under 0.2.0. Re-verify old
data with 0.1.x, or re-hash it into a new chain and anchor the new head.

- `record_hash = SHA-256(0x00 || prev_hash || content)`. Format 0 hashed
  content only, so deleting a record and fixing one `prev_hash` went
  undetected, identical consecutive records had identical hashes, and
  `last_hash` committed to nothing before the last record.
- The first record's `prev_hash` is `GENESIS` (64 zeros) instead of its own
  hash.
- Merkle interior nodes are `SHA-256(0x01 || left || right)` over raw bytes
  (RFC 9162). Format 0 hashed concatenated hex with no leaf/node separation,
  so a record whose content was two hashes concatenated could stand in for
  them under the same root.
- `Hasher(last_hash=...)` and `set_last_hash()` raise `ValueError` unless
  given `""` or a lowercase 64-char hex digest.

### Changed

- `verify_chain()` now recomputes each record's hash from its content and
  reports `content_mismatch` breaks. Before this, a record whose content was
  edited after hashing still verified. Pass `verify_content=False` for the old
  links-only check.
- `verify_batch()` computes the Merkle root from current content and fails
  when a stored `record_hash` no longer matches its record.
- Every break dict now carries a `reason` key.
- `compute_merkle_root()` raises `ValueError` unless every input is a
  lowercase 64-character hex SHA-256 digest. Nodes are built by concatenating
  hex strings, so variable-width inputs were ambiguous: `["ab", "c"]` and
  `["a", "bc"]` had the same root.

### Added

- `Hasher.content_hash()`.
- `Hasher.inclusion_proof()`, `verify_inclusion()` and
  `verify_record_inclusion()`: RFC 9162 audit paths, checked against the
  Certificate Transparency reference vectors.
- `Hasher.leaf_hash()`, `HASH_FORMAT` and `GENESIS`.
- `Hasher.consistency_proof()` and `verify_consistency()` (RFC 9162).
- Signed checkpoints: `Checkpoint`, `Signer`, `Verifier`, `open_checkpoint()`
  and `open_note()`, in the C2SP tlog-checkpoint and signed-note formats with
  Ed25519. Signing and verifying need the new `sign` extra (`cryptography`).
- `SPEC.md` for the ledger format, `spec/vectors.json` test vectors, and a Go
  cross-check (`spec/interop`) that CI runs against them.
- `verify_chain(..., anchor=GENESIS)`: the hash the first record must
  link to. Lets you verify a segment that continues an earlier chain, which
  previously always reported a break at index 0.
- Property-based test suite (Hypothesis) and adversarial tests, including
  strict-xfail tests that pin down the format's known weaknesses.
- README section on the security model and external anchoring.

## [0.1.0] - 2024-12-24

### Added

- `Hasher` class for managing record hashing and hash chains
  - `hash_record()` - Hash individual records and link them to the chain
  - `hash_batch()` - Process multiple records as a batch with Merkle root computation
  - `compute_merkle_root()` - Compute Merkle root from a list of hashes
  - `verify_chain()` - Verify hash chain continuity and detect tampering
  - `verify_batch()` - Verify batch integrity via Merkle root comparison
  - `set_last_hash()` - Resume chains from a checkpoint
- `HashableRecord` protocol for flexible record type integration
  - Runtime checkable protocol using Python's `typing.Protocol`
  - Supports any class that implements `get_hash_content() -> bytes`
- Full type hint support with `py.typed` marker (PEP 561)
- Comprehensive test suite with 63 tests covering unit and integration scenarios

[0.2.0]: https://github.com/lokryn-llc/merkle-tree/releases/tag/v0.2.0
[0.1.0]: https://github.com/lokryn-llc/merkle-tree/releases/tag/v0.1.0
