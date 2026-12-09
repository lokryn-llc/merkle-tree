# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - Unreleased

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
- `verify_chain(..., anchor=...)`: the `record_hash` the first record must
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

[0.1.0]: https://github.com/lokryn-llc/merkle-tree/releases/tag/v0.1.0
