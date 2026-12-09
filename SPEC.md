# Lokryn ledger format, version 1

This document specifies how a Lokryn audit log hashes records, builds Merkle
trees, proves inclusion and append-only growth, and publishes signed
checkpoints. The Python package in this repository is the reference writer and
verifier; Pipe Audit's Rust core is to implement the same format.
`spec/vectors.json` holds test vectors that every implementation must
reproduce.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## Conventions

- `SHA-256` is FIPS 180-4. `||` is byte concatenation.
- Hashes are 32 bytes. APIs and JSON carry them as lowercase hex (64
  characters); checkpoints carry them as standard base64 with padding.
- A log is an ordered sequence of records. Record `i` (0-based) is the
  `i`-th record appended.

## Record hashes

Each record has `content`, the bytes the application chooses to protect.
How content is encoded is the application's choice, but it MUST be
unambiguous: two different records MUST NOT produce the same bytes.
(`f"{a}|{b}"` is ambiguous when a field can contain `|`; length-prefix each
field instead.)

```
GENESIS        = 32 zero bytes
prev_hash[0]   = GENESIS
prev_hash[i]   = record_hash[i-1]
record_hash[i] = SHA-256(0x00 || prev_hash[i] || content[i])
```

Because each hash covers the previous one, `record_hash[n-1]` (the chain
head) commits to every record before it.

## Merkle tree

The tree over records `0..n-1` is the RFC 9162 section 2.1.1 tree, with
`record_hash[i]` as the hash of leaf `i`:

```
MTH({})        = SHA-256("")
MTH({d0})      = record_hash[0]
MTH(D[n])      = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))
                 where k is the largest power of two smaller than n
```

`record_hash` starts with the leaf prefix 0x00 and interior nodes with 0x01,
so no record can hash to an interior node. Above the leaves, the tree is
byte-for-byte RFC 9162; RFC 9162 verifiers check proofs over it unchanged.

## Proofs

- **Inclusion** of record `i` in a tree of size `n`: the RFC 9162 section
  2.1.3 audit path, verified with its section 2.1.3.2 algorithm. Verifiers
  SHOULD recompute the leaf from the record (`content` and `prev_hash`)
  rather than trust a stored `record_hash`.
- **Consistency** between sizes `m <= n`: the RFC 9162 section 2.1.4 proof,
  verified with its section 2.1.4.2 algorithm. It shows the size-`m` tree is
  a prefix of the size-`n` tree, so the log only grew by appending. Every
  tree is consistent with the empty tree, with an empty proof.

A tree size MUST come from the same trusted checkpoint as its root: an
inclusion path can also verify against the same root at a different size.

## Checkpoints

A checkpoint is a [C2SP tlog-checkpoint](https://c2sp.org/tlog-checkpoint):
a [C2SP signed note](https://c2sp.org/signed-note) whose text is exactly
three lines.

```
<origin>
<tree size, ASCII decimal>
<base64 MTH at that size>
```

- `origin` names the log and SHOULD be a schema-less URL, such as
  `lokryn.com/pipe-audit/<deployment>/<log>`.
- Writers MUST NOT emit extension lines; verifiers MUST reject them.
- The log signs with an Ed25519 log signature (signed-note signature type
  0x01) whose key name SHOULD be the origin. Key IDs and verifier keys
  (`vkey`s) follow the signed-note spec.
- A log MUST NOT sign two checkpoints that no consistency proof can connect.

Verifiers configure trusted `vkey`s out of band and follow the signed-note
rules: ignore signatures by unknown keys, reject the note if a known key's
signature fails, and require at least one known key's signature.

## What a verifier checks

Given trusted checkpoints and a log:

1. Recompute every `record_hash` from `content` and `prev_hash`, and check
   each `prev_hash` against the previous record (GENESIS for the first).
2. Check the tree over the first `size` record hashes has the checkpoint's
   root.
3. For two checkpoints of one log, check a consistency proof between them.

What this cannot catch is a log writer who also holds the signing key and
rewrites history before anyone keeps a copy of a checkpoint. Checkpoints are
only as strong as where they are kept: publish them somewhere the writer
can't change, such as an S3 Object Lock bucket, a witness or a transparency
log.

## Test vectors

`spec/vectors.json` (regenerate with `spec/generate_vectors.py`) has:

| Key | Contents |
| --- | --- |
| `records` | 12 records: content, `prev_hash`, `record_hash` |
| `roots` | MTH for every size 1 to 12 |
| `inclusion` | audit paths for 6 (index, size) pairs |
| `consistency` | proofs for 6 (old size, new size) pairs |
| `signer` | the test origin, Ed25519 private key (test only) and `vkey` |
| `checkpoints` | signed notes at sizes 0, 7 and 12 |

`spec/interop` checks the roots, proofs and signatures with Go's
`golang.org/x/mod/sumdb/note` and `sumdb/tlog`, an independent RFC 6962 and
C2SP implementation; CI runs it on every pull request.

## Changes from format 0

Format 0 (lokryn-merkle-tree 0.1.x) hashed `SHA-256(content)` with no
`prev_hash`, used a record's own hash as the first record's `prev_hash`, and
built nodes as `SHA-256(hex(left) || hex(right))` with no domain separation.
Format 0 hashes do not verify under format 1.
