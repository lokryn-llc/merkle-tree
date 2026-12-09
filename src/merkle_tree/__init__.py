"""Merkle tree and hash chain utilities."""

from .hasher import GENESIS, HASH_FORMAT, Hasher
from .protocols import HashableRecord

__version__ = "0.2.0"
__all__ = ["GENESIS", "HASH_FORMAT", "HashableRecord", "Hasher"]
