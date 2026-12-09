"""Merkle tree and hash chain utilities."""

from .hasher import Hasher
from .protocols import HashableRecord

__version__ = "0.2.0"
__all__ = ["Hasher", "HashableRecord"]
