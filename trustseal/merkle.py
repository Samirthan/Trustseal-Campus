"""RFC 6962-style Merkle tree (as used by Certificate Transparency).

Leaf hash  = SHA256(0x00 || data)
Node hash  = SHA256(0x01 || left || right)

The 0x00 / 0x01 prefixes provide domain separation, which blocks
second-preimage attacks that pass an internal node off as a leaf.
"""
from __future__ import annotations

import hashlib
from typing import List, Tuple

Proof = List[Tuple[bytes, str]]  # (sibling_hash, "L" | "R") from leaf up to root


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(data: bytes) -> bytes:
    return _h(b"\x00" + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01" + left + right)


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: List[bytes]) -> bytes:
    """Root over a list of *leaf hashes* (already passed through leaf_hash)."""
    n = len(leaves)
    if n == 0:
        return _h(b"")
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def merkle_proof(leaves: List[bytes], index: int) -> Proof:
    """Audit path for leaves[index], ordered from the leaf upward."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return merkle_proof(leaves[:k], index) + [(merkle_root(leaves[k:]), "R")]
    return merkle_proof(leaves[k:], index - k) + [(merkle_root(leaves[:k]), "L")]


def verify_proof(leaf: bytes, proof: Proof, expected_root: bytes) -> bool:
    """Recompute the root from a leaf hash and its audit path."""
    h = leaf
    for sibling, side in proof:
        if side == "R":
            h = node_hash(h, sibling)
        elif side == "L":
            h = node_hash(sibling, h)
        else:
            return False
    return h == expected_root
