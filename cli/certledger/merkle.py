"""Merkle trees for batch issuance, compatible with OpenZeppelin ``MerkleProof``.

Construction (identical to ``test/utils/MerkleBuilder.sol``):

* leaf = keccak256(keccak256(certId ‖ docHash)), matching ``CertificateRegistry.batchLeaf``.
  Hashing twice keeps a leaf from ever equalling an inner node.
* Leaves are kept in input order and paired left to right. Each pair is hashed in sorted order,
  so proofs need no left/right flags. An unpaired last node moves up a level unchanged.
"""

from __future__ import annotations

from collections.abc import Sequence

from eth_hash.auto import keccak


def leaf(cert_id: bytes, doc_hash: bytes) -> bytes:
    if len(cert_id) != 32 or len(doc_hash) != 32:
        raise ValueError("cert_id and doc_hash must be 32 bytes")
    return keccak(keccak(cert_id + doc_hash))


def hash_pair(a: bytes, b: bytes) -> bytes:
    return keccak(a + b) if a < b else keccak(b + a)


class MerkleTree:
    def __init__(self, leaves: Sequence[bytes]):
        if not leaves:
            raise ValueError("a Merkle tree needs at least one leaf")
        if len(set(leaves)) != len(leaves):
            raise ValueError("duplicate leaves: each (certId, docHash) pair must be unique")
        self.levels: list[list[bytes]] = [list(leaves)]
        while len(self.levels[-1]) > 1:
            cur = self.levels[-1]
            nxt = [
                hash_pair(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i]
                for i in range(0, len(cur), 2)
            ]
            self.levels.append(nxt)

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def __len__(self) -> int:
        return len(self.levels[0])

    def proof(self, index: int) -> list[bytes]:
        if not 0 <= index < len(self):
            raise IndexError(index)
        out = []
        for level in self.levels[:-1]:
            sibling = index ^ 1
            if sibling < len(level):
                out.append(level[sibling])
            index //= 2
        return out


def verify(proof: Sequence[bytes], root: bytes, leaf_hash: bytes) -> bool:
    node = leaf_hash
    for p in proof:
        node = hash_pair(node, p)
    return node == root
