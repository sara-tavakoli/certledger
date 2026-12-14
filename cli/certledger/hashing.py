"""Document fingerprints and certificate identifiers.

* A document is identified by the SHA-256 of its exact bytes. Browsers compute the same value with
  ``crypto.subtle.digest("SHA-256", ...)``, so the verifier page needs no extra library.
* A certificate ID is the issuer's human-readable number (for example ``CAL-2026-0001``).
  On chain it is stored as ``keccak256(utf8(number))``. A 0x-prefixed 32-byte hex string is
  used as-is.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from eth_hash.auto import keccak

_HEX32 = re.compile(r"^0x[0-9a-fA-F]{64}$")


def sha256_file(path: str | Path) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.digest()


def cert_id(label: str) -> bytes:
    """Map a certificate number to its on-chain bytes32 ID."""
    if _HEX32.match(label):
        return bytes.fromhex(label[2:])
    if not label or label != label.strip():
        raise ValueError("certificate number must be non-empty and have no surrounding whitespace")
    return keccak(label.encode("utf-8"))


def parse_bytes32(value: str) -> bytes:
    if not _HEX32.match(value):
        raise ValueError(f"expected a 0x-prefixed 32-byte hex value, got {value!r}")
    return bytes.fromhex(value[2:])


def hex32(b: bytes) -> str:
    return "0x" + b.hex()
