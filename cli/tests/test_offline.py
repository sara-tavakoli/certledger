import hashlib
import random

import pytest
from eth_hash.auto import keccak

from certledger.cli import main, parse_expiry
from certledger.hashing import cert_id, sha256_file
from certledger.merkle import MerkleTree, hash_pair, leaf, verify
from certledger.receipts import Receipt, verification_url


def test_sha256_matches_hashlib(tmp_path):
    f = tmp_path / "doc.pdf"
    data = random.Random(1).randbytes(3_000_000)
    f.write_bytes(data)
    assert sha256_file(f) == hashlib.sha256(data).digest()


def test_cert_id_is_keccak_of_label_and_accepts_raw_hex():
    assert cert_id("CAL-2026-0001") == keccak(b"CAL-2026-0001")
    raw = "0x" + "ab" * 32
    assert cert_id(raw) == bytes.fromhex("ab" * 32)
    for bad in ["", " CAL-1", "CAL-1\n"]:
        with pytest.raises(ValueError):
            cert_id(bad)


def test_leaf_is_double_hashed():
    a, b = b"\x01" * 32, b"\x02" * 32
    assert leaf(a, b) == keccak(keccak(a + b))
    with pytest.raises(ValueError):
        leaf(b"short", b)


def test_hash_pair_is_commutative():
    a, b = keccak(b"a"), keccak(b"b")
    assert hash_pair(a, b) == hash_pair(b, a)


@pytest.mark.parametrize("n", list(range(1, 40)) + [64, 65, 127, 128, 129, 1000])
def test_every_proof_verifies_and_only_for_its_own_leaf(n):
    leaves = [keccak(i.to_bytes(4, "big")) for i in range(n)]
    tree = MerkleTree(leaves)
    for i in range(n):
        p = tree.proof(i)
        assert verify(p, tree.root, leaves[i])
        assert len(p) <= max(1, (n - 1).bit_length())
        if n > 1:
            assert not verify(p, tree.root, leaves[(i + 1) % n])


def test_tree_rejects_empty_and_duplicates():
    with pytest.raises(ValueError):
        MerkleTree([])
    with pytest.raises(ValueError):
        MerkleTree([b"\x01" * 32, b"\x01" * 32])


def test_single_leaf_tree_has_empty_proof():
    t = MerkleTree([b"\x07" * 32])
    assert t.root == b"\x07" * 32 and t.proof(0) == []


def test_parse_expiry():
    now = 1_767_225_600
    assert parse_expiry(None, None, now) == 0
    assert parse_expiry("2027-01-01", None, now) == 1_798_761_600
    assert parse_expiry(None, "30d", now) == now + 30 * 86_400
    assert parse_expiry(None, "1y", now) == now + 31_536_000
    for args in [("2027-01-01", "1y"), (None, "3 months"), ("01/01/2027", None)]:
        with pytest.raises(ValueError):
            parse_expiry(*args, now)


def test_verification_url_uses_fragment_and_escapes_id():
    url = verification_url("https://verify.example/", "CAL 1/2", "0xab", "0xcd", ["0x1", "0x2"])
    assert url == "https://verify.example/#id=CAL%201%2F2&h=0xab&root=0xcd&proof=0x1,0x2"


def test_receipt_round_trip(tmp_path):
    rc = Receipt("A", "0x01", "0x02", "0x03", 1, "0x04", ["0x05"])
    rc.write(tmp_path / "r.json")
    assert Receipt.read(tmp_path / "r.json") == rc


def test_hash_and_qr_commands(tmp_path, capsys):
    doc = tmp_path / "c.pdf"
    doc.write_bytes(b"%PDF-1.4 demo")
    assert main(["hash", str(doc)]) == 0
    assert hashlib.sha256(b"%PDF-1.4 demo").hexdigest() in capsys.readouterr().out
    for ext in ("png", "svg"):
        out = tmp_path / f"q.{ext}"
        assert main(["qr", str(doc), "--id", "CAL-1", "--out", str(out)]) == 0
        assert out.stat().st_size > 200
    assert main(["qr", str(doc), "--id", "CAL-1", "--out", str(tmp_path / "q.gif")]) == 2
