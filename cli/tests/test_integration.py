"""End-to-end tests: the CLI against a real local chain (Anvil)."""

import csv
import json

import pytest

from certledger.cli import main
from certledger.hashing import cert_id, parse_bytes32, sha256_file
from certledger.receipts import Receipt
from certledger.registry import Registry, RegistryError, Status


def run(chain, monkeypatch, capsys, who, *argv):
    """Run the CLI as account `who` and return (exit code, parsed JSON output or stderr)."""
    if who is None:
        monkeypatch.delenv("CERTLEDGER_PRIVATE_KEY", raising=False)
    else:
        monkeypatch.setenv("CERTLEDGER_PRIVATE_KEY", chain[who].key.hex())
    code = main(["--rpc-url", chain["url"], "--project-dir", str(chain["dir"]), "--json", *argv])
    out = capsys.readouterr()
    if out.out.strip():
        return code, json.loads(out.out)
    return code, out.err


@pytest.fixture
def docs(tmp_path):
    def make(name: str, body: str):
        p = tmp_path / name
        p.write_text(body)
        return p

    return make


def test_issue_verify_revoke(chain, monkeypatch, capsys, docs):
    doc = docs("CAL-2026-0001.pdf", "calibration certificate 0001")
    code, res = run(
        chain,
        monkeypatch,
        capsys,
        "lab",
        "issue",
        str(doc),
        "--id",
        "CAL-2026-0001",
        "--valid-for",
        "1y",
        "--qr",
        str(doc.with_suffix(".png")),
    )
    assert code == 0 and res["gasUsed"] > 0
    assert res["verifyUrl"].endswith(f"#id=CAL-2026-0001&h={res['docHash']}")
    assert doc.with_suffix(".png").exists()

    code, view = run(chain, monkeypatch, capsys, None, "verify", str(doc))
    assert code == 0
    assert view["status"] == "valid"
    assert view["issuer"] == chain["lab"].address
    assert view["certId"] == "0x" + cert_id("CAL-2026-0001").hex()

    code, _ = run(
        chain,
        monkeypatch,
        capsys,
        "lab",
        "revoke",
        "CAL-2026-0001",
        "--reason",
        "reference standard out of tolerance",
    )
    assert code == 0
    code, view = run(chain, monkeypatch, capsys, None, "status", "CAL-2026-0001")
    assert code == 1 and view["status"] == "revoked"


def test_tampered_document_is_unknown(chain, monkeypatch, capsys, docs):
    doc = docs("a.pdf", "measured value: 10.000 mm")
    run(chain, monkeypatch, capsys, "lab", "issue", str(doc), "--id", "CAL-T")
    forged = docs("b.pdf", "measured value: 10.001 mm")
    code, view = run(chain, monkeypatch, capsys, None, "verify", str(forged))
    assert code == 1 and view["status"] == "unknown"


def test_reissue_supersedes(chain, monkeypatch, capsys, docs):
    old = docs("old.pdf", "v1 with a typo")
    new = docs("new.pdf", "v2 corrected")
    run(chain, monkeypatch, capsys, "lab", "issue", str(old), "--id", "CAL-9")
    code, _ = run(
        chain, monkeypatch, capsys, "lab", "reissue", "CAL-9", str(new), "--id", "CAL-9-R1"
    )
    assert code == 0
    _, view = run(chain, monkeypatch, capsys, None, "verify", str(old))
    assert view["status"] == "superseded"
    assert view["supersededBy"] == "0x" + cert_id("CAL-9-R1").hex()
    _, view = run(chain, monkeypatch, capsys, None, "verify", str(new))
    assert view["status"] == "valid"


def test_outsider_is_rejected_with_a_readable_error(chain, monkeypatch, capsys, docs):
    doc = docs("x.pdf", "x")
    code, err = run(chain, monkeypatch, capsys, "outsider", "issue", str(doc), "--id", "FAKE-1")
    assert code == 2
    assert "AccessControlUnauthorizedAccount" in err

    run(chain, monkeypatch, capsys, "lab", "issue", str(doc), "--id", "REAL-1")
    code, err = run(chain, monkeypatch, capsys, "other", "revoke", "REAL-1", "--reason", "sabotage")
    assert code == 2 and "NotCertificateIssuer" in err

    code, err = run(chain, monkeypatch, capsys, "lab", "issue", str(doc), "--id", "REAL-2")
    assert code == 2 and "HashAlreadyRegistered" in err


def test_write_without_key_fails_cleanly(chain, monkeypatch, capsys, docs):
    code, err = run(chain, monkeypatch, capsys, None, "issue", str(docs("y.pdf", "y")), "--id", "Y")
    assert code == 2 and "CERTLEDGER_PRIVATE_KEY" in err


def test_issuer_admin_commands(chain, monkeypatch, capsys):
    addr = chain["outsider"].address
    code, _ = run(chain, monkeypatch, capsys, "admin", "issuer", "add", addr, "New Lab")
    assert code == 0
    _, info = run(chain, monkeypatch, capsys, None, "issuer", "show", addr)
    assert info["name"] == "New Lab" and info["active"]
    run(chain, monkeypatch, capsys, "admin", "issuer", "remove", addr)
    _, info = run(chain, monkeypatch, capsys, None, "issuer", "show", addr)
    assert not info["active"] and info["removedAt"] > 0


@pytest.mark.parametrize("n", [1, 2, 7, 33])
def test_batch_every_receipt_verifies_on_chain(chain, monkeypatch, capsys, tmp_path, n):
    """The Python Merkle tree and the contract's MerkleProof agree for every entry."""
    src = tmp_path / "dcc"
    src.mkdir()
    with open(src / "manifest.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "file"])
        for i in range(n):
            (src / f"{i}.xml").write_text(f"<dcc><serial>{i}</serial></dcc>")
            w.writerow([f"DCC-{i:04d}", f"{i}.xml"])
    out = tmp_path / "receipts"
    code, res = run(
        chain,
        monkeypatch,
        capsys,
        "lab",
        "batch",
        "--manifest",
        str(src / "manifest.csv"),
        "--out",
        str(out),
        "--valid-for",
        "2y",
    )
    assert code == 0 and res["count"] == n

    for i in range(n):
        receipt = out / f"DCC-{i:04d}.receipt.json"
        assert (out / f"DCC-{i:04d}.qr.png").exists()
        code, view = run(
            chain,
            monkeypatch,
            capsys,
            None,
            "verify",
            str(src / f"{i}.xml"),
            "--receipt",
            str(receipt),
        )
        assert code == 0, view
        assert view["status"] == "valid"

    # A file that does not match its receipt is rejected before any chain lookup.
    code, view = run(
        chain,
        monkeypatch,
        capsys,
        None,
        "verify",
        str(src / "0.xml"),
        "--receipt",
        str(out / f"DCC-{n - 1:04d}.receipt.json"),
    )
    assert (code, view["status"]) == ((1, "unknown") if n > 1 else (0, "valid"))


def test_batch_entry_and_whole_batch_revocation(chain, monkeypatch, capsys, tmp_path):
    files = []
    for i in range(4):
        p = tmp_path / f"B-{i}.xml"
        p.write_text(f"batch doc {i}")
        files.append(str(p))
    out = tmp_path / "r"
    _, res = run(chain, monkeypatch, capsys, "lab", "batch", *files, "--out", str(out), "--no-qr")
    root = res["root"]
    reg: Registry = chain["reg"]

    def status(i):
        rc = Receipt.read(out / f"B-{i}.receipt.json")
        return reg.verify_batch_entry(
            parse_bytes32(root),
            parse_bytes32(rc.certId),
            sha256_file(files[i]),
            [parse_bytes32(p) for p in rc.proof],
        ).status

    run(chain, monkeypatch, capsys, "lab", "batch-revoke", root, "--id", "B-1", "--reason", "typo")
    assert [status(i) for i in range(4)] == [
        Status.VALID,
        Status.REVOKED,
        Status.VALID,
        Status.VALID,
    ]

    run(chain, monkeypatch, capsys, "admin", "batch-revoke", root, "--reason", "key compromise")
    assert all(status(i) is Status.REVOKED for i in range(4))


def test_registry_wrapper_rejects_without_account(chain):
    reg = Registry(chain["w3"], chain["reg"].address)
    with pytest.raises(RegistryError):
        reg.issue(b"\x01" * 32, b"\x02" * 32, 0)


def test_demo_seeder_runs_twice_into_the_same_directory(anvil_url, tmp_path):
    """The seeder empties its output directory in place (in Docker it is a volume mount point)."""
    from pathlib import Path

    from certledger import demo

    samples = Path(__file__).resolve().parents[2] / "demo" / "samples"
    out = tmp_path / "runtime"
    out.mkdir()
    (out / "stale.txt").write_text("left over")
    for _ in range(2):
        demo.main(["--rpc-url", anvil_url, "--samples", str(samples), "--out", str(out)])
    assert not (out / "stale.txt").exists()
    config = json.loads((out / "config.json").read_text())
    assert config["chainId"] == 31337 and len(config["samples"]) == 10
    assert (out / "receipts" / "DCC-2026-0105.receipt.json").exists()
