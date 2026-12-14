"""Seed a local chain with the demo certificates and write the verifier's runtime files.

    python -m certledger.demo --rpc-url http://127.0.0.1:8545 \
        --samples demo/samples --out web/runtime

Uses Anvil's public development accounts: #0 is the accreditation authority, #1 a calibration lab,
#2 a certification body. Never point this at a real network.
"""

from __future__ import annotations

import argparse
import json
import shutil
import time
from pathlib import Path

from eth_account import Account
from web3 import Web3

from .hashing import cert_id, hex32, sha256_file
from .merkle import MerkleTree, leaf
from .receipts import Receipt, verification_url, write_qr
from .registry import Registry

ANVIL_KEYS = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
]
DAY = 86_400
YEAR = 365 * DAY


def wait_for_rpc(w3: Web3, timeout: float = 60) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if w3.is_connected():
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise SystemExit(f"RPC endpoint not reachable after {timeout:.0f}s")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rpc-url", default="http://127.0.0.1:8545")
    ap.add_argument("--public-rpc-url", help="RPC URL the browser uses (default: --rpc-url)")
    ap.add_argument("--samples", default="demo/samples")
    ap.add_argument("--out", default="web/runtime")
    ap.add_argument("--verifier-url", default="http://localhost:8080/")
    args = ap.parse_args(argv)

    w3 = Web3(Web3.HTTPProvider(args.rpc_url))
    wait_for_rpc(w3)
    if w3.eth.chain_id != 31337:
        raise SystemExit("refusing to seed: this is not a local Anvil chain (chain id 31337)")

    admin, lab, body = (Account.from_key(k) for k in ANVIL_KEYS)
    samples = Path(args.samples)
    out = Path(args.out)
    # Empty the output directory but keep it: in Docker it is a volume mount point.
    out.mkdir(parents=True, exist_ok=True)
    for child in out.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
    (out / "samples").mkdir()
    (out / "receipts").mkdir()

    deploy_block = w3.eth.block_number
    reg_admin = Registry.deploy(w3, admin, admin.address, 0)
    print(f"registry   {reg_admin.address}")
    reg_admin.add_issuer(lab.address, "Example Calibration Laboratory (demo)")
    reg_admin.add_issuer(body.address, "Example Certification Body (demo)")
    reg_lab = Registry(w3, reg_admin.address, lab)
    reg_body = Registry(w3, reg_admin.address, body)

    def now() -> int:
        return w3.eth.get_block("latest")["timestamp"]

    def issue(reg: Registry, label: str, ttl: int) -> None:
        reg.issue(cert_id(label), sha256_file(samples / f"{label}.pdf"), now() + ttl)
        print(f"issued     {label}")

    # Expiring certificate first, then move the chain clock past its expiry.
    issue(reg_body, "CERT-QMS-0042", DAY)
    w3.provider.make_request("evm_increaseTime", [2 * DAY])
    w3.provider.make_request("evm_mine", [])

    issue(reg_lab, "CAL-2026-0001", YEAR)
    issue(reg_lab, "CAL-2026-0002", YEAR)
    reason = "Reference standard found out of tolerance after issue"
    reg_lab.revoke(cert_id("CAL-2026-0002"), reason)
    print("revoked    CAL-2026-0002")
    issue(reg_lab, "CAL-2026-0003", YEAR)
    issue(reg_lab, "CAL-2026-0003-R1", YEAR)
    reg_lab.supersede(cert_id("CAL-2026-0003"), cert_id("CAL-2026-0003-R1"))
    print("superseded CAL-2026-0003 -> CAL-2026-0003-R1")

    # Batch of digital calibration certificates under one Merkle root.
    dcc_files = sorted((samples / "dcc").glob("*.xml"))
    labels = [p.stem for p in dcc_files]
    hashes = [sha256_file(p) for p in dcc_files]
    tree = MerkleTree([leaf(cert_id(lbl), h) for lbl, h in zip(labels, hashes, strict=True)])
    receipt = reg_lab.issue_batch(tree.root, len(labels), now() + 2 * YEAR)
    print(f"batch      {len(labels)} DCC files, root {hex32(tree.root)}, gas {receipt['gasUsed']}")
    revoked_entry = "DCC-2026-0105"
    reg_lab.revoke_batch_entry(tree.root, cert_id(revoked_entry), "Wrong sensor serial number")
    print(f"revoked    {revoked_entry} (in batch)")

    for i, (label, h) in enumerate(zip(labels, hashes, strict=True)):
        proof = [hex32(p) for p in tree.proof(i)]
        Receipt(
            label,
            hex32(cert_id(label)),
            hex32(h),
            reg_admin.address,
            31337,
            hex32(tree.root),
            proof,
        ).write(out / "receipts" / f"{label}.receipt.json")
        url = verification_url(args.verifier_url, label, hex32(h), hex32(tree.root), proof)
        write_qr(url, out / "receipts" / f"{label}.qr.png")

    for p in samples.glob("*.pdf"):
        shutil.copy(p, out / "samples" / p.name)
        url = verification_url(args.verifier_url, p.stem, hex32(sha256_file(p)))
        if not p.stem.endswith("-edited"):
            write_qr(url, out / "samples" / f"{p.stem}.qr.png")
    for p in dcc_files:
        shutil.copy(p, out / "samples" / p.name)

    sample_list = [
        ("CAL-2026-0001.pdf", "Valid calibration certificate"),
        ("CAL-2026-0001-edited.pdf", "Same certificate with one value changed: not registered"),
        ("CAL-2026-0002.pdf", "Revoked by the lab"),
        ("CAL-2026-0003.pdf", "Superseded by a corrected reissue"),
        ("CAL-2026-0003-R1.pdf", "The corrected reissue: valid"),
        ("CERT-QMS-0042.pdf", "Expired certificate from a second issuer"),
        ("DCC-2026-0101.xml", "Digital calibration certificate from a batch: add its receipt"),
        ("DCC-2026-0101.receipt.json", "Receipt for DCC-2026-0101 (Merkle proof)"),
        (f"{revoked_entry}.xml", "Batch entry revoked on its own: add its receipt"),
        (f"{revoked_entry}.receipt.json", f"Receipt for {revoked_entry}"),
    ]
    config = {
        "networkName": "Local demo chain (Anvil)",
        "chainId": 31337,
        "rpcUrl": args.public_rpc_url or args.rpc_url,
        "registry": reg_admin.address,
        "deployBlock": deploy_block,
        "explorer": None,
        "samples": [
            {
                "name": name,
                "href": ("runtime/receipts/" if name.endswith(".json") else "runtime/samples/")
                + name,
                "note": note,
            }
            for name, note in sample_list
        ],
    }
    (out / "config.json").write_text(json.dumps(config, indent=2) + "\n")
    print(f"wrote      {out}/config.json")


if __name__ == "__main__":
    main()
