#!/usr/bin/env python3
"""Measure the gas each registry operation costs on a fresh Anvil chain and write docs/GAS.md.

Every figure is the `gasUsed` of a real transaction receipt, including the 21,000 base cost and
calldata, so it is what an issuer actually pays for.

    .venv/bin/python scripts/gas_report.py            # starts and stops its own Anvil
"""

from __future__ import annotations

import shutil
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

from eth_account import Account
from web3 import Web3

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))

from certledger.merkle import MerkleTree, leaf  # noqa: E402
from certledger.registry import Registry  # noqa: E402

KEYS = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
]
BATCH_SIZES = [1, 10, 100, 1000, 10_000]
SINGLE_SAMPLE = 200  # single issues measured to get the per-certificate figure


def h(tag: str, i: int) -> bytes:
    return Web3.keccak(text=f"{tag}-{i}")


def start_anvil() -> tuple[subprocess.Popen, str]:
    exe = shutil.which("anvil") or str(Path.home() / ".foundry/bin/anvil")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([exe, "--port", str(port), "--silent"])
    url = f"http://127.0.0.1:{port}"
    w3 = Web3(Web3.HTTPProvider(url))
    for _ in range(100):
        if w3.is_connected():
            return proc, url
        time.sleep(0.05)
    raise RuntimeError("anvil did not start")


def main() -> None:
    proc, url = start_anvil()
    try:
        w3 = Web3(Web3.HTTPProvider(url))
        admin, lab = (Account.from_key(k) for k in KEYS)
        ops: list[tuple[str, int, str]] = []

        before = w3.eth.block_number
        reg = Registry.deploy(w3, admin, admin.address, 3 * 86_400)
        deploy_tx = w3.eth.get_block(before + 1)["transactions"][0]
        deploy_gas = w3.eth.get_transaction_receipt(deploy_tx)["gasUsed"]
        ops.append(("Deploy registry", deploy_gas, "once"))
        r = reg.add_issuer(lab.address, "Example Calibration Laboratory")
        ops.append(("`addIssuer`", r["gasUsed"], "per issuer, admin"))
        lab_reg = Registry(w3, reg.address, lab)

        singles = [
            lab_reg.issue(h("id", i), h("doc", i), 2_000_000_000)["gasUsed"]
            for i in range(SINGLE_SAMPLE)
        ]
        issue_gas = round(statistics.mean(singles))
        ops.append(("`issue` (with expiry)", issue_gas, f"mean of {SINGLE_SAMPLE} transactions"))
        no_exp = lab_reg.issue(h("id", 10**6), h("doc", 10**6), 0)["gasUsed"]
        ops.append(("`issue` (no expiry)", no_exp, ""))
        r = lab_reg.revoke(h("id", 0), "Reference standard found out of tolerance")
        ops.append(("`revoke` (42-character reason)", r["gasUsed"], "reason is only logged"))
        r = lab_reg.supersede(h("id", 1), h("id", 2))
        ops.append(("`supersede`", r["gasUsed"], ""))

        batch_rows = []
        for n in BATCH_SIZES:
            tree = MerkleTree([leaf(h(f"b{n}", i), h(f"bd{n}", i)) for i in range(n)])
            r = lab_reg.issue_batch(tree.root, n, 2_000_000_000)
            depth = len(tree.proof(0))
            proof = tree.proof(0)
            call_gas = reg.contract.functions.verifyBatchEntry(
                tree.root, h(f"b{n}", 0), h(f"bd{n}", 0), proof
            ).estimate_gas()
            batch_rows.append((n, r["gasUsed"], depth, call_gas))
        root = MerkleTree([leaf(h("b10", i), h("bd10", i)) for i in range(10)]).root
        r = lab_reg.revoke_batch_entry(root, h("b10", 3), "Typo in serial number")
        ops.append(("`revokeBatchEntry`", r["gasUsed"], ""))
        r = lab_reg.revoke_batch(root, "Issuer key compromised")
        ops.append(("`revokeBatch`", r["gasUsed"], ""))
        verify_gas = reg.contract.functions.verify(h("doc", 5)).estimate_gas()
    finally:
        proc.terminate()

    lines = [
        "# Gas costs",
        "",
        "Measured by `scripts/gas_report.py` on a fresh local chain (Anvil, Solidity 0.8.28, "
        "optimizer 10,000 runs).",
        "Each figure is the `gasUsed` of a real transaction receipt, including the 21,000 base "
        "cost and calldata.",
        "Fees scale with the network's gas price: at 1 gwei, 100,000 gas costs 0.0001 ETH.",
        "",
        "## Single operations",
        "",
        "| Operation | Gas | Notes |",
        "|---|---:|---|",
    ]
    lines += [f"| {name} | {gas:,} | {note} |" for name, gas, note in ops]
    lines += [
        "",
        f"Reads cost no fee. For reference, `verify` uses about {verify_gas:,} gas when estimated "
        "as a call.",
        "",
        "## One transaction per certificate vs. one Merkle root per batch",
        "",
        f"The single-issue column is {issue_gas:,} gas × n (the measured mean above).",
        "",
        "| Certificates (n) | n × `issue` | `issueBatch` | Batch gas per certificate | Saving | "
        "Proof length | `verifyBatchEntry` gas (call) |",
        "|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for n, gas, depth, call_gas in batch_rows:
        single_total = issue_gas * n
        saving = 1 - gas / single_total
        lines.append(
            f"| {n:,} | {single_total:,} | {gas:,} | {gas / n:,.1f} | {saving:.2%} | "
            f"{depth} | {call_gas:,} |"
        )
    lines += [
        "",
        "A batch costs the same whatever its size, because only the 32-byte root is stored. The "
        "price is moved elsewhere:",
        "",
        "* each certificate needs its receipt (Merkle proof) to be verified; it cannot be found "
        "from the document hash alone;",
        "* proofs grow with log2(n), so verification calls get slightly more expensive, but "
        "verification is a free read;",
        "* entries cannot be superseded one by one; they can only be revoked (`revokeBatchEntry`) "
        "and reissued.",
        "",
    ]
    out = ROOT / "docs" / "GAS.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(lines))
    print(out.read_text())


if __name__ == "__main__":
    main()
