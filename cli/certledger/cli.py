"""certledger: issue, revoke, supersede and verify certificates from the command line."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from web3 import Web3

from . import __version__
from .hashing import cert_id, hex32, parse_bytes32, sha256_file
from .merkle import MerkleTree, leaf
from .receipts import Receipt, verification_url, write_qr
from .registry import (
    DEFAULT_RPC,
    CertificateView,
    Registry,
    RegistryError,
    Status,
    load_account,
    resolve_registry_address,
)

DEFAULT_VERIFIER = "http://localhost:8080/"


# ---------------------------------------------------------------------------------- helpers


def _fmt_time(ts: int) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def parse_expiry(expires: str | None, valid_for: str | None, now: int) -> int:
    """Return a Unix timestamp, or 0 for no expiry."""
    if expires and valid_for:
        raise ValueError("use either --expires or --valid-for, not both")
    if expires:
        dt = datetime.strptime(expires, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    if valid_for:
        m = re.fullmatch(r"(\d+)([dwy])", valid_for)
        if not m:
            raise ValueError("--valid-for takes a number and a unit, e.g. 30d, 12w or 1y")
        n, unit = int(m.group(1)), m.group(2)
        return now + n * {"d": 86_400, "w": 604_800, "y": 31_536_000}[unit]
    return 0


class Ctx:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.w3 = Web3(Web3.HTTPProvider(args.rpc_url, request_kwargs={"timeout": 60}))
        if not self.w3.is_connected():
            raise RegistryError(f"cannot reach RPC endpoint {args.rpc_url}")
        self.account = load_account(
            os.environ.get("CERTLEDGER_PRIVATE_KEY"),
            args.keystore,
            os.environ.get("CERTLEDGER_KEYSTORE_PASSWORD"),
        )
        self._registry: Registry | None = None

    @property
    def registry(self) -> Registry:
        if self._registry is None:
            addr = resolve_registry_address(
                self.w3, self.args.registry, Path(self.args.project_dir)
            )
            self._registry = Registry(self.w3, addr, self.account)
        return self._registry

    @property
    def now(self) -> int:
        return self.w3.eth.get_block("latest")["timestamp"]

    def out(self, human: str, data: dict) -> None:
        if self.args.json:
            print(json.dumps(data, indent=2))
        else:
            print(human)


def describe(view: CertificateView, label: str | None = None) -> str:
    if view.status is Status.UNKNOWN:
        return "status      UNKNOWN (not registered)"
    lines = [
        f"status      {view.status.name}",
        f"certificate {label or hex32(view.cert_id)}",
        f"document    {hex32(view.doc_hash)}",
        f"issuer      {view.issuer}"
        + ("" if view.issuer_active else "  (accreditation withdrawn)"),
        f"issued      {_fmt_time(view.issued_at)}",
        f"expires     {_fmt_time(view.expires_at) if view.expires_at else 'never'}",
    ]
    if view.revoked_at:
        lines.append(f"revoked     {_fmt_time(view.revoked_at)}")
    if any(view.superseded_by):
        lines.append(f"replaced by {hex32(view.superseded_by)}")
    return "\n".join(lines)


def _tx_summary(receipt: dict) -> dict:
    return {
        "tx": receipt["transactionHash"].hex(),
        "gasUsed": receipt["gasUsed"],
        "block": receipt["blockNumber"],
    }


# ---------------------------------------------------------------------------------- commands


def cmd_hash(ctx_args: argparse.Namespace) -> int:
    rows = [{"file": f, "sha256": hex32(sha256_file(f))} for f in ctx_args.files]
    if ctx_args.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            print(f"{r['sha256']}  {r['file']}")
    return 0


def cmd_deploy(ctx: Ctx) -> int:
    if ctx.account is None:
        raise RegistryError("deploy needs a signing key")
    admin = ctx.args.admin or ctx.account.address
    reg = Registry.deploy(ctx.w3, ctx.account, admin, ctx.args.admin_delay)
    chain_id = ctx.w3.eth.chain_id
    out_dir = Path(ctx.args.project_dir) / "deployments"
    out_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "chainId": chain_id,
        "registry": reg.address,
        "admin": admin,
        "adminDelay": ctx.args.admin_delay,
        "deployBlock": ctx.w3.eth.block_number,
    }
    (out_dir / f"{chain_id}.json").write_text(json.dumps(record, indent=2) + "\n")
    ctx.out(f"deployed CertificateRegistry at {reg.address} (admin {admin})", record)
    return 0


def cmd_issuer(ctx: Ctx) -> int:
    a = ctx.args
    if a.issuer_cmd == "add":
        r = ctx.registry.add_issuer(a.address, a.name)
        ctx.out(f"accredited {a.address} as {a.name!r}", _tx_summary(r))
    elif a.issuer_cmd == "remove":
        r = ctx.registry.remove_issuer(a.address)
        ctx.out(f"withdrew accreditation from {a.address}", _tx_summary(r))
    else:
        info = ctx.registry.get_issuer(a.address)
        state = "active" if info["active"] else "not accredited"
        ctx.out(f"{a.address}: {info['name'] or '(never accredited)'} [{state}]", info)
    return 0


def _maybe_qr(ctx: Ctx, label: str, doc_hash: bytes, qr_path: str | None) -> str:
    url = verification_url(ctx.args.verifier_url, label, hex32(doc_hash))
    if qr_path:
        write_qr(url, Path(qr_path))
    return url


def cmd_issue(ctx: Ctx) -> int:
    a = ctx.args
    doc_hash = sha256_file(a.file)
    expires_at = parse_expiry(a.expires, a.valid_for, ctx.now)
    r = ctx.registry.issue(cert_id(a.id), doc_hash, expires_at)
    url = _maybe_qr(ctx, a.id, doc_hash, a.qr)
    ctx.out(
        f"issued {a.id}\n  sha256  {hex32(doc_hash)}\n"
        f"  expires {_fmt_time(expires_at) if expires_at else 'never'}\n"
        f"  verify  {url}\n  tx      {r['transactionHash'].hex()} (gas {r['gasUsed']})",
        {
            "certificate": a.id,
            "certId": hex32(cert_id(a.id)),
            "docHash": hex32(doc_hash),
            "expiresAt": expires_at,
            "verifyUrl": url,
            **_tx_summary(r),
        },
    )
    return 0


def cmd_revoke(ctx: Ctx) -> int:
    r = ctx.registry.revoke(cert_id(ctx.args.id), ctx.args.reason)
    ctx.out(f"revoked {ctx.args.id}: {ctx.args.reason}", _tx_summary(r))
    return 0


def cmd_supersede(ctx: Ctx) -> int:
    r = ctx.registry.supersede(cert_id(ctx.args.old), cert_id(ctx.args.new))
    ctx.out(f"{ctx.args.old} is now superseded by {ctx.args.new}", _tx_summary(r))
    return 0


def cmd_reissue(ctx: Ctx) -> int:
    """Issue a corrected certificate and mark the old one as superseded (two transactions)."""
    a = ctx.args
    doc_hash = sha256_file(a.file)
    expires_at = parse_expiry(a.expires, a.valid_for, ctx.now)
    r1 = ctx.registry.issue(cert_id(a.id), doc_hash, expires_at)
    r2 = ctx.registry.supersede(cert_id(a.old), cert_id(a.id))
    url = _maybe_qr(ctx, a.id, doc_hash, a.qr)
    ctx.out(
        f"issued {a.id}, superseding {a.old}\n  verify  {url}",
        {"issue": _tx_summary(r1), "supersede": _tx_summary(r2), "verifyUrl": url},
    )
    return 0


def cmd_verify(ctx: Ctx) -> int:
    a = ctx.args
    doc_hash = sha256_file(a.file)
    if a.receipt:
        rc = Receipt.read(Path(a.receipt))
        if rc.docHash.lower() != hex32(doc_hash):
            ctx.out(
                "status      UNKNOWN (file does not match the receipt: it was altered or is "
                "a different document)",
                {"status": "unknown", "reason": "hash mismatch"},
            )
            return 1
        view = ctx.registry.verify_batch_entry(
            parse_bytes32(rc.batchRoot),
            parse_bytes32(rc.certId),
            doc_hash,
            [parse_bytes32(p) for p in rc.proof],
        )
        label = rc.certificate
    else:
        view = ctx.registry.verify(doc_hash)
        label = None
    ctx.out(describe(view, label), view.to_json())
    return 0 if view.status is Status.VALID else 1


def cmd_status(ctx: Ctx) -> int:
    view = ctx.registry.get_certificate(cert_id(ctx.args.id))
    ctx.out(describe(view, ctx.args.id), view.to_json())
    return 0 if view.status is Status.VALID else 1


def _batch_inputs(a: argparse.Namespace) -> list[tuple[str, Path]]:
    if a.manifest:
        with open(a.manifest, newline="") as f:
            rows = list(csv.DictReader(f))
        base = Path(a.manifest).parent
        return [(r["id"].strip(), base / r["file"].strip()) for r in rows]
    if not a.files:
        raise ValueError("give files or --manifest")
    return [(Path(f).stem, Path(f)) for f in a.files]


def cmd_batch(ctx: Ctx) -> int:
    a = ctx.args
    items = _batch_inputs(a)
    labels = [lbl for lbl, _ in items]
    if len(set(labels)) != len(labels):
        raise ValueError("certificate IDs in a batch must be unique")
    hashes = [sha256_file(p) for _, p in items]
    leaves = [leaf(cert_id(lbl), h) for lbl, h in zip(labels, hashes, strict=True)]
    tree = MerkleTree(leaves)
    expires_at = parse_expiry(a.expires, a.valid_for, ctx.now)

    r = ctx.registry.issue_batch(tree.root, len(items), expires_at)

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    chain_id = ctx.w3.eth.chain_id
    for i, ((label, _path), h) in enumerate(zip(items, hashes, strict=True)):
        proof = [hex32(p) for p in tree.proof(i)]
        rc = Receipt(
            certificate=label,
            certId=hex32(cert_id(label)),
            docHash=hex32(h),
            registry=ctx.registry.address,
            chainId=chain_id,
            batchRoot=hex32(tree.root),
            proof=proof,
        )
        rc.write(out / f"{label}.receipt.json")
        if not a.no_qr:
            url = verification_url(a.verifier_url, label, hex32(h), hex32(tree.root), proof)
            write_qr(url, out / f"{label}.qr.png")
    ctx.out(
        f"issued batch of {len(items)} certificates\n  root     {hex32(tree.root)}\n"
        f"  receipts {out}/\n  tx       {r['transactionHash'].hex()} (gas {r['gasUsed']}, "
        f"{r['gasUsed'] / len(items):.0f} per certificate)",
        {"root": hex32(tree.root), "count": len(items), "receipts": str(out), **_tx_summary(r)},
    )
    return 0


def cmd_batch_revoke(ctx: Ctx) -> int:
    a = ctx.args
    root = parse_bytes32(a.root)
    if a.id:
        r = ctx.registry.revoke_batch_entry(root, cert_id(a.id), a.reason)
        msg = f"revoked {a.id} in batch {a.root}"
    else:
        r = ctx.registry.revoke_batch(root, a.reason)
        msg = f"revoked every certificate in batch {a.root}"
    ctx.out(msg, _tx_summary(r))
    return 0


def cmd_qr(ctx_args: argparse.Namespace) -> int:
    doc_hash = sha256_file(ctx_args.file)
    url = verification_url(ctx_args.verifier_url, ctx_args.id, hex32(doc_hash))
    write_qr(url, Path(ctx_args.out))
    print(url)
    return 0


# ---------------------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="certledger",
        description="Register certificate fingerprints on an EVM chain and verify them.",
        epilog="Signing key: $CERTLEDGER_PRIVATE_KEY, or --keystore (password from "
        "$CERTLEDGER_KEYSTORE_PASSWORD or a prompt).",
    )
    p.add_argument("--version", action="version", version=f"certledger {__version__}")
    p.add_argument("--rpc-url", default=os.environ.get("CERTLEDGER_RPC_URL", DEFAULT_RPC))
    p.add_argument(
        "--registry",
        help="registry address (default: $CERTLEDGER_REGISTRY or deployments/<chainId>.json)",
    )
    p.add_argument(
        "--project-dir",
        default=os.environ.get("CERTLEDGER_PROJECT_DIR", "."),
        help="where deployments/ lives",
    )
    p.add_argument("--keystore", help="encrypted JSON keystore (e.g. from `cast wallet new`)")
    p.add_argument(
        "--verifier-url", default=os.environ.get("CERTLEDGER_VERIFIER_URL", DEFAULT_VERIFIER)
    )
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("hash", help="print the SHA-256 fingerprint of files (offline)")
    s.add_argument("files", nargs="+")

    s = sub.add_parser("deploy", help="deploy a new registry (local testing)")
    s.add_argument("--admin")
    s.add_argument("--admin-delay", type=int, default=0)

    s = sub.add_parser("issuer", help="manage accredited issuers (admin)")
    isub = s.add_subparsers(dest="issuer_cmd", required=True)
    x = isub.add_parser("add")
    x.add_argument("address")
    x.add_argument("name")
    x = isub.add_parser("remove")
    x.add_argument("address")
    x = isub.add_parser("show")
    x.add_argument("address")

    def expiry_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--expires", metavar="YYYY-MM-DD", help="expiry date (UTC)")
        sp.add_argument("--valid-for", metavar="N[d|w|y]", help="validity period from now")

    s = sub.add_parser("issue", help="register one certificate")
    s.add_argument("file")
    s.add_argument("--id", required=True, help="certificate number, e.g. CAL-2026-0001")
    expiry_opts(s)
    s.add_argument("--qr", metavar="PATH.png|PATH.svg", help="also write a QR code")

    s = sub.add_parser("revoke", help="revoke a certificate")
    s.add_argument("id")
    s.add_argument("--reason", required=True)

    s = sub.add_parser("supersede", help="mark OLD as replaced by NEW (both already issued)")
    s.add_argument("old")
    s.add_argument("new")

    s = sub.add_parser("reissue", help="issue a corrected FILE as --id and supersede OLD")
    s.add_argument("old")
    s.add_argument("file")
    s.add_argument("--id", required=True)
    expiry_opts(s)
    s.add_argument("--qr")

    s = sub.add_parser("verify", help="check a document file against the registry")
    s.add_argument("file")
    s.add_argument("--receipt", help="receipt JSON for a certificate issued in a batch")

    s = sub.add_parser("status", help="look up a certificate by number")
    s.add_argument("id")

    s = sub.add_parser("batch", help="register many certificates under one Merkle root")
    s.add_argument("files", nargs="*", help="files; the certificate number is the file stem")
    s.add_argument("--manifest", help="CSV with columns id,file (paths relative to the CSV)")
    s.add_argument("--out", required=True, help="directory for receipts and QR codes")
    s.add_argument("--no-qr", action="store_true")
    expiry_opts(s)

    s = sub.add_parser("batch-revoke", help="revoke a whole batch, or one --id in it")
    s.add_argument("root")
    s.add_argument("--id")
    s.add_argument("--reason", required=True)

    s = sub.add_parser("qr", help="write a verification QR code for a certificate (offline)")
    s.add_argument("file")
    s.add_argument("--id", required=True)
    s.add_argument("--out", required=True)
    return p


OFFLINE = {"hash": cmd_hash, "qr": cmd_qr}
ONLINE = {
    "deploy": cmd_deploy,
    "issuer": cmd_issuer,
    "issue": cmd_issue,
    "revoke": cmd_revoke,
    "supersede": cmd_supersede,
    "reissue": cmd_reissue,
    "verify": cmd_verify,
    "status": cmd_status,
    "batch": cmd_batch,
    "batch-revoke": cmd_batch_revoke,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd in OFFLINE:
            return OFFLINE[args.cmd](args)
        return ONLINE[args.cmd](Ctx(args))
    except (RegistryError, ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
