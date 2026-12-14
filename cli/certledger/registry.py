"""Thin, typed wrapper around the CertificateRegistry contract."""

from __future__ import annotations

import enum
import json
import os
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from eth_abi import decode as abi_decode
from eth_account import Account
from eth_account.signers.local import LocalAccount
from eth_utils import function_signature_to_4byte_selector
from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError

DEFAULT_RPC = "http://127.0.0.1:8545"


class Status(enum.IntEnum):
    UNKNOWN = 0
    VALID = 1
    EXPIRED = 2
    REVOKED = 3
    SUPERSEDED = 4


@dataclass(frozen=True)
class CertificateView:
    status: Status
    cert_id: bytes
    doc_hash: bytes
    issuer: str
    issued_at: int
    expires_at: int
    revoked_at: int
    superseded_by: bytes
    issuer_active: bool

    @classmethod
    def from_tuple(cls, t: tuple) -> CertificateView:
        return cls(
            Status(t[0]), bytes(t[1]), bytes(t[2]), t[3], t[4], t[5], t[6], bytes(t[7]), t[8]
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "status": self.status.name.lower(),
            "certId": "0x" + self.cert_id.hex(),
            "docHash": "0x" + self.doc_hash.hex(),
            "issuer": self.issuer,
            "issuedAt": self.issued_at,
            "expiresAt": self.expires_at,
            "revokedAt": self.revoked_at,
            "supersededBy": "0x" + self.superseded_by.hex() if any(self.superseded_by) else None,
            "issuerActive": self.issuer_active,
        }


class RegistryError(Exception):
    """A transaction or call was rejected; the message names the contract error when known."""


def load_artifact() -> dict[str, Any]:
    text = resources.files("certledger").joinpath("abi/CertificateRegistry.json").read_text()
    return json.loads(text)


def _error_table(abi: list[dict]) -> dict[bytes, tuple[str, list[str]]]:
    table = {}
    for item in abi:
        if item.get("type") != "error":
            continue
        types = [i["type"] for i in item["inputs"]]
        sig = f"{item['name']}({','.join(types)})"
        table[function_signature_to_4byte_selector(sig)] = (item["name"], types)
    return table


# Errors inherited from OpenZeppelin that are not always present in the compiled ABI.
_EXTRA_ERRORS = {
    function_signature_to_4byte_selector("AccessControlUnauthorizedAccount(address,bytes32)"): (
        "AccessControlUnauthorizedAccount",
        ["address", "bytes32"],
    ),
}


def resolve_registry_address(w3: Web3, explicit: str | None, search_dir: Path) -> str:
    """--registry, then $CERTLEDGER_REGISTRY, then deployments/<chainId>.json."""
    addr = explicit or os.environ.get("CERTLEDGER_REGISTRY")
    if not addr:
        path = search_dir / "deployments" / f"{w3.eth.chain_id}.json"
        if path.is_file():
            addr = json.loads(path.read_text())["registry"]
    if not addr:
        raise RegistryError(
            "no registry address: pass --registry, set CERTLEDGER_REGISTRY, or deploy first "
            f"(looked for deployments/{w3.eth.chain_id}.json)"
        )
    return Web3.to_checksum_address(addr)


class Registry:
    def __init__(self, w3: Web3, address: str, account: LocalAccount | None = None):
        art = load_artifact()
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self.contract = w3.eth.contract(address=self.address, abi=art["abi"])
        self.account = account
        self._errors = {**_EXTRA_ERRORS, **_error_table(art["abi"])}

    # ------------------------------------------------------------------ construction

    @classmethod
    def deploy(cls, w3: Web3, account: LocalAccount, admin: str, admin_delay: int) -> Registry:
        art = load_artifact()
        factory = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
        tx = factory.constructor(Web3.to_checksum_address(admin), admin_delay).build_transaction(
            {
                "from": account.address,
                "nonce": w3.eth.get_transaction_count(account.address, "pending"),
            }
        )
        receipt = _send(w3, account, tx)
        return cls(w3, receipt["contractAddress"], account)

    # ------------------------------------------------------------------ reads

    def verify(self, doc_hash: bytes) -> CertificateView:
        return CertificateView.from_tuple(self.contract.functions.verify(doc_hash).call())

    def get_certificate(self, cert_id: bytes) -> CertificateView:
        return CertificateView.from_tuple(self.contract.functions.getCertificate(cert_id).call())

    def verify_batch_entry(
        self, root: bytes, cert_id: bytes, doc_hash: bytes, proof: list[bytes]
    ) -> CertificateView:
        t = self.contract.functions.verifyBatchEntry(root, cert_id, doc_hash, proof).call()
        return CertificateView.from_tuple(t)

    def get_batch(self, root: bytes) -> dict[str, Any]:
        issuer, issued_at, expires_at, revoked_at, count = self.contract.functions.getBatch(
            root
        ).call()
        return {
            "issuer": issuer,
            "issuedAt": issued_at,
            "expiresAt": expires_at,
            "revokedAt": revoked_at,
            "count": count,
        }

    def get_issuer(self, account: str) -> dict[str, Any]:
        (name, added_at, removed_at), active = self.contract.functions.getIssuer(
            Web3.to_checksum_address(account)
        ).call()
        return {"name": name, "addedAt": added_at, "removedAt": removed_at, "active": active}

    def batch_leaf(self, cert_id: bytes, doc_hash: bytes) -> bytes:
        return bytes(self.contract.functions.batchLeaf(cert_id, doc_hash).call())

    # ------------------------------------------------------------------ writes

    def add_issuer(self, account: str, name: str) -> dict:
        return self._transact("addIssuer", Web3.to_checksum_address(account), name)

    def remove_issuer(self, account: str) -> dict:
        return self._transact("removeIssuer", Web3.to_checksum_address(account))

    def issue(self, cert_id: bytes, doc_hash: bytes, expires_at: int) -> dict:
        return self._transact("issue", cert_id, doc_hash, expires_at)

    def revoke(self, cert_id: bytes, reason: str) -> dict:
        return self._transact("revoke", cert_id, reason)

    def supersede(self, old_id: bytes, new_id: bytes) -> dict:
        return self._transact("supersede", old_id, new_id)

    def issue_batch(self, root: bytes, count: int, expires_at: int) -> dict:
        return self._transact("issueBatch", root, count, expires_at)

    def revoke_batch(self, root: bytes, reason: str) -> dict:
        return self._transact("revokeBatch", root, reason)

    def revoke_batch_entry(self, root: bytes, cert_id: bytes, reason: str) -> dict:
        return self._transact("revokeBatchEntry", root, cert_id, reason)

    def _transact(self, fn: str, *args: Any) -> dict:
        if self.account is None:
            raise RegistryError(
                "this command sends a transaction: set CERTLEDGER_PRIVATE_KEY or pass --keystore"
            )
        func = getattr(self.contract.functions, fn)(*args)
        sender = self.account.address
        try:
            tx = func.build_transaction(
                {"from": sender, "nonce": self.w3.eth.get_transaction_count(sender, "pending")}
            )
        except (ContractCustomError, ContractLogicError) as exc:
            raise RegistryError(self.describe_revert(exc)) from None
        return _send(self.w3, self.account, tx)

    def describe_revert(self, exc: Exception) -> str:
        data = getattr(exc, "data", None)
        if isinstance(data, str) and data.startswith("0x") and len(data) >= 10:
            raw = bytes.fromhex(data[2:])
            known = self._errors.get(raw[:4])
            if known:
                name, types = known
                values = abi_decode(types, raw[4:]) if types else ()
                shown = ", ".join(_fmt(v) for v in values)
                return f"rejected by contract: {name}({shown})"
        return f"rejected by contract: {exc}"


def _fmt(v: Any) -> str:
    return "0x" + v.hex() if isinstance(v, bytes) else str(v)


def _send(w3: Web3, account: LocalAccount, tx: dict) -> dict:
    signed = account.sign_transaction(tx)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=300)
    if receipt["status"] != 1:
        raise RegistryError(f"transaction {tx_hash.hex()} reverted")
    return dict(receipt)


def load_account(
    private_key: str | None, keystore: str | None, password: str | None
) -> LocalAccount | None:
    if keystore:
        with open(keystore) as f:
            encrypted = json.load(f)
        if password is None:
            import getpass

            password = getpass.getpass(f"Password for {keystore}: ")
        return Account.from_key(Account.decrypt(encrypted, password))
    if private_key:
        return Account.from_key(private_key)
    return None
