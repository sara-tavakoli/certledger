# certledger CLI

Issuer tooling for the CertLedger registry: hash documents, register them one by one or as a
Merkle batch, revoke and supersede them, and write QR codes and batch receipts.

```bash
pip install -e cli
certledger --help
```

## Configuration

| Setting | Flag | Environment variable | Default |
|---|---|---|---|
| RPC endpoint | `--rpc-url` | `CERTLEDGER_RPC_URL` | `http://127.0.0.1:8545` |
| Registry address | `--registry` | `CERTLEDGER_REGISTRY` | read from `deployments/<chainId>.json` |
| Signing key | `--keystore FILE` | `CERTLEDGER_PRIVATE_KEY` (or `CERTLEDGER_KEYSTORE_PASSWORD` for the keystore) | none: read-only |
| Verifier base URL for QR codes | `--verifier-url` | `CERTLEDGER_VERIFIER_URL` | `http://localhost:8080/` |

On a public network, prefer an encrypted keystore (`cast wallet new` creates one) over a raw private
key in the environment.

## Commands

| Command | Sends a transaction | Purpose |
|---|:-:|---|
| `hash FILE…` | | Print SHA-256 fingerprints (offline) |
| `qr FILE --id N --out code.png` | | Write a verification QR code (offline) |
| `issue FILE --id N [--expires YYYY-MM-DD \| --valid-for 1y] [--qr out.png]` | ✓ | Register one certificate |
| `revoke N --reason TEXT` | ✓ | Revoke it permanently |
| `supersede OLD NEW` | ✓ | Mark OLD as replaced by NEW |
| `reissue OLD FILE --id NEW` | ✓✓ | Issue NEW and supersede OLD |
| `batch FILE… \| --manifest m.csv --out DIR` | ✓ | One Merkle root for many certificates, plus a receipt and QR code for each |
| `batch-revoke ROOT [--id N] --reason TEXT` | ✓ | Revoke a batch, or one entry in it |
| `verify FILE [--receipt R.json]` | | Check a file (exit code 0 only if valid) |
| `status N` | | Look up by certificate number |
| `issuer add\|remove\|show ADDRESS [NAME]` | ✓ (add/remove) | Manage issuers (admin) |
| `deploy [--admin A] [--admin-delay S]` | ✓ | Deploy a registry (local testing; use `forge script` for real networks) |

A batch manifest is a CSV with `id,file` columns; paths are relative to the CSV.

## Formats

* **Certificate ID** on chain: `keccak256(utf8(number))`. Treat numbers as public.
* **Batch leaf**: `keccak256(keccak256(certId ‖ docHash))`. Pairs are hashed in sorted order, and
  an odd node moves up unchanged (compatible with OpenZeppelin `MerkleProof`).
* **Verification link**: `<verifier>#id=<number>&h=<sha256>[&root=<root>&proof=<p1>,<p2>…]`. The
  parameters sit in the fragment, so they never reach the web server.
* **Receipt** (`*.receipt.json`): `{version, certificate, certId, docHash, registry, chainId, batchRoot, proof}`.
