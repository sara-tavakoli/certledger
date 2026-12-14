# CertLedger

**Tamper-evident registry for calibration and conformity certificates on an Ethereum-compatible chain.**

[![CI](https://github.com/sara-tavakoli/certledger/actions/workflows/test.yml/badge.svg)](https://github.com/sara-tavakoli/certledger/actions/workflows/test.yml)
![Solidity 0.8.28](https://img.shields.io/badge/solidity-0.8.28-363636)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

A calibration laboratory or certification body registers the SHA-256 fingerprint of every
certificate it issues: a PDF, a [Digital Calibration Certificate](https://www.ptb.de/dcc/) (DCC) XML
file, or any other file. Anyone holding the file can drop it into a web page, or scan its QR code,
and see at once whether it is **valid, expired, revoked or superseded**, and which accredited
issuer registered it.

Only hashes go on chain. No documents, no personal data, and no tokens.

![Verifier demo](docs/demo.gif)

## Why

Paper and PDF certificates are easy to forge and hard to check. Today a relying party has to email
the lab, or trust a PDF that could have been edited in seconds. Revocations (for example "the
reference standard was out of tolerance") rarely reach the people holding the certificate. A
public, append-only registry gives every certificate a verifiable status that the issuer cannot
quietly rewrite and a forger cannot fake.

## Quick start

**With Docker** (one command):

```bash
git clone --recurse-submodules https://github.com/sara-tavakoli/certledger && cd certledger
docker compose up --build
```

Open <http://localhost:8080>. The page lists sample certificates covering every outcome: valid,
edited by one digit, revoked, superseded, expired, and batch-issued with a Merkle proof.

**Without Docker** (needs [Foundry](https://getfoundry.sh) and Python 3.10+):

```bash
make demo          # local chain + seeded certificates + verifier on :8080
make test          # 53 Solidity tests (unit, fuzz, invariant) + 70 Python tests
```

## How it works

```mermaid
flowchart LR
    subgraph Issuer["Calibration lab (issuer)"]
        F[certificate.pdf / DCC .xml] -->|SHA-256| CLI[certledger CLI]
    end
    CLI -->|"issue(certId, hash, expiry)<br/>issueBatch(merkleRoot, n, expiry)"| R[(CertificateRegistry<br/>smart contract)]
    A[Accreditation authority<br/>admin, ideally a multisig] -->|addIssuer / removeIssuer<br/>emergency revoke| R
    CLI -->|QR code + receipt| H[Certificate holder]
    H -->|file, QR or certificate number| V[Verifier page<br/>static HTML + ethers.js]
    V -->|"SHA-256 in the browser,<br/>then verify(hash) — read-only"| R
```

1. The issuer hashes the file locally and calls `issue`. The certificate number is stored as
   `keccak256(number)`, the document as its SHA-256.
2. The verifier page hashes a dropped file **in the browser** (`crypto.subtle`) and calls the free,
   read-only `verify(hash)`. Changing a single byte gives an unrelated hash, so the file shows as
   *Not registered*.
3. For volume, `issueBatch` commits to the Merkle root of any number of certificates in one
   transaction. Each holder gets a small receipt (the Merkle proof), and the page checks it with
   `verifyBatchEntry`.

Status precedence: **Revoked** › **Superseded** › **Expired** › **Valid**. Revocation is permanent.

### Contract API ([`src/CertificateRegistry.sol`](src/CertificateRegistry.sol))

| Function | Who | What |
|---|---|---|
| `addIssuer(address, name)` / `removeIssuer(address)` | admin | Accredit or withdraw an issuer. Issuers are granted only this way, so every issuer has a public name |
| `issue(certId, docHash, expiresAt)` | issuer | Register one certificate. IDs and hashes are unique |
| `revoke(certId, reason)` | its issuer, or admin | Permanent. The reason is logged, not stored |
| `supersede(oldId, newId)` | issuer of both | Link a corrected reissue. Cycles are impossible by construction |
| `issueBatch(root, count, expiresAt)` | issuer | Register any number of certificates in about 72k gas |
| `revokeBatch(root, reason)` / `revokeBatchEntry(root, certId, reason)` | its issuer, or admin | Revoke a whole batch, or one entry in it |
| `verify(docHash)` / `getCertificate(certId)` | anyone (free) | Status, issuer, dates, replacement, whether the issuer is still accredited |
| `verifyBatchEntry(root, certId, docHash, proof)` | anyone (free) | The same for batch-issued certificates |

Roles use OpenZeppelin `AccessControlDefaultAdminRules`: a single admin, with transfers that are
two-step and delayed (3 days by default on public networks).

## Issuer CLI

```bash
pip install -e cli
export CERTLEDGER_RPC_URL=http://127.0.0.1:8545 CERTLEDGER_PRIVATE_KEY=0x…   # or --keystore file.json

certledger issue CAL-2026-0001.pdf --id CAL-2026-0001 --valid-for 1y --qr CAL-2026-0001.png
certledger verify CAL-2026-0001.pdf
certledger revoke CAL-2026-0001 --reason "Reference standard out of tolerance"
certledger reissue CAL-2026-0003 corrected.pdf --id CAL-2026-0003-R1    # issue + supersede
certledger batch --manifest dcc/manifest.csv --out receipts/ --valid-for 2y
certledger verify dcc/DCC-0101.xml --receipt receipts/DCC-0101.receipt.json
certledger issuer add 0xLab… "Example Calibration Laboratory"           # admin
```

Contract errors come back decoded (for example
`rejected by contract: HashAlreadyRegistered(0x…, 0x…)`). Add `--json` for machine-readable output.
See [`cli/README.md`](cli/README.md).

## Gas

Measured from real transaction receipts by `make gas` ([full table](docs/GAS.md)):

| Operation | Gas |
|---|---:|
| `issue` | 98,928 |
| `revoke` | 54,957 |
| `supersede` | 59,935 |
| `issueBatch`, any size | 71,828–71,840 |

| Certificates | One `issue` each | One `issueBatch` | Saving |
|---:|---:|---:|---:|
| 10 | 989,280 | 71,828 | 92.74% |
| 1,000 | 98,928,000 | 71,840 | 99.93% |

The trade-off: a batch certificate cannot be found by its hash alone. The holder needs the receipt
(at most 14 hashes for 10,000 certificates).

## Security

Read the **[threat model](docs/THREAT_MODEL.md)**. In short:

* **What a *Valid* result proves:** an accredited issuer registered exactly these bytes, and has not
  revoked or replaced them since.
* **What it does not prove:** that the measurements are correct, that the person presenting the
  certificate is its holder, or anything about a printed or re-saved copy.
* Covered there: issuer and admin key compromise, rogue issuers and hash squatting,
  misleading QR codes, Merkle second-preimage attacks, privacy limits of hashing, and RPC trust.

Testing: unit tests; fuzz tests (1,000 runs locally, 10,000 in CI) that try every privileged entry
point with random callers; and a handler-based invariant suite that interleaves issuance,
revocation, supersession, issuer churn, time travel and attacker calls. It checks that hash and ID
lookups always agree, that revocation and supersession are final, that supersession chains are
acyclic, and that no attacker call ever succeeds. The Python Merkle implementation is checked
against the contract on a live chain for trees of 1, 2, 7 and 33 leaves (every entry), and the
Solidity builder is fuzzed for tree sizes up to 300 leaves.

The verifier builds every element with `textContent` (link and QR parameters are untrusted), keeps
link parameters in the URL fragment so they never reach the server, and only ever queries its own
configured registry. The demo is served with a strict Content-Security-Policy.

This code has not been audited.

## Deploying to Sepolia

```bash
cp .env.example .env              # set SEPOLIA_RPC_URL and ETHERSCAN_API_KEY
cast wallet import deployer --interactive
source .env
forge script script/Deploy.s.sol --rpc-url "$SEPOLIA_RPC_URL" --account deployer \
  --broadcast --verify --etherscan-api-key "$ETHERSCAN_API_KEY"
```

The script writes `deployments/11155111.json`, which the CLI reads automatically. To host the
verifier for that deployment, put a `config.json` next to `web/index.html`:

```json
{ "networkName": "Sepolia testnet", "chainId": 11155111, "rpcUrl": "https://ethereum-sepolia-rpc.publicnode.com",
  "registry": "0x…", "deployBlock": 0, "explorer": "https://sepolia.etherscan.io" }
```

## Repository layout

```
src/CertificateRegistry.sol     the contract
test/                           unit, fuzz, Merkle and invariant tests (Foundry)
script/Deploy.s.sol             deployment for Anvil and Sepolia, with Etherscan verification
cli/certledger/                 issuer CLI: hashing, Merkle trees, receipts, QR codes, demo seeder
web/                            static verifier (no framework; ethers.js and jsQR vendored)
demo/samples/                   fictional sample certificates (PDF and DCC XML)
docs/                           threat model, gas report, demo GIF
docker-compose.yml              anvil + seeder + nginx
```

## Roadmap

- [x] Registry contract with roles, revocation, supersession and expiry
- [x] Merkle batch issuance with per-entry revocation
- [x] Issuer CLI, browser verifier with QR scanning, one-command demo
- [ ] Public Sepolia deployment with the verifier on GitHub Pages
- [ ] Verify the XML digital signature inside DCC files before registering them
- [ ] Key certificates by `(issuer, hash)` to remove hash squatting (see threat model T5)
- [ ] Safe multisig as the admin in the deployment script

## License

[MIT](LICENSE) © 2026 Sara Tavakoli
