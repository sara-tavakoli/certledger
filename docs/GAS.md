# Gas costs

Measured by `scripts/gas_report.py` on a fresh local chain (Anvil, Solidity 0.8.28, optimizer 10,000 runs).
Each figure is the `gasUsed` of a real transaction receipt, including the 21,000 base cost and calldata.
Fees scale with the network's gas price: at 1 gwei, 100,000 gas costs 0.0001 ETH.

## Single operations

| Operation | Gas | Notes |
|---|---:|---|
| Deploy registry | 2,817,576 | once |
| `addIssuer` | 97,147 | per issuer, admin |
| `issue` (with expiry) | 98,928 | mean of 200 transactions |
| `issue` (no expiry) | 98,876 |  |
| `revoke` (42-character reason) | 54,957 | reason is only logged |
| `supersede` | 59,935 |  |
| `revokeBatchEntry` | 55,506 |  |
| `revokeBatch` | 37,247 |  |

Reads cost no fee. For reference, `verify` uses about 36,645 gas when estimated as a call.

## One transaction per certificate vs. one Merkle root per batch

The single-issue column is 98,928 gas × n (the measured mean above).

| Certificates (n) | n × `issue` | `issueBatch` | Batch gas per certificate | Saving | Proof length | `verifyBatchEntry` gas (call) |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 98,928 | 71,828 | 71,828.0 | 27.39% | 0 | 34,096 |
| 10 | 989,280 | 71,828 | 7,182.8 | 92.74% | 4 | 37,126 |
| 100 | 9,892,800 | 71,828 | 718.3 | 99.27% | 7 | 39,411 |
| 1,000 | 98,928,000 | 71,840 | 71.8 | 99.93% | 10 | 41,682 |
| 10,000 | 989,280,000 | 71,840 | 7.2 | 99.99% | 14 | 44,701 |

A batch costs the same whatever its size, because only the 32-byte root is stored. The price is moved elsewhere:

* each certificate needs its receipt (Merkle proof) to be verified; it cannot be found from the document hash alone;
* proofs grow with log2(n), so verification calls get slightly more expensive, but verification is a free read;
* entries cannot be superseded one by one; they can only be revoked (`revokeBatchEntry`) and reissued.
