# Threat model

This document states what CertLedger is meant to guarantee, who it trusts, and where those
guarantees stop. It follows the structure assets → actors → threats → residual risk.

## What the system claims

> If the verifier shows **Valid** for a file, then an address that the accreditation authority had
> accredited registered the SHA-256 of exactly these bytes. Since then, neither that issuer nor the
> authority has revoked it, the issuer has not superseded it, and its expiry date has not passed.

Everything below either supports that sentence or marks one of its limits.

## Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Registry state (hashes, issuers, statuses) | Contract storage | The source of truth for every verification |
| Admin key | The accreditation authority | Decides who may issue; can revoke anything |
| Issuer keys | Each lab or certification body | Can register and revoke that issuer's certificates |
| Certificate files | The holder | The thing being verified; never on chain |
| Batch receipts (Merkle proofs) | Shipped with each document | Needed to verify batch-issued certificates |
| Verifier page and RPC endpoint | Static hosting plus a node provider | What the relying party actually sees |

## Actors and trust assumptions

* **Accreditation authority (admin).** Trusted to accredit only real, competent issuers. The contract
  enforces *who* the authority accredited. It cannot know whether that choice was wise.
* **Issuers.** Trusted for the certificates they issue, and nothing more. The contract stops an
  issuer from revoking or superseding another issuer's certificates.
* **Relying parties.** Anyone checking a document. They trust the verifier page they open and the
  RPC endpoint it reads from.
* **Attackers.** Anyone without a role. They can send any transaction, craft any file, link or QR
  code, and watch the public mempool.

## Threats and mitigations

### T1. Outsider registers or revokes certificates
*Mitigation:* every state-changing function needs `ISSUER_ROLE` or `DEFAULT_ADMIN_ROLE`, and
revocation also checks that the caller issued the certificate. Fuzz tests try random callers
against every entry point. The invariant suite interleaves attacker calls with legitimate activity:
128 random sequences of 64 calls locally, and 256 sequences of 128 calls in CI. It asserts that
no attacker call ever succeeds (`invariant_AttackerNeverSucceeds`).

### T2. Forged or altered document
A file whose bytes differ in any way hashes to an unrelated value and verifies as *Not
registered*. The demo includes `CAL-2026-0001-edited.pdf`, which differs from the genuine file in
a single digit.

*Limit:* the same strictness rejects harmless changes too. Re-saving, printing and scanning, or
signing a PDF again all produce *Not registered*. Relying parties need the original file. This is
also why the page says it proves nothing about printed copies.

### T3. Misleading QR code or verification link
A QR code is not a security feature: anyone can copy a genuine code onto a forged document.
*Mitigations:*
* The verifier always queries **its own configured registry**. Parameters from a link or code
  never choose the contract or the network.
* With a link alone, the page says *Registry record only* and asks for the file. A file that does
  not match the link's fingerprint is reported as *Does not match*.
* Link parameters sit in the URL fragment, so they never reach web server logs.
* *Residual:* a convincing look-alike verifier site on another domain is a phishing problem this
  system cannot solve. Relying parties should reach the verifier through a known address, not
  through the code printed on the document itself.

### T4. Issuer key compromise
The attacker can issue certificates under the issuer's name and revoke its genuine ones.
*Mitigations:*
* The admin calls `removeIssuer` at once. From then on the key can do nothing, and verifiers show
  *accreditation withdrawn* next to every certificate from that issuer.
* The admin can `revoke` / `revokeBatch` the certificates registered after the compromise. The
  `CertificateIssued` events give the exact list and the blocks they were registered in.
* *Residual:* certificates the attacker revoked stay revoked, because revocation is deliberately
  permanent. The issuer must reissue them with new IDs. Issuers should keep keys in hardware
  wallets or a multisig, not in `CERTLEDGER_PRIVATE_KEY`. The CLI supports encrypted keystores
  for this reason.

### T5. Rogue (accredited but dishonest) issuer
* **Claiming another lab's certificate.** A rogue issuer can register the hash of a document that
  another lab produced. Verifiers then show the *rogue* issuer's name, which does not match the lab
  named inside the document, so a careful reader sees the conflict. The page shows the issuer's
  registered name prominently for this reason.
* **Hash squatting / front-running.** By watching the mempool, a rogue issuer can register a
  genuine lab's document hash first. The genuine `issue` then fails with `HashAlreadyRegistered`.
  *Mitigation:* the admin removes the rogue issuer and revokes the squatted entry. The genuine lab
  re-issues a copy that differs in any byte (for example a new issue timestamp). *Residual:* that
  one document hash stays tied to the rogue entry, which shows as *Revoked*. A design that keys
  certificates by `(issuer, hash)` would remove this problem but would make lookup by hash
  ambiguous. This is noted as future work.
* **Issuing wrong content** (for example false measurement results). Out of scope: the chain
  attests to *who said it*, not *whether it is true*.

### T6. Admin key compromise
The most serious failure: the attacker can accredit itself.
*Mitigations:* `AccessControlDefaultAdminRules` allows exactly one admin, with a two-step, delayed
transfer (3 days by default on public networks), so a hijacked transfer is visible on chain before
it takes effect. The admin should be a multisig (for example a Safe), never a single hot key.
*Residual:* an attacker holding the current admin key can still accredit rogue issuers immediately.
Monitoring `IssuerAdded` events is the detection control.

### T7. Privacy leakage through hashes
Only hashes and hashed IDs are stored, but hashes are not encryption:
* **Certificate numbers** follow guessable patterns (`CAL-2026-0001`), so `keccak256(number)` can be
  brute-forced. Treat certificate numbers as public. Do not put names in them.
* **Document hashes** of low-entropy documents can be confirmed by guessing. If an attacker knows
  the template and can guess the variable fields (a customer's name, say), they can test guesses
  against the chain. *Mitigation:* issuers should include a random, unique value in every
  document (a serial number with enough entropy works). Under GDPR a hash of personal data may
  still be personal data, so this matters.
* **Revocation reasons** are public and permanent. Never put personal data in them.

### T8. Batch-specific issues
* **Second preimage** (an inner node presented as a leaf): leaves are hashed twice,
  `keccak256(keccak256(certId ‖ docHash))`, so they can never equal an inner node. There is a test
  for exactly this attack.
* **Lost receipt:** a batch certificate cannot be found by hash alone. If the holder loses the
  receipt, the issuer must provide it again. Issuers should archive receipts.
* **`count` is not verified.** The batch size is declared by the issuer and informational only.

### T9. Availability and network-level issues
* The verifier depends on a reachable RPC endpoint. A provider outage or censorship shows
  *Registry unavailable*, and never a false *Valid*.
* A malicious RPC endpoint could return false data. Relying parties with high stakes should use
  their own node or several providers. This is the standard light-client limitation.
* Reorganisations: a certificate issued moments ago might be dropped in a reorg. Verifiers needing
  certainty should wait for finality (about 13 minutes on Ethereum mainnet and Sepolia).
* Block timestamps can drift by a few seconds, which is irrelevant for expiry dates.

## What the chain does *not* prove

1. That the content of a certificate is correct or that the measurements were performed.
2. That the issuer was competent; only that the authority accredited it.
3. That the person presenting a certificate is its rightful holder.
4. When the calibration took place; only when the hash was registered.
5. Anything about paper copies, screenshots or re-exported files.
6. That the verifier page you are looking at is the genuine one (see T3).

## Out of scope for v0.1

* Verifying the XML digital signature inside DCC files (a planned stretch goal).
* Contract upgrades: the registry is deliberately not upgradeable. A new version means a new
  deployment, and old certificates stay verifiable against the old address.
* A formal audit. The test suite is not a substitute for one.
