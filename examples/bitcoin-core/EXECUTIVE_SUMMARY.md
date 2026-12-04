# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/bitcoin/bitcoin @ 2f3f6397bb92`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **0/100** | 1 | 6 | 0 | 13 | 1 | 11.2 person-weeks |

## Summary

Bitcoin Core's public-key cryptography rests on one elliptic curve, secp256k1: signatures (ECDSA, BIP-340 Schnorr, MuSig2) and the BIP324 encrypted peer-to-peer transport. Tor and I2P identities add Ed25519. None of it is post-quantum yet, so readiness under the NIST profile is 0/100. The one act-now item is the BIP324 key exchange: transport traffic recorded today could be decrypted by a future quantum computer, which would expose transaction-relay privacy (which node sent what), not keys or funds. The larger long-term risk is forged signatures on coins whose public keys are already on-chain. That cannot be fixed in this repository alone: it needs a consensus change. BIP-360 (Pay-to-Merkle-Root) is a draft that removes Taproot's key-path spend, and post-quantum signatures would need a later BIP. Wallet keys are hierarchical (BIP-32), so an extended public key is the unit of exposure: an xpub and one broken key under it give every non-hardened key below, including addresses never used. Decisions to take: start a BIP for a hybrid ML-KEM + ECDH transport handshake, publish how many coins sit in key-exposed outputs, and keep the May 2027 code-signing renewal on RSA-3072 or stronger in an HSM. The effort figures cover code in this repository only; ecosystem coordination is the long pole.

**What is at risk.** Symmetric encryption at AES-256 and SHA-2/SHA-3 hashing are not at risk from quantum computers. The exposure is in public-key cryptography: key exchange, where recorded traffic can be decrypted later, and long-lived signatures and trust anchors (CAs, code and firmware signing, SSH keys).

## Top risks

- **P0** libsecp256k1 ECDH (`keys-signatures-transport`), P2P transport maintainers (BIP324), target 2027-03-03
- **P1** libsecp256k1 ECDSA (7 locations) (`keys-signatures-transport`), Bitcoin protocol (BIP process) / libsecp256k1 maintainers, target 2027-12-03
- **P1** libsecp256k1 Schnorr (BIP-340 / MuSig2) (6 locations) (`keys-signatures-transport`), Bitcoin protocol (BIP process) / libsecp256k1 maintainers, target 2027-12-03
- **P1** libsecp256k1 additive key tweak (BIP-32 child derivation) (2 locations) (`keys-signatures-transport`), Wallet maintainers, target 2027-12-03
- **P1** Certificate with RSA key (`release-signing`), Release maintainers, target 2027-12-03
- **P1** Tor v3 onion service key (Ed25519) (2 locations) (`anonymity-networks`), P2P maintainers (depends on Tor), target 2027-12-03
- **P1** I2P destination key (Ed25519) (2 locations) (`anonymity-networks`), P2P maintainers (depends on I2P), target 2027-12-03
- **P3** Extended public key (BIP-32 xpub) (16 locations) (`test`), Wallet / custody engineering, target 2030-12-31
- **P3** Extended private key committed to repository (BIP-32) (`keys-signatures-transport`), Bitcoin protocol (BIP process) / libsecp256k1 maintainers, target 2027-03-03
- **P3** BIP-32 derivation path (secp256k1 HD wallet) (41 locations) (`test`), Wallet / custody engineering, target 2030-12-31

## Decisions needed

1. Authorise change windows for the 1 P0 issue(s) in the next 90 days.
2. Approve the programme: about 11.2 person-weeks, with owners named for each workstream and tier targets as plan dates.
3. Commission an inventory of hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report covers code, configuration and any infrastructure scanned, not vendor equipment.
4. Automate certificate issuance with short lifetimes so every certificate can be replaced by a renewal, and move private PKI to ML-DSA. Public CAs do not issue ML-DSA TLS certificates yet, and a larger classical key adds no quantum resistance.
5. Review and sign the 1 accepted-risk POA&M entries.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

Full detail: `executive.html` / `engineering.html` / `PQC_REMEDIATION_PLAN.md`.
