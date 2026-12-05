# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/bitcoin/bitcoin @ 2f3f6397bb92`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **0/100** | 1 | 6 | 0 | 13 | 1 | 11.2 person-weeks |

## Summary

Bitcoin Core's public-key cryptography uses one elliptic curve, secp256k1, for signatures (ECDSA, BIP-340 Schnorr, MuSig2) and for the BIP324 encrypted peer-to-peer transport. Tor and I2P identities add Ed25519. None of it is post-quantum yet, so readiness under the NIST profile is 0/100. The one act-now item is the BIP324 key exchange, because a future quantum computer can decrypt transport traffic that an attacker records today. This exposes transaction-relay privacy (which node sent what), not keys or funds. The larger long-term risk is forged signatures on coins whose public keys are already on-chain.

- That risk needs a consensus change. This repository alone cannot fix it. BIP-360 (Pay-to-Merkle-Root) is a draft that removes the Taproot key-path spend, and post-quantum signatures need a later BIP.
- Wallet keys are hierarchical (BIP-32), so the unit of exposure is an extended public key (xpub). An attacker who holds a copy of an xpub and breaks its one key has each non-hardened private key under it. This includes addresses that were never used.
- Start a BIP for a hybrid transport handshake with ML-KEM and ECDH.
- Publish the number of coins in outputs that expose the public key.
- For the May 2027 code-signing renewal, keep RSA-3072 or stronger, with the key in an HSM.
- The effort numbers cover only the code in this repository. Ecosystem coordination takes the most time.

**What is at risk.** A quantum computer does not break AES-256, SHA-2 or SHA-3. It breaks public-key cryptography. The first risk is key exchange. An attacker can record traffic today and decrypt it later. The second risk is signatures and trust anchors that stay in use for years. Examples are CA certificates, code-signing keys, firmware-signing keys and SSH keys.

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

1. Approve change windows for the 1 P0 issue in the next 90 days.
2. Approve the program of about 11.2 person-weeks. Name an owner for each workstream.
3. Start an inventory of the hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report does not cover them.
4. Automate certificate issuance and use short lifetimes. Then a renewal can replace each certificate. Move the private PKI to ML-DSA. Public CAs do not issue ML-DSA TLS certificates yet. A larger classical key gives no protection against a quantum computer.
5. Review and sign the 1 accepted-risk entry in the POA&M.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.
