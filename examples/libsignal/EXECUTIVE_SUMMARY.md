# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/signalapp/libsignal @ b248c7c0fff7`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **42/100** | 3 | 4 | 1 | 3 | 4 | 12.1 person-weeks |

## Summary

libsignal already protects message content against a future quantum computer. Every new session mixes X25519 with a post-quantum key encapsulation (PQXDH), the older setup without it (X3DH) is refused, and a second post-quantum ratchet (SPQR) feeds every message key. Readiness under the NIST profile is still 42/100. New prekeys default to Kyber1024, the pre-standard draft of ML-KEM (the NIST standard for key exchange); the standard ML-KEM-1024 is implemented but switched off by default. The act-now items are key exchange that protects metadata and service traffic: sealed-sender envelopes, which hide who sent a message, use X25519 alone; libsignal's TLS connections to Signal's servers offer no post-quantum group; and the HSM enclave client uses a classical-only handshake, unlike the SGX and Nitro enclave clients. Traffic recorded today could be decrypted once a quantum computer exists. Identity keys, prekey signatures, key-transparency signatures and the pinned server and enclave roots are all classical; that is a future forgery risk, not a risk to recorded traffic. Decisions to take: schedule the switch of new prekeys to ML-KEM-1024; add a hybrid ML-KEM group to server TLS once the chat server supports it, move the HSM enclave handshake to the hybrid pattern the other enclaves use, and fund a hybrid sealed-sender design; and start the post-quantum identity-key design now, because it touches every client and safety numbers. Roots owned by Google, AWS, AMD and Intel move only when those vendors do, and the effort figures cover code in this repository only.

**What is at risk.** Symmetric encryption at AES-256 and SHA-2/SHA-3 hashing are not at risk from quantum computers. The exposure is in public-key cryptography: key exchange, where recorded traffic can be decrypted later, and long-lived signatures and trust anchors (CAs, code and firmware signing, SSH keys).

## Top risks

- **P0** Rust X25519 (`messaging-protocol`), libsignal maintainers (protocol), target 2027-03-03
- **P0** TLS groups list (rust-openssl / boring) (`network-services`), libsignal-net maintainers / Signal server team, target 2027-03-03
- **P0** Noise protocol with classical DH only (25519) (`enclave-channels`), libsignal maintainers (enclave clients) / Signal server team, target 2027-03-03
- **P1** CA certificate with EdDSA key (`network-services`), libsignal-net maintainers / Signal server team, target 2027-12-03
- **P1** CA certificate with RSA key (`network-services`), libsignal-net maintainers / Signal server team, target 2027-12-03
- **P1** HPKE with classical DHKEM (X25519) (4 locations) (`hpke`), libsignal maintainers (crypto), target 2027-12-03
- **P1** Rust Ed25519 (4 locations) (`key-transparency`), libsignal maintainers (key transparency), target 2027-12-03
- **P2** Rust RSA (`device-transfer`), libsignal maintainers / app teams (device transfer), target 2030-12-31
- **P3** Pre-standard post-quantum algorithm (Kyber/Dilithium drafts, NTRU Prime) (76 locations) (`messaging-protocol`), libsignal maintainers (protocol), target 2030-12-31
- **P3** Pre-standard post-quantum algorithm (Kyber/Dilithium drafts, NTRU Prime) (3 locations) (`network-services`), libsignal-net maintainers, target 2030-12-31

## Decisions needed

1. Authorise change windows for the 3 P0 issue(s) in the next 90 days.
2. Approve the programme: about 12.1 person-weeks, with owners named for each workstream and tier targets as plan dates.
3. Commission an inventory of hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report covers code, configuration and any infrastructure scanned, not vendor equipment.
4. Fund the post-quantum PKI (ML-DSA-capable HSM firmware, new root and issuing CA, trust-store distribution). It is the longest lead-time item.
5. Add FIPS 203/204 support (ML-KEM, ML-DSA, hybrid TLS key exchange) to procurement and renewals now.
6. Review and sign the 5 accepted-risk POA&M entries.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

Full detail: `executive.html` / `engineering.html` / `PQC_REMEDIATION_PLAN.md`.
