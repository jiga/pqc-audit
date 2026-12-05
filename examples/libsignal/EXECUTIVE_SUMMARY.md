# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/signalapp/libsignal @ b248c7c0fff7`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **42/100** | 3 | 4 | 1 | 3 | 4 | 12.1 person-weeks |

## Summary

libsignal already protects message content against a future quantum computer. Each new session mixes X25519 with a post-quantum key encapsulation (PQXDH), and libsignal refuses the older setup without it (X3DH). A second post-quantum ratchet (SPQR) feeds each message key. Readiness under the NIST profile is still 42/100. The three P0 issues (due by 2027-03-03) are key exchanges that protect metadata and service traffic: sealed-sender envelopes, server TLS and the HSM enclave client. An attacker can record that traffic today and decrypt it when a quantum computer exists.

- New prekeys default to Kyber1024, the pre-standard draft of ML-KEM (the NIST standard for key exchange). The standard ML-KEM-1024 is in the code but off by default. Schedule the switch of new prekeys to ML-KEM-1024.
- Sealed-sender envelopes hide who sent a message, and they use X25519 alone. Fund a hybrid sealed-sender design.
- libsignal's TLS connections to Signal's servers offer no post-quantum group. Add a hybrid ML-KEM group to server TLS when the chat server supports it.
- The HSM enclave client uses a classical-only handshake. Move that handshake to the hybrid pattern that the SGX and Nitro enclave clients use.
- Identity keys, prekey signatures, key-transparency signatures and the pinned server and enclave roots are all classical. That is a future forgery risk, not a risk to recorded traffic. Start the post-quantum identity-key design now, because it affects each client and safety numbers.
- Roots that Google, AWS, AMD and Intel own move only when those vendors move them. The effort of about 12.1 person-weeks covers code in this repository only.

**What is at risk.** A quantum computer does not break AES-256, SHA-2 or SHA-3. It breaks public-key cryptography. The first risk is key exchange. An attacker can record traffic today and decrypt it later. The second risk is signatures and trust anchors that stay in use for years. Examples are CA certificates, code-signing keys, firmware-signing keys and SSH keys.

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

1. Approve change windows for the 3 P0 issues in the next 90 days.
2. Approve the program of about 12.1 person-weeks. Name an owner for each workstream.
3. Start an inventory of the hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report does not cover them.
4. Fund the ML-DSA PKI: HSM firmware, new CAs and trust-store distribution. It has the longest lead time.
5. Add support for FIPS 203 and FIPS 204 to procurement and renewals now. That is ML-KEM, ML-DSA and hybrid TLS key exchange.
6. Review and sign the 5 accepted-risk entries in the POA&M.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.
