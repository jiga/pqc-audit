# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/openssh/openssh-portable @ 7eb0ba1cbe23`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **14/100** | 6 | 17 | 1 | 18 | 8 | 30.9 person-weeks |

## Summary

OpenSSH already uses post-quantum key exchange by default: mlkem768x25519-sha256 (ML-KEM-768, the NIST FIPS 203 standard, combined with classical X25519) comes first in both the client and the server lists, and sntrup761x25519 second. Readiness under the NIST profile is still 14/100, because most of OpenSSH's public-key code is authentication, and that is still classical: host, user and certificate keys, FIDO security keys, PKCS#11 tokens and the developers' commit-signing keys all use Ed25519, ECDSA or RSA. The one act-now item is the classical fallback: a peer that supports neither post-quantum method gets curve25519, ECDH or, on the client side, finite-field Diffie-Hellman, and traffic recorded from those sessions could be decrypted by a future quantum computer. Post-quantum authentication is available but not yet preferred: ssh-keygen -A and sshd already create and load an ML-DSA-44 + Ed25519 host key, yet it comes last in the default order and its format follows an Internet-Draft. Security keys cannot follow in software: FIDO authenticators offer only P-256 and Ed25519, so moving them needs new hardware. Under CNSA 2.0, which applies to US national security systems, none of the defaults qualify: OpenSSH has no ML-KEM-1024 key exchange, and its ML-DSA key is ML-DSA-44 rather than ML-DSA-87. Decisions to take: the fallback rate, measured with the existing non-post-quantum warning, at which classical key exchange leaves the defaults; when ML-DSA-44 + Ed25519 moves ahead of Ed25519 and becomes ssh-keygen's default; and whether to add CNSA-grade methods for national-security users. This is a migration plan, not a vulnerability report: the effort figures cover this repository only, and the deployed base of older clients and servers is the long pole.

**What is at risk.** Symmetric encryption at AES-256 and SHA-2/SHA-3 hashing are not at risk from quantum computers. The exposure is in public-key cryptography: key exchange, where recorded traffic can be decrypted later, and long-lived signatures and trust anchors (CAs, code and firmware signing, SSH keys).

## Top risks

- **P0** SSH key exchange (classical) named in code (6 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** libsodium X25519 (box/kx) (4 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** SSH key exchange (classical) named in code (4 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** OpenSSL EC key for ECDH (4 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** OpenSSL finite-field DH (4 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** OpenSSL ECDH (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P1** SSH key exchange (classical) named in code (8 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-12-03
- **P1** libsodium Ed25519 signature (12 locations) (`host-and-user-keys`), OpenSSH developers (keys and authentication), target 2027-12-03
- **P1** OpenSSL Curve25519/448 key (6 locations) (`host-and-user-keys`), OpenSSH developers (keys and authentication), target 2027-12-03
- **P1** OpenPGP signature (RSA, SHA-512) (`commit-signing`), OpenSSH developers (commit signing), target 2027-12-03

## Decisions needed

1. Authorise change windows for the 6 P0 issue(s) in the next 90 days.
2. Approve the programme: about 30.9 person-weeks, with owners named for each workstream and tier targets as plan dates.
3. Commission an inventory of hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report covers code, configuration and any infrastructure scanned, not vendor equipment.
4. Review and sign the 2 accepted-risk POA&M entries.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

Full detail: `executive.html` / `engineering.html` / `PQC_REMEDIATION_PLAN.md`.
