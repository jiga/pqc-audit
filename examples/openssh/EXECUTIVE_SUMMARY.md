# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/openssh/openssh-portable @ 7eb0ba1cbe23`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **15/100** | 6 | 17 | 1 | 18 | 8 | 30.7 person-weeks |

## Summary

OpenSSH already uses post-quantum key exchange by default. The method mlkem768x25519-sha256 (ML-KEM-768, the NIST FIPS 203 standard, combined with classical X25519) is first in the client list and the server list, and sntrup761x25519 is second. Readiness under the NIST profile is still 15/100, because most of the public-key code in OpenSSH is authentication, and that code is still classical. Host, user and certificate keys, FIDO security keys, PKCS#11 tokens and the developers' commit-signing keys all use Ed25519, ECDSA or RSA. The six P0 issues (due by 2027-03-03) are one problem, the classical fallback for a peer that supports neither post-quantum method. That peer gets curve25519, ECDH or, on the client side, finite-field Diffie-Hellman, and a future quantum computer can decrypt traffic recorded from those sessions.

- Decide the fallback rate at which classical key exchange leaves the defaults. Measure that rate with the existing non-post-quantum warning.
- Decide when ML-DSA-44 + Ed25519 moves ahead of Ed25519 and becomes the default of ssh-keygen. Post-quantum authentication is available, because ssh-keygen -A and sshd already create and load an ML-DSA-44 + Ed25519 host key. That key is last in the default order, so it is not yet preferred, and its format follows an Internet-Draft.
- Security keys cannot move with a software change. FIDO authenticators offer only P-256 and Ed25519, so the move needs new hardware.
- Decide whether to add CNSA-grade methods for national-security users. Under CNSA 2.0, which applies to US national security systems, no default qualifies. OpenSSH has no ML-KEM-1024 key exchange, and its ML-DSA key is ML-DSA-44 and not ML-DSA-87.
- This is a migration plan and not a vulnerability report. The effort of about 30.7 person-weeks covers this repository only. The deployed base of older clients and servers is the slowest part of the migration.

**What is at risk.** A quantum computer does not break AES-256, SHA-2 or SHA-3. It breaks public-key cryptography. The first risk is key exchange. An attacker can record traffic today and decrypt it later. The second risk is signatures and trust anchors that stay in use for years. Examples are CA certificates, code-signing keys, firmware-signing keys and SSH keys.

## Top risks

- **P0** SSH key exchange (classical) named in code (6 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** SSH key exchange (classical) named in code (4 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** OpenSSL EC key for ECDH (4 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** OpenSSL finite-field DH (4 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** libsodium X25519 (box/kx) (2 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P0** OpenSSL ECDH (`key-exchange`), OpenSSH developers (key exchange), target 2027-03-03
- **P1** OpenPGP signature (RSA, SHA-512) (`commit-signing`), OpenSSH developers (commit signing), target 2027-12-03
- **P1** SSH key exchange (classical) named in code (8 locations) (`key-exchange`), OpenSSH developers (key exchange), target 2027-12-03
- **P1** OpenSSL Curve25519/448 key (6 locations) (`host-and-user-keys`), OpenSSH developers (keys and authentication), target 2027-12-03
- **P1** SSH public key (sk-ecdsa-sha2-nistp256@openssh.com) (5 locations) (`commit-signing`), OpenSSH developers (commit signing), target 2027-12-03

## Decisions needed

1. Approve change windows for the 6 P0 issues in the next 90 days.
2. Approve the program of about 30.7 person-weeks. Name an owner for each workstream.
3. Start an inventory of the hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report does not cover them.
4. Review and sign the 2 accepted-risk entries in the POA&M.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.
