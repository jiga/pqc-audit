# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/mastodon/mastodon @ b9f92659ee91`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **58/100** | 0 | 3 | 0 | 10 | 0 | 6.0 person-weeks |

## Summary

Mastodon signs its server-to-server (federation) traffic with one RSA-2048 key for each account, and it encrypts Web Push notifications with elliptic-curve key exchange on P-256. Neither method is post-quantum, so readiness under the NIST profile is 58/100. No issue needs action within 90 days, and three issues are due within 12 months. Web Push notifications pass through third-party push services, such as those of browser vendors, but each subscription has a secret that these services never see. Thus an attacker who only records the notifications cannot read them, even with a future quantum computer. Each notification still carries the app's access token, which does not expire, and up to 140 characters of the post, also for private mentions.

- Ship a minimal push payload without the token, as defense in depth. Mastodon can do this alone, because its web client already gets the content over TLS. The payload can shrink to a notification ID after the client keeps its own token.
- Fund keys and signing with ML-DSA-44 (a NIST post-quantum signature standard) for local accounts, next to RSA. Mastodon already verifies ML-DSA-44 from other servers, on signed activities and on signed requests. It does not yet create ML-DSA keys or sign with them for its own accounts.
- Change the manual key-rotation command into routine rotation.
- The move of account signatures to ML-DSA is a multi-year effort for the ecosystem, because other fediverse software must verify them. The effort numbers (about 3.5 person-weeks for P1) cover this repository only and are planning estimates.

**What is at risk.** A quantum computer does not break AES-256, SHA-2 or SHA-3. It breaks public-key cryptography. The first risk is key exchange. An attacker can record traffic today and decrypt it later. The second risk is signatures and trust anchors that stay in use for years. Examples are CA certificates, code-signing keys, firmware-signing keys and SSH keys.

## Top risks

- **P1** Web Push payload encryption (RFC 8291, ECDH P-256) (3 locations) (`web-push`), Mastodon notifications maintainers (depends on browsers and push services), target 2027-12-03
- **P1** Ruby OpenSSL RSA (5 locations) (`federation-signatures`), Mastodon federation maintainers (with the wider fediverse), target 2027-12-03
- **P1** Ruby OpenSSL PKey (generic API) (`fasp-experimental`), Mastodon maintainers (FASP, experimental), target 2027-12-03
- **P3** Ruby OpenSSL RSA (`spec`), Application engineering, target 2027-03-03
- **P3** Private key committed to repository (RSA) (2 locations) (`spec`), Security engineering, target 2027-03-03
- **P3** Public key (RSA) (4 locations) (`spec`), Application engineering, target 2030-12-31
- **P3** Ruby OpenSSL PKey (generic API) (3 locations) (`spec`), Application engineering, target 2030-12-31
- **P3** Private key committed to repository (EdDSA) (`spec`), Security engineering, target 2027-03-03
- **P3** Ruby OpenSSL EC (2 locations) (`spec`), Application engineering, target 2030-12-31
- **P3** Web Push VAPID key (RFC 8292, ES256) (2 locations) (`dev-and-test-tooling`), Mastodon maintainers (development and CI setup), target 2030-12-31

## Decisions needed

1. Approve the program of about 6.0 person-weeks. Name an owner for each workstream.
2. Start an inventory of the hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report does not cover them.
3. Review and sign the 1 accepted-risk entry in the POA&M.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.
