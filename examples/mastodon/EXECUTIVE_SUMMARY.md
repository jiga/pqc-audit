# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/mastodon/mastodon @ b9f92659ee91`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **58/100** | 0 | 3 | 0 | 10 | 0 | 6.0 person-weeks |

## Summary

Mastodon signs its server-to-server (federation) traffic with one RSA-2048 key per account, and it encrypts Web Push notifications with elliptic-curve key exchange on P-256. Neither is post-quantum, so readiness under the NIST profile is 58/100. Mastodon already verifies ML-DSA-44 (a NIST post-quantum signature standard) from other servers, on signed activities and on signed requests, but it does not yet create ML-DSA keys or sign with them for its own accounts. Nothing needs action within 90 days; three issues are due within 12 months. Web Push notifications pass through third-party push services, such as those run by browser vendors, but recording them is not enough to read them, even with a future quantum computer: each subscription also has a secret that the push service never sees. Each notification still carries the app's access token, which does not expire, and up to 140 characters of the post, including private mentions, so a smaller payload is worth doing as defence in depth. Mastodon can do that on its own: its web client already fetches the content over TLS, so the payload could shrink to a notification ID once the client keeps its own token. Moving account signatures to ML-DSA needs other fediverse software to verify them, so it is a multi-year ecosystem effort. Decisions to take: ship a minimal push payload without the token, fund ML-DSA-44 keys and signing for local accounts next to RSA, and turn the manual key-rotation command into routine rotation; the effort figures (about 3.5 person-weeks for P1) cover this repository only and are planning estimates.

**What is at risk.** Symmetric encryption at AES-256 and SHA-2/SHA-3 hashing are not at risk from quantum computers. The exposure is in public-key cryptography: key exchange, where recorded traffic can be decrypted later, and long-lived signatures and trust anchors (CAs, code and firmware signing, SSH keys).

## Top risks

- **P1** Web Push payload encryption (RFC 8291, ECDH P-256) (3 locations) (`web-push`), Mastodon notifications maintainers (depends on browsers and push services), target 2027-12-03
- **P1** Ruby OpenSSL RSA (5 locations) (`federation-signatures`), Mastodon federation maintainers (with the wider fediverse), target 2027-12-03
- **P1** Web Push VAPID key (RFC 8292, ES256) (2 locations) (`web-push`), Mastodon notifications maintainers (depends on browsers and push services), target 2027-12-03
- **P1** Ruby OpenSSL PKey (generic API) (`fasp-experimental`), Mastodon maintainers (FASP, experimental), target 2027-12-03
- **P3** Ruby OpenSSL RSA (`spec`), Application engineering, target 2027-03-03
- **P3** Private key committed to repository (RSA) (2 locations) (`spec`), Security engineering, target 2027-03-03
- **P3** Public key (RSA) (4 locations) (`spec`), Application engineering, target 2030-12-31
- **P3** Ruby OpenSSL PKey (generic API) (3 locations) (`spec`), Application engineering, target 2030-12-31
- **P3** Private key committed to repository (EdDSA) (`spec`), Security engineering, target 2027-03-03
- **P3** Ruby OpenSSL EC (2 locations) (`spec`), Application engineering, target 2030-12-31

## Decisions needed

1. Approve the programme: about 6.0 person-weeks, with owners named for each workstream and tier targets as plan dates.
2. Commission an inventory of hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report covers code, configuration and any infrastructure scanned, not vendor equipment.
3. Review and sign the 1 accepted-risk POA&M entries.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

Full detail: `executive.html` / `engineering.html` / `PQC_REMEDIATION_PLAN.md`.
