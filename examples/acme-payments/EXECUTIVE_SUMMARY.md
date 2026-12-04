# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `acme-payments`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **6/100** | 9 | 17 | 8 | 1 | 13 | 24.2 person-weeks |

## Summary

**Fictional example.** Acme Payments is an invented card-payments company. Every account, host, key and certificate in this report is synthetic, and the example is not affiliated with Amazon Web Services. The audit read one AWS account through read-only collectors, probed its TLS endpoints and scanned a small application repository. Readiness under the NIST profile is 6/100.

Two things are already post-quantum: the checkout load balancer negotiates the X25519MLKEM768 hybrid, and a pilot ML-DSA-65 receipt-signing key exists. There are nine P0 issues, and five of them are settlement, the largest harvest-now, decrypt-later exposure. Card data that must stay secret for seven years travels to acquiring banks over a listener without TLS 1.3, inside files whose keys are wrapped with RSA. The banks' gateways decide when that can change, so the migration takes their lead time as well as Acme's. The merchant portal and the settlement listener still accept TLS 1.0 and 1.1. On the terminal side, the gateway pins classical key-exchange groups, and the Terminal Root CA, which terminals in shops trust for about ten years, needs a post-quantum successor before the next terminal generation ships. The last P0 is a request, not a migration: ask the public CA behind checkout for its ML-DSA roadmap.

Decisions to take by 2027-03-03: approve the TLS policy changes for the portal and settlement listeners and tell the merchants and banks still on old TLS versions; fund an nginx build with OpenSSL 3.5 for the terminal gateway; open talks with the acquiring banks on a hybrid ML-KEM key wrap for settlement files and on when their gateways will offer post-quantum key exchange; start planning the post-quantum terminal root with the terminal vendor. Effort is about 20 person-weeks for P0 and P1. These are planning estimates.

**What is at risk.** Symmetric encryption at AES-256 and SHA-2/SHA-3 hashing are not at risk from quantum computers. The exposure is in public-key cryptography: key exchange, where recorded traffic can be decrypted later, and long-lived signatures and trust anchors (CAs, code and firmware signing, SSH keys).

## Top risks

- **P0** ELB policy allows legacy TLS (`settlement`), Settlement engineering, target 2027-03-03
- **P0** TLS key-exchange groups (`terminal-pki`), Terminal security team, target 2027-03-03
- **P0** ELB policy allows legacy TLS (`merchant-portal`), Merchant experience team, target 2027-03-03
- **P0** ELB TLS policy without post-quantum key exchange (`settlement`), Settlement engineering, target 2027-03-03
- **P0** RSA encryption / key transport (`settlement`), Settlement engineering, target 2027-03-03
- **P0** TLS 1.3 not accepted (TLS 1.2 or lower only) (`settlement`), Settlement engineering, target 2027-03-03
- **P0** CA certificate with ECDSA key (`checkout`), Checkout platform team, target 2027-03-03
- **P0** CA certificate with RSA key (`settlement`), Settlement engineering, target 2027-03-03
- **P0** Private CA Acme Payments Terminal Root CA key (ECDSA) (`terminal-pki`), Terminal security team, target 2027-03-03
- **P1** CA certificate with RSA key (`merchant-portal`), Merchant experience team, target 2027-12-03

## Decisions needed

1. Authorise change windows for the 9 P0 issue(s) in the next 90 days.
2. Approve the programme: about 24.2 person-weeks, with owners named for each workstream and tier targets as plan dates.
3. Commission an inventory of hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report covers code, configuration and any infrastructure scanned, not vendor equipment.
4. Fund the post-quantum PKI (ML-DSA-capable HSM firmware, new root and issuing CA, trust-store distribution). It is the longest lead-time item.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

Full detail: `executive.html` / `engineering.html` / `PQC_REMEDIATION_PLAN.md`.
