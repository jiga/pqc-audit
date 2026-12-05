# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `acme-payments`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **6/100** | 9 | 17 | 8 | 1 | 13 | 24.2 person-weeks |

## Summary

**Fictional example.** Acme Payments is an invented card-payments company, and each account, host, key and certificate in this report is synthetic. The example is not affiliated with Amazon Web Services. The audit read one AWS account through read-only collectors, probed its TLS endpoints and scanned a small application repository. Readiness under the NIST profile is 6/100. Two parts are already post-quantum: the checkout load balancer, which negotiates the X25519MLKEM768 hybrid, and a pilot ML-DSA-65 key for receipt signing. Five of the nine P0 issues are in settlement, which has the most data that an attacker can record today and decrypt later.

- Approve the TLS policy changes for the merchant portal listener and the settlement listener by 2027-03-03. These listeners still accept TLS 1.0 and 1.1. Tell the merchants and the banks that still use old TLS versions.
- Open talks with the acquiring banks by 2027-03-03 about a hybrid ML-KEM key wrap for settlement files. Card data that must stay secret for seven years goes to the banks in files, and RSA wraps the file keys.
- Ask the banks in the same talks when their gateways will offer post-quantum key exchange. Settlement files go over a listener without TLS 1.3. The banks' gateways decide when that can change, so the migration takes their lead time and Acme's.
- Fund an nginx build with OpenSSL 3.5 for the terminal gateway by 2027-03-03. The gateway pins classical key-exchange groups.
- Start to plan the post-quantum terminal root with the terminal vendor by 2027-03-03. Terminals in shops trust the Terminal Root CA for about ten years. This CA needs a post-quantum successor before the next terminal generation ships.
- Ask the public CA that issues the checkout certificate for its ML-DSA roadmap. This last P0 issue is a request, not a migration.
- The effort for P0 and P1 is about 20 person-weeks. This number is a planning estimate.

**What is at risk.** A quantum computer does not break AES-256, SHA-2 or SHA-3. It breaks public-key cryptography. The first risk is key exchange. An attacker can record traffic today and decrypt it later. The second risk is signatures and trust anchors that stay in use for years. Examples are CA certificates, code-signing keys, firmware-signing keys and SSH keys.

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

1. Approve change windows for the 9 P0 issues in the next 90 days.
2. Approve the program of about 24.2 person-weeks. Name an owner for each workstream.
3. Start an inventory of the hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report does not cover them.
4. Fund the ML-DSA PKI: HSM firmware, new CAs and trust-store distribution. It has the longest lead time.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.
