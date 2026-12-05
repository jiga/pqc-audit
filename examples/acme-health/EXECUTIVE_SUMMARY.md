# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `acme-health`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **8/100** | 6 | 19 | 6 | 4 | 14 | 26.1 person-weeks |

## Summary

**Fictional example.** Acme Health is an invented healthcare company, and the example is not affiliated with Google. Each project, cluster, host, key and certificate in this report is synthetic. The audit read one Google Cloud project and its GKE cluster through read-only collectors, probed their TLS endpoints and scanned a small application repository. Readiness under the NIST profile is 8/100, and six issues are P0. Patient records must stay confidential for 25 years or more, so the main risk is that an attacker copies data today and decrypts it later (harvest-now-decrypt-later).

- Approve the field-encryption change by 2027-03-03. It is the most urgent item, and this review raised it to P0. RSA wraps the data key of each record, and the wrapped key stays next to the record. An attacker can copy the database or a backup today and open it after a quantum computer breaks RSA.
- Approve the re-wrap batch by the same date. The change wraps new keys with a symmetric KMS key, so new records are safe at once. The batch then re-wraps the existing keys. The records need no re-encryption.
- Attach the modern TLS policy to the FHIR load balancer by 2027-03-03. After you ask each laboratory, retire the legacy laboratory policy by the same date. The FHIR API and the laboratory feed still accept TLS 1.0.
- Remove the 2023 curve pin in the laboratory client by 2027-03-03. The client pins classical key exchange, and the laboratory proxy offers only classical key exchange. Thus results from partner laboratories travel without the hybrid that the patient portal and the FHIR API already negotiate. The laboratories' TLS stacks decide how fast the laboratory feed can change.
- Send the CA vendors one request that also covers the portal and laboratory chains. Plan the replacement of the internal CA, which is valid until 2035. These actions are for the sixth P0 issue, the certificate chains of the FHIR API from a public CA and from the company's internal CA.
- Later, plan an ML-DSA internal CA and ML-DSA consent signatures. This project's audit-log key is already ML-DSA-65.
- The effort for P0 and P1 is about 21 person-weeks. These numbers are planning estimates.

**What is at risk.** A quantum computer does not break AES-256, SHA-2 or SHA-3. It breaks public-key cryptography. The first risk is key exchange. An attacker can record traffic today and decrypt it later. The second risk is signatures and trust anchors that stay in use for years. Examples are CA certificates, code-signing keys, firmware-signing keys and SSH keys.

## Top risks

- **P0** Load balancer uses the default SSL policy (COMPATIBLE, TLS 1.0+) (`fhir-api`), Interoperability team, target 2027-03-03
- **P0** Minimum TLS version allows legacy protocols (`lab-results-feed`), Lab integrations team, target 2027-03-03
- **P0** CA certificate with RSA key (2 locations) (`fhir-api`), Interoperability team, target 2027-03-03
- **P0** tls.Config CurvePreferences (`lab-results-feed`), Lab integrations team, target 2027-03-03
- **P0** Endpoint offers only classical key exchange (2 locations) (`lab-results-feed`), Lab integrations team, target 2027-03-03
- **P0** crypto/rsa encryption (`records-encryption`), Records platform team, target 2027-03-03
- **P1** CA certificate with RSA key (`gke-platform`), Platform team, target 2027-12-03
- **P1** CA certificate with ECDSA key (`patient-portal`), Patient experience team, target 2027-12-03
- **P1** CA certificate with RSA key (`patient-portal`), Patient experience team, target 2027-12-03
- **P1** CA certificate with RSA key (`lab-results-feed`), Lab integrations team, target 2027-12-03

## Decisions needed

1. Approve change windows for the 6 P0 issues in the next 90 days.
2. Approve the program of about 26.1 person-weeks. Name an owner for each workstream.
3. Start an inventory of the hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report does not cover them.
4. Fund the ML-DSA PKI: HSM firmware, new CAs and trust-store distribution. It has the longest lead time.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.
