# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `acme-health`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **8/100** | 6 | 19 | 6 | 4 | 14 | 26.1 person-weeks |

## Summary

**Fictional example.** Acme Health is an invented healthcare company. Every project, cluster, host, key and certificate in this report is synthetic, and the example is not affiliated with Google. The audit read one Google Cloud project and its GKE cluster through read-only collectors, probed the TLS endpoints they expose and scanned a small application repository. Readiness under the NIST profile is 8/100.

Patient records must stay confidential for 25 years or more, so harvest now, decrypt later is the main risk. The most urgent item, raised to P0 by this review, is how record fields are encrypted. Each record's data key is wrapped with RSA and stored next to the record, so a copy of the database or a backup taken today could be opened once RSA falls. Wrapping new keys with a symmetric KMS key closes that at once, and existing keys can then be re-wrapped without re-encrypting the records. The FHIR API and the laboratory feed still accept TLS 1.0, the laboratory client pins classical key exchange, and the laboratory proxy offers only classical key exchange. Results from partner laboratories therefore travel without the hybrid that the patient portal and the FHIR API already negotiate, and the laboratories' own TLS stacks decide how fast that can change. The sixth P0 issue is the FHIR API's certificate chains, from a public CA and from the company's own internal CA: they need one request to the CA vendors, which also covers the portal and laboratory chains, and a plan to replace the internal CA, which is valid until 2035.

Decisions to take by 2027-03-03: approve the field-encryption change and the re-wrap batch; attach the modern TLS policy to the FHIR load balancer, and retire the legacy laboratory policy after asking each laboratory; remove the 2023 curve pin in the laboratory client. Later: an ML-DSA internal CA, and ML-DSA consent signatures (this project's audit-log key is already ML-DSA-65). Effort is about 21 person-weeks for P0 and P1. These are planning estimates.

**What is at risk.** Symmetric encryption at AES-256 and SHA-2/SHA-3 hashing are not at risk from quantum computers. The exposure is in public-key cryptography: key exchange, where recorded traffic can be decrypted later, and long-lived signatures and trust anchors (CAs, code and firmware signing, SSH keys).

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

1. Authorise change windows for the 6 P0 issue(s) in the next 90 days.
2. Approve the programme: about 26.1 person-weeks, with owners named for each workstream and tier targets as plan dates.
3. Commission an inventory of hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report covers code, configuration and any infrastructure scanned, not vendor equipment.
4. Fund the post-quantum PKI (ML-DSA-capable HSM firmware, new root and issuing CA, trust-store distribution). It is the longest lead-time item.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

Full detail: `executive.html` / `engineering.html` / `PQC_REMEDIATION_PLAN.md`.
