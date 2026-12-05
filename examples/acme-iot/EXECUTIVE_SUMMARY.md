# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `acme-iot`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **0/100** | 5 | 4 | 1 | 0 | 4 | 33.0 person-weeks |

## Summary

**Fictional example.** Acme IoT operates 10000 synthetic devices across three cohorts. The audit uses declared context and source fixtures. The comparison changes only component upgradeability. Two-year firmware and vendor assumptions raise migration pressure. Four-year board replacement also raises that pressure. The 2030 quantum-computer horizon is a scenario assumption.

- Approve firmware qualification and staged rollout within 90 days.
- Require a radio vendor roadmap with release and certification dates within 90 days.
- Fund replacement of the ROM-bound cohort before the 2030 milestone.
- Require measurements for RAM, flash, handshake size, energy and OTA slots before hardware decisions.
- Record a certificate and key rotation rehearsal by 2027-03-03. This example contains no rehearsal evidence.

Readiness reflects only observed and declared cryptography. The scanner does not validate boot behavior, key custody or vendor promises. Effort values are rule estimates in person-weeks. They do not estimate the cost of 10000 device replacements.

**What is at risk.** A quantum computer does not break AES-256, SHA-2 or SHA-3. It breaks public-key cryptography. The first risk is key exchange. An attacker can record traffic today and decrypt it later. The second risk is signatures and trust anchors that stay in use for years. Examples are CA certificates, code-signing keys, firmware-signing keys and SSH keys.

## Top risks

- **P0** mbed TLS classical primitive (`legacy-controller`), Hardware lifecycle team, target 2027-03-03
- **P0** Example Devices S1 OTA verification (firmware) - ECDSA P-256 signature (`asset:s1-ota-verifier`), Firmware release team, target 2027-03-03
- **P0** mbed TLS classical primitive (`sensor-telemetry`), Sensor firmware team, target 2027-03-03
- **P0** Example Radio R2 radio transport (network-device) - ECDH (`asset:r2-radio-session`), Radio supplier management, target 2027-03-03
- **P0** mbed TLS classical primitive (`vendor-radio`), Radio supplier management, target 2027-03-03
- **P1** Example Devices L0 immutable boot root (firmware) - RSA-2048 signature (`asset:l0-rom-root`), Boot trust team, target 2027-12-03
- **P1** mbed TLS classical primitive (`signed-ota`), Firmware release team, target 2027-12-03
- **P1** mbed TLS classical primitive (`device-identity`), Device identity team, target 2027-12-03
- **P1** Example Devices S1 device identity (identity) - ECDSA P-256 signature (`asset:s1-device-identity`), Device identity team, target 2027-12-03
- **P2** Example Radio R2 module firmware trust (firmware) - crypto unknown (`asset:r2-radio-firmware`), Radio supplier management, target 2027-03-03

## Decisions needed

1. Approve change windows for the 5 P0 issues in the next 90 days.
2. Approve the program of about 33.0 person-weeks. Name an owner for each workstream.
3. Add support for FIPS 203 and FIPS 204 to procurement and renewals now. That is ML-KEM, ML-DSA and hybrid TLS key exchange.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.
