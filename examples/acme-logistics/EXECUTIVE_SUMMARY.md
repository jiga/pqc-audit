# PQC readiness - executive summary

**Executive Order 14412 (US federal HVAs & high-impact systems, contractors)** | as of 2026-12-03 | `acme-logistics`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **5/100** | 11 | 9 | 3 | 4 | 7 | 18.6 person-weeks |

## Summary

**Fictional example.** Acme Logistics is an invented freight company and federal contractor. Each subscription, host, key and certificate in this report is synthetic, and the example is not affiliated with Microsoft. The audit read one Azure subscription through read-only collectors, probed its TLS endpoints and scanned a small application repository against the EO 14412 profile. Readiness is 5/100, and eleven issues are P0. An attacker can record data today and decrypt it later in two places: the billing database and document storage account, and the carrier EDI gateway. Most of the company's data is short-lived, and the larger problems are weak settings that matter today and a federal deadline.

- By 2027-03-03, set a TLS 1.2 minimum on the billing database and the document storage account. Close their public access where possible. Both are open to public networks, still allow TLS 1.0 and hold data that stays secret for three years.
- By 2027-03-03, give the two carriers that still use TLS 1.1 a cutoff date. The carrier EDI gateway accepts TLS 1.0 and 1.1 in its App Gateway and in its own code. Four P0 issues are legacy TLS: the gateway, its code, the database and the storage account.
- By 2027-03-03, ask each carrier when its EDI software will support TLS 1.3 and hybrid key exchange. The carriers' software decides what the EDI gateway can negotiate, and two more P0 issues are its missing TLS 1.3 and post-quantum key exchange. The gateway data stays sensitive for two years, and the wait for the carriers adds two years, which goes past the 2030 planning year.
- By 2027-03-03, agree on a hybrid ML-KEM key wrap with the customs broker. One P0 issue is the customs manifests, where RSA wraps the keys for the broker.
- Send one request to the CA vendors. It covers the remaining four P0 issues, which are certificate chains from public CAs.
- The public website on Front Door is already post-quantum, because it negotiates the X25519MLKEM768 hybrid. The shipper portal on the same Front Door does not, because its domain has no TLS key-exchange policy. One setting fixes this.
- During 2027, decide how App Gateway endpoints get post-quantum key exchange before 2030. No App Gateway in this subscription negotiates it today.
- Under EO 14412, high-impact systems need post-quantum key exchange by 2030-12-31. CISA's CBOM guidance is due on 2027-03-19, and `cbom.cdx.json` from this audit is a first inventory for it.
- The effort is about 16 person-weeks for P0 and P1. These numbers are planning estimates.

**What is at risk.** A quantum computer does not break AES-256, SHA-2 or SHA-3. It breaks public-key cryptography. The first risk is key exchange. An attacker can record traffic today and decrypt it later. The second risk is signatures and trust anchors that stay in use for years. Examples are CA certificates, code-signing keys, firmware-signing keys and SSH keys.

## Top risks

- **P0** .NET legacy TLS protocol (`carrier-edi`), Carrier integrations team, target 2027-03-03
- **P0** App Gateway policy allows legacy TLS (`carrier-edi`), Carrier integrations team, target 2027-03-03
- **P0** App Gateway TLS policy without post-quantum key exchange (`carrier-edi`), Carrier integrations team, target 2027-03-03
- **P0** Minimum TLS version allows legacy protocols (`data-platform`), Data platform team, target 2027-03-03
- **P0** Minimum TLS version allows legacy protocols (`data-platform`), Data platform team, target 2027-03-03
- **P0** TLS 1.3 not accepted (TLS 1.2 or lower only) (`carrier-edi`), Carrier integrations team, target 2027-03-03
- **P0** CA certificate with RSA key (`carrier-edi`), Carrier integrations team, target 2027-03-03
- **P0** CA certificate with RSA key (`shipment-tracking`), Tracking platform team, target 2027-03-03
- **P0** .NET RSA encryption (`customs-manifests`), Customs team, target 2027-03-03
- **P0** CA certificate with ECDSA key (`public-web`), Web team, target 2027-03-03

## Decisions needed

1. Approve change windows for the 11 P0 issues in the next 90 days.
2. Approve the program of about 18.6 person-weeks. Name an owner for each workstream.
3. Start an inventory of the hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report does not cover them.
4. Fund the ML-DSA PKI: HSM firmware, new CAs and trust-store distribution. It has the longest lead time.
5. Add the FIPS 203 and FIPS 204 requirements to procurement and renewals now. EO 14412 requires post-quantum key establishment by 2030-12-31 for high-value and high-impact systems.

## Key dates

- 2026-06-22: EO 14412 signed
- 2027-03-19: CISA CBOM minimum-elements guidance due
- 2030-12-31: PQC key establishment on HVAs / high-impact systems; contractors on FIPS PQC
- 2031-12-31: PQC digital signatures on HVAs / high-impact systems

The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.
