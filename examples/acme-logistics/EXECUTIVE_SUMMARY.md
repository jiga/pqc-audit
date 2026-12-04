# PQC readiness - executive summary

**Executive Order 14412 (US federal HVAs & high-impact systems, contractors)** | as of 2026-12-03 | `acme-logistics`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **5/100** | 11 | 9 | 3 | 4 | 7 | 18.6 person-weeks |

## Summary

**Fictional example.** Acme Logistics is an invented freight company and federal contractor. Every subscription, host, key and certificate in this report is synthetic, and the example is not affiliated with Microsoft. The audit read one Azure subscription through read-only collectors, probed the TLS endpoints it exposes and scanned a small application repository, against the EO 14412 profile. Readiness is 5/100.

Most of the company's data is short-lived, so harvest-now, decrypt-later risk sits in two places. One is a billing database and a document storage account, both with three years of secrecy. The other is the carrier EDI gateway: its data stays sensitive for two years, but the carriers' software decides what it can negotiate, and two years of secrecy plus two years of waiting on the carriers runs past the 2030 planning year. The larger problems are weak settings that matter today, and a federal deadline. Under EO 14412, high-impact systems need post-quantum key establishment by 2030-12-31, and CISA's CBOM guidance is due 2027-03-19; this audit's `cbom.cdx.json` is a first inventory for it. Of the eleven P0 issues, four are legacy TLS. The carrier EDI gateway accepts TLS 1.0 and 1.1, in its App Gateway and in its own code, and the billing database and the document storage account, both open to public networks, still allow TLS 1.0. Two more are the EDI gateway's missing TLS 1.3 and post-quantum key exchange. One is the customs manifests, whose keys are wrapped with RSA for the customs broker. The remaining four are certificate chains from public CAs, which need one request to the CA vendors.

Already post-quantum: the public website on Front Door negotiates the X25519MLKEM768 hybrid. The shipper portal on the same Front Door does not, because its domain has no TLS key-exchange policy: a one-setting fix.

Decisions to take by 2027-03-03: set TLS 1.2 minimums on the database and the storage account and close their public access where possible; give the two carriers still on TLS 1.1 a cut-off date, and ask every carrier when its EDI software will support TLS 1.3 and hybrid key exchange; agree a hybrid ML-KEM key wrap with the customs broker. During 2027: decide how App Gateway endpoints will reach post-quantum key exchange before 2030, since none in this subscription negotiates it today. Effort is about 16 person-weeks for P0 and P1. These are planning estimates.

**What is at risk.** Symmetric encryption at AES-256 and SHA-2/SHA-3 hashing are not at risk from quantum computers. The exposure is in public-key cryptography: key exchange, where recorded traffic can be decrypted later, and long-lived signatures and trust anchors (CAs, code and firmware signing, SSH keys).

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

1. Authorise change windows for the 11 P0 issue(s) in the next 90 days.
2. Approve the programme: about 18.6 person-weeks, with owners named for each workstream and tier targets as plan dates.
3. Commission an inventory of hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report covers code, configuration and any infrastructure scanned, not vendor equipment.
4. Fund the post-quantum PKI (ML-DSA-capable HSM firmware, new root and issuing CA, trust-store distribution). It is the longest lead-time item.
5. Add FIPS 203/204 requirements to procurement and renewals now (EO 14412: PQC key establishment by 2030-12-31 for high-value and high-impact systems).

## Key dates

- 2026-06-22: EO 14412 signed
- 2027-03-19: CISA CBOM minimum-elements guidance due
- 2030-12-31: PQC key establishment on HVAs / high-impact systems; contractors on FIPS PQC
- 2031-12-31: PQC digital signatures on HVAs / high-impact systems

Full detail: `executive.html` / `engineering.html` / `PQC_REMEDIATION_PLAN.md`.
