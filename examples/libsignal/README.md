# Example: libsignal

A complete pqc-audit run on [libsignal](https://github.com/signalapp/libsignal) at commit
`b248c7c0fff748b3a105cdd224e9205144996b6c` (2026-12-01). It shows the reports for a library whose message encryption
is already post-quantum, once the agent has added deployment context, triage, owners and repository-specific steps.

**This is an example of the tool's output, not a security review.** It is not produced or endorsed by Signal or the
libsignal project. The findings describe where public-key cryptography sits in the code. Several depend on Signal's
servers, its apps or root certificate vendors, not on this repository alone.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) / [`executive.html`](executive.html) | Decision makers: readiness, the act-now items, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) / [`engineering.html`](engineering.html) | Engineers: scope and caveats, every location, why it scored as it did, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) / [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`inputs/`](inputs/) | The context and triage the agent supplied |

## What it found

Already post-quantum: new sessions use PQXDH (X25519 plus a post-quantum KEM), and the SGX and Nitro enclave clients
use a hybrid Noise handshake whose KEM is ML-KEM-1024.

| Tier | Issue | Where |
|---|---|---|
| P0 | X25519 on its own, notably in sealed-sender envelopes, which hide who sent a message | `rust/core/src/curve/curve25519.rs:14` |
| P0 | TLS to Signal's servers offers only classical groups until the chat server supports ML-KEM | `rust/net/infra/src/tcp_ssl.rs:240` |
| P0 | The HSM enclave client's Noise handshake uses X25519 with no KEM | `rust/attest/src/client_connection.rs:17` |
| P1 | Pinned Signal server roots, and roots owned by Google and AWS (the vendor roots are accepted risk) | `rust/net/res/`, `rust/attest/res/` |
| P1 | HPKE with DHKEM(X25519), exported to the apps | `rust/crypto/src/hpke.rs` |
| P1 | Key-transparency Ed25519 signatures | `rust/keytrans/` |
| P2 | RSA in device transfer | `rust/device-transfer/src/lib.rs:60` |
| P3 | Kyber1024, the pre-standard draft of ML-KEM, as the default prekey KEM. ML-KEM-1024 is implemented but off by default | `rust/protocol/src/kem.rs`, `rust/bridge/shared/src/protocol.rs:22` |
| P3 | AMD and Google attestation roots that no code references, build images without a post-quantum-capable OpenSSL (both accepted risk), and test-only uses | `rust/attest/res/`, `java/Dockerfile`, `node/Dockerfile` |

The P0 items come from the rule that key exchange on a curve named by NSA PP-26-4956, on an internet-facing
component, is treated as at risk now. Traffic recorded today can be decrypted later.

## How it was produced

1. Shallow clone of the repository, read-only. No code from it was built or run, and no Signal services were
   contacted. Cargo dependencies (libcrux, snow, the dalek crates, BoringSSL) were not fetched: the scan covers
   libsignal's calls into them.
2. `init-context` and a first scan, then deployment context in [`inputs/context.json`](inputs/context.json):
   - the messaging protocol, network services and enclave clients are internet-facing and mission-critical, with
     10 years of secrecy assumed for message content and metadata;
   - roots chosen by Google, AWS and AMD are vendor-dependent, and HPKE has unknown exposure because what the apps
     seal with it is outside this repository;
   - profile `nist`, as for an open-source project. The strict `cnsa2` profile is for US National Security Systems.
3. Triage after reading each P0, P1 and P2 location outside test code, and the pre-standard KEM call sites, with
   owners, repository-specific steps and narratives, all in [`inputs/annotations.json`](inputs/annotations.json).

## Reproduce

Clone and pin the commit:
```bash
git clone https://github.com/signalapp/libsignal.git && cd libsignal
```
```bash
git checkout b248c7c0fff748b3a105cdd224e9205144996b6c
```
Copy the agent's context and triage into the clone (replace `PQC_AUDIT` with your pqc-audit checkout):
```bash
mkdir -p .pqc && cp PQC_AUDIT/examples/libsignal/inputs/*.json .pqc/
```
Run the pipeline:
```bash
python3 PQC_AUDIT/skills/pqc-audit/scripts/pqc.py all . --profile nist --as-of 2026-12-03 --pdf
```
The reports land in `pqc-audit-report/`. Issue IDs, scores and tiers are deterministic for the same commit, inputs
and `--as-of` date.
