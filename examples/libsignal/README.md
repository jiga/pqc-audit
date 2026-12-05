# Example: libsignal

This example is a complete pqc-audit run on [libsignal](https://github.com/signalapp/libsignal) at commit
`b248c7c0fff748b3a105cdd224e9205144996b6c` (2026-12-01). The message encryption of this library is already
post-quantum. The example shows the reports after the agent adds deployment context, triage, owners and
repository-specific steps.

**This is an example of the tool's output, not a security review.** Signal and the libsignal project did not produce
it and do not endorse it. The findings show where the code uses public-key cryptography. Several findings depend on
Signal's servers, its apps or root certificate vendors, not on this repository alone.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) / [`executive.html`](executive.html) | Decision makers: readiness, the act-now items, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) / [`engineering.html`](engineering.html) | Engineers: scope and caveats, every location, why it scored as it did, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) / [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`inputs/`](inputs/) | The context and triage the agent supplied |

## What it found

Two parts are already post-quantum. New sessions use PQXDH (X25519 plus a post-quantum KEM). The SGX and Nitro
enclave clients use a hybrid Noise handshake, and its KEM is ML-KEM-1024.

| Tier | Issue | Where |
|---|---|---|
| P0 | X25519 on its own, notably in sealed-sender envelopes, which hide who sent a message | `rust/core/src/curve/curve25519.rs:14` |
| P0 | TLS to Signal's servers offers only classical groups until the chat server supports ML-KEM | `rust/net/infra/src/tcp_ssl.rs:240` |
| P0 | The HSM enclave client's Noise handshake uses X25519 with no KEM | `rust/attest/src/client_connection.rs:17` |
| P1 | Pinned Signal server roots, and roots owned by Google and AWS (the vendor roots are accepted risk) | `rust/net/res/`, `rust/attest/res/` |
| P1 | HPKE with DHKEM(X25519), exported to the apps | `rust/crypto/src/hpke.rs` |
| P1 | Key-transparency Ed25519 signatures | `rust/keytrans/` |
| P2 | RSA in device transfer | `rust/device-transfer/src/lib.rs:60` |
| P3 | Kyber1024, the pre-standard draft of ML-KEM, as the default prekey KEM. ML-KEM-1024 is in the code but off by default | `rust/protocol/src/kem.rs`, `rust/bridge/shared/src/protocol.rs:22` |
| P3 | AMD and Google attestation roots that no code references, build images without a post-quantum-capable OpenSSL (both accepted risk), and test-only uses | `rust/attest/res/`, `java/Dockerfile`, `node/Dockerfile` |

The P0 items come from one rule. The rule applies to key exchange on a curve that NSA PP-26-4956 names, on an
internet-facing component. The engine treats that key exchange as at risk now. An attacker can record the traffic
today and decrypt it later.

## How it was produced

1. The audit used a shallow clone of the repository. The audit is read-only. It did not build or run code from the
   clone, and it did not contact Signal services. It did not fetch the Cargo dependencies (libcrux, snow, the dalek
   crates, BoringSSL). The scan covers libsignal's calls into them.
2. The agent ran `init-context` and a first scan. Then the agent wrote the deployment context in
   [`inputs/context.json`](inputs/context.json):
   - The messaging protocol and the enclave clients are internet-facing and mission-critical. The context assumes
     10 years of secrecy for message content and metadata. The network services are internet-facing, with high
     criticality and 5 years of secrecy.
   - Roots that Google, AWS and AMD choose are vendor-dependent. HPKE has unknown exposure, because the data that the
     apps seal with it is outside this repository.
   - The profile is `nist`, as for an open-source project. The strict `cnsa2` profile is for US National Security
     Systems.
3. The agent read each P0, P1 and P2 location outside test code, and the pre-standard KEM call sites. Then the agent
   recorded the triage, the owners, the repository-specific steps and the narratives in
   [`inputs/annotations.json`](inputs/annotations.json).

## Reproduce

Clone the repository:
```bash
git clone https://github.com/signalapp/libsignal.git && cd libsignal
```
Check out the pinned commit:
```bash
git checkout b248c7c0fff748b3a105cdd224e9205144996b6c
```
Copy the agent's context and triage into the clone. Replace `PQC_AUDIT` with the path of your pqc-audit checkout.
```bash
mkdir -p .pqc && cp PQC_AUDIT/examples/libsignal/inputs/*.json .pqc/
```
Run the pipeline:
```bash
python3 PQC_AUDIT/skills/pqc-audit/scripts/pqc.py all . --profile nist --as-of 2026-12-03 --pdf
```
The command writes the reports to `pqc-audit-report/`. The issue IDs, the scores and the tiers are deterministic for
the same commit, the same inputs and the same `--as-of` date.
