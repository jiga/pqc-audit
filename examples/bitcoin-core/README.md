# Example: Bitcoin Core

This folder holds a complete pqc-audit run on [Bitcoin Core](https://github.com/bitcoin/bitcoin) at commit
`2f3f6397bb92beccaccce16742f0574d1617fb3e` (2026-12-03). It shows the reports after the agent adds deployment
context, triage, owners and repository-specific steps.

**This is an example of the tool's output, not a security review.** It does not come from the Bitcoin Core project,
and it has no endorsement from that project. The findings show where the code uses public-key cryptography. The fixes
that the reports describe for signatures depend on the Bitcoin consensus process, not on this repository alone.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) / [`executive.html`](executive.html) | Decision makers: readiness, the act-now item, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) / [`engineering.html`](engineering.html) | Engineers: every location, why it scored as it did, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) / [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`inputs/`](inputs/) | The context and triage the agent supplied |

## What it found

| Tier | Issue | Where |
|---|---|---|
| P0 | ECDH on secp256k1 for the BIP324 encrypted P2P transport: harvest-now-decrypt-later exposure of transaction-relay privacy | `src/key.cpp:336` |
| P1 | ECDSA and BIP-340 Schnorr / MuSig2 on secp256k1: consensus signatures, which need a soft fork to change | `src/key.cpp`, `src/pubkey.cpp`, `src/musig.cpp` |
| P1 | BIP-32 child key derivation (`CKey::Derive`, `CPubKey::Derive`). An extended public key holds the public key itself, not a hash of it. An attacker who holds a copy and breaks that one key has each non-hardened private key under it | `src/key.cpp:308`, `src/pubkey.cpp:355` |
| P1 | Windows Authenticode certificate (RSA-4096, expires 2027-05-31) and its DigiCert CA chain. The chain scores P0. It is an accepted risk, and the POA&M tracks it | `contrib/windeploy/win-codesign.cert` |
| P1 | Tor v3 onion service and I2P destination identities (Ed25519) | `src/torcontrol.cpp`, `src/i2p.cpp` |
| P3 | Test-only uses: Tor keys and a SHA-1 call in the functional tests, and the wallet's test vectors (extended keys, derivation paths). Each output shows only the first eight characters of each extended key | `test/functional/`, `src/test/`, `src/wallet/test/`, `doc/` |

The P0 comes from one rule of the audit. If key exchange uses a curve that NSA PP-26-4956 names, on an
internet-facing component, the audit treats it as at risk now. An attacker can record encrypted traffic today and
decrypt it later (harvest-now-decrypt-later).

Of the 116 findings, 88 are in test paths and documentation paths. They make 13 of the 20 open issues, and each of
these issues has a maximum tier of P3. They also make about 3.8 of the 11.2 person-weeks. The audit recognizes keys
that the BIP-32 and BIP-39 specifications publish. It treats them as test material in any path.

## How it was produced

1. The agent made a shallow, read-only clone of the repository. It did not build or run code from the clone, and it
   contacted no Bitcoin nodes.
2. The agent ran `init-context` and a first scan. Then it wrote the deployment context in
   [`inputs/context.json`](inputs/context.json):
   - The code for consensus signing, verification and transport is internet-facing and mission-critical.
   - Keys get a 20-year lifetime, because coins can stay under one key for decades.
   - The profile is `nist`, as for an open-source project. The strict `cnsa2` profile is for US National Security
     Systems.
3. The agent read each P0 and P1 call site and then did the triage. It added owners, repository-specific steps and
   narratives. All of this is in [`inputs/annotations.json`](inputs/annotations.json). The triage marks five examples
   in RPC help text as `false_positive` (one descriptor with an extended public key, four derivation paths).
4. The scan excludes the vendored subtrees (`src/secp256k1`, `src/leveldb`, `src/crc32c`, `src/minisketch`,
   `src/crypto/ctaes`, `src/ipc/libmultiprocess`). They are separate projects. The scan covers the calls from Bitcoin
   Core into them.

## Reproduce

Clone the repository. Then pin the commit:
```bash
git clone https://github.com/bitcoin/bitcoin.git && cd bitcoin
```
```bash
git checkout 2f3f6397bb92beccaccce16742f0574d1617fb3e
```
Copy the agent's context and triage into the clone (replace `PQC_AUDIT` with your pqc-audit checkout):
```bash
mkdir -p .pqc && cp PQC_AUDIT/examples/bitcoin-core/inputs/*.json .pqc/
```
Run the pipeline:
```bash
python3 PQC_AUDIT/skills/pqc-audit/scripts/pqc.py all . --profile nist --as-of 2026-12-03 --pdf --exclude 'src/secp256k1/*' --exclude 'src/leveldb/*' --exclude 'src/crc32c/*' --exclude 'src/minisketch/*' --exclude 'src/crypto/ctaes/*' --exclude 'src/ipc/libmultiprocess/*'
```
The pipeline writes the reports to `pqc-audit-report/`. Issue IDs, scores and tiers are deterministic for the same
commit, inputs and `--as-of` date.
