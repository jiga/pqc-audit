# Example: Bitcoin Core

A complete pqc-audit run on [Bitcoin Core](https://github.com/bitcoin/bitcoin) at commit
`2f3f6397bb92beccaccce16742f0574d1617fb3e` (2026-12-03). It shows what the reports look like once the agent has added
deployment context, triage, owners and repository-specific steps.

**This is an example of the tool's output, not a security review.** It is not produced or endorsed by the Bitcoin
Core project. The findings describe where public-key cryptography sits in the code. The fixes described for
signatures depend on Bitcoin's consensus process, not on this repository alone.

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
| P1 | BIP-32 child key derivation (`CKey::Derive`, `CPubKey::Derive`): an extended public key and one broken key under it give every non-hardened key below | `src/key.cpp:308`, `src/pubkey.cpp:355` |
| P1 | Windows Authenticode certificate (RSA-4096, expires 2027-05-31) and its DigiCert CA chain. The chain is accepted risk and tracked in the POA&M | `contrib/windeploy/win-codesign.cert` |
| P1 | Tor v3 onion service and I2P destination identities (Ed25519) | `src/torcontrol.cpp`, `src/i2p.cpp` |
| P3 | Test-only uses: Tor keys and a SHA-1 call in the functional tests, and the wallet's test vectors (extended keys, derivation paths). Each extended key is cut to its first eight characters in every output | `test/functional/`, `src/test/`, `src/wallet/test/`, `doc/` |

The P0 comes from the rule that key exchange on a curve named by NSA PP-26-4956, on an internet-facing component, is
treated as at risk now. Encrypted traffic recorded today can be decrypted later.

Of the 116 findings, 88 are in test and documentation paths. They make 13 of the 20 open issues, all capped at P3,
and about 3.8 of the 11.2 person-weeks. Keys that the BIP-32 and BIP-39 specifications publish are recognised as test
material wherever they sit.

## How it was produced

1. Shallow clone of the repository, read-only. No code from it was built or run, and no Bitcoin nodes were contacted.
2. `init-context` and a first scan, then deployment context in [`inputs/context.json`](inputs/context.json):
   - the consensus signing, verification and transport code is internet-facing and mission-critical;
   - keys get a 20-year lifetime, because coins can stay under one key for decades;
   - profile `nist`, as for an open-source project. The strict `cnsa2` profile is for US National Security Systems.
3. Triage after reading each P0/P1 call site, with owners, repository-specific steps and narratives, all in
   [`inputs/annotations.json`](inputs/annotations.json). Five examples in RPC help text (one descriptor with an
   extended public key, four derivation paths) are marked `false_positive`.
4. The vendored subtrees (`src/secp256k1`, `src/leveldb`, `src/crc32c`, `src/minisketch`, `src/crypto/ctaes`,
   `src/ipc/libmultiprocess`) are excluded. They are separate projects; the scan covers Bitcoin Core's calls into
   them.

## Reproduce

Clone and pin the commit:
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
The reports land in `pqc-audit-report/`. Issue IDs, scores and tiers are deterministic for the same commit, inputs
and `--as-of` date.
