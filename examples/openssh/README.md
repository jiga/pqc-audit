# Example: OpenSSH

A complete pqc-audit run on [OpenSSH portable](https://github.com/openssh/openssh-portable) at commit
`7eb0ba1cbe23449ea2c52d8117f214a571b3af0c` (2026-11-30, `version.h` says OpenSSH_10.6p2). It shows the reports for a
project that already uses post-quantum key exchange by default, once the agent has added deployment context, triage,
owners and repository-specific steps.

**This is an example of the tool's output, not a security review.** It is not produced or endorsed by the OpenSSH
project. The findings describe where public-key cryptography sits in the code; most of them are the classical
algorithms every SSH implementation still has to offer for compatibility.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) / [`executive.html`](executive.html) | Decision makers: readiness, the act-now item, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) / [`engineering.html`](engineering.html) | Engineers: scope and caveats, every location, why it scored as it did, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) / [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`inputs/`](inputs/) | The context and triage the agent supplied |

## What it found

Already post-quantum: `mlkem768x25519-sha256` (ML-KEM-768 + X25519) is first in both default key exchange lists,
with `sntrup761x25519-sha512` second, and an ML-DSA-44 + Ed25519 composite host key exists.

| Tier | Issue | Where |
|---|---|---|
| P0 | Classical fallback key exchange, offered after the two hybrids: ECDH (`ecdh-sha2-nistp*`), X25519 (`curve25519-sha256`) and, on the client, finite-field DH. The code and the method names are separate issues with one fix | `kexecdh.c`, `kexc25519.c`, `dh.c`, `myproposal.h:31-35` |
| P1 | Host, user and certificate keys: Ed25519, ECDSA and RSA. The composite ML-DSA key comes last in the default order | `ssh-ed25519.c`, `ssh-ecdsa.c`, `ssh-rsa.c`, `sshkey.c` |
| P1 | FIDO security keys (P-256, Ed25519) and PKCS#11 tokens, which depend on authenticator and token vendors | `ssh-sk.c`, `sk-usbhid.c`, `ssh-ed25519-sk.c`, `ssh-pkcs11.c` |
| P1 | The developers' commit-signing keys (SSH and OpenPGP) | `.git_allowed_signers`, `.git_allowed_signers.asc` |
| P2 | SHA-1 key exchange methods (`diffie-hellman-group1-sha1`, `group14-sha1`, `group-exchange-sha1`): compiled in, in no default list | `kex.h:46-51`, `kex-names.c:55-60` |
| P2 | Legacy `ssh-rsa` (SHA-1) signatures, off by default: accepted risk | `sshkey.c:481` |
| P3 | `sntrup761x25519`, the pre-standard second-choice hybrid (accepted risk), and the test keys and fixtures under `regress/` | `kex.h`, `regress/` |

Under the strict `cnsa2` profile the defaults would also be gaps: there is no ML-KEM-1024 key exchange, and the
ML-DSA key is ML-DSA-44 rather than ML-DSA-87.

## How it was produced

1. Shallow clone of the repository, read-only. No code from it was built or run, and no hosts were contacted.
2. `init-context` and a first scan, then deployment context in [`inputs/context.json`](inputs/context.json):
   - key exchange and host and user keys are internet-facing and mission-critical, with 10 years of secrecy for
     session contents and a 10-year life for host keys, which `ssh-keygen -A` never replaces;
   - FIDO security keys are hardware-fixed and PKCS#11 tokens vendor-dependent;
   - profile `nist`, as for an open-source project. The strict `cnsa2` profile is for US National Security Systems.
3. Triage after reading each P0, P1 and P2 location, with owners, repository-specific steps and narratives, all in
   [`inputs/annotations.json`](inputs/annotations.json). Halves of post-quantum hybrids, and `compat.c`, which only
   removes method names for buggy peers, are marked false positive.
4. `libcrux_*`, the ML-KEM and ML-DSA code extracted from the separate libcrux project, is excluded. The scan covers
   OpenSSH's calls into it.

## Reproduce

Clone and pin the commit:
```bash
git clone https://github.com/openssh/openssh-portable.git && cd openssh-portable
```
```bash
git checkout 7eb0ba1cbe23449ea2c52d8117f214a571b3af0c
```
Copy the agent's context and triage into the clone (replace `PQC_AUDIT` with your pqc-audit checkout):
```bash
mkdir -p .pqc && cp PQC_AUDIT/examples/openssh/inputs/*.json .pqc/
```
Run the pipeline:
```bash
python3 PQC_AUDIT/skills/pqc-audit/scripts/pqc.py all . --profile nist --as-of 2026-12-03 --pdf --exclude 'libcrux*'
```
The reports land in `pqc-audit-report/`. Issue IDs, scores and tiers are deterministic for the same commit, inputs
and `--as-of` date.
