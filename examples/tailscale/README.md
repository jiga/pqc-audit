# Example: Tailscale

This is a complete pqc-audit run on [Tailscale](https://github.com/tailscale/tailscale) at commit
`5e622e4a4c857e0a5ad705439374e8aafbbd0d01` (2026-12-03, `VERSION.txt` says 1.107.0). It shows the reports for a
project that recently switched its data plane to a hybrid post-quantum handshake. The reports include the deployment
context, the triage, the owners and the repository-specific steps that the agent added.

**This is an example of the tool's output, not a security review.** Tailscale did not produce it and does not
endorse it. The findings show where public-key cryptography is in the code. Most of them are classical keys and
signatures that the post-quantum migration must still reach.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) and [`executive.html`](executive.html) | Decision makers: readiness, the act-now items, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) and [`engineering.html`](engineering.html) | Engineers: scope and caveats, each location, the score reasons, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) and [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`inputs/`](inputs/) | The context and triage that the agent supplied |

## What it found

These parts are already post-quantum:
- **WireGuard.** Tunnels between peers at capability version 152 or later (2026-11-17) use a hybrid Noise IKhfs+psk2
  handshake with ML-KEM-768 by default. The handshake code is in `wireguard-go`, outside this repository.
- **Control connection.** The client prefers TLS 1.3 with hybrid ML-KEM groups around this connection.
- **Tailscale SSH.** It offers an ML-DSA-44 host key.

| Tier | Issue | Where |
|---|---|---|
| P0 | The control protocol's Noise IK handshake uses X25519 alone. The client prefers post-quantum outer TLS but does not require it. Plain HTTP on port 80, an environment variable or an `http://` control URL can bypass it. The X25519 call and the protocol name are separate issues with one fix | `control/controlbase/handshake.go:31, :371`, `control/controlhttp/client.go:345-359` |
| P0 | WireGuard to peers below capability version 152 is classical. Node keys are Curve25519 | `types/key/node.go:111`, `ipn/ipnlocal/node_backend.go:308-310` |
| P1 | Tailnet Lock signs with Ed25519, and its formats fix Ed25519 sizes | `tka/aum.go`, `tka/sig.go`, `types/key/tl.go` |
| P1 | The signatures on client updates depend on two Ed25519 roots that are compiled into every client | `clientupdate/distsign/distsign.go` |
| P1 | `tailscale cert` keys and the ACME account key are ECDSA P-256 (depends on Let's Encrypt) | `feature/acme/cert.go:598`, `feature/acme/certstore.go:383`, `tempfork/acme/jws.go` |
| P1 | The hardware attestation key is fixed to ECDSA P-256 in the TPM or key store | `types/key/hardware_attestation.go:117` |
| P2 | tsidp signs OIDC ID tokens with an RSA-2048 key that it never rotates | `cmd/tsidp/tsidp.go:1036-1090` |
| Accepted | Disco keys (path metadata only) and the ISRG roots compiled in as a fallback. Also accepted: derper's opt-in self-signed IP certificate, Tailscale SSH's classical host keys, and the MD5 and SHA-1 fields of the apt index | `types/key/disco.go`, `net/bakedroots/`, `cmd/derper/cert.go`, `ssh/tailssh/hostkeys.go`, `packages/deb/deb.go` |
| P3 | Test infrastructure (`tstest/`, `cmd/tta`), the SSH demo server, tests and fixtures are all test-only | `tstest/`, `cmd/`, `*_test.go`, `testdata/` |

Under the strict `cnsa2` profile, the hybrid WireGuard handshake (ML-KEM-768) and the ML-DSA-44 host key are also
gaps.

## How it was produced

1. The agent made a shallow, read-only clone of the repository. It did not build or run code from the repository,
   and it did not contact a host.
2. The agent ran a first scan. Then it wrote the deployment context in [`inputs/context.json`](inputs/context.json):
   - The WireGuard data plane and the control protocol are exposed to the internet and are mission-critical.
     Secrecy is 10 years for tailnet traffic and 5 years for netmaps.
   - Disco and DERP carry path metadata or packets that are already encrypted.
   - Tailnet Lock and update signing are long-lived signatures.
   - Hardware attestation is hardware-fixed. HTTPS certificates and the fallback roots are vendor-dependent.
   - The profile is `nist`, as for an open-source project. The strict `cnsa2` profile is for US National Security
     Systems.
3. The agent read each P0, P1 and P2 location and then did the triage. The triage, the owners, the
   repository-specific steps and the narratives are in [`inputs/annotations.json`](inputs/annotations.json). The
   triage marks two issues as false positives:
   - The `tailscale debug ts2021` TLS check compares small and large ClientHellos.
   - Clients never check the signature of the DERP meta certificate.
4. The scan excludes `tempfork/sshtest/`. It is a fork of `golang.org/x/crypto/ssh` that only `ssh/tailssh` tests
   import. The scan's 3DES, RC4 and DSA findings come from it. `tempfork/acme/` stays in scope, because tailscaled
   uses it in production.

## Reproduce

Clone the repository and pin the commit:
```bash
git clone https://github.com/tailscale/tailscale.git && cd tailscale
```
```bash
git checkout 5e622e4a4c857e0a5ad705439374e8aafbbd0d01
```
Copy the agent's context and triage into the clone. In the command, replace `PQC_AUDIT` with your pqc-audit
checkout:
```bash
mkdir -p .pqc && cp PQC_AUDIT/examples/tailscale/inputs/*.json .pqc/
```
Run the pipeline:
```bash
python3 PQC_AUDIT/skills/pqc-audit/scripts/pqc.py all . --profile nist --as-of 2026-12-03 --pdf --exclude 'tempfork/sshtest/*'
```
The command writes the reports to `pqc-audit-report/`. Issue IDs, scores and tiers are deterministic for the same
commit, the same inputs and the same `--as-of` date.
