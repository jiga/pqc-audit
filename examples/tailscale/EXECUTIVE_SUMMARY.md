# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/tailscale/tailscale @ 5e622e4a4c85`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **24/100** | 3 | 7 | 1 | 28 | 3 | 20.0 person-weeks |

## Summary

Tailscale already protects most device-to-device traffic against a future quantum computer. Since capability version 152 (2026-11-17), WireGuard tunnels between two up-to-date clients use a hybrid post-quantum handshake with ML-KEM-768 (the NIST FIPS 203 standard) by default, and the client prefers post-quantum TLS 1.3 around its connection to the coordination server. Readiness under the NIST profile is still 24/100, because most of the public-key code is classical: the control protocol's own handshake, node keys, Tailnet Lock, the release-signing roots, HTTPS certificates, hardware attestation and the OIDC provider. The act-now items are two key exchanges that recorded traffic depends on. The control protocol's Noise handshake uses X25519 alone, and its post-quantum outer TLS is a preference: plain HTTP on port 80 can win the connection race, and an environment variable or an http:// control URL turns it off. WireGuard to any peer older than capability version 152 is still classical. Traffic recorded from those connections could be decrypted once a quantum computer exists. The signature items are a future forgery risk, not a risk to recorded traffic, but two need lead time: the Ed25519 roots that sign client updates are compiled into every installed client and change only with a new release, and Tailnet Lock's formats fix Ed25519 sizes, so a new key type needs a coordinated upgrade across a tailnet. Decisions to take: when the control protocol gets a hybrid handshake, and whether post-quantum HTTPS should stop racing plain HTTP before then; how classical WireGuard to old peers is measured and phased out; when a post-quantum update-signing root ships beside the Ed25519 ones; and the post-quantum Tailnet Lock key format. HTTPS certificates and hardware attestation keys move when Let's Encrypt and the TPM and key-store vendors do. The effort figures cover this repository only; wireguard-go and golang.org/x/crypto/ssh, where the hybrid handshake and the SSH key exchange live, were not scanned.

**What is at risk.** Symmetric encryption at AES-256 and SHA-2/SHA-3 hashing are not at risk from quantum computers. The exposure is in public-key cryptography: key exchange, where recorded traffic can be decrypted later, and long-lived signatures and trust anchors (CAs, code and firmware signing, SSH keys).

## Top risks

- **P0** X25519 key agreement (4 locations) (`control-protocol`), Tailscale maintainers (control protocol), target 2027-03-03
- **P0** Noise protocol with classical DH only (25519) (3 locations) (`control-protocol`), Tailscale maintainers (control protocol), target 2027-03-03
- **P0** X25519 key agreement (`wireguard-data-plane`), Tailscale maintainers (WireGuard data plane), target 2027-03-03
- **P1** Ed25519 signature (33 locations) (`tailnet-lock`), Tailscale maintainers (Tailnet Lock), target 2027-12-03
- **P1** crypto/ecdsa (7 locations) (`https-certificates`), Tailscale maintainers (tailscale cert) / Let's Encrypt, target 2027-12-03
- **P1** Ed25519 signature (6 locations) (`client-update-signing`), Tailscale release engineering, target 2027-12-03
- **P1** JSON Web Key (EC) (4 locations) (`https-certificates`), Tailscale maintainers (tailscale cert) / Let's Encrypt, target 2027-12-03
- **P1** JSON Web Key (RSA) (3 locations) (`https-certificates`), Tailscale maintainers (tailscale cert) / Let's Encrypt, target 2027-12-03
- **P1** crypto/elliptic curve (8 locations) (`https-certificates`), Tailscale maintainers (tailscale cert) / Let's Encrypt, target 2027-12-03
- **P1** crypto/elliptic curve (2 locations) (`hardware-attestation`), Tailscale maintainers / TPM and platform key-store vendors, target 2027-12-03

## Decisions needed

1. Authorise change windows for the 3 P0 issue(s) in the next 90 days.
2. Approve the programme: about 20.0 person-weeks, with owners named for each workstream and tier targets as plan dates.
3. Commission an inventory of hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report covers code, configuration and any infrastructure scanned, not vendor equipment.
4. Fund the post-quantum PKI (ML-DSA-capable HSM firmware, new root and issuing CA, trust-store distribution). It is the longest lead-time item.
5. Review and sign the 12 accepted-risk POA&M entries.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

Full detail: `executive.html` / `engineering.html` / `PQC_REMEDIATION_PLAN.md`.
