# PQC readiness - executive summary

**NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)** | as of 2026-12-03 | `github.com/tailscale/tailscale @ 5e622e4a4c85`

| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |
|---|---|---|---|---|---|---|
| **24/100** | 3 | 7 | 1 | 28 | 3 | 20.0 person-weeks |

## Summary

Tailscale already protects most device-to-device traffic against a future quantum computer. Since capability version 152 (2026-11-17), WireGuard tunnels between two up-to-date clients use a hybrid post-quantum handshake with ML-KEM-768 (the NIST FIPS 203 standard) by default. Readiness under the NIST profile is still 24/100, because most of the public-key code is classical. The classical parts are the control protocol's own handshake, node keys, Tailnet Lock, the release-signing roots, HTTPS certificates, hardware attestation and the OIDC provider. The three P0 issues (due by 2027-03-03) are two key exchanges, and an attacker can record their traffic today and decrypt it when a quantum computer exists. The signature items are a future forgery risk, not a risk to recorded traffic, but two of them need lead time.

- Decide when the control protocol gets a hybrid handshake. Its Noise handshake uses X25519 alone. The client prefers post-quantum TLS 1.3 around its connection to the coordination server, but does not require it.
- Decide if the client must stop the race between post-quantum HTTPS and plain HTTP before then. Plain HTTP on port 80 can win the connection race, and an environment variable or an http:// control URL turns the post-quantum TLS off.
- Decide how to measure and phase out classical WireGuard to old peers. WireGuard to any peer older than capability version 152 is still classical.
- Decide when a post-quantum update-signing root ships next to the Ed25519 roots. The Ed25519 roots that sign client updates are compiled into every installed client and change only with a new release.
- Decide the post-quantum Tailnet Lock key format. The Tailnet Lock formats fix Ed25519 sizes, so a new key type needs a coordinated upgrade across a tailnet.
- The migration of HTTPS certificates depends on Let's Encrypt. The migration of hardware attestation keys depends on the TPM and key-store vendors.
- The effort of about 20 person-weeks covers this repository only. The scan did not include wireguard-go and golang.org/x/crypto/ssh, which contain the hybrid handshake and the SSH key exchange.

**What is at risk.** A quantum computer does not break AES-256, SHA-2 or SHA-3. It breaks public-key cryptography. The first risk is key exchange. An attacker can record traffic today and decrypt it later. The second risk is signatures and trust anchors that stay in use for years. Examples are CA certificates, code-signing keys, firmware-signing keys and SSH keys.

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

1. Approve change windows for the 3 P0 issues in the next 90 days.
2. Approve the program of about 20.0 person-weeks. Name an owner for each workstream.
3. Start an inventory of the hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. This report does not cover them.
4. Fund the ML-DSA PKI: HSM firmware, new CAs and trust-store distribution. It has the longest lead time.
5. Review and sign the 12 accepted-risk entries in the POA&M.

## Key dates

- 2024-08-13: FIPS 203 / 204 / 205 published
- 2026-10-27: NIST IR 8547 final published
- 2030-12-31: NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated
- 2035-12-31: NIST IR 8547: quantum-vulnerable public key disallowed

The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.
