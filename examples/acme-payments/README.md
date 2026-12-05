# Example: Acme Payments (fictional, AWS)

This example is a complete pqc-audit run on a fictional card-payments company. The target is a small application
repository and one AWS account. The tool read the account through its read-only cloud collectors and its TLS probe.
The example shows the reports for a cloud estate after the agent adds deployment context, triage, owners and
estate-specific steps.

**Acme Payments does not exist, and each account, host, address, key and certificate here is synthetic.** The
AWS account is the AWS documentation account `111122223333`. The hosts use `example.com`, and the public addresses
come from the RFC 5737 documentation range. [`../synthetic/build.py`](../synthetic/build.py) generated the cloud
answers, and they do not describe how real AWS services behave. This example is not affiliated with or endorsed by
Amazon Web Services. The example used no real account, CLI or network.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) / [`executive.html`](executive.html) | Decision makers: readiness, the act-now items, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) / [`engineering.html`](engineering.html) | Engineers: scope and caveats, every location, why it scored as it did, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) / [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`infra-aws.json`](infra-aws.json), [`probe.json`](probe.json) | What the AWS collector and the TLS probe found |
| [`inputs/`](inputs/) | The fake repository, the replayed AWS and probe answers, and the context and triage the agent supplied |

## What it found

Two parts are already post-quantum. The listener policy of the checkout load balancer offers the X25519MLKEM768
hybrid, and the probe negotiated it. A pilot key for receipt signing in KMS is ML-DSA-65.

| Tier | Issue | Where |
|---|---|---|
| P0 | The merchant-portal and partner-settlement listeners accept TLS 1.0 and 1.1 (seen in the configuration and by the probe) | ELB listeners `merchant-portal`, `partner-settlement` |
| P0 | The payment-terminal gateway pins classical key-exchange groups | `deploy/nginx/terminal-gateway.conf:12` |
| P0 | Checkout's certificate chain is ECDSA from a public CA. The action is a request to the CA, not a migration. | `checkout-public-….elb.example.com:443` |
| P0 | RSA-OAEP wraps the AES keys of settlement files, and the card data must stay secret for seven years | `services/settlement/files.py:13-24` |
| P0 | The partner-settlement listener has no TLS 1.3 and no post-quantum key exchange, and its chain is from an RSA public CA | ELB listener `partner-settlement`, probe |
| P0 | Terminal Root CA (ECDSA P-256, valid to 2039) | private CA |
| P1 | No post-quantum key exchange on the portal, API and internal ledger endpoints | ELB and API Gateway TLS policies |
| P1 | Terminal attestation, which changes with the device certificates | `services/terminals/attestation.py:11` |
| P1 | Classical KMS keys: the settlement file key `chargeback-files` (RSA), and signing keys for webhooks (RSA), session tokens (ECDSA) and releases (Ed25519) | KMS keys, `services/checkout/session_tokens.py:9` |
| P1 | RSA certificates and chains from the public CA, and the service mesh CA (RSA-2048) | ACM, private CA, probe |
| P2 | Database server CAs, an RSA SSH key pair from 2019, TLS 1.2 fallbacks | RDS, EC2 key pairs, probe |
| P2 | The terminal registry's attestation-key column is too small for an ML-DSA key. Widen it before the terminal root changes. | `services/terminals/schema.sql:6` |
| P3 | A throwaway key for the local webhook simulator (test-only) | `services/webhooks/signing.py:10` |

When the cloud inventory and the live probe report the same listener or certificate with the same problem, the audit
makes them one issue. That issue lists both locations. Different problems on one listener stay separate issues. An
example is legacy TLS versions and classical key exchange. Each note says which issue has the fix.

Checkout's CA issue scores P0 because checkout is mission-critical and internet-facing. A signature protects only the
live handshake, so recorded traffic is not at risk.

Settlement and the Terminal Root CA are P0 because other parties decide when their cryptography can change. For
settlement, the gateways of the acquiring banks decide. For the root, the terminals decide, because they stay in
shops for about ten years. The context marks them vendor-dependent and firmware-updatable, so the scorer counts at
least two years of migration (RFC 9958 section 7).

## How it was produced

1. [`../synthetic/build.py`](../synthetic/build.py) defines the estate. With `--record`, it runs pqc-audit's own AWS
   collector and TLS probe against a fake CLI that answers from that estate. It saves each call and each answer in
   [`inputs/replay/`](inputs/replay/). The script made the certificates in the replay for this purpose and deleted
   their private keys.
2. [`inputs/context.json`](inputs/context.json) holds the deployment context. Checkout and settlement carry card
   data that must stay secret for seven years. The terminal PKI has an asset life of ten years and
   firmware-updatable devices. Settlement depends on the acquiring banks. The profile is `nist`.
3. [`inputs/annotations.json`](inputs/annotations.json) holds the triage, the owners, the steps and the narratives.
   The agent wrote the triage after it read each location (the fake code and the replayed answers).
4. The reports come from the replay, with the same commands that a live audit uses.

## Reproduce

From the root of a pqc-audit checkout, run one command:
```bash
python3 examples/synthetic/build.py acme-payments
```
Or do the steps manually. Copy the fake repository and the agent's inputs into a directory named `acme-payments`:
```bash
T="$(mktemp -d)/acme-payments" && cp -R examples/acme-payments/inputs/repo "$T" && mkdir "$T/.pqc" && cp examples/acme-payments/inputs/*.json "$T/.pqc/"
```
Replay the AWS collector and then the TLS probe:
```bash
python3 skills/pqc-audit/scripts/pqc.py infra "$T" --aws --regions us-east-1 --replay examples/acme-payments/inputs/replay
```
```bash
python3 skills/pqc-audit/scripts/pqc.py probe "$T" --from-infra --replay examples/acme-payments/inputs/replay
```
Run the pipeline:
```bash
python3 skills/pqc-audit/scripts/pqc.py all "$T" --profile nist --as-of 2026-12-03 --pdf
```
The reports are in `$T/pqc-audit-report/`. If you use `PQC_OPENSSL`, unset it first, because the replay recorded the
probe's commands with the default `openssl`. Issue IDs, scores and tiers are deterministic for the same inputs and
the same `--as-of` date.
