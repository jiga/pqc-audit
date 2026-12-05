# Example: Mastodon

This is a complete pqc-audit run on [Mastodon](https://github.com/mastodon/mastodon) at commit
`b9f92659ee91f1aac43740cdf4b79a2ea085014f` (2026-12-03). Mastodon is a web application that has its public-key
cryptography in federation signatures and Web Push. The example shows the reports after the agent adds deployment
context, triage, owners and repository-specific steps.

**This is an example of the tool's output, not a security review.** The Mastodon project did not make it and does not
endorse it. The findings show where public-key cryptography is in the code. A change to federation signatures depends
on other fediverse software. A change to Web Push encryption depends on browsers and push services.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) / [`executive.html`](executive.html) | Decision makers: readiness, priorities, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) / [`engineering.html`](engineering.html) | Engineers: scope and caveats, every location, why it scored as it did, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) / [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`inputs/`](inputs/) | The context and triage the agent supplied |

## What it found

Mastodon already uses post-quantum cryptography. It verifies ML-DSA-44 signatures from other servers, on signed
activities and on signed requests.

| Tier | Issue | Where |
|---|---|---|
| P1 | Web Push payloads pass through third-party push services. ECDH on P-256 (RFC 8291) encrypts them. To read a payload, an attacker also needs the subscription's auth secret, which those services never see. Each payload still carries the app's access token and up to 140 characters of the post. | `app/lib/web_push_request.rb`, `app/serializers/web/notification_serializer.rb:8-13` |
| P1 | Federation signatures use one RSA-2048 key for each account. Local accounts get no ML-DSA key yet. | `app/models/account.rb:565`, `app/models/keypair.rb` |
| P1 | The VAPID key (ES256, the only algorithm that RFC 8292 defines) is an accepted risk. | `lib/tasks/mastodon.rake` |
| P1 | Ed25519 request signing in the experimental FASP integration, off by default | `app/models/fasp/provider.rb:127-130` |
| P3 | Test, fixture and development-only keys and uses | `spec/`, `config/environments/`, `lib/tasks/tests.rake` |

No issue needs action within 90 days. Key exchange on a curve that NSA PP-26-4956 names, on an internet-facing
component, is usually P0. However, RFC 8291 also derives each payload key from the subscription's auth secret
(`key_auth`, `app/lib/web_push_request.rb:46`), which push services never receive. Thus an attacker who records push
traffic and breaks ECDH, by quantum or classical means, reads nothing. For this reason, Web Push is P1. It is not
exposed to harvest-now-decrypt-later (an attacker records traffic today and decrypts it later).

It is still good defense in depth to remove the access token from the payload. The token does not expire unless a
person revokes it (`config/initializers/doorkeeper.rb:32`).

## How it was produced

1. The audit used a shallow, read-only clone of the repository. It did not build or run code from the repository. It
   did not contact Mastodon servers, push services or other fediverse servers.
2. The agent ran `init-context` and a first scan. Then it wrote the deployment context in
   [`inputs/context.json`](inputs/context.json):
   - Federation signing is internet-facing. It has a 10-year key lifetime, because an account keeps its key until an
     admin rotates it.
   - Web Push is internet-facing. It has 10 years of data secrecy, because the token in each payload does not expire.
     This secrecy is important if a person reads a payload.
   - The profile is `nist`, because Mastodon is an open-source project. The strict `cnsa2` profile is for US National
     Security Systems.
3. The agent read each P0, P1 and P2 location outside test code and then did the triage. It added owners,
   repository-specific steps and narratives. All of these are in [`inputs/annotations.json`](inputs/annotations.json).
4. Only the tool's default exclusions applied (dependency directories, build output, minified files).

## Reproduce

Clone the repository and pin the commit:
```bash
git clone https://github.com/mastodon/mastodon.git && cd mastodon
```
```bash
git checkout b9f92659ee91f1aac43740cdf4b79a2ea085014f
```
Copy the agent's context and triage into the clone (replace `PQC_AUDIT` with your pqc-audit checkout):
```bash
mkdir -p .pqc && cp PQC_AUDIT/examples/mastodon/inputs/*.json .pqc/
```
Run the pipeline:
```bash
python3 PQC_AUDIT/skills/pqc-audit/scripts/pqc.py all . --profile nist --as-of 2026-12-03 --pdf
```
The command writes the reports to `pqc-audit-report/`. Issue IDs, scores and tiers are deterministic for the same
commit, inputs and `--as-of` date.
