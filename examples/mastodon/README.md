# Example: Mastodon

A complete pqc-audit run on [Mastodon](https://github.com/mastodon/mastodon) at commit
`b9f92659ee91f1aac43740cdf4b79a2ea085014f` (2026-12-03). It shows the reports for a web application whose
public-key cryptography sits in federation signatures and Web Push, once the agent has added deployment context,
triage, owners and repository-specific steps.

**This is an example of the tool's output, not a security review.** It is not produced or endorsed by the Mastodon
project. The findings describe where public-key cryptography sits in the code. Changing federation signatures depends
on other fediverse software, and Web Push encryption on browsers and push services.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) / [`executive.html`](executive.html) | Decision makers: readiness, priorities, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) / [`engineering.html`](engineering.html) | Engineers: scope and caveats, every location, why it scored as it did, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) / [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`inputs/`](inputs/) | The context and triage the agent supplied |

## What it found

Already post-quantum: Mastodon verifies ML-DSA-44 signatures from other servers, on signed activities and on signed
requests.

| Tier | Issue | Where |
|---|---|---|
| P1 | Web Push payloads, encrypted with ECDH on P-256 (RFC 8291), pass through third-party push services. Reading one also needs the subscription's auth secret, which those services never see. Each still carries the app's access token and up to 140 characters of the post | `app/lib/web_push_request.rb`, `app/serializers/web/notification_serializer.rb:8-13` |
| P1 | Federation signatures with one RSA-2048 key per account. Local accounts get no ML-DSA key yet | `app/models/account.rb:565`, `app/models/keypair.rb` |
| P1 | The VAPID key (ES256, the only algorithm RFC 8292 defines): accepted risk | `lib/tasks/mastodon.rake` |
| P1 | Ed25519 request signing in the experimental FASP integration, off by default | `app/models/fasp/provider.rb:127-130` |
| P3 | Test, fixture and development-only keys and uses | `spec/`, `config/environments/`, `lib/tasks/tests.rake` |

Nothing needs action within 90 days. Key exchange on a curve named by NSA PP-26-4956, on an internet-facing component,
is normally P0, but RFC 8291 also derives each payload key from the subscription's auth secret (`key_auth`,
`app/lib/web_push_request.rb:46`), which push services never receive. Recording push traffic and breaking ECDH, by
quantum or classical means, therefore reads nothing, so Web Push is P1 and not harvest-now-decrypt-later exposed.
Taking the access token out of the payload is still worth doing as defence in depth: it does not expire unless it is
revoked (`config/initializers/doorkeeper.rb:32`).

## How it was produced

1. Shallow clone of the repository, read-only. No code from it was built or run, and no Mastodon servers, push
   services or other fediverse servers were contacted.
2. `init-context` and a first scan, then deployment context in [`inputs/context.json`](inputs/context.json):
   - federation signing is internet-facing, with a 10-year key lifetime, because an account keeps its key until an
     admin rotates it;
   - Web Push is internet-facing, with 10 years of data secrecy because of the non-expiring token in each payload,
     should a payload ever be read;
   - profile `nist`, as for an open-source project. The strict `cnsa2` profile is for US National Security Systems.
3. Triage after reading each P0, P1 and P2 location outside test code, with owners, repository-specific steps and
   narratives, all in [`inputs/annotations.json`](inputs/annotations.json).
4. Only the tool's default exclusions applied (dependency directories, build output, minified files).

## Reproduce

Clone and pin the commit:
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
The reports land in `pqc-audit-report/`. Issue IDs, scores and tiers are deterministic for the same commit, inputs
and `--as-of` date.
