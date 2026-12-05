# Example: Acme Logistics (fictional, Azure, EO 14412)

This example is a complete pqc-audit run on a fictional freight company that is a US federal contractor. The target
is a small application repository and one Azure subscription. The tool read the subscription through its read-only
cloud collector and its TLS probe, and it used the `eo14412` profile. Most of the data in the estate is short-lived,
but the estate has a federal deadline. The reports show the result after the agent added deployment context, triage,
owners and steps that are specific to the estate.

**Acme Logistics does not exist, and each subscription, tenant, host, address, key and certificate here is
synthetic.** Subscription ids and tenant ids are all-zero placeholder GUIDs. Hosts use `example.net`, and public
addresses come from the RFC 5737 documentation range. The script [`../synthetic/build.py`](../synthetic/build.py)
generated the cloud answers, and they do not describe how real Azure services behave. This example is not affiliated
with Microsoft, and Microsoft does not endorse it. The example used no real subscription, CLI or network.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) and [`executive.html`](executive.html) | Decision makers: readiness, the act-now items, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) and [`engineering.html`](engineering.html) | Engineers: scope and caveats, each location, the reasons for each score, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) and [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists, POA&M |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`infra-azure.json`](infra-azure.json), [`probe.json`](probe.json) | What the Azure collector and the TLS probe found |
| [`inputs/`](inputs/) | The fake repository, the replayed Azure answers and probe answers, and the context and triage from the agent |

## What it found

One part is already post-quantum. The Front Door domain of the public website uses a TLS key-exchange policy with
hybrid groups, and the probe negotiated X25519MLKEM768 there.

| Tier | Issue | Where |
|---|---|---|
| P0 | The carrier EDI gateway accepts TLS 1.0 and 1.1 in its App Gateway policy and in its own code | `agw-carrier-edi`, `src/EdiGateway/Program.cs:10` |
| P0 | The carrier EDI gateway has no TLS 1.3 and no post-quantum key exchange. The carriers' software decides what the gateway can negotiate, so the change needs the carriers' lead time | `agw-carrier-edi`, `edi.logistics.example.net` |
| P0 | A billing database and a document storage account allow TLS 1.0 and are open to public networks. Their data stays secret for three years | `sql-legacy-billing`, `stlogisticsdocs` |
| P0 | The code wraps the content keys of customs manifests with RSA-OAEP for the customs broker | `src/Manifests/ManifestEnvelope.cs:9-10` |
| P0 | Certificate chains come from public CAs. The action is a request to the CA vendors, not a migration | tracking, EDI and web endpoints |
| P1 | The tracking App Gateway and the shipper portal's Front Door domain have no post-quantum key exchange. The EDI gateway's code pins TLS 1.2 (the P0 fix closes this issue) | `agw-tracking`, `shipper.logistics.example.net`, `src/EdiGateway/Program.cs:10` |
| P1 | Key Vault holds classical keys and certificates: receipt signing (P-256), customs keys (RSA) and TLS certificates | `kv-logistics-prod` |
| P2 | The internal ops gateway (classical suites) and TLS 1.2 fallbacks | `agw-ops-internal`, Front Door, probe |
| P3 | A local test double for receipt signing (test-only), the TLS 1.2 minimum on the ops gateway, and the shipper domain's missing key-exchange policy (fixed with the P1 issue) | `src/Receipts/ReceiptSigner.cs:12`, `agw-ops-internal`, Front Door |

Under EO 14412, high-impact systems need post-quantum key exchange by 2030-12-31 and post-quantum signatures by
2031-12-31. Most of this plan comes from the deadline, not from the data lifetime.

The carrier EDI gateway is the exception. Its data stays sensitive for two years, and the carriers' software decides
what the gateway can negotiate. Thus the scorer counts two years of vendor lead time (RFC 9958 section 7). Together,
the two periods go past the 2030 planning year. As a result, an attacker can record the gateway traffic today and
decrypt it later. The gateway's missing TLS 1.3 and key exchange are P0.

When the cloud inventory and the live probe report the same gateway or certificate with the same problem, the audit
makes them one issue. That issue lists both locations. Different problems on one gateway stay separate issues, and
problems in the code behind the gateway also stay separate. Each note says which issue has the fix.

## How it was produced

1. [`../synthetic/build.py`](../synthetic/build.py) defines the estate. With `--record`, it runs the Azure collector
   and the TLS probe of pqc-audit against a fake CLI that answers from that estate. It saves each call and each
   answer in [`inputs/replay/`](inputs/replay/). The script made the certificates in the replay only for the replay,
   and it deleted their private keys.
2. The deployment context is in [`inputs/context.json`](inputs/context.json). Tracking data and web data lose value
   within a year, and customs manifests within two years. The data platform keeps three years of billing data and
   documents, and the collector's hint sets its exposure. The carrier gateway depends on the carriers. The profile is
   `eo14412`.
3. The agent read each location (the fake code and the replayed answers) and then did the triage. The triage, the
   owners, the steps and the narratives are in [`inputs/annotations.json`](inputs/annotations.json).
4. The reports come from the replay. The commands are the same as the commands of a live audit.

## Reproduce

From the root of a pqc-audit checkout, run one command:
```bash
python3 examples/synthetic/build.py acme-logistics
```
As an alternative, do the steps by hand. Copy the fake repository and the agent's inputs into a directory with the
name `acme-logistics`:
```bash
T="$(mktemp -d)/acme-logistics" && cp -R examples/acme-logistics/inputs/repo "$T" && mkdir "$T/.pqc" && cp examples/acme-logistics/inputs/*.json "$T/.pqc/"
```
Replay the Azure collector, and then the TLS probe:
```bash
python3 skills/pqc-audit/scripts/pqc.py infra "$T" --azure --replay examples/acme-logistics/inputs/replay
```
```bash
python3 skills/pqc-audit/scripts/pqc.py probe "$T" --from-infra --replay examples/acme-logistics/inputs/replay
```
Run the pipeline:
```bash
python3 skills/pqc-audit/scripts/pqc.py all "$T" --profile eo14412 --as-of 2026-12-03 --pdf
```
The command writes the reports to `$T/pqc-audit-report/`. If you use `PQC_OPENSSL`, unset it first, because the replay
recorded the probe's commands with the default `openssl`. Issue IDs, scores and tiers are deterministic for the same
inputs and the same `--as-of` date.
