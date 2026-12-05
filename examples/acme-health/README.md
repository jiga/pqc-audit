# Example: Acme Health (fictional, Google Cloud and GKE)

This example is a complete pqc-audit run on a fictional healthcare company. The target is a small application
repository, one Google Cloud project and its GKE cluster. The tool read the project and the cluster through its
read-only collectors and its TLS probe. The example shows the reports for a cloud and Kubernetes estate that holds
long-lived patient data. The reports include the deployment context, the triage, the owners and the estate-specific
steps that the agent added.

**Acme Health does not exist, and each project, cluster, host, address, key and certificate here is synthetic.**
The project id contains `example`, hosts use `example.org`, and public addresses come from the RFC 5737
documentation range. The script [`../synthetic/build.py`](../synthetic/build.py) generated the cloud and cluster
answers, which do not describe how real Google Cloud or GKE services behave. This example is not affiliated with
Google, and Google does not endorse it. The example used no real project, cluster, CLI or network.

| Start here | For |
|---|---|
| [`executive.pdf`](executive.pdf) / [`executive.html`](executive.html) | Decision makers: readiness, the act-now items, roadmap, decisions |
| [`engineering.pdf`](engineering.pdf) / [`engineering.html`](engineering.html) | Engineers: scope and caveats, every location, why it scored as it did, steps, verification |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md) / [`checklist.md`](checklist.md) | Delivery: workstreams with `- [ ]` checklists |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6 CBOM, GitHub code scanning, tracker import |
| [`infra-gcp.json`](infra-gcp.json), [`infra-k8s.json`](infra-k8s.json), [`probe.json`](probe.json) | What the Google Cloud and Kubernetes collectors and the TLS probe found |
| [`inputs/`](inputs/) | The fake repository, the replayed cloud, cluster and probe answers, and the context and triage the agent supplied |

## What it found

Some parts are already post-quantum. The patient portal, the FHIR API and the ingress-nginx controller negotiated
the X25519MLKEM768 hybrid over TLS 1.3. The audit-log signing key in Cloud KMS is ML-DSA-65.

| Tier | Issue | Where |
|---|---|---|
| P0 | RSA-OAEP wraps each data key for the record fields, and the wrapped key stays next to the record. The data needs 25 years of secrecy. The agent raised this issue from P1 | `services/records/fieldcrypt/wrap.go:13-14`, KMS key `phi-field-wrap` |
| P0 | The FHIR load balancer has no SSL policy, and the laboratory proxy's policy allows TLS 1.0 (configuration and probe) | target proxies `fhir-proxy`, `lab-proxy` |
| P0 | The laboratory client pins classical curves, so it never offers the default hybrid of Go | `services/labfeed/client.go:13` |
| P0 | The FHIR API's certificate chains, from a public CA and from the company's internal RSA CA | `fhir.health.example.org:443`, `fhir-int-tls` |
| P0 | The laboratory proxy offers only classical key exchange | `lab-results.health.example.org:443` |
| P1 | Ed25519 signs the consent records, and the signatures must verify for 25 years | `services/consent/sign.go:9`, KMS key `consent-signing` |
| P1 | Public CA chains on the portal and laboratory endpoints, cert-manager certificates (ECDSA, and RSA by default), self-managed certificates, Cloud SQL and GKE cluster CAs | portal and laboratory endpoints, `k8s/`, Cloud SQL, GKE |
| P2 | TLS 1.2 fallbacks on the portal, FHIR, laboratory and EHR endpoints | load balancers, Ingress |
| P3 | Remaining TLS 1.2 fallbacks, the laboratory proxy's key-exchange groups (see P0), and the internal EHR load balancer, which the probe could not reach | API server, ingress-nginx, `lab-proxy`, `ehr-internal-proxy` |

The agent raised the record-encryption issue to P0. The scorer rates the component as internal, but an attacker can
copy the database or a backup without interception of traffic. The rationale of the issue records the change.

The laboratory key exchange is P0 because the TLS stacks of the laboratories decide what a connection can negotiate.
The context marks the feed as vendor-dependent, so the scorer counts at least two years of migration (RFC 9958
section 7).

The triage marks three key-exchange unknowns as false positive, because the probe negotiated the hybrid at those
addresses.

The configuration, the inventories and the probe can report the same resource with the same problem. Then the audit
makes them one issue that lists each location. When one change closes more than one issue, each note says which issue
has the fix.

## How it was produced

1. [`../synthetic/build.py`](../synthetic/build.py) defines the estate. With `--record`, the script runs the Google
   Cloud and Kubernetes collectors and the TLS probe of pqc-audit against a fake CLI. The fake CLI answers from that
   estate. The script saves each call and each answer in [`inputs/replay/`](inputs/replay/). The script made the
   certificates for the replay and deleted their private keys.
2. The deployment context is in [`inputs/context.json`](inputs/context.json). Clinical data needs 25 years of
   secrecy, the consent service has a 25-year asset life, and the laboratory feed depends on the laboratories. The
   profile is `nist`.
3. The agent did the triage after it read each location (the fake code and the replayed answers). The triage, the
   owners, the steps and the narratives are in [`inputs/annotations.json`](inputs/annotations.json).
4. The reports come from the replay, with the same commands that a live audit uses.

## Reproduce

From the root of a pqc-audit checkout, run one command:
```bash
python3 examples/synthetic/build.py acme-health
```
Or do the steps manually. Copy the fake repository and the agent's inputs into a directory named `acme-health`:
```bash
T="$(mktemp -d)/acme-health" && cp -R examples/acme-health/inputs/repo "$T" && mkdir "$T/.pqc" && cp examples/acme-health/inputs/*.json "$T/.pqc/"
```
Replay the Google Cloud and Kubernetes collectors, then the TLS probe:
```bash
python3 skills/pqc-audit/scripts/pqc.py infra "$T" --gcp --gcp-project acme-health-example --k8s --kube-context gke_acme-health-example_us-central1_clinical-prod --replay examples/acme-health/inputs/replay
```
```bash
python3 skills/pqc-audit/scripts/pqc.py probe "$T" --from-infra --replay examples/acme-health/inputs/replay
```
Run the pipeline:
```bash
python3 skills/pqc-audit/scripts/pqc.py all "$T" --profile nist --as-of 2026-12-03 --pdf
```
The command writes the reports to `$T/pqc-audit-report/`. If you use `PQC_OPENSSL`, unset it first, because the
replay recorded the probe commands with the default `openssl`. Issue IDs, scores and tiers are deterministic for the
same inputs and the same `--as-of` date.
