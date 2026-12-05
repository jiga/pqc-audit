# Deployment-context questionnaire

Static analysis cannot tell which TLS endpoint faces the internet or which service holds 20-year secrets. The context
changes a list of findings into a risk order. `pqc.py init-context <repo>` pre-fills `.pqc/context.json` from the
repository layout and the IaC hints. It also prints the open questions.

Ask the user **only what is still unknown**, in one short batch, and offer sensible defaults. Do not stop the audit
while you wait for answers. Score with the defaults, say that the context coverage is low, and score again when the
answers arrive.

## Ask once per organization
1. **Regulatory class.** Which classes apply? The values are `nss` (National Security Systems), `federal-hva`,
   `federal-high-impact`, `dib-contractor`, `critical-infrastructure`, `fedramp`, `pci`, `hipaa` and `commercial`.
   Use the answer to select the profile: `cnsa2` for nss or dib, `eo14412` for federal, `nist` for all others. The
   tool uses `cnsa2` until you set `profile`.
2. **Profile.** Which profile is correct: `cnsa2`, `eo14412` or `nist`? If the user is not sure and does NSS or DIB
   work, use `cnsa2`.
3. **CRQC planning year.** Which CRQC planning year do you use? A CRQC is a cryptographically relevant quantum
   computer. The default is 2030, which matches the legacy phase-out of NSA. Some risk teams use a year from 2029 to
   2035.
4. **Organization name.** Which organization name goes on the report covers? An example is "Acme Payments Platform".

## Ask per component
A component is a directory, a service or a deployable unit. `init-context` lists the components with evidence.

| Field | Question | Values |
|---|---|---|
| `exposure` | Who can reach it or record its traffic? | `internet`, `partner`, `internal`, `airgapped` |
| `criticality` | How bad is a compromise or an outage? | `mission-critical`, `high`, `moderate`, `low` |
| `data_secrecy_years` | How long must the data that it carries or encrypts stay secret? | for example 1 (sessions), 7 (financial), 25 (health, classified) |
| `asset_lifetime_years` | How long will this version or device stay deployed? | for example 3 (SaaS), 10 (appliance), 20 (OT or firmware) |
| `upgradeability` | Who can change its cryptography? The answer sets the minimum migration time: vendor 2 years, hardware 4 years. | `software`, `firmware-updatable`, `vendor-dependent`, `hardware-fixed` |
| `owner` | Which team or contact is the owner for the plan? | free text |
| `hosts` | Which hostnames does it serve? The answer links probe results to the component. | `api.example.com`, `*.internal.example.com` |
| `resources` | Which cloud resource ids does it own (globs)? | `aws:*:elbv2:listener/shop-*`, `k8s:prod/shop/*` |

This is an example `.pqc/context.json`. The full template is in `assets/context.example.json`.
```json
{
  "organization": {"name": "Acme", "regulatory": ["dib-contractor"]},
  "profile": "cnsa2",
  "assumptions": {"crqc_planning_year": 2030},
  "defaults": {"exposure": "internal", "criticality": "moderate", "data_secrecy_years": 5},
  "components": [
    {"name": "payments-api", "paths": ["services/payments"], "hosts": ["pay.acme.com"],
     "exposure": "internet", "criticality": "mission-critical", "data_secrecy_years": 10, "owner": "Payments SRE"}
  ]
}
```

## Asset inventory (operational, beyond the repo)
NSA action 1 covers TLS, IPsec, SSH, PKI, code signing, Wi-Fi, identity and firmware. Most of these are not in a
repository. Ask the user this question. Is there an export from a CMDB or a spreadsheet? If there is one, map it to
the columns of `assets/assets.example.csv` and save it as `.pqc/assets.csv`. Each row becomes an `ASSET-CRYPTO`
finding, and the engine scores it with its own context.
- **Must-have columns:** `name`, `type`, `exposure`, `criticality`, `crypto` (for example "IKEv2 DH14, RSA-2048
  certs"), `upgradeability`.
- **Strongly recommended:** `vendor`, `product`, `version`, `pq_roadmap` (the date of post-quantum support from the
  vendor, or "none"), `end_of_life`, `data_secrecy_years`, `owner`, `hosts`.
- **Hardware-fixed assets with no post-quantum roadmap** go to NSA action 6 (isolate and monitor, POA&M). Their
  remediation becomes `asset-isolate`. Each other vendor-dependent asset becomes `asset-vendor`, which is a
  procurement request.

## Inferring instead of asking
If the repository or the infrastructure already gives the answer, use the evidence and do not ask:
- Use `internet` for a public load balancer, CloudFront or a public RDS instance. Also use it for an App Gateway
  with a public IP or an ingress with a public host. The infrastructure collectors set this value automatically as
  an exposure hint.
- Use `internal` for an `internal` LB scheme, private endpoints or `*.svc.cluster.local`.
- If the code has data models for payment, health or identity, suggest a higher `data_secrecy_years`. Confirm the
  value with the user.
- For firmware, bootloader or HSM signing code, use `asset_lifetime_years` ≥ 10 and
  `upgradeability: firmware-updatable`.
- If a partner or a vendor decides what the component can negotiate, use `vendor-dependent`. Examples are bank
  gateways, the EDI software of carriers, browsers and push services. If a TPM, a secure element, a smart card or a
  terminal ROM fixes the algorithms, use `hardware-fixed`. Each of these two values increases the migration time of
  everything in the component, so cite the evidence.

After you edit the context, run `pqc.py score` (or `all`) again. The scores and the tiers change. The ids do not
change.
