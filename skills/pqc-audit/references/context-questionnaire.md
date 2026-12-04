# Deployment-context questionnaire

Static analysis can't tell which TLS endpoint faces the internet or which service holds 20-year secrets. Context turns
a finding list into a risk ranking. `pqc.py init-context <repo>` pre-fills `.pqc/context.json` from the repo layout
and IaC hints, and prints the open questions. Ask the user **only what's still unknown**, in one short batch, and offer
sensible defaults. Don't stall the audit waiting for answers: score with defaults, say that context coverage is low,
and re-score when answers arrive.

## Ask once per organisation
1. **Regulatory class.** Which apply: `nss` (National Security Systems), `federal-hva`, `federal-high-impact`,
   `dib-contractor`, `critical-infrastructure`, `fedramp`, `pci`, `hipaa`, `commercial`?
   Use it to pick the profile: nss/dib → `cnsa2`, federal → `eo14412`, otherwise `nist`. The tool's default is
   `cnsa2` until `profile` is set.
2. **Profile.** Confirm `cnsa2` / `eo14412` / `nist`. If the user is unsure and handles NSS or DIB work, use `cnsa2`.
3. **CRQC planning year.** Default 2030, which matches NSA's legacy phase-out. Some risk teams use 2029–2035.
4. **Organisation name** for report covers, e.g. "Acme Payments Platform".

## Ask per component
Components are directories, services or deployables. `init-context` lists them with evidence.

| Field | Question | Values |
|---|---|---|
| `exposure` | Who can reach it, or record its traffic? | `internet`, `partner`, `internal`, `airgapped` |
| `criticality` | How bad is compromise or outage? | `mission-critical`, `high`, `moderate`, `low` |
| `data_secrecy_years` | How long must the data it carries or encrypts stay secret? | e.g. 1 (sessions), 7 (financial), 25 (health, classified) |
| `asset_lifetime_years` | How long will this version or device stay deployed? | e.g. 3 (SaaS), 10 (appliance), 20 (OT/firmware) |
| `upgradeability` | Who can change its crypto? Sets the minimum migration time: vendor 2 years, hardware 4 | `software`, `firmware-updatable`, `vendor-dependent`, `hardware-fixed` |
| `owner` | Team or contact for the plan | free text |
| `hosts` | Hostnames it serves. Links probe results to the component. | `api.example.com`, `*.internal.example.com` |
| `resources` | Cloud resource ids it owns (globs) | `aws:*:elbv2:listener/shop-*`, `k8s:prod/shop/*` |

Example `.pqc/context.json` (full template in `assets/context.example.json`):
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
NSA action 1 covers TLS, IPsec, SSH, PKI, code signing, Wi-Fi, identity and firmware, most of which isn't in a repo.
Ask whether a CMDB or spreadsheet export exists. If it does, map it to `assets/assets.example.csv` columns and save it
as `.pqc/assets.csv`. Each row becomes an `ASSET-CRYPTO` finding, scored with its own context.
- **Must-have columns:** `name`, `type`, `exposure`, `criticality`, `crypto` (e.g. "IKEv2 DH14, RSA-2048 certs"),
  `upgradeability`.
- **Strongly recommended:** `vendor`, `product`, `version`, `pq_roadmap` (vendor's PQ support date or "none"),
  `end_of_life`, `data_secrecy_years`, `owner`, `hosts`.
- **Hardware-fixed assets with no PQ roadmap** land in NSA action 6 (isolate and monitor, POA&M), and their
  remediation becomes `asset-isolate`. Everything else vendor-dependent becomes `asset-vendor`, which is a
  procurement ask.

## Inferring instead of asking
Prefer evidence over questions when the repo or infra already answers:
- A public load balancer, CloudFront, a public RDS instance, an App Gateway with a public IP, an ingress with a public
  host → `internet`. Infra collectors set this automatically as an exposure hint.
- `internal` LB scheme, private endpoints, `*.svc.cluster.local` → `internal`.
- Payment, health or identity data models in code → suggest higher `data_secrecy_years`, but confirm with the user.
- Firmware, bootloader or HSM signing code → `asset_lifetime_years` ≥ 10 and `upgradeability: firmware-updatable`.
- A partner or vendor that decides what can be negotiated (bank gateways, carriers' EDI software, browsers and push
  services) → `vendor-dependent`. Algorithms fixed in a TPM, secure element, smart card or terminal ROM →
  `hardware-fixed`. Either one raises the migration time of everything in the component, so cite the evidence.

After editing context, re-run `pqc.py score` (or `all`). Scores and tiers update. IDs don't change.
