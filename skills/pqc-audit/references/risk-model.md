# Risk model

Implemented in `scripts/pqcaudit/risk.py`. Context comes from `context.py`.

## Unit of work
- A **finding** is one observation at one place: file:line, a cloud resource id, or `endpoint:host:port`.
- An **issue** groups findings with the same rule, component, algorithm and status.
  - Issues are what get tiered, owned, planned and tracked.
  - IDs are stable hashes: `F-…` for findings, `PQC-XXXXXX` for issues.
  - Triage and annotations therefore survive re-runs.
- An issue takes the highest score of its findings, plus a small bump for breadth: `+min(5, 1.5·log2(n))` for
  n > 1 locations.
- **The same resource and problem reported by several sources is one issue.** The IaC scan, the cloud inventory and
  the TLS probe can each report the same listener's legacy TLS policy. Findings carry resource keys (`links.py`):
  - `tls:<host>:<port>`: the probe's endpoint, the endpoints a cloud or Kubernetes resource serves, or the host names
    a config file names.
  - `cert:<sha256>`: a certificate's fingerprint.
  - `k8s-secret:<ns>/<name>`: a Kubernetes TLS secret, and the cert-manager Certificate that writes it.

  Two findings from different sources link when they share a key and agree on component, status, primitive, function
  and algorithm. Protocol and key-agreement findings may name the algorithm differently ("ECDH", "ECDHE (classical)").
  - Linked findings join the issue from the source where the fix is made: the repository, then the cloud or cluster
    inventory, then the probe; ties go to the lower ID. That issue keeps its ID. An issue whose findings all moved is
    listed in the receiver's `merged_ids`, and the rationale names each merged rule and location.
  - The merged issue's score is the highest of all its findings. Its breadth bump, effort and "(n locations)" count
    only its own findings: the probe confirming a listener is the same location, not a second one.
  - An annotation on a merged ID still applies until the receiving issue has its own. `annotate --issue <merged id>`
    fails and names the receiving issue: move the notes there.

## Score (0–100)

```
score = 100 × Q × (0.25·F + 0.20·E + 0.15·C + 0.20·H + 0.10·U + 0.10·D) × confidence × regulatory
```

| Factor | Meaning | Values |
|---|---|---|
| **Q** status severity | how broken | classically-broken 1.0, quantum-vulnerable 1.0, unknown 0.7, pre-standard 0.6, pq-safe-not-cnsa 0.35, below-cnsa-strength 0.2. A finding that is not a risk under the profile isn't scored. |
| **F** function | what the crypto protects | key-establishment / transport / firmware-signing 1.0, pki-ca 0.95, code-signing 0.9, data-at-rest 0.9, certificate 0.8, authentication 0.7, capability 0.6, integrity 0.3 |
| **E** exposure | who can reach or record it | internet 1.0, partner 0.8, internal 0.5, air-gapped 0.25, unknown 0.6 |
| **C** criticality | business / mission impact | mission-critical 1.0, high 0.8, moderate 0.55, low 0.3, unknown 0.55 |
| **H** harvest / forge pressure | Mosca test (below) | 0–1 |
| **U** migration difficulty | longer lead time means start sooner (the lead fix type, below) | config 0.2, library-upgrade 0.4, code 0.5, cert-reissue 0.5, vendor 0.8, hardware 1.0 |
| **D** deadline proximity | months to the profile deadline | ≤12 → 1.0, ≤36 → 0.7, ≤60 → 0.5, otherwise 0.3 |
| confidence | detection certainty | high 1.0, medium 0.85, low 0.6 |
| regulatory | strictest class that applies | nss / federal-hva / federal-high-impact 1.0, dib-contractor / critical-infrastructure / fedramp 0.95, pci / hipaa 0.92, commercial 0.9 |

### Mosca (H)
Let `Z` be the number of years until the CRQC planning year. The default is 2030; set `assumptions.crqc_planning_year`
in context.
- **Key establishment** (KEM, key agreement, PKE, protocols): `H = min(1, (X + Y) / Z)`.
  - `X` is the data-secrecy lifetime.
  - `Y` is the migration time for the lead fix type: config 0.25 y, library 0.5 y, code 1 y, vendor 2 y,
    hardware 4 y. The lead fix type is the finding's own, or the one its component's `upgradeability` implies,
    whichever is slower: `vendor-dependent` and `firmware-updatable` count as vendor (2 y), `hardware-fixed` as
    hardware (4 y). `software` and `unknown` add nothing. RFC 9958 section 7: replacing hardware, waiting on vendors
    and recertifying are part of the migration, so a code change in a hardware-fixed component takes the hardware's
    lead time. The rationale names the component's upgradeability when it sets `Y`, and the executive report's Mosca
    chart uses the same `Y`.
  - `X + Y > Z` marks the issue **HNDL-exposed**: traffic recorded today can be decrypted later.
  - Some protocols also derive the key from a secret that whoever records the traffic never sees. Web Push (RFC 8291)
    mixes each subscription's auth secret, held only by the browser and the application server, into every content
    key. The rule marks such findings with `extra.hndl_also_needs`: what the secret is and who holds it. Breaking the
    key exchange alone then reads nothing, so `H` is halved and the issue is not HNDL-exposed. It stays
    quantum-vulnerable key exchange, in the plan.
- **Signatures and trust:** `H = min(1, (asset lifetime + Y) / Z) × w`, where `w` is 1.0 for firmware signing and
  CAs, 0.8 for code signing and 0.6 otherwise. A forgery window opens if the asset outlives the planning year.
- **Hash, symmetric and MAC:** H = 0.2.
- **Pre-standard post-quantum, and hand-written ML-KEM / ML-DSA** (`ANY-PQ-HANDWRITTEN`): H = 0.3, not HNDL-exposed.
  The algorithm is post-quantum; the risk is the draft or the implementation.
- **Storage sized for classical keys or signatures** (`ANY-PQ-STORAGE`): H = 0.3, not HNDL-exposed. It blocks the
  post-quantum change and exposes nothing itself.

### Floors and caps
- Classically broken with high confidence (not integrity-only), or triaged `confirmed` → at least **82** (P0).
- Other classically broken findings, typically MD5/SHA-1 whose security use is unproven (cache keys, ETags) → at least
  **40** (P2) until triage confirms them (→ P0) or marks them `false_positive`.
- A private key committed to the repository → at least **75** (P1), whatever the algorithm. That covers PEM, OpenSSH
  and OpenPGP keys (`KEY-PRIVATE-IN-REPO`) and a mainnet BIP-32 extended private key (`KEY-XPRV-IN-REPO`).
- A testnet extended key (`KEY-XPRV-TESTNET`, or a testnet `KEY-XPUB`) is a low-confidence detection: testnet coins
  have no value, but the key is a mainnet key with four other version bytes. It stays at P2 until triage says
  whether the seed is shared with a mainnet wallet (`confirmed` → the P1 floor below; `false_positive` → inactive).
  A mainnet `KEY-XPUB` is a long-lived secp256k1 key and scores as one (P1 floor below); it is never HNDL-flagged.
  A key the specifications publish (BIP-32 test vectors 1-4; the root and account keys of the BIP-39
  "abandon ... about" seed) is test material in any file, so it is capped like a test path.
- Hand-written ML-KEM / ML-DSA arithmetic (`ANY-PQ-HANDWRITTEN`, status `unknown`) → at least **40** (P2), with a
  90-day review deadline: unvetted code risks side channels and fixes the algorithm in the application.
- A column or wire field too small for a post-quantum key or signature (`ANY-PQ-STORAGE`) has status `info`, because it
  is not cryptography in use, so it stays out of the CBOM and readiness. It is still scored as work the migration needs
  first: Q = 0.7, deadline 2030-12-31 (the first migration deadline in every profile), no floor. That gives P3, and at
  most P2. Test paths stay inactive.
- **Primitives NSA PP-26-4956 names for inventory** (`extra.nsa_flagged`) are treated as at risk now, not only
  once a quantum computer exists. These are ECDH/ECDSA on curves other than P-384/P-521 (P-256, secp256k1,
  brainpool…), X25519/X448, EdDSA and pairing-based crypto (BN254, BLS12-381). Classical TLS/SSH group lists that
  offer them are flagged too.
  - Key exchange over them on an internet- or partner-facing component → at least **82** (P0). Not when the finding
    carries `extra.hndl_also_needs` (above): recorded traffic also needs a second secret, so it gets the P1 floor.
  - Any other use → at least **60** (P1).
  - Low-confidence detections that triage hasn't `confirmed` → at least **40** (P2).
  - RSA, DH ≥ 3072 and P-384/P-521 are not named, so they keep their normal score. They are no more quantum-resistant
    than the named primitives: `nist` gives them the same IR 8547 2030 deadline, and CNSA 1.0 sizes are an NSS rule.
- An RSA CA key under 3072 bits (`pki-ca`) → at least **60** (P1). The advisory asks for RSA-3072 or P-384 as the
  base size for roots, with RSA-2048 only for legacy.
- Test or fixture code, or triage `test_only` → `×0.35`, capped below P2.
- Triage `false_positive` / `fixed` → inactive. `accepted_risk` → stays scored and still counts against readiness
  (the cryptography has not changed), but leaves the open-issue counts, effort, decisions and `--fail-on`. It goes to
  the POA&M section and is a suppressed (`accepted`) result in SARIF.
- An issue annotation applies to each of its findings that has no triage of its own. The issue then takes the most
  actionable state among its active findings (`confirmed` > `open` > `accepted_risk` > `test_only`), so marking an
  issue false positive cannot hide a finding someone confirmed.
- An annotation can override the tier: `pqc.py annotate --issue PQC-… --tier P1`. The override reaches every finding
  of the issue (findings.csv, SARIF) and the rationale records the computed tier.
- `annotate --issue` also records the issue's finding ids, so its triage, owner and steps follow the findings when a
  component added or renamed in `context.json` changes the issue id.

## Tiers and target dates
| Tier | Score | Target |
|---|---|---|
| **P0** | ≥ 80 | act now: target = as-of + 90 days |
| **P1** | ≥ 60 | next 12 months: target = as-of + 365 days |
| **P2** | ≥ 40 | target = the issue's regulatory deadline (2030 for network/vendor items under cnsa2) |
| **P3** | < 40 | target = the issue's regulatory deadline, or backlog |

The planned `target_date` is never later than the regulatory `deadline`. An annotated `--target-date` replaces the
tier target; one after the deadline is planned for the deadline instead, and the rationale says so.

## Context sources (highest precedence first)
1. **Asset CSV rows** (`.pqc/assets.csv` or `--assets`). These become `ASSET-CRYPTO` findings with their own
   exposure, criticality and lifetime.
2. **Components** in `.pqc/context.json`. A component matches by `paths` (globs), `hosts` (probe and infra host
   names) or `resources` (globs over cloud resource ids such as `aws:*:elbv2:*`).
3. **Infra exposure hints.** Collectors record what they observe: an internet-facing ALB, CloudFront, a public RDS
   instance, an App Gateway with a public IP. This fills `exposure` only when context leaves it `unknown`.
4. **`defaults`** in context. Out of the box: exposure unknown, criticality unknown, secrecy 5 y, lifetime 5 y.

`readiness_by_action["1"].context_coverage` is the share of risky findings whose exposure *and* criticality are
known. Under 50 %, ask the context questions (`context-questionnaire.md`) before presenting priorities as final.

## Readiness (0–100)
Readiness is the usage-weighted share of crypto usages that already meet the profile. It excludes info, test (by path
or triage `test_only`), false-positive/fixed and private-key-hygiene findings. With no usage left to assess it is 100. Credits per usage:
- pq-safe, or not a risk under the profile = 1.0
- pq-safe-not-cnsa = 0.6
- below-cnsa-strength = 0.7
- pre-standard = 0.3
- vulnerable, broken or unknown = 0

Weights follow the function weight F. Any open P0 multiplies overall readiness by 0.85. Action 1 readiness is the mean of inventory certainty (no `unknown`) and
context coverage.

## Effort
Base person-weeks by fix type:

| Fix type | Person-weeks |
|---|---|
| config | 0.5 |
| library-upgrade | 2 |
| code | 1 |
| cert-reissue | 1 |
| vendor | 4 |
| hardware | 12 |
| process | 0.5 |
| test-only issue (any fix type) | 0.25 |

Test-only issues cost fixture and key regeneration next to the production change, not a migration of their own.
This is scaled by `min(3, 1 + 0.1 × (locations − 1))` and sized S ≤ 1, M ≤ 3, L ≤ 8, otherwise XL. These are
planning estimates. Tell readers they're order-of-magnitude.

## Determinism
Same inputs, profile, context and `--as-of` give the same scores, tiers and IDs. Use `--as-of` to reproduce a past
report.
