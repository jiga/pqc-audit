# Risk model

`scripts/pqcaudit/risk.py` implements this model. The context comes from `context.py`.

## Unit of work
- A **finding** is one observation at one place. The place is file:line, a cloud resource id or
  `endpoint:host:port`.
- An **issue** groups the findings that have the same rule, component, algorithm and status.
  - The issue is the unit that gets a tier, an owner and a plan. You track the work by issue.
  - Each id is a stable hash. A finding id has the form `F-…`. An issue id has the form `PQC-XXXXXX`.
  - Thus the triage and the annotations stay when you run the audit again.
- An issue takes the highest score of its findings. An issue with n > 1 locations also gets a breadth increment of
  `+min(5, 1.5·log2(n))`.
- **If several sources report the same resource and the same problem, the result is one issue.** The IaC scan, the
  cloud inventory and the TLS probe can each report the legacy TLS policy of the same listener. Each finding has
  resource keys (`links.py`):
  - `tls:<host>:<port>` is an endpoint. It is the probe endpoint, an endpoint that a cloud or Kubernetes resource
    serves, or a host name in a configuration file.
  - `cert:<sha256>` is the fingerprint of a certificate.
  - `k8s-secret:<ns>/<name>` is a Kubernetes TLS secret and the cert-manager Certificate that writes it.

  Two findings from different sources link if they share a key and have the same component, status, primitive,
  function and algorithm. Protocol findings and key-agreement findings can have different names for the algorithm
  (for example "ECDH" and "ECDHE (classical)").
  - Linked findings join the issue from the source where you make the fix. The order of the sources is the
    repository, then the cloud or cluster inventory, then the probe. If two issues are equal in this order, the
    findings join the issue with the lower id. That issue keeps its id.
  - An issue can lose all its findings in this way. The issue that receives them (the receiver) then lists it in
    `merged_ids`. The rationale names each merged rule and each merged location.
  - The score of the merged issue is the highest score of all its findings. The breadth increment, the effort and
    the "(n locations)" count use only the issue's own findings. A probe that confirms a listener is the same
    location, not a second location.
  - An annotation on a merged id still applies until the receiver has its own annotation.
    `annotate --issue <merged id>` fails and names the receiver. Move the notes to the receiver.

## Score (0–100)

```
score = 100 × Q × (0.25·F + 0.20·E + 0.15·C + 0.20·H + 0.10·U + 0.10·D) × confidence × regulatory
```

| Factor | Meaning | Values |
|---|---|---|
| **Q** status severity | how broken | classically-broken 1.0, quantum-vulnerable 1.0, unknown 0.7, pre-standard 0.6, pq-safe-not-cnsa 0.35, below-cnsa-strength 0.2. The engine does not score a finding that is not a risk under the profile. |
| **F** function | what the cryptography protects | key-establishment 1.0, transport 1.0, firmware-signing 1.0, pki-ca 0.95, code-signing 0.9, data-at-rest 0.9, certificate 0.8, authentication 0.7, capability 0.6, integrity 0.3 |
| **E** exposure | who can reach it or record it | internet 1.0, partner 0.8, internal 0.5, airgapped 0.25, unknown 0.6 |
| **C** criticality | business or mission impact | mission-critical 1.0, high 0.8, moderate 0.55, low 0.3, unknown 0.55 |
| **H** harvest or forge pressure | Mosca test (below) | 0–1 |
| **U** migration difficulty | A longer lead time means an earlier start. The factor uses the lead fix type (below). | config 0.2, library-upgrade 0.4, code 0.5, cert-reissue 0.5, vendor 0.8, hardware 1.0, process 0.3 |
| **D** deadline proximity | months to the profile deadline | ≤12 → 1.0, ≤36 → 0.7, ≤60 → 0.5, otherwise 0.3 |
| confidence | detection certainty | high 1.0, medium 0.85, low 0.6 |
| regulatory | strictest class that applies | nss 1.0, federal-hva 1.0, federal-high-impact 1.0, dib-contractor 0.95, critical-infrastructure 0.95, fedramp 0.95, pci 0.92, hipaa 0.92, commercial 0.9 |

### Mosca (H)
`Z` is the number of years until the CRQC planning year, with a minimum of 0.5. A CRQC is a cryptographically relevant quantum computer. The
default planning year is 2030. To change it, set `assumptions.crqc_planning_year` in the context.
- For **key exchange** (KEM, key agreement, PKE, protocols, and the functions `key-establishment` and
  `transport`), `H = min(1, (X + Y) / Z)`.
  - `X` is the data-secrecy lifetime.
  - `Y` is the migration time for the lead fix type: config 0.25 y, library-upgrade 0.5 y, cert-reissue 0.5 y,
    process 0.5 y, code 1 y, vendor 2 y, hardware 4 y.
    - A finding has its own fix type. The `upgradeability` of its component can imply a slower fix type. The lead
      fix type is the slower of the two.
    - `vendor-dependent` and `firmware-updatable` count as vendor (2 y). `hardware-fixed` counts as hardware (4 y).
      `software` and `unknown` add nothing.
    - The migration includes hardware replacement, the wait for vendors and recertification (RFC 9958 section 7).
      Thus a code change in a hardware-fixed component takes the lead time of the hardware.
    - When the upgradeability of the component sets `Y`, the rationale names it. The Mosca chart of the executive
      report uses the same `Y`.
  - If `X + Y > Z`, the issue is exposed to harvest-now-decrypt-later (the **HNDL-exposed** label). An attacker can
    record traffic today and decrypt it later.
  - Some protocols also derive the key from a secret that the recorder of the traffic never sees.
    - Web Push (RFC 8291) mixes the auth secret of each subscription into each content key. Only the browser and
      the application server hold that secret.
    - The rule marks these findings with `extra.hndl_also_needs`. The value says what the secret is and who holds
      it.
    - An attacker who breaks only the key exchange reads nothing. Thus the engine halves `H`, and the issue is not
      exposed to harvest-now-decrypt-later.
    - The issue stays in the plan as key exchange that a quantum computer can break.
- For **signatures and trust**, `H = min(1, (asset lifetime + Y) / Z) × w`. `w` is 1.0 for firmware signing and
  CAs, 0.8 for code signing and 0.6 for all other functions. If asset lifetime + `Y` is more than `Z`, there is a
  period in which an attacker can forge its signatures.
- For **hash, symmetric and MAC** primitives, H = 0.2.
- For a **pre-standard post-quantum algorithm, and for hand-written ML-KEM or ML-DSA** (`ANY-PQ-HANDWRITTEN`),
  H = 0.3. The issue is not exposed to harvest-now-decrypt-later. The algorithm is post-quantum. The risk is in the
  draft or in the implementation.
- For **storage sized for classical keys or signatures** (`ANY-PQ-STORAGE`), H = 0.3. The issue is not exposed to
  harvest-now-decrypt-later. The storage blocks the post-quantum change, but it exposes nothing.

### Floors and caps
- A classically broken finding scores at least **82** (P0) if its confidence is high and its function is not
  integrity-only. It also scores at least 82 if its triage is `confirmed`.
- Each other classically broken finding scores at least **40** (P2). Typically, these findings are MD5 or SHA-1 with
  no proof of a security use (cache keys, ETags). The floor applies until triage confirms the finding (then P0) or
  marks it `false_positive`.
- A private key that someone committed to the repository scores at least **75** (P1). The algorithm makes no
  difference. This floor applies to PEM, OpenSSH and OpenPGP keys (`KEY-PRIVATE-IN-REPO`) and to a mainnet BIP-32
  extended private key (`KEY-XPRV-IN-REPO`).
- A testnet extended key (`KEY-XPRV-TESTNET`, or a testnet `KEY-XPUB`) is a low-confidence detection. Testnet coins
  have no value, but the key is a mainnet key with four other version bytes.
  - The finding stays at P2 until triage says whether a mainnet wallet shares the seed. Triage `confirmed` gives the
    P1 floor below. Triage `false_positive` makes the finding inactive.
  - A mainnet `KEY-XPUB` is a long-lived secp256k1 key and scores as one (P1 floor below). The engine never flags it
    as exposed to harvest-now-decrypt-later.
  - The specifications publish some keys: BIP-32 test vectors 1-4, and the root and account keys of the BIP-39
    "abandon ... about" seed. A published key is test material in any file, so the engine caps it like a test path.
- Hand-written ML-KEM or ML-DSA arithmetic (`ANY-PQ-HANDWRITTEN`, status `unknown`) scores at least **40** (P2) and
  has a 90-day review deadline. Code that no one vetted can have side channels. It also fixes the algorithm in the
  application.
- A column or a wire field that is too small for a post-quantum key or signature (`ANY-PQ-STORAGE`) has status
  `info`. It is not cryptography in use, so it stays out of the CBOM and out of readiness. The engine still scores
  it, because the migration needs this work first. The engine uses Q = 0.7, the deadline 2030-12-31 (the first
  migration deadline in each profile) and no floor. The result is P3, or P2 at most. Test paths stay inactive.
- The engine treats **the primitives that NSA PP-26-4956 names for inventory** (`extra.nsa_flagged`) as at risk now,
  and not only after a quantum computer exists. The primitives are:
  - ECDH and ECDSA on curves other than P-384 and P-521 (P-256, secp256k1, brainpool…)
  - X25519 and X448
  - EdDSA
  - pairing-based cryptography (BN254, BLS12-381)

  The engine also flags classical TLS and SSH group lists that offer these primitives. These rules apply:
  - Key exchange over them on a component with internet or partner exposure scores at least **82** (P0). If the
    finding has `extra.hndl_also_needs` (above), it gets the P1 floor, because recorded traffic also needs a second
    secret.
  - Each other use scores at least **60** (P1).
  - A low-confidence detection scores at least **40** (P2) until triage marks it `confirmed`.
  - NSA PP-26-4956 does not name RSA, DH ≥ 3072, P-384 or P-521, so they keep their normal score. They do not resist
    a quantum computer better than the named primitives. The `nist` profile gives them the same IR 8547 2030
    deadline. The CNSA 1.0 sizes are an NSS rule.
- An RSA CA key under 3072 bits (`pki-ca`) scores at least **60** (P1). The advisory asks for RSA-3072 or P-384 as
  the base size for roots. It accepts RSA-2048 only for legacy.
- For test code, fixture code or triage `test_only`, the engine applies `×0.35` to the score and caps it below P2.
- Triage `false_positive` or `fixed` makes a finding inactive. A finding with triage `accepted_risk` keeps its score
  and still counts against readiness (the cryptography did not change). It leaves the open-issue counts, the effort,
  the decisions and `--fail-on`. It goes to the POA&M section, and it is a suppressed (`accepted`) result in SARIF.
- An issue annotation applies to each finding of the issue that has no triage of its own. The issue then takes the
  most actionable state of its active findings (`confirmed` > `open` > `accepted_risk` > `test_only`). Thus a
  false-positive mark on an issue cannot hide a finding that someone confirmed.
- An annotation can override the tier, for example `pqc.py annotate --issue PQC-… --tier P1`. The override applies
  to each finding of the issue (findings.csv, SARIF). The rationale records the computed tier.
- `annotate --issue` also records the finding ids of the issue. If you add or rename a component in `context.json`,
  the issue id changes. The triage, the owner and the steps then follow the findings.

## Tiers and target dates
| Tier | Score | Target |
|---|---|---|
| **P0** | ≥ 80 | Act now. Target = as-of + 90 days |
| **P1** | ≥ 60 | Next 12 months. Target = as-of + 365 days |
| **P2** | ≥ 40 | Target = the regulatory deadline of the issue (2030 for network and vendor items under cnsa2) |
| **P3** | < 40 | Target = the regulatory deadline of the issue, or backlog |

The planned `target_date` is never later than the regulatory `deadline`. An annotated `--target-date` replaces the
tier target. If the annotated date is after the deadline, the engine plans the issue for the deadline, and the
rationale says so.

## Context sources (highest precedence first)
1. **Asset CSV rows** (`.pqc/assets.csv` or `--assets`). Each row becomes an `ASSET-CRYPTO` finding with its own
   exposure, criticality and lifetime.
2. **Components** in `.pqc/context.json`. A component matches by `paths` (globs), `hosts` (probe and infrastructure
   host names) or `resources` (globs over cloud resource ids such as `aws:*:elbv2:*`).
3. **Infrastructure exposure hints.** Collectors record what they observe, for example an internet-facing ALB,
   CloudFront, a public RDS instance or an App Gateway with a public IP. A hint fills `exposure` only if the context
   leaves it `unknown`.
4. **`defaults`** in the context. The built-in defaults are exposure unknown, criticality unknown, secrecy 5 y and
   lifetime 5 y.

`readiness_by_action["1"].context_coverage` is the share of risk findings that have a known exposure *and* a known
criticality. If it is under 50 %, ask the context questions (`context-questionnaire.md`) before you present the
priorities as final.

## Readiness (0–100)
Readiness is the weighted share of the cryptography usages that already meet the profile. It excludes these findings:
- info
- test (by path or by triage `test_only`)
- false-positive and fixed
- private-key hygiene

If no usage remains to assess, readiness is 100. Each usage gets a credit:
- pq-safe, or not a risk under the profile = 1.0
- pq-safe-not-cnsa = 0.6
- below-cnsa-strength = 0.7
- pre-standard = 0.3
- vulnerable, broken or unknown = 0

The weights follow the function weight F. If a P0 issue is open, the engine multiplies the overall readiness by 0.85.
The readiness of action 1 is the mean of the inventory certainty (no `unknown`) and the context coverage.

## Effort
The table gives the base person-weeks for each fix type.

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

A test-only issue costs the work to make the fixtures and the keys again, next to the production change. It is not
a migration of its own. The engine multiplies the base person-weeks by `min(3, 1 + 0.1 × (locations − 1))`. The
sizes are S ≤ 1, M ≤ 3, L ≤ 8, otherwise XL. These numbers are planning estimates. Tell the readers that the numbers
show only the order of magnitude.

## Determinism
The same inputs, profile, context and `--as-of` give the same scores, tiers and ids. Use `--as-of` to reproduce a
past report.
