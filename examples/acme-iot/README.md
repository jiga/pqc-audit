# Example: Acme IoT (fictional embedded fleet, NIST)

This example audits a synthetic fleet of 10000 embedded devices. It follows the complete-report layout of the other Acme examples.
The inputs cover secure boot, signed over-the-air updates, Mbed TLS, wolfCrypt, device identity, constrained boards and vendor radio modules.
The unchanged engine scans source fixtures and imports declared asset rows. It contacts no device, cloud service or network endpoint.

**Acme IoT does not exist. Every device, vendor, host, resource budget and migration schedule here is synthetic.**
The example is not affiliated with Mbed TLS, Arm, wolfSSL, MCUboot or any hardware vendor.
All endpoint names use the reserved `example.net` domain. The inputs contain no secret keys or customer data.

The example uses the migration model merged in [PR #2](https://github.com/jiga/pqc-audit/pull/2).
The verified base is commit `23e9dc997da19bfa1e86fdd9626fcb318713e96b`, engine version 1.2.0.
The assessment date is **2026-12-03**, and the profile is **`nist`**.
The quantum-computer planning horizon is **2030-01-01**. That horizon is a scenario assumption, not a forecast.

| Start here | Purpose |
|---|---|
| [`comparison.md`](comparison.md), [`comparison.json`](comparison.json) | Every issue before and after the component migration assumptions |
| [`executive.html`](executive.html) | Deployment priorities, decisions and charts |
| [`engineering.html`](engineering.html) | Evidence, owners, score reasons, specific steps and limits |
| [`PQC_REMEDIATION_PLAN.md`](PQC_REMEDIATION_PLAN.md), [`checklist.md`](checklist.md) | Workstreams, acceptance checks and recovery steps |
| [`SCANNER_GAPS.md`](SCANNER_GAPS.md) | Measured coverage gaps and primary API references |
| [`cbom.cdx.json`](cbom.cdx.json), [`findings.sarif`](findings.sarif), [`issues.csv`](issues.csv), [`findings.csv`](findings.csv) | CycloneDX 1.6, SARIF and tracker exports |
| [`scenarios/software/`](scenarios/software/) | The complete comparison audit under software-only component assumptions |
| [`inputs/`](inputs/) | Source fixtures, fleet manifest, contexts, assets, annotations and isolated coverage cases |

## The synthetic fleet

[`inputs/repo/fleet.json`](inputs/repo/fleet.json) records the cohorts and their constraints.

| Cohort | Devices | RAM / flash | Update slot | Deployment constraint |
|---|---:|---|---|---|
| S1 sensor | 6000 | 96 KiB / 512 KiB | 192 KiB | Two years for firmware qualification and staged rollout |
| L0 legacy controller | 2500 | 32 KiB / 128 KiB | None | Immutable ROM. Four years for board replacement and site visits |
| R2 radio gateway | 1500 | 256 KiB / 1024 KiB | 384 KiB | Two years for vendor firmware, integration and radio certification |

The sensor firmware contains a classical ECDH operation, an ECDSA OTA verifier and an ECDSA device challenge signer.
The boot wrapper uses `mbedtls_pk_verify` with a caller-supplied RSA trust anchor.
Alternative wolfCrypt and PSA verification fixtures expose API coverage gaps.
The radio fixture includes a fictional vendor source excerpt and host AT commands.
The legacy excerpt represents code in installed ROM.

The source files are audit fixtures, not a complete firmware product.
The optional CMake target needs a compatible local Mbed TLS 3.6 SDK. The audit itself needs only Python 3.9 or later.
No SDK build, signature operation, TLS handshake or board test forms part of these results.

The scanner does not infer memory limits, module ownership, certification schedules or physical replacement needs.
The contexts and asset rows supply those facts. Small memory alone does not prove that a post-quantum algorithm cannot fit.
The scorer does not weight findings by device count. The fleet totals describe the scenario, not a measured deployment.

## What the migration assumptions change

The comparison runs the same real CLI pipeline twice. Both runs use identical source files, asset rows, annotations, profile and date.
Only component `upgradeability` differs between [`context-software.json`](inputs/context-software.json) and [`context.json`](inputs/context.json).
The software scenario is a sensitivity check. It does not claim that installed ROM supports a software migration.

The engine takes the slower lead from the rule's fix type and the component's upgradeability.
These source findings have `fix_type=code`, which starts at one year.
`firmware-updatable` and `vendor-dependent` impose at least two years. `hardware-fixed` imposes at least four years.
Those floors change migration pressure and difficulty. They do not change the rule's fix type or effort estimate.

| Source component | Data secrecy | Software lead | Deployment lead | Score | Tier | Harvest-now exposure |
|---|---:|---:|---:|---:|---|---|
| Sensor telemetry | 2 years | 1 year | 2 years, firmware | 77.8 → 81.0 | P1 → P0 | No → yes |
| Vendor radio | 2 years | 1 year | 2 years, vendor | 76.9 → 80.1 | P1 → P0 | No → yes |
| Legacy controller | 1 year | 1 year | 4 years, hardware | 71.1 → 81.9 | P1 → P0 | No → yes |

The interval from the assessment date to the horizon is approximately **3.080 years**.
For key exchange, the engine compares data secrecy plus migration time with that interval.
The sensor and radio values change from `2 + 1 = 3` years to `2 + 2 = 4` years.
The legacy value changes from `1 + 1 = 2` years to `1 + 4 = 5` years.
An attacker could record the exposed traffic today and decrypt it later under this scenario. This is harvest-now-decrypt-later exposure.

The three P0 moves follow the full score, which also includes exposure, criticality and migration difficulty.
Harvest-now exposure alone does not force P0 for every finding.
A regression check gives the legacy component a two-year vendor lead. Its score becomes 79.6, which remains P1.
The four-year hardware assumption moves that component to P0.

Signatures use asset trust lifetime rather than data secrecy. Their rationale concerns future forgery, not decryption of recorded traffic.
The detected OTA call retains the generic `authentication` function. Its declared asset row supplies the `firmware-signing` role.

| Report measure | Software assumption | Deployment assumption |
|---|---:|---:|
| Automatic source findings | 5 | 5 |
| Declared asset findings | 6 | 6 |
| Active issues | 10 | 10 |
| P0 | 2 | 5 |
| P1 | 7 | 4 |
| P2 | 1 | 1 |
| P3 | 0 | 0 |
| Harvest-now-exposed issues | 1 | 4 |
| Readiness | 0 / 100 | 0 / 100 |
| Rule effort estimate | 33 person-weeks | 33 person-weeks |

One declared AES-128-GCM row becomes an unknown signature because the asset parser lacks AES inference.
An explicit false-positive annotation excludes that inventory request while the evidence stays in the output.
The readiness value covers the remaining observed and declared items. It does not measure the safety of AES or the whole fleet.

The asset rows already carry their own upgradeability. Their scores therefore stay unchanged between the two runs.
The two initial P0 issues come from those fixed asset assumptions.
Source and asset records can describe the same migration. Notes identify those overlaps, and their effort estimates must not become separate fleet budgets.

Finding IDs, issue IDs, evidence, profile deadlines and rule effort stay unchanged.
The three source issues retain the `2030-12-31` deadline and one person-week each.
Their priority target dates move from `2027-12-03` to `2027-03-03` when their tiers change.

## Scanner coverage

The source scan reads **16 files** and returns **five findings**, with **zero scan errors**.
Three findings identify ECDH calls. Two identify ECDSA calls.
The calls do not name a curve on the matched lines, so all five findings have `curve=null`.

The scan misses the generic boot verifier, wolfCrypt verification, PSA verification, mbed TLS protocol settings and MCUboot configuration.
It also misses dependency declarations, radio AT settings and hardware budgets.
The declared asset inventory supplies boot, OTA, identity and radio roles. It records the radio firmware signature algorithm as unknown.

Six isolated probes reproduce additional limitations without changing fleet scores.
They cover RSA OAEP purpose, lifecycle overcount, generic signatures, RSA verification, EC generation and west manifests.
[`SCANNER_GAPS.md`](SCANNER_GAPS.md) lists exact calls, rules, observations and source references.
This change adds no scanner rules and does not correct those gaps silently.

## Reproduce

Run these commands from the root of a pqc-audit checkout.
The first command rebuilds all HTML, data, Markdown and SVG outputs for both scenarios:

```bash
python3 examples/synthetic/build_iot.py --no-pdf
```

Use an installed renderer to include both scenarios' PDF reports:

```bash
python3 examples/synthetic/build_iot.py --pdf
```

The PDF option reports missing renderers explicitly. The HTML and data outputs remain available.
This build environment has no working PDF renderer, so this example contains no committed PDFs.
The installed Chromium launcher refers to a missing executable. No alternative renderer is available.
A build without PDFs removes earlier generated PDFs to prevent stale reports.

Compare every generated non-PDF path and byte without changing the committed example:

```bash
python3 examples/synthetic/build_iot.py --check
```

Write a complete run to another directory:

```bash
python3 examples/synthetic/build_iot.py --out /tmp/acme-iot-review --no-pdf
```

The builder uses fresh temporary repositories named `acme-iot`.
It installs the chosen context, annotations and asset CSV under each repository's `.pqc` directory.
It runs the following engine command in each repository:

```bash
python3 skills/pqc-audit/scripts/pqc.py all "$IOT_TARGET" --profile nist --as-of 2026-12-03
```

For a manual deployment run, set up that target first:

```bash
IOT_WORK="$(mktemp -d)"
IOT_TARGET="$IOT_WORK/acme-iot"
cp -R examples/acme-iot/inputs/repo "$IOT_TARGET"
mkdir "$IOT_TARGET/.pqc"
cp examples/acme-iot/inputs/context.json "$IOT_TARGET/.pqc/context.json"
cp examples/acme-iot/inputs/annotations.json "$IOT_TARGET/.pqc/annotations.json"
cp examples/acme-iot/inputs/assets.csv "$IOT_TARGET/.pqc/assets.csv"
python3 skills/pqc-audit/scripts/pqc.py all "$IOT_TARGET" --profile nist --as-of 2026-12-03
```

For the software scenario, copy `inputs/context-software.json` as `.pqc/context.json` in a fresh target with the same basename.
Keep the asset rows unchanged. Explicit absolute `--context` and `--assets` overrides enter recorded parameters and prevent exact snapshot comparison.

## Verification

```bash
python3 -m unittest discover -s tests -p test_example_iot.py
python3 -m unittest discover -s tests
```

The focused tests check both actual CLI runs, exact report reproduction, controlled context changes and all three tier moves.
They also check target dates, unchanged effort, manual asset provenance, signature roles and the measured coverage gaps.
The tests execute no device code and contact no endpoint.

Verification of this example produced these results:

- All eight focused tests pass on Python 3.9 and Python 3.12.
- All 54 generated non-PDF artifacts reproduce byte for byte.
- The standard suite reaches an existing GnuPG integration failure in this runtime.
- The same GnuPG test fails on the unchanged base commit. The runtime prohibits Unix sockets required by `gpg-agent`.
- A temporary test runner excludes that one unsupported test. It leaves repository tests unchanged.
- The supported suite passes 470 tests. Its two skips cover that GnuPG test and the absent `age` executable.

The non-PDF outputs must match byte for byte. PDF bytes can differ because renderer versions and metadata differ.
When a scanner improvement changes these fixtures' results, review the gaps and regenerate both scenarios together.
