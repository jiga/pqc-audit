# Migration assumptions: software versus deployed fleet

**Fictional example.** This comparison uses the same fixtures, asset rows, annotations, profile and assessment date.
Only component upgradeability changes. The generator joins the actual engine results by issue ID.

The assessment date is 2026-12-03. The CRQC planning year is 2030.
The interval to January 1 of that year is 3.080 years.
CRQC means a cryptographically relevant quantum computer. The year is a scenario assumption, not a forecast.

| Result | Software assumption | Deployment assumption |
|---|---:|---:|
| Findings | 15 | 15 |
| Open issues | 14 | 14 |
| Harvest-now-exposed issues | 1 | 4 |
| Readiness / 100 | 5.8 | 5.8 |
| Effort, person-weeks | 37.0 | 37.0 |
| P0 | 2 | 5 |
| P1 | 10 | 7 |
| P2 | 2 | 2 |
| P3 | 0 | 0 |

3 issues change tier. The findings, issue IDs, readiness, deadlines and effort stay unchanged.
The displayed fix type stays unchanged. The target completion date can change with the tier.

## Every issue

Each arrow reads from the software assumption to the deployment assumption. A single value stays unchanged.
H is the engine's exposure pressure. U is its migration difficulty. HNDL means harvest-now-decrypt-later exposure.
An attacker can record exposed traffic today and decrypt it later. Signature pressure concerns future forgery, not recorded traffic.

| Issue | Component | Source | Fix type | Migration years | H | U | Score | Tier | HNDL |
|---|---|---|---|---:|---:|---:|---:|---|---|
| PQC-2AA80B | device-identity | repository scan | code | 1 → 2 | 0.6 | 0.5 → 0.8 | 60.8 → 63.5 | P1 | no |
| PQC-532FC8 | asset:s1-ota-verifier | manual asset inventory | vendor | 2 | 1 | 0.8 | 81 | P0 | no |
| PQC-8549B7 | asset:r2-radio-session | manual asset inventory | vendor | 2 | 1 | 0.8 | 80.1 | P0 | yes |
| PQC-8B99BC | asset:r2-radio-firmware | manual asset inventory | vendor | 2 | 1 | 0.8 | 57.3 | P2 | no |
| PQC-923593 | asset:l0-rom-root | manual asset inventory | hardware | 4 | 1 | 1 | 76.5 | P1 | no |
| PQC-AA9653 | secure-boot | repository scan | code | 1 → 4 | 0.6 | 0.5 → 1 | 49.3 → 53.2 | P2 | no |
| PQC-BF87DA | device-identity | repository scan | code | 1 → 2 | 0.6 | 0.5 → 0.8 | 60.8 → 63.5 | P1 | no |
| PQC-C151E5 | secure-boot | repository scan | code | 1 → 4 | 1 | 0.5 → 1 | 72 → 76.5 | P1 | no |
| PQC-C32393 | asset:s1-device-identity | manual asset inventory | vendor | 2 | 0.6 | 0.8 | 63.5 | P1 | no |
| PQC-D39C98 | vendor-radio | repository scan | code | 1 → 2 | 0.974 → 1 | 0.5 → 0.8 | 76.9 → 80.1 | P1 → P0 | no → yes |
| PQC-D78C9B | signed-ota | repository scan | code | 1 → 2 | 0.6 | 0.5 → 0.8 | 64.4 → 67.1 | P1 | no |
| PQC-D982B9 | sensor-telemetry | repository scan | code | 1 → 2 | 0.974 → 1 | 0.5 → 0.8 | 77.8 → 81 | P1 → P0 | no → yes |
| PQC-EEC0ED | legacy-controller | repository scan | code | 1 → 4 | 0.649 → 1 | 0.5 → 1 | 71.1 → 81.9 | P1 → P0 | no → yes |
| PQC-EFB4B4 | signed-ota | repository scan | code | 1 → 2 | 0.6 | 0.5 → 0.8 | 64.4 → 67.1 | P1 | no |

## How to interpret the comparison

The engine uses the slower lead time from the finding's fix type and its component upgradeability.
Firmware and vendor changes impose at least two years. Hardware replacement imposes at least four years.
Those periods change H and U. They do not replace the finding's fix type or its effort estimate.

Manual asset rows already supply their own upgradeability. Their results stay unchanged across these component scenarios.
The software scenario is a sensitivity check. It does not claim that fixed hardware supports a software migration.

See [comparison.json](comparison.json) for rule IDs, evidence locations, effective lead types, dates and per-issue effort.
See [scenarios/software/scored.json](scenarios/software/scored.json) and [scored.json](scored.json) for the complete engine results.
