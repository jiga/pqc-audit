# Report guide: what each artefact is for, and how to tailor it

All outputs go to `<repo>/pqc-audit-report/`, or wherever `--out` points.

| File | Audience | Use |
|---|---|---|
| `executive.html` / `executive.pdf` | CISO, CIO, program office, board | Cover with readiness and key numbers; bottom line and decisions needed; NSA six actions as a step diagram; a "why now" explainer (Mosca's inequality with this repository's numbers, and what quantum computers break); risk heatmap and top risks; roadmap against NSA/EO milestones, effort |
| `engineering.html` / `engineering.pdf` | Engineering leads, platform, PKI, SRE | Migration map (algorithms found → workstreams), then a filterable issue register: every location, evidence, rationale, exact playbook steps, snippets, verification, rollback |
| `PQC_REMEDIATION_PLAN.md` | Delivery and engineering | Phase 0 plus one workstream per remediation, in NSA-action order, each with prerequisites, steps, `- [ ]` checklists, acceptance criteria, rollback and verification. Appendices: issue register and scoring. |
| `checklist.md` | Ticket owners | Flat checklist per issue for tracking |
| `EXECUTIVE_SUMMARY.md` | Email, Slack, PR description | One-page text summary |
| `issues.csv` | Jira / Linear / ServiceNow import | One row per issue: priority, owner, target date, deadline |
| `findings.csv` | Analysts | One row per location |
| `findings.sarif` | GitHub code scanning, IDEs | File-based findings only. P0/P1 → error, P2 → warning, P3 → note. `security-severity` = score/10. |
| `cbom.cdx.json` | Compliance, EO 14412 CBOM, supply-chain tooling | CycloneDX 1.6 cryptographic-asset BOM: algorithms, protocols, certificates, keys, libraries, with occurrences |
| `charts/*.svg` | Slides, wikis | Every chart and diagram as a standalone SVG |
| `scored.json`, `plan.json`, `inventory.json`, `infra-*.json`, `probe.json` | Automation | Machine-readable pipeline state |

PDFs are rendered with headless Chrome, Edge or Chromium (`--pdf`), falling back to WeasyPrint or wkhtmltopdf. If none
is available the command says so. The HTML files print cleanly from a browser (A4, full-bleed cover, details
expanded). Both use system fonts only and fetch nothing.

## Tailoring with annotations (recorded in `.pqc/annotations.json`, which survives re-runs)
```bash
# executive narrative: 3-6 sentences, plain language, decision-oriented
python3 scripts/pqc.py annotate <repo> --narrative executive --text "…"
# engineering narrative: scope, method, caveats
python3 scripts/pqc.py annotate <repo> --narrative engineering --file notes.md
# triage after reading the code
python3 scripts/pqc.py annotate <repo> --finding F-1a2b3c4d5e --triage false_positive --note "test vector only"
python3 scripts/pqc.py annotate <repo> --issue PQC-AB12CD --owner "Payments SRE" --target-date 2027-03-31
python3 scripts/pqc.py annotate <repo> --issue PQC-AB12CD --step "Bump golang.org/x/crypto in services/pay/go.mod to v0.40+"
python3 scripts/pqc.py annotate <repo> --issue PQC-EF34GH --triage accepted_risk --note "HSM vendor PQ firmware Q3-2027; segmented VLAN"
python3 scripts/pqc.py report <repo> --pdf
```

## Writing the executive narrative
- Lead with the answer: readiness, the number of P0s, and what is exposed to harvest-now-decrypt-later.
- Stay calm and factual. The joint ONCD/NSA/CISA statement (2026-12-02) calls the findings real but not an immediate
  and widespread threat; NSA still asks to accelerate. The executive report and `EXECUTIVE_SUMMARY.md` always add a
  fixed "What is at risk" line (AES-256 and SHA-2/SHA-3 are not at risk; key exchange, long-lived signatures and
  trust anchors are). Don't contradict it, and don't spend narrative sentences repeating it.
- Do not present larger classical keys (P-384, RSA-3072) as a post-quantum step. Under `cnsa2` call them the NSS
  interim rule; otherwise they matter only where NSA PP-26-4956 names the smaller curve.
- Tie each recommendation to a date: 90 days, the 2027-01-01 acquisition gate, the 2030 phase-out, 2031.
- Name decisions, not tasks. For example: fund the PKI workstream, approve vendor-replacement budget, accept the risk
  on X until a date, mandate TLS 1.3 at the edge.
- Quantify effort as person-weeks, and say these are planning estimates.
- No jargon without a gloss: "ML-KEM (the new NIST/NSA standard for key exchange)".
- Never overstate. If context coverage is under 50 %, say that priorities may shift once owners confirm exposure and
  criticality.
- Stay calm and in proportion. NSA says to start now. It does not say RSA or ECC are broken today, and ordinary
  vulnerabilities (remote code execution, leaked keys) are still the likelier way in. The PQC plan runs alongside
  patching, not instead of it.
- Say what the scan cannot see. It reads configuration and code, so a clean result means the crypto *as configured*
  meets the profile, nothing more. Custody of HSM and signing keys, recovery and break-glass paths, vendor roadmaps and
  people processes stay manual. List them under decisions or open questions instead of letting a high score imply
  them.
- Name the contingency: how quickly the organisation could re-issue every certificate and rotate every key if
  attacks improve faster than planned. Report whether that has been rehearsed.

## Writing extra engineering steps
- Repo-specific and exact: the file, the function, and the change. "Replace `rsa.GenerateKey(rand.Reader, 2048)` in
  `internal/auth/keys.go:41` with an ML-DSA-87 key via `crypto/mldsa` (Go 1.27+). Keep RSA verification for tokens
  issued before cutover."
- Include the verification command and the rollback.
- Verify version and API claims against current vendor docs before writing them. The playbooks carry a "verify
  against current docs" banner for a reason.

## Sharing
- The HTML files are self-contained (inline CSS and SVG, no external requests) and safe to email or host internally.
- **Review before sharing outside the team.** The reports contain file paths, host names, cloud account and resource
  ids, and evidence snippets. Private keys are never included, but their *locations* are.
- Offer to publish `executive.html` as a private artifact link if the agent supports that. Only do it after the user
  agrees.
