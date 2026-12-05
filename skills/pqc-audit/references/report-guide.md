# Report guide: the output files, the writing rules and how to tailor a report

All output files go to `<repo>/pqc-audit-report/`. The `--out` option selects a different folder.

| File | Audience | Use |
|---|---|---|
| `executive.html`, `executive.pdf` | CISO, CIO, program office, board | Cover with the readiness score and the key numbers. The bottom line and the decisions. The six NSA actions as a step diagram. A "why now" page: Mosca's inequality with the numbers of this repository, and what a quantum computer breaks. Risk heatmap and top risks. Roadmap against the NSA and EO milestones. Effort |
| `engineering.html`, `engineering.pdf` | Engineering leads, platform, PKI, SRE | Migration map (algorithms found → workstreams). Then an issue register with filters: each location, the evidence, the score reasons, the exact playbook steps, snippets, verification and rollback |
| `PQC_REMEDIATION_PLAN.md` | Delivery and engineering | Phase 0, then one workstream for each remediation, in the order of the NSA actions. Each workstream has prerequisites, steps, `- [ ]` checklists, acceptance criteria, rollback and verification. Appendices: issue register and scoring |
| `checklist.md` | Ticket owners | One flat checklist for each issue |
| `EXECUTIVE_SUMMARY.md` | Email, Slack, PR description | Text summary of one page |
| `issues.csv` | Import into Jira, Linear or ServiceNow | One row for each issue: priority, owner, target date, deadline |
| `findings.csv` | Analysts | One row for each location |
| `findings.sarif` | GitHub code scanning, IDEs | File-based findings only. P0 and P1 are errors, P2 is a warning, P3 is a note. `security-severity` is the score divided by 10 |
| `cbom.cdx.json` | Compliance, EO 14412 CBOM, supply-chain tools | CycloneDX 1.6 cryptographic-asset BOM: algorithms, protocols, certificates, keys and libraries, with occurrences |
| `charts/*.svg` | Slides, wikis | Each chart and diagram as a standalone SVG |
| `scored.json`, `plan.json`, `inventory.json`, `infra-*.json`, `probe.json` | Automation | Machine-readable pipeline state |

The `--pdf` option renders the PDFs with headless Chrome, Edge or Chromium. If none of them is installed, it uses
WeasyPrint or wkhtmltopdf. If no renderer is installed, the command tells you. You can also print the HTML files from
a browser (A4, full-bleed cover, details expanded). The reports use system fonts only and download nothing.

## Writing rules

These rules apply to all text that a person reads. That text is the reports, the plan, the narratives, the notes,
the steps that you add and the documentation. The rules follow ASD-STE100 (Simplified Technical English), but not its
dictionary.

**Sentences**

1. Write a maximum of 20 words in an instruction and a maximum of 25 words in a description.
2. Give one instruction in each sentence. Start with the verb. If there is a condition, write the condition first.
3. Use the active voice. Use the passive voice only if you do not know who does the action.
4. Use only these verb forms: the imperative, the infinitive, the simple present, the simple past and the simple
   future. Do not write "has been", "would have" or "is being".
5. Use a word that ends in "-ing" only as part of a technical name (for example "code signing").
6. Put a maximum of three nouns together.
7. Write full sentences. Keep the subject, the verb and the articles.
8. Write one topic in each paragraph, in a maximum of six sentences. Use a vertical list for three or more parallel
   items.
9. Use one word for one thing. Use the term list below.
10. Start a warning with the command or the condition. Give the reason after it.
11. Use American spelling.

**Style and punctuation**

- Do not write slogans, idioms or metaphors.
- Do not use a semicolon. Do not join two clauses with a dash. Use a colon only before a list or an example.
- Do not write "(s)" for a plural.
- Do not sell. State the fact, the number and the source.
- To count words, count a path, a command, an identifier or a number as one word. Do not count a reference in
  parentheses.

**Text that these rules do not change**

- Labels can be fragments: headings, table cells, chart labels, finding titles and owner names.
- Technical names stay as their source writes them: algorithm names, standards, product names, commands and file paths.
- Text that you quote from a standard stays as the standard has it.
- Evidence can be a fragment (for example a list of algorithms). Put the fact first, because the reports cut long
  evidence.

**Term list**

| Write | Do not write |
|---|---|
| post-quantum | PQ, PQC (use these only in labels and names, for example "PQC readiness") |
| key exchange | key establishment, key agreement, KEX |
| cryptography | crypto |
| certificate | cert |
| CRQC, with the full name at first use: cryptographically relevant quantum computer | the full name again after the first use |
| harvest-now-decrypt-later, with a definition at first use | HNDL in a sentence (labels only) |
| "A quantum computer can break X." | quantum-vulnerable |
| "or", "and" | " / " between two words |
| for example, that is, through | e.g., i.e., via, etc. |

A name from a source keeps the words of the source. For example, NSA action 2 is "hybrid key establishment".

**Examples**

| Do not write | Write |
|---|---|
| Planning assumption: CRQC by 2030. The date is uncertain; the order of work is not. | This plan assumes that a quantum computer can break public-key cryptography by 2030. The date is an estimate. The order of the work does not depend on it. |
| Rehearse each rollback once in staging before the production change - an untested rollback is a hypothesis. | Do each rollback one time in staging before the production change. This shows that the rollback works. |
| Authorise change windows for the 1 P0 issue(s) in the next 90 days. | Approve change windows for the 1 P0 issue in the next 90 days. |
| Find every copy of each xpub and descriptor: watch-only and payment servers, databases, backups, logs, analytics, support tools, PSBT files, third-party APIs and block explorers | Find each copy of each xpub and each descriptor. Look on watch-only servers and payment servers. Look in databases, backups, logs, analytics and support tools. Look in PSBT files, third-party APIs and block explorers. |
| Signatures/trust must outlive 20y asset life + 2y migration vs 3.1y to 2030 - forgery window opens before replacement | The signatures must stay trusted for 22 years (asset life 20, migration 2). 2030 is 3.1 years away. An attacker can forge signatures before the replacement is complete. |
| If data must stay secret for x years and moving off classical cryptography takes y years, then once x + y is more than z, data sent today is already exposed: it can be recorded now and decrypted then. | x is the number of years the data must stay secret. y is the number of years the migration takes. z is the number of years until a CRQC exists. If x + y is more than z, data that you send today is at risk. |

**Text that the engine also uses as data (for contributors)**

Do not change these strings when you edit engine text. The engine compares them, parses them or makes ids from them.

- Algorithm labels, for example "ECDH/DH (SSH)". A label is part of the issue id.
- Finding titles. They are keys that remove duplicates.
- Evidence strings that become a finding id (infrastructure collectors and the endpoint probe).
- Labels that are keys or have a width limit. Examples are owner roles, short workstream names, tier labels, NSA
  action names and milestone labels. The seven section names of the executive report are also keys.

## Tailoring with annotations

The `annotate` command records your text in `.pqc/annotations.json`. The file stays when you run the audit again.
```bash
# executive narrative: one lead paragraph, then one list of decisions (see the next section)
python3 scripts/pqc.py annotate <repo> --narrative executive --file executive.md
# engineering narrative: scope, method, limits
python3 scripts/pqc.py annotate <repo> --narrative engineering --file notes.md
# triage after you read the code
python3 scripts/pqc.py annotate <repo> --finding F-1a2b3c4d5e --triage false_positive --note "This is a test vector."
python3 scripts/pqc.py annotate <repo> --issue PQC-AB12CD --owner "Payments SRE" --target-date 2027-03-31
python3 scripts/pqc.py annotate <repo> --issue PQC-AB12CD --step "Change golang.org/x/crypto in services/pay/go.mod to v0.40 or later."
python3 scripts/pqc.py annotate <repo> --issue PQC-EF34GH --triage accepted_risk --note "The HSM vendor ships post-quantum firmware in Q3 2027. The HSM is on a segmented VLAN."
python3 scripts/pqc.py report <repo> --pdf
```

## Writing the executive narrative

Shape:

- Write one lead paragraph first, with a maximum of six sentences. It gives the answer: the readiness score, the
  number of P0 issues, and the data that an attacker can record today and decrypt later.
- Then write one list of the decisions that are specific to this target. Put a blank line before the list and after it.
- Record a narrative that has a list with `--file`. The `--text` option is for one paragraph.

Content:

- Give facts in proportion. The joint ONCD, NSA and CISA statement (2026-12-02) says that the findings are real. It
  also says that they are not an immediate and widespread threat. NSA still asks organizations to accelerate.
- The executive report and `EXECUTIVE_SUMMARY.md` always add a fixed "What is at risk" line. It says that a quantum
  computer does not break AES-256, SHA-2 or SHA-3. It says that the risk is in key exchange, long-lived signatures and
  trust anchors. Do not contradict that line, and do not repeat it in the narrative.
- Do not present larger classical keys (P-384, RSA-3072) as a post-quantum step. With the `cnsa2` profile, call them
  the NSS interim rule. With other profiles, they are important only where NSA PP-26-4956 names the smaller curve.
- Give a date for each recommendation: 90 days, the 2027-01-01 acquisition gate, the 2030 phase-out, or 2031.
- Name decisions, not tasks. Examples: fund the PKI workstream, approve the budget to replace a vendor, accept a
  risk until a date, require TLS 1.3 at the edge.
- Give the effort in person-weeks. Say that the numbers are planning estimates.
- Explain each technical term at first use: "ML-KEM (the new NIST and NSA standard for key exchange)".
- Do not overstate. If context coverage is less than 50%, say that priorities can change after owners confirm exposure
  and criticality.
- NSA says to start now. It does not say that RSA or ECC are broken today. Ordinary vulnerabilities (remote code
  execution, leaked keys) are still the more probable attack. The post-quantum plan runs together with patching and
  does not replace it.
- Say what the scan cannot see. The scan reads configuration and code. A clean result means only that the
  cryptography, as configured, meets the profile. These items stay manual: custody of HSM keys and signing keys,
  recovery and break-glass paths, vendor roadmaps, and people processes. List them as decisions or open questions. Do
  not let a high score imply them.
- Name the contingency: how fast the organization can issue each certificate again and rotate each key, if attacks
  improve faster than planned. Say if the organization did a rehearsal.

## Writing extra engineering steps

- Make each step specific to the repository and exact. Name the file, the function and the change.
- Example: "Replace `rsa.GenerateKey(rand.Reader, 2048)` in `internal/auth/keys.go:41` with an ML-DSA-87 key from
  `crypto/mldsa` (Go 1.27+). Keep RSA verification for tokens issued before the cutover."
- Include the verification command and the rollback.
- Before you write a version or an API name, check it in the current vendor documentation. The playbooks carry the
  same warning.

## Sharing

- The HTML files are self-contained (inline CSS and SVG, no external requests). You can send them by email or host
  them internally.
- **Review the reports before you share them outside the team.** They contain file paths, host names, cloud account
  ids, resource ids and evidence snippets. They never contain a private key, but they give the location of each
  private key.
- If the agent can publish a private artifact link, offer to publish `executive.html`. Publish only after the user
  agrees.
