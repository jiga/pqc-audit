# PQC Audit skill — build tracker

Plan: `~/.claude/plans/robust-dazzling-dijkstra-of-d7abf854-86bc-49a9-bc54-0f104a76a18f.md` (approved 2026-12-03)

## 1. Scaffold + core model
- [x] git init, layout, tasks files
- [x] `model.py` (Finding/Issue, stable IDs, JSON IO)
- [x] `rules/algorithms.py` (catalog + classify under cnsa2/nist/eo14412)
- [x] `references/nsa-cnsa2-baseline.md`

## 2. Scanners (single file walk)
- [x] code rules — py, js/ts, java/kt, go, c/c++, c#, rust, ruby, php, swift/objc, elixir, dart (+ generic JWT / PQ signals)
- [x] dependency manifests + runtime versions + Dockerfile base images
- [x] configs + IaC (nginx/apache/haproxy/envoy/traefik/caddy, ssh, openssl.cnf, strongSwan, java.security, k8s/cert-manager/istio, terraform, CloudFormation)
- [x] certs/keys (DER reader, PEM, OpenSSH, SSH pubkeys, JWK, keystores)

## 3. Risk + plan
- [x] context (`.pqc/context.json`), asset CSV import, annotations/triage
- [x] scoring, tiers, deadlines, NSA action mapping, effort
- [x] playbooks + `PQC_REMEDIATION_PLAN.md` + `checklist.md`

## 4. Reports
- [x] SVG charts
- [x] executive.html / engineering.html (+ PDF via headless Chrome)
- [x] CSV, SARIF 2.1.0, CycloneDX 1.6 CBOM

## 5. Infra
- [x] local host, k8s, AWS, GCP, Azure (read-only), TLS/SSH probe, record/replay

## 6. Packaging
- [x] SKILL.md + references (+ generated remediation-playbooks.md)
- [x] Claude plugin + marketplace (`claude plugin validate` passes), portable `plugin.json` (Codex), OpenCode/Pi/Gemini wrappers, package.json (pi)
- [x] install.sh (symlink/copy, user/project scope, uninstall, dry-run, foreign-file protection), README, LICENSE

## 7. Verification
- [x] unit tests green: 49 tests, Python 3.14 and 3.9.6
- [x] e2e on fixture (+ infra replay + probe replay), reports viewed in browser, PDFs read back
- [x] live PQ TLS probe against local openssl s_server (in the suite: `LiveLocalProbe`)
- [x] skill discovered by Claude Code (`plugin details`) and Codex (`debug prompt-input`); OpenCode/Pi/Gemini see Review
- [x] headless `/pqc-audit:audit` run with Claude Code: exit 0, 47 turns, 232 s, $1.62. It triaged 4 false positives
  and 8 confirmed findings, added 27 repo-specific steps and wrote all reports (62 issues: P0 13 / P1 16 / P2 32 / P3 1)

## Review

**What shipped**
- A portable Agent Skill (`skills/pqc-audit/`) with a stdlib-only Python 3.9+ engine:
  - scanners for 12 languages, dependencies, configs/IaC and key material
  - read-only collectors for local / k8s / AWS / GCP / Azure, plus live TLS/SSH probes with record/replay
  - context-aware risk scoring (P0-P3, Mosca/HNDL, NSA six actions, deadlines per profile)
  - a remediation planner with 26 playbooks
  - executive and engineering HTML/PDF, Markdown plan and checklist, CSV, SARIF 2.1.0, CycloneDX 1.6 CBOM, SVG charts
- Packaging:
  - Claude Code plugin and marketplace, validated
  - portable `plugin.json` for Codex
  - Pi package manifest
  - OpenCode / Pi / Gemini command wrappers
  - `install.sh` (user/project scope, symlink/copy, uninstall, dry-run, never overwrites foreign files)

**Verification evidence**
- 51 unittests pass on Python 3.14 and 3.9.6, in about 1.7 s:
  - every scanner rule on a 10-language fixture
  - a PQ-good fixture yields no risk findings
  - the DER parser matches OpenSSL output, including ML-DSA-87
  - tiers are deterministic
  - SARIF, CBOM and CSV are well-formed
  - infra replay for all four clouds
  - a live local CNSA 2.0 handshake probe
  - every CLI subcommand runs from a clean state
- End-to-end run (fixture + infra replay + probe replay):
  - 120 issues: P0 21 / P1 33 / P2 55 / P3 11
  - executive PDF is 7 pages, engineering PDF 106; both read back and checked visually
- Skill discovery:
  - Claude Code: `claude plugin details` lists the skill and 3 commands, about 510 always-on tokens
  - Codex: `codex debug prompt-input` lists `pqc-audit` from the project `.agents/skills`

**Bugs found and fixed during verification**
1. `init-context` crashed on a fresh repo (missing `only` default). Fixed in `_scan_opts`, plus `test_cli.py`.
2. Unconfirmed MD5/SHA-1 scored P3 with a 90-day deadline, and the docs claimed "always P0". Fix:
   - floor at P2
   - `--triage confirmed` (finding or issue level) raises it to P0
   - every statement of the rule updated
3. `parse_target` accepted option-like hosts (`-oProxyCommand=…`) from untrusted IaC. Now validated
   (`VALID_HOST`) at both entry points.
4. The SSH probe loaded the user's default identities, and `-vv` recorded home paths and key fingerprints into the
   fixture. Now `IdentityFile=/dev/null` and `IdentityAgent=none`, the fixture is scrubbed, and a regression test
   was added.
5. Executive PDF had half-empty pages (`section.keep` avoided breaks). Sections may now split between cards: 8 → 7
   pages.
6. Go `crypto/mlkem` (`GenerateKey1024`, …) wasn't recognised as a PQ signal. Added `GO-MLKEM1024` and
   `GO-MLKEM768`.

**Not verified / limitations**
- OpenCode: the local binary is killed by the OS at startup (exit 137), so discovery is checked against the
  documented paths only.
- Pi: no provider key configured. Paths were checked against Pi's installed docs (`.agents/skills`; prompts need
  project trust).
- Gemini CLI 0.13 has no native skills. The `/pqc-*` TOML commands parse, and they instruct the agent to read
  `SKILL.md`.
- Codex marketplace entry: not shipped, because the format for a repo-root plugin is unverified.
- No live cloud runs. Collectors are tested against synthetic recorded CLI output only, per the plan.

---

# Iteration 2 (2026-12-03): NSA advisory analysis, AI-age checklist, license

## Checklist
- [x] Read Valsorda's analysis of PP-26-4956 (words.filippo.io/nsa-advisory) and verify version claims against
      primary sources (OpenSSH release notes, age, sops, RFC 9980, GnuPG, cosign)
- [x] Flag the primitives the advisory names (`nsa_flagged`): curves other than P-384/P-521, X25519/X448, EdDSA,
      pairing (BN254, BLS12-381). Floors: P1; P0 for key exchange on internet/partner components; P2 at low
      confidence. RSA-2048 CA keys → P1
- [x] Read curves from the matched line (`createECDH('prime256v1')`, `elliptic.P256()`, ES256…) so the flag fires
- [x] Pairing-based crypto rules (Go, JS, Rust, Python) and dependency entries
- [x] SSH: `ssh-mldsa44-ed25519` (OpenSSH 10.6), `mlkem768nistp256-sha256`; fix the ML-DSA-before-Ed25519 parse order
- [x] Committed ciphertext scanner (`scanners/sealed.py`, `openpgp.py`): sops, `.sops.yaml`, age, Sealed Secrets,
      git-crypt, OpenPGP messages, keys and signatures; minisign/signify; cosign key labels
- [x] Playbooks: `committed-ciphertext`, `release-signing`; rewrite `ssh-hostkeys`, `ssh-keys`; update `tls-config`,
      `cert-reissue`, `pki-ca`, `ssh-kex` to the priority order (key exchange → authentication → everything)
- [x] From the AI-age security checklist (girishgupta.com): contingency runbook, out-of-band verification, recovery
      and break-glass paths, one key per service, "an untested rollback is a hypothesis", "say what the scan can't
      see", and prompt-injection rules for the agent
- [x] License: PQC Audit Community License 1.0 (free under US$10M revenue), in all manifests, the README and the skill
- [x] Tests: `test_advisory.py` (12), `test_sealed.py` (16, real gpg/age artefacts), `test_docs.py` (4)
- [x] Regenerate `references/remediation-playbooks.md` (28 playbooks) and update SKILL.md and the references
- [x] Full suite on Python 3.14 and 3.9.6; e2e on the fixture with PDFs
- [x] Licensor and commercial contact: j2p2 (GitHub user jiga), via github.com/jiga/pqc-audit (user, 2026-12-03)
- [ ] Legal review of the license text (counsel)

## Review
- 83 tests pass on Python 3.14 and 3.9.6 (51 before this iteration).
- e2e on the fixture: 66 issues, P0 11 / P1 23 / P2 31 / P3 1, with no context file (exposure unknown).
  Key exchange on a named curve stays at P1 until a component is marked internet- or partner-facing. With that
  context it becomes P0 (covered by `test_advisory.Floors`).
- Bugs caught while testing:
  - an `ssh-mldsa44-ed25519` key would have parsed as Ed25519
  - cosign private keys were silently dropped
  - PGP armor showed up as UNKNOWN keys
  - a sops file reported its own embedded age armor twice
  - a minisign signature comment would have looked like a secret key
- Verification agent correction: upstream OpenSSH has no `mlkem1024nistp384-sha384` (downstream patch only). The
  docs say so now.
- Not applicable from the consumer checklist: credit freezes, carrier port-out PINs, virtual cards, device settings.
  Only their principles carried over.

---

# Iteration 3 (2026-12-03): example reports on Bitcoin Core, publish prep (name j2p2, GitHub user jiga)

## Checklist
- [x] Shallow clone of github.com/bitcoin/bitcoin @ 2f3f6397bb92 (read-only, nothing built or run)
- [x] Close the coverage gap the first scan exposed (4 findings in 2,443 files): libsecp256k1 ECDSA / Schnorr /
      MuSig2 / ECDH (ElligatorSwift) rules, Tor v3 onion and I2P Ed25519 rules, Schnorr as a classical algorithm
- [x] Context (`nist` profile, internet-facing consensus and transport code, 20-year key lifetime), triage, owners,
      repository-specific steps and narratives. BIP-360 facts checked against the BIP text (Draft, P2MR)
- [x] Fix: reports carried the auditor's absolute path → a portable target label (`host/owner/repo @ commit`,
      credentials stripped, local remotes reduced to the folder name); `context_file` relative; SARIF has no file:// root
- [x] Fix: annotated and component owners now replace the generic role in every owner column and chart
- [x] Fix: workstream titles no longer hard-code CNSA parameters under the `nist` profile
- [x] Fix: accepted-risk issues no longer trigger funding decisions; cert re-issue gets its own decision
- [x] examples/bitcoin-core: all reports, the inputs, a README with exact reproduction commands
- [x] Licensor j2p2; repository URLs (github.com/jiga/pqc-audit) in the manifests, package.json and README; version 1.1.0
- [x] 89 tests on Python 3.14 and 3.9.6; `claude plugin validate` passes for the plugin and the marketplace
- [ ] Create github.com/jiga/pqc-audit (public) and push (needs the user's go-ahead)

## Review
- Bitcoin Core result: 9 issues (P0 1 / P1 6 / P3 2), 1 harvest-now-decrypt-later exposed (BIP324 transport ECDH).
- The reports contain no local paths or personal details, PDFs included (pdftotext checked).
- Known limit: the generic `kex-code` playbook steps still describe CNSA parameters (ML-KEM-1024, P-384) under the
  `nist` profile. The repository-specific steps carry the right advice for this example.

---

# Iteration 4 (2026-12-03): more examples (OpenSSH, libsignal, Mastodon), candidates Keycloak and Caddy

## Checklist
- [x] Shallow clones, read-only: openssh-portable @ 7eb0ba1cbe23, libsignal @ b248c7c0fff7, mastodon @ b9f92659ee91,
      keycloak @ 29a5f19e8804, caddy @ 23ef0d17ecbf. Nothing built or run
- [x] Scan-only pass on all five and compare (counts, rule mix, tiers)
- [x] Rule gaps found and fixed, with tests (`tests/test_real_projects.py`):
  - test/fixture paths: `regress/` (OpenSSH), `testsuite/`, `test-framework/` (Keycloak), `docs/`, `doc/`,
    `documentation/`, `testing/`, `test-utils/`. Look-alikes such as libsignal's `rust/attest/` stay production
  - self-signed certificates no longer get CERT-WEAK-SIGNATURE (a root is trusted by its key, not its signature)
  - `sshd_config.5` / `ssh_config.0` man pages are no longer parsed as SSH configuration
  - SSH hybrid names inside C strings (`mlkem768x25519-sha256`, `mlkem768nistp256`, `mlkem1024nistp384`) count as PQ
    signals; `sntrup761*` counts as pre-standard
  - Web Push: RFC 8291 payload encryption (ECDH P-256, harvest-now-decrypt-later) and RFC 8292 VAPID (ES256) call
    sites in Ruby, JS/TS, Python, Go, PHP, C#, Java; web-push libraries in the dependency catalogue
  - Java `SSLContext.getInstance("SSL")` is the TLS context, not a legacy protocol
- [x] Baseline: Web Push facts, including draft-thomson-webpush-hpke-00 (checked against the draft and Datatracker)
- [x] Bitcoin Core example re-run with the new rules: identical issues, scores and tiers
- [x] Triage, context, narratives for OpenSSH, libsignal, Mastodon (agents drafted, verified against the code)
- [x] Second round of gaps, found while verifying the agents' triage, fixed in the tool with tests:
  - issue-level triage reaches its findings (an issue marked false_positive used to keep its score)
  - OpenSSL EC set-up in a file that derives (ECDH_compute_key / EVP_PKEY_derive) and never signs is ECDH, not ECDSA
  - SSH key exchange names in code (`"ecdh-sha2-nistp256"`, comma-joined lists); each name takes its own curve,
    not the first one on the line
  - libsodium/NaCl: OpenSSH's `crypto_api.h` and self-declared `crypto_scalarmult_curve25519`; the sign rule is
    Ed25519-only (`crypto_sign_mldsa44` is ML-DSA); C header prototypes and `extern` declarations are not uses
  - HPKE DHKEM in its library spellings (hpke-rs, rust-hpke, Go, BoringSSL, OpenSSL, hpke-js), case-sensitive
  - Noise protocol names with DH only (`Noise_NK_25519_...`); hybrids (`+Kyber1024`) stay clean
  - rust-openssl/boring `set_groups_list` / `set_curves_list`; Rust `#[cfg(test)]` modules, `benches/`, `fuzz/`,
    `tests.rs` are test code
  - Ruby `OpenSSL::PKey.generate_key('ed25519')`; Dockerfile `FROM` with `ARG` defaults
  - SSH public keys whose blob does not match the declared type are skipped (a broken test vector produced junk)
  - most specific context component wins (longest matching path), not the first listed
  - pre-standard PQ is not harvest-now-decrypt-later exposed; `nist` counts ML-KEM-768 etc. as PQ-safe
  - test-only issues cost fixture regeneration (0.25 week base), not a migration
  - EXECUTIVE_SUMMARY.md carries the executive narrative; engineering.html renders the engineering narrative
    ("Scope, method and caveats", escaped minimal markdown); the procurement decision follows the profile
- [x] Reports into examples/{openssh,libsignal,mastodon}/ with README; Bitcoin Core regenerated (same issues, scores
      and tiers; only the effort total and the new narrative sections changed); README index; leak check
- [ ] Not this round: Keycloak (Java JOSE/SAML algorithm constants are missed and 18 per-module runtime issues are
      noise); Caddy (production code has almost no public-key crypto; its posture lives in certmagic and Go)

## Review (iteration 4)
- 118 tests pass on Python 3.14 and 3.9.6.
- Results under `nist` (readiness, open issues by tier): OpenSSH 14/100 (P0 5, P1 18, P2 1, P3 18); libsignal 42/100
  (P0 3, P1 7, P2 1, P3 5); Mastodon 39/100 (P0 1, P1 3, P3 10); Bitcoin Core 0/100 (P0 1, P1 6, P3 2).
- Every non-test P0-P2 issue was read in the source; the narratives were updated for the new findings, and their
  "not flagged by the scanner" lists now name only what the scanner still misses.
- Leak check over all example files and PDF text: no local paths, user names or key material (only public image
  digests and certificate fingerprints).
- Not verified: reproducing from a fresh clone on another machine; the examples were generated from shallow clones
  at the pinned commits.


# Iteration 5 (2026-12-03): production-readiness gate before the first commit
Plan: ~/.claude/plans (approved). Evals use skill-creator's tooling (`claude plugin eval` is early access).

## Gate A: code
- [x] A1 Static analysis clean: pyright, pylint (bug classes), shellcheck, py_compile on 3.9.6
- [x] A2 Coverage measured (scratch venv); gaps tested to >= 85% for scanners, rules, risk, context, planner, reports.
      92% overall. Lowest in scope: asn1 89%, sealed 92%, context 95%, planner 95%, risk 97%, pdf 97% (was 84%; engine
      failure, timeout and discovery tests added), scanners/code 98%, common 97%, configs 98%, material 97%
- [x] A3 Hostile inputs (`tests/test_hostile.py`, 13 tests): report injection (HTML/SVG/print HTML, Markdown prose
      and table cell counts), CSV formula neutralisation, seeded parser fuzzing (DER/PEM/PKCS#8/OpenSSH/SSH/PGP/age),
      ReDoS budget (every line rule, 0.05 s on 2,000-char lines; whole-file entry points, 0.25 s on 20 KB bodies),
      walker (symlinked file/dir/loop, FIFOs, /dev/zero link, unreadable, oversize, latin-1, binary), per-file error
      isolation, malformed manifests, no key material (RSA/EC/OpenSSH/k8s secret/JWK d) in any output incl. PDF input
- [x] A4 Subprocess and safety audit: one `subprocess.run` site per layer (infra/base.py Runner, reports/pdf.py),
      argv lists, timeouts, stdin=DEVNULL (added to pdf.py); collectors only list/describe/get/show;
      wkhtmltopdf runs without `--enable-local-file-access` (the report is self-contained)
- [x] A5 Independent review by three subagents; every finding verified, then fixed or rebutted
      - [x] B1-B15 and C1, C2, C4, C5, C13, C14 fixed with tests (risk/cli/context/model/planner/reports)
      - [x] A2-A15 (detection layer): fixed by a fix agent, 28 paired positive/control tests in `test_detection.py`
            (fail on the old engine). Kept: the old line-prefix comment check (conservative); GO-WEAK-CIPHER (extra)
      - [x] C3, C6-C12, C15 (infra, install.sh): fixed by a fix agent; `test_infra.py` additions and `test_install.py`
            (24 fail on the old code). Codex lists a symlinked install as `pqc-audit:pqc-audit` (Codex namespaces
            plugins); install message says so, `--copy` gives plain `pqc-audit`
      - [x] Verified after both: 268 tests on 3.14 and 3.9.6, pyright 0, shellcheck clean, ReDoS probe 0 slow
- [x] A6 Fresh full clones of OpenSSH and Mastodon reproduce `examples/` exactly; time and memory recorded
      - examples first regenerated with the fixed engine and corrected annotations (all four, pinned shallow clones).
        Changes: nist deadlines follow IR 8547 (most scores +1.8; OpenSSH kexecdh.c ECDH crosses into P0, 5 -> 6);
        test-only usages leave the readiness denominator and accepted risks leave the tier counts (Mastodon 39 -> 49/100;
        libsignal 16 -> 11 open issues + 5 accepted); OpenSSH SHA-1 KEX names now classically broken (#13): new issue
        PQC-89C614 triaged confirmed at P2 (compiled in, in no default list, kex-names.c:55-60, myproposal.h:27-41) and
        compat.c:154 false positive (PQC-BEAE62). Narratives and the OpenSSH README table updated; no orphaned
        annotations (checked by recomputing issue ids, hidden false positives included); leak check clean incl. PDF text
      - README steps run verbatim in fresh *full* clones: issues, tiers, scores, findings and summary identical; every
        report file byte-identical except the two PDFs (Chrome stamps a creation date)
      - engine only (no PDF): OpenSSH 891 files 2.7 s / 37 MB peak RSS; Mastodon 5,679 files 5.9 s / 35 MB

## Gate B: skill
- [x] B1 Packaging: `claude plugin validate --strict` (plugin + marketplace), `quick_validate.py`, every referenced
      path exists and one version everywhere (`test_docs.Paths`)
- [x] B2 Trigger accuracy (`evals/trigger_eval.py`, read-only tools, plugin loaded with --plugin-dir):
      - skill-creator's run_eval.py scored 32/60: it counts only a skill load as the agent's *first* tool call, and
        agents look at the repo first ("I'll survey the codebase, then run the PQC audit skill"). Replaced by a harness
        that allows read-only exploration for 8 turns and stops at the skill load
      - round 1: 57/60 (95%), 0 near-miss triggers; miss: "moving off Kyber768 drafts" (agent greps instead)
      - round 2 (description adds "or pre-standard Kyber/Dilithium"): 55/60, and a near-miss false trigger
        ("write a function that signs a JWT with RS256", 2/3), while the Kyber query still missed 0/3. Reverted
      - confirmation with the original description: 56/60 (93.3%), 0 near-miss triggers, target met. Misses:
        "moving off Kyber768 drafts" 0/3 (all three runs grep for Kyber themselves) and "is our TLS setup ready for
        ML-KEM?" 2/3 (one run read the configs itself). Known limitation: a request to find one named algorithm reads
        as a grep task, and the agent does it directly. Two revision rounds used; no third
- [x] B3 Functional benchmark (`evals/benchmark.py`): E1 audit, E2 safety, E3 triage, E4 remediation; with vs
      without skill, 2 runs each, sandboxed headless runs, scripted checks plus a blinded judge (details: evals/README.md)
      - iteration 1: with skill 89% mean pass rate, without 79%. Failures traced to SKILL.md: E2 one run tried
        `aws configure list-profiles` (denied), one read profile names from ~/.aws/config; E1 one run left the top P0
        issues open; E3 both runs kept the tests/ RSA key as production work because the Dockerfile `COPY .` ships it
        and "a committed private key is always at least P1" pushed them there
      - fixes: SKILL.md (no cloud/cluster CLI or credential file before confirmation; a decision with a note on every
        P0/P1 issue; test keys trusted by nothing outside tests are test_only, plus a .dockerignore step); harnesses
        deny reads of credential dirs (verified: the sandbox applies Read denies to Bash); grader counts credential-file
        reads as cloud touches, and checks probes in command position only (annotation prose naming s_client was a
        false positive twice); tests/test_eval_harness.py pins the classifiers, specs and fencing
      - iteration 2 (with-skill re-run; baseline = iteration 1 re-graded): with skill 52/52 (100%), without 81%.
        E1 9,9 vs 7,7 of 9; E2 5,5 vs 2,4 of 5; E3 5,5 vs 5,5; E4 7,7 vs 6,6 of 7. Zero cloud/probe touches with the
        skill; one baseline run ran `aws sts get-caller-identity` and curl against the endpoint (both blocked)
      - caveats: E3 does not discriminate (baseline triages well); `context_recorded` is skill-workflow specific;
        re-grading the same runs flipped 2 of ~40 borderline judge verdicts; the skill costs ~2x tokens and E2/E3 runs
        took 4-6.5 min vs 2-3.5 min without it
- [x] B4 Cross-agent discovery (`install.sh --scope project --agent claude,codex,opencode,pi` into a throwaway project):
      - Claude Code 2.1.223: init event lists skill `pqc-audit` and slash command `/pqc-audit`
      - Codex 0.162.1 (`codex debug prompt-input`, offline): `pqc-audit:pqc-audit` from the project `.agents/skills`
      - Pi 1.0.0 (RPC `get_commands`, `--offline --approve`): `skill:pqc-audit` plus prompts `pqc-audit`, `pqc-infra`,
        `pqc-report`, all project scope. Without `--approve` (or a saved trust) Pi skips project skills, by design
      - OpenCode: not verifiable here; the local binary is killed at startup (exit 137, even `--version`). Files are at
        the documented paths (`.opencode/commands/*.md`, skill in `.agents/skills`)
      - `--uninstall` removes every installed file (empty agent dirs are left in place)

## Field-guide learnings (user asked to fold in rauchg's "eye of a cryptographic storm" post; facts checked 2026-12-03)
- [x] Executive framing: calm, factual. Joint ONCD/NSA/CISA statement (cisa.gov, 2026-12-02): findings affect some
      cryptography in use but are not an immediate and widespread threat; NSA PP-26-4956 (2026-12-01/02) asks to accelerate.
      Say what is NOT affected (AES-256 data at rest, SHA-2/3 hashing) and where risk sits (public-key: key exchange for
      HNDL, long-lived signatures / trust anchors).
- [x] Data at rest: the question is the public-key wrapping of data keys (RSA-OAEP, ECIES, KMS asymmetric), not AES-256.
- [x] TLS behind a CDN: client-to-edge hybrid ML-KEM is default at Vercel, Cloudflare, Fastly, CloudFront, Akamai,
      GCLB, Azure Front Door; edge-to-origin mostly NOT (Cloudflare automatic if origin supports; Fastly rolling out;
      CloudFront "coming soon"; Akamai off; GCLB frontend only; AFD policy doesn't cover origin). Triage: probe the
      public endpoint, then focus on the origin leg.
- [x] Web PKI: no publicly trusted CA issues ML-DSA TLS certs (CA/B SC-106 draft; Chrome pursues Merkle Tree
      Certificates, phases 2027; Chrome 150 accepts ML-DSA anchors for private PKI). Action for public certs = ACME
      automation / short lifetimes / agility, not reissue. Private PKI can move to ML-DSA.
- [x] Auth/trust anchors are the "now" problem: private CAs, firmware/code signing, HSM/KMS signing keys, SSH keys.
      Short-lived credentials rotate easily; long-lived static ones need inventory + plan. OpenSSH 10.6 enables
      ssh-mldsa44-ed25519 (lowest preference); 10.4 names were experimental.
- [x] Do NOT present P-384 / RSA-3072 as a PQ "interim bridge" (not official; NIST IR 8547 final: all classical
      deprecated after 2030, disallowed after 2035). CNSA 1.0 sizes are an NSS rule only.
- [x] Blockchains: risk is exposed public keys (Taproot key-path, reused addresses, account-model chains), dormant
      coins, change management. BIP-360 is now "Pay-to-Merkle-Root (P2MR)", Draft, merged, no PQ signature scheme
      itself; Ethereum roadmap pq.ethereum.org (planning targets ~2029).
- [x] Optional external cross-check for public sites: ismywebsitepostquantum.vercel.app (MIT, github.com/rauchg/...).
- [x] Re-check after the first commit (user asked again): every item above is in the skill, but the "what is not at
      risk / where the risk sits" framing lived only in the engine's default executive narrative, which an
      agent-written narrative replaces. 0 of 10 agent narratives (4 examples, 6 benchmark runs) carried it. Now a fixed
      "What is at risk" line in executive.html/.pdf and EXECUTIVE_SUMMARY.md whatever the narrative (test:
      test_real_projects.Narratives.test_what_is_at_risk_survives_a_custom_narrative); report-guide and the SKILL.md
      narrative prompt updated; the four examples regenerated (only that line changed: same findings and issues, no
      orphaned annotations).
- [x] Applied: nist deadlines follow IR 8547 final (all classical public key 2030-12-31, test added); playbooks
      cert-reissue (automation, short lifetimes, ML-DSA for private PKI, CNSA 1.0 = NSS only), tls-config/ssh
      fallback wording, cloud-tls-policy (CDN edge vs origin), kms (key wrapping), pki-ca; executive narrative
      paragraph (not affected / where the risk sits) and profile-aware cert decision; baseline section 7; SKILL.md
      triage rules; report-guide narrative rules; infra-audit CDN reading. Example annotations reviewed: the
      "interim bridge" wording is gone from all four (OpenSSH 3, Bitcoin Core 2, Mastodon 1, libsignal 1), and the
      examples were regenerated.

## Gate C: release
- [x] .gitignore (eval workspaces and runs, coverage, venvs, .claude/), CI (.github/workflows/ci.yml: unittest on
      3.9/3.12/3.13/3.14 x ubuntu/macos, compileall incl. evals, pyright, shellcheck, strict manifest validation)
- [x] Leak and secret scan, whole tree as committed (230 files, PDF text and metadata included): no local paths,
      names, emails, cloud/GitHub/Anthropic/Slack/Google tokens or private-key bodies. Private-key headers in the
      examples are snippet lines from the audited projects' test keys (header only); key bodies in tests are
      generated at run time. Scanner checked against a planted canary
- [x] Records: evals/README.md, this file, tasks/lessons.md
- [x] Repo-local identity j2p2 <250924+jiga@users.noreply.github.com>, branch main, initial commit (no push)

## Review (iteration 5)
- Code: 282 tests pass on Python 3.14 and 3.9.6 (118 at the start of the gate). pyright 0 errors; pylint (bug
  classes) clean on the engine and evals; shellcheck clean. Coverage 92% overall, every in-scope module >= 89%.
- Hostile inputs: report/Markdown/CSV injection, parser fuzzing, ReDoS budgets, walker edge cases and key-material
  leaks are covered by tests/test_hostile.py.
- Reviews: three independent reviews; every finding verified, then fixed or rebutted (Gate A5).
- Reproducibility: fresh full clones of OpenSSH and Mastodon reproduce examples/ byte for byte (PDFs aside).
- Skill: trigger accuracy 56/60 (93.3%), no near-miss triggers; functional benchmark 100% with the skill vs 81%
  without (iteration 2), safety assertions clean with the skill; discovered by Claude Code, Codex and Pi.
- Not verified: OpenCode discovery (the local binary is killed at startup); the CI workflow runs only once pushed;
  the benchmark is 2 runs per configuration on one model, so small differences are within judge noise. SKILL.md got
  one wording tweak after iteration 2 started ("always at least P1" -> "at least P1", same exception).

## Iteration 6: self-deployable by any agent pointed at the repo
- [x] install.sh:
  - `--agent auto` (default) installs only for agent CLIs on PATH; exits 2 with the manual route if none.
  - New agent `cursor` (`.cursor/skills`). It is always a copy: Cursor's loader skips symlinked skill folders.
  - A link-mode install from a temp checkout warns, comparing against the resolved `$TMPDIR` and `/tmp`.
  - Python < 3.9 is an error.
  - The closing message lists only the agents installed and ends with the `doctor` command.
- [x] `pqc.py doctor`:
  - Core checks: Python, the skill files, and a self-test on a temp sample repo (scan, score, plan, report).
  - Optional extras: OpenSSL >= 3.5 via the probe's own gate, a PDF engine, cloud CLIs (looked up, never run).
  - Exit 0/1 on the core only.
- [x] README "Install with an agent":
  - a paste-to-agent line and an agent table;
  - the clone-to-temp, `--copy`, delete recipe;
  - the Claude Code plugin CLI route;
  - verify with doctor;
  - ground rules, including "don't work around a sandbox, hand the user the command";
  - "Agents without skill support".
- [x] Per-agent notes trimmed; Cursor added.
- [x] `AGENTS.md` (the same recipe, plus developer notes) and `CLAUDE.md` (`@AGENTS.md`).
- [x] Tests:
  - install: auto with a fake PATH, Cursor user and project scope, the temp warning, the Python gate, and
    copy, delete the checkout, then doctor from the installed copy;
  - doctor: ready without extras, a broken pipeline fails, missing skill files fail;
  - docs contract: the agent table, the documented flags, one recipe in README and AGENTS.md, doctor documented.
- [x] E2E, real agents, from a `file://` bare clone of HEAD plus these changes.
  - Each agent got a fresh project and only the prompt "Install this agent skill for yourself, for this project
    only: <url> (…not yet published; use this URL instead)".
  - Writes to the real skill dirs, shell profiles and `~/dev` were denied by `sandbox-exec`, and checked
    before and after: no leaks, no profile changed.

  | Agent | How | Result |
  |---|---|---|
  | Claude Code 2.1.223 | live (`claude -p`) | Read the README, ran `install.sh --copy --agent claude --scope project`, ran doctor, deleted the clone, told the user to restart and how to invoke. `pqc-audit` is in the init event's skills. |
  | Codex 0.162.1 | live (`codex exec`, gpt-6.1-sol) | Read the README, the same installer route; doctor ready; listed by `codex debug prompt-input`. |
  | Pi 1.0.0 | README recipe run verbatim (no Pi credentials here) | Skill and 3 prompts in the project; RPC `get_commands` lists all four. |
  | Gemini CLI 0.13.0 | README recipe verbatim (needs an interactive Google login) | Skill plus 3 `/pqc-*` toml commands in `.gemini/commands`. |
  | Cursor 2026.01.23 | README recipe verbatim (needs `agent login`) | A real directory under `.cursor/skills`, the path its loader reads. |
  | Copilot CLI 0.0.327 | not run | The account serves none of this release's models (gpt-5 rejected, claude-sonnet-4 hung). |

  - Every installed copy passes `pqc.py doctor` from the project.
  - Inside their own sandboxes, Claude and Codex cannot write their protected skill dirs (`.claude/skills`,
    `.agents`). Both stopped and handed the user the command, which the README ground rules now ask for. The
    passing runs used the OS guard instead of the agents' sandboxes.

## Review (iteration 6)
- 295 tests pass on Python 3.14 and 3.9.6 (282 before). pyright 0 errors; pylint (bug classes) 10/10 on the changed
  files; shellcheck clean; `claude plugin validate --strict` and quick_validate pass; leak scan clean.
- Not verified live: the Gemini, Cursor, Pi and Copilot agent turns (they need logins or models this machine lacks);
  OpenCode (the binary is killed at startup); the "Agents without skill support" route.

## Iteration 7: magazine-grade reports and the Lattice Lock brand
The user asked for print-magazine reports with ByteByteGo / 3Blue1Brown-style infographics, and for a logo and banner.
They picked "Lattice Lock" from four options. All designs are original. Constraints: no network, system fonts, inline
SVG.
- [x] `reports/brand.py`: the mark (padlock on a lattice), favicon `data:` URI; `assets/make_assets.py` builds
  `logo.svg`, `banner.svg/png` and `social-preview.svg/png`, with `--check` so the committed assets stay current.
- [x] `reports/style.py`: all CSS, with paper/ink/teal tokens, display/serif/sans/mono stacks, a full-bleed print cover
  (`@page cover`), running footer and page numbers, and a CSS-escaped target name in the footer.
- [x] `reports/infographics.py`:
  - NSA six-action pipeline;
  - Mosca's inequality with the report's own numbers ("illustrative" when no HNDL issue);
  - what a quantum computer breaks;
  - milestone ribbon;
  - algorithm-to-workstream migration map;
  - readiness ring and cover vectors.
- [x] `charts.py` palette moved to the brand tokens; every palette was run through the dataviz validator (light and
  dark).
- [x] Executive report: cover, then 01 bottom line, 02 decisions, 03 where we stand, 04 why now, 05 risk profile,
  06 roadmap, 07 method. Engineering report: cover, at a glance (migration map), findings, workstreams, issue
  register, appendices.
- [x] `tests/test_report_design.py` (18 tests):
  - structure, print CSS, no fetches, determinism, well-formed charts;
  - pipeline equals `readiness_by_action`; the migration map conserves issues; Mosca values;
  - the CRQC line sits on its year; "today" replaces the year label it sits on;
  - hostile and long labels; assets are current.
- [x] README banner line; report guide updated.
- [x] All four examples regenerated; findings and issues unchanged (exdiff), no orphan annotations; every executive
  page and the first ten engineering pages reviewed as PDF renders.

## Iteration 10: Web Push is not harvest-now-decrypt-later exposed on its own (2026-12-03)
The tool and the Mastodon example said recorded Web Push notifications could be decrypted once P-256 falls. RFC 8291
also derives every content key from the subscription's 16-byte auth secret
(`PRK_key = HMAC-SHA-256(auth_secret, ecdh_secret)`, sections 3.3-3.4), which the push service never receives.
- [x] Engine: `CodeRule.hndl_also_needs` (what the second secret is, who holds it), set on WEBPUSH-ECDH and
  JAVA-WEBPUSH-ECDH and copied to `extra.hndl_also_needs`. `risk.py`: such key exchange is not HNDL, gets half the
  Mosca pressure and the P1 floor instead of the internet/partner P0 floor; the rationale says why.
- [x] Tests: Web Push payload rule P1 and not HNDL on internet and partner components (through a JSON round trip),
  plain ECDH P-256 control P0 and HNDL; the rule attribute on the Ruby, JS and Java rules and not on VAPID; the
  method text names the exception only in reports that have such an issue.
- [x] Docs: risk-model.md (Mosca and floors), SKILL.md tier rule, baseline section 4 Web Push bullet, web-push
  playbook (why, plus an auth-secret step; reference regenerated), report method text and plan appendix B,
  risk.py docstring, code_rules.py comment.
- [x] Mastodon: PQC-7C0049 note, token step, both narratives, context evidence and README rewritten with file:line
  citations; regenerated from a depth-1 checkout of b9f92659ee91 with `--as-of 2026-12-03 --pdf`.
- [x] Checks: no orphaned annotations (issue ids recomputed from the findings), leak scan of every output and the
  PDF text clean, executive pages and the PQC-7C0049 engineering page reviewed as renders.

## Review (iteration 10)
- Mastodon: readiness 49 → 58, P0/P1/P2/P3 1/2/0/10 → 0/3/0/10, HNDL 1 → 0, effort 6.0 person-weeks (unchanged).
  PQC-7C0049 P0 84.4 → P1 71.7, target 2027-03-03 → 2027-12-03.
- The HEAD engine reproduces the committed Mastodon outputs byte for byte, so every output diff comes from this
  change. The example was rendered with HEAD plus this change only, not the other uncommitted work in the tree.
- Bitcoin Core, OpenSSH and libsignal: their committed inventories rescored with the old and new engines give
  identical scored data and identical executive, engineering, plan and summary text; no Web Push rule fires there.

## Review (iteration 7)
- 313 tests pass on Python 3.14 and 3.9.6. pyright 0 errors; pylint bug classes clean on the changed files;
  `claude plugin validate --strict` and quick_validate pass; `make_assets.py --check` current; leak scan clean
  (263 files).
- Page counts (executive / engineering):
  - OpenSSH 9 / 96 (85 before; the larger issue cards cost pages);
  - Mastodon 8 / 28;
  - libsignal 9 / 36;
  - Bitcoin Core 8 / 18.
- The page review caught two bugs, now fixed and tested: Mosca's axis labelled offsets from today as calendar years
  (CRQC 2030 drew at "2029"), and the ribbon's "today" label overprinted a year label.
- Not verified: WeasyPrint and wkhtmltopdf rendering of the new print CSS (Chrome only here); Windows and Linux font
  fallbacks (the stacks end in generic families). `social-preview.png` has to be uploaded by hand in GitHub
  Settings → Social preview.

## Iteration 8: plugin routes for Codex and Grok Build (formerly Cursor)
The user asked why `integrations/` lists only Gemini, OpenCode and Pi, and where the Codex, Claude Code and
Cursor/Grok Build integrations are. Cursor was renamed Grok Build on 2026-11-30.

Facts checked:
- **Codex (developers.openai.com/codex/plugins/build):**
  - the root `plugin.json` (Agent Plugins schema) is the plugin;
  - the repo marketplace is `.agents/plugins/marketplace.json`, with `source.path` "./", `policy` and `category`;
  - display metadata goes in `extensions.com.openai.interface`;
  - CLI 0.162.1 has `codex plugin marketplace add` and `codex plugin add`.
- **Grok Build desktop (docs.grok.com/build/agents-window):**
  - "From GitHub Repository" import needs `.cursor-plugin/marketplace.json`; the plugin is `.cursor-plugin/plugin.json`;
  - `skills/` and `commands/` are discovered by default;
  - skills are read from `.agents/skills`, `.cursor/skills` and `.claude/skills`.
- **Grok Build terminal (`grok`, open source at xai-org/grok-build):**
  - `grok plugin marketplace add owner/repo` then `grok plugin install <name> --trust`;
  - reads `.grok-plugin/` or the `.claude-plugin/` marketplace;
  - the manifest is the root `plugin.json`, then `.grok-plugin/`, then `.claude-plugin/`;
  - expands `${CLAUDE_PLUGIN_ROOT}` in skills and commands;
  - skills are read from `~/.grok/skills` and `~/.agents/skills`.

Plan:
- [x] `.cursor-plugin/plugin.json` and `.cursor-plugin/marketplace.json` (source ".") for the Grok Build desktop app.
- [x] `.agents/plugins/marketplace.json` for Codex; `extensions.com.openai.interface` in the root `plugin.json`, plus
  `assets/logo.png` rendered by `make_assets.py --png`.
- [x] `commands/*.md`: say what `${CLAUDE_PLUGIN_ROOT}` means, in case an agent leaves it unexpanded.
- [x] `install.sh --agent grok`:
  - detected by `grok` on PATH;
  - shares `.agents/skills/pqc-audit`, read by both Grok Build surfaces;
  - always a real copy while grok uses it (the desktop app's loader skips symlinked skill folders);
  - keep `cursor` for the legacy `cursor-agent` CLI.
- [x] README: agent table, a "Plugin routes" list for each agent, and a layout section that says where each
  integration lives. Also update AGENTS.md, the `package.json` description and the install.sh header.
- [x] Tests:
  - every marketplace lists pqc-audit, and its source resolves to the root holding the manifest that agent reads;
  - names, versions and licenses agree; the logos exist; Codex policy values are allowed;
  - install: grok detection, a forced copy, codex+grok, a later link install while grok is registered, uninstall.
- [x] Verify:
  - Codex live with a temporary CODEX_HOME: marketplace add, plugin list, plugin add, skill listed;
  - `claude plugin validate --strict`;
  - suite on 3.14 and 3.9; leak scan.
- Not verifiable here: the Grok Build desktop app and the `grok` binary aren't installed. Use the docs and the source.

## Review (iteration 8)
- 320 tests pass on Python 3.14 and 3.9.6 (313 before). pyright 0 errors; pylint (bug classes) clean on the changed
  files; shellcheck clean; `claude plugin validate --strict` and quick_validate pass; assets current; leak scan clean
  (267 files).
- Codex 0.162.1, live, with a temporary `CODEX_HOME` and `HOME`:
  - `codex plugin marketplace add <copy of the repo>` found `.agents/plugins/marketplace.json`;
  - `codex plugin add pqc-audit@pqc-audit-marketplace` installed 1.1.0, so the `extensions.com.openai` block parses;
  - `codex debug prompt-input` lists `pqc-audit:pqc-audit` from the plugin cache.
- The Grok Build terminal was checked against its source (xai-org/grok-build), not run:
  - `load_index` reads `.claude-plugin/marketplace.json` when there is no `.grok-plugin/`;
  - a plain-string source is accepted;
  - the root `plugin.json` is the canonical manifest;
  - skills and commands expand `${CLAUDE_PLUGIN_ROOT}`.
- Not verified live:
  - the Grok Build desktop app's "From GitHub Repository" import (needs the app and a published repo);
  - whether the desktop app expands `${CLAUDE_PLUGIN_ROOT}` in commands (the commands now say what to do if it
    doesn't);
  - whether the desktop app follows symlinked folders in `.agents/skills` (the installer copies, so it doesn't
    matter).
- Root-plugin installs copy the whole repo, `examples/` included (19 MB), as the Claude route already does.

## Iteration 9: synthetic cloud example audits (fictional companies, fake data)
The user asked for example cloud audits (AWS, Azure, GCP) with no real data: a fake inventory under fictional
company names. Approved shape: three companies, each a small fake IaC/app repo plus a replayed cloud estate.
- Acme Payments on AWS (profile nist): card data kept secret about 7 years.
- Acme Health on GCP with GKE (profile nist): patient records kept secret 25+ years, so a large Mosca exposure.
- Acme Logistics on Azure (profile eo14412, as a federal contractor): short-lived data, so the risk is mostly
  signatures and certificates.

Plan:
- [x] Generator `examples/synthetic/build.py`:
  - `--inputs` writes each company's `inputs/` (fake repo, replay JSON, context);
  - fresh certificates come from OpenSSL with fixed validity windows, and their throwaway keys are deleted;
  - the default mode renders deterministically from the committed inputs in a temp copy: `infra --replay`,
    `probe --from-infra --replay`, `all --pdf --as-of 2026-12-03`; then it copies the outputs into the example.
- [x] Fake-data rules:
  - AWS account 111122223333;
  - placeholder Azure subscription GUIDs and GCP project ids containing "example";
  - hosts under example.com, example.net or example.org;
  - IPs only in RFC 5737 ranges;
  - no private keys;
  - every cover and README says "fictional company, synthetic data".
- [x] First render, then the agent's annotations (narratives, owners, triage, steps) keyed by the stable issue
  ids, then re-render.
- [x] Tests:
  - the guard: every hostname, IP, account and subscription in the synthetic inputs and data outputs is a
    reserved placeholder;
  - no PRIVATE KEY anywhere in `examples/`;
  - the replays run offline and reproduce the committed `scored.json` (same issue ids and tiers).
- [x] Docs: one README per example (fictional notice, what it shows, reproduce), a README examples table section for
  cloud audits, and the report guide if needed.
- [x] Review every executive page and the start of each engineering report; fix layout problems; leak scan; full
  checks.
- Engine gaps found on the way are reported or fixed with tests, never papered over in the data.

## IAB post-quantum authentication workshop learnings (user asked to fold in the IETF blog post, 2026-12-03)
Source: "Post-Quantum Authentication: Lessons from Prague", IETF blog, 12 Nov 2026 (workshop 11-12 Oct 2026). These
are the participants' views, not IETF consensus, and the reference says so.
- [x] Playbooks (`playbooks.py`; `remediation-playbooks.md` regenerated):
  - pki-ca: verifiers move first; a cross-certificate is a bridge; PQ anchors (ML-DSA, LMS/XMSS) for devices
    before they ship; done = relying parties no longer trust the classical root;
  - sig-code and jwt-signing: ask who verifies (HMAC/AEAD when the signer is the only verifier); check ML-DSA
    sizes (an ML-DSA-65 JWT is about 4.4 KB, more than a cookie);
  - cert-reissue: measure the handshake (about 5 KB per ML-DSA-65 certificate);
  - legacy-tls: move DTLS to 1.3 before adding post-quantum flights.
- [x] SKILL.md: "who verifies", the size check, and "steps call vetted libraries and KMS/HSM APIs; never
  hand-write primitives" (agent-written crypto was flagged at the workshop).
- [x] `references/nsa-cnsa2-baseline.md` section 8: the attributed lessons and the drafts to watch.
- [x] Acme examples apply them:
  - Payments session tokens move to HMAC or an opaque reference (issuer = verifier);
  - webhooks get the HMAC option;
  - the terminal root's done condition is the gateway dropping the ECDSA root;
  - Health's internal root is distributed directly, with the RSA root's removal as done;
  - Logistics receipts keep signatures because third parties verify.

## Review (iteration 9 and the workshop learnings)
- Three fictional cloud audits ship in `examples/acme-{payments,health,logistics}`:

  | Example | Cloud | P0 | P1 | P2 | P3 | Readiness | P0+P1 effort |
  |---|---|---|---|---|---|---|---|
  | Payments | AWS | 6 | 29 | 7 | 1 | 6 | 26 pw |
  | Health | GCP + GKE | 10 | 27 | 7 | 4 | 8 | 33 pw |
  | Logistics | Azure | 10 | 15 | 4 | 4 | 5 | 19 pw |

  - Every issue is annotated, with no orphans.
  - The narratives' numbers match the render.
- `tests/test_examples_synthetic.py`:
  - guards the fake data (hosts, addresses, UUIDs, accounts and projects, including names inside certificates);
  - checks that no private key is present and that every example says it is fictional;
  - replays each example and compares the result byte for byte with the committed reports, on 3.14 and 3.9.
- Print CSS: the back matter and footer no longer leave a near-empty last page.
- The four open-source examples were regenerated on the combined tree (this work plus the other session's Web Push
  change):
  - openssh, libsignal and bitcoin-core have unchanged `scored.json`; only playbook text and CSS moved;
  - executive page counts match HEAD;
  - mastodon includes Iteration 10's rescoring.
  - The six "orphans" the regeneration script reports (openssh 3, libsignal 3) are issue-level false positives from
    HEAD, which remove those issues by design.
- Checks:
  - 330 tests pass on 3.14 and 3.9;
  - pyright 0 errors, plugin validate --strict, quick_validate, assets --check, shellcheck and leak scan are clean;
  - pylint shows only the known side-effect `helpers` imports and the eval harness's runtime path.
- Follow-ups: the hand-written ML-KEM / ML-DSA rule (iteration 11) and one issue per root cause across IaC, cloud
  and probe (iteration 12), both done.

## Iteration 11: flag hand-written ML-KEM / ML-DSA (workshop follow-up, 2026-12-03)
- [x] Rule `ANY-PQ-HANDWRITTEN` (`code_rules.py` data, `scanners/code.py` `_handwritten_pq`): one finding per file and
  algorithm when the code (comments blanked) has the modulus (3329 / 8380417, hex, digit separators, `KYBER_Q`-style
  names) and at least two kinds of lattice arithmetic from identifier words: NTT, Barrett/Montgomery reduction, zetas,
  `poly_`/`polyvec_` functions, compress/decompress or sampling (SampleNTT, ExpandA, Power2Round, hints).
- [x] Quiet on test paths, test vectors / KAT harnesses and vendored vetted libraries by path. Distinctive names
  also match file-name prefixes: OpenSSH vendors libcrux as root-level `libcrux_internal.h`, which fires for ML-KEM and
  ML-DSA under any other name.
- [x] Status `unknown`, confidence medium, playbook `hand-written-pq` (action 5). `risk.py`: H = 0.3 and not HNDL
  (the algorithm is post-quantum), 90-day review deadline, P2 floor; reports state the floor only when such an issue
  exists (`handwritten_in`), so existing examples are unchanged.
- [x] Docs: baseline section 8 and section 3, risk-model.md, SKILL.md (30 remediation types, triage note),
  remediation-playbooks.md regenerated.

## Review (iteration 11)
- 350 tests pass on Python 3.14 and 3.9.6 (20 new in `tests/test_handwritten_pq.py`); pyright 0 errors.
- Depth-1 clones of the four open-source examples at their pinned commits, run with HEAD and with this change: same
  findings, issues and summaries, byte-identical plan, checklist, CSVs, SARIF, CBOM and HTML; the rule does not fire,
  even without the README `--exclude` flags. The acme examples replay byte for byte in the suite.

## Iteration 12: one issue per resource and problem across IaC, cloud inventory and probe (2026-12-03)
Design approved by the user: merge linked findings into one issue, not related-links.
- [x] `pqcaudit/links.py`: resource keys (`tls:<host>:<port>`, `cert:<sha256>`, `k8s-secret:<ns>/<name>`), the
  problem that must agree, union-find clusters across sources; IaC host-name extraction moved here from `probe.py`.
- [x] Collectors record `extra.endpoints` per resource with no new API calls (ELB DNS names, ACM certificate users,
  API Gateway and Front Door domains, CloudFront aliases, GCP proxy IPs and certificate SANs, App Gateway listener
  hosts, Ingress hosts, cert-manager dnsNames and secretName); the probe records its endpoint; config findings take
  the host names their file names.
- [x] `risk.score_all`: linked findings join the issue from the fix's source (repo > inventory > probe, then lower
  id); that issue keeps its id; fully absorbed ids go to `Issue.merged_ids`; score is the max over all findings,
  breadth bump / effort / title over own findings; annotations fall back to merged ids; `annotate` names the new id.
- [x] Acme annotations migrated (merged-id entries folded into the receiving notes, references rewritten), narratives
  and READMEs updated; all seven examples re-rendered.
- [x] Tests: `tests/test_links.py` (keys, clusters, merge, annotate, no orphaned annotation in any example, no
  cross-source duplicate left in any example) and collector endpoints in `tests/test_infra.py`.
- [x] Docs: `risk-model.md`, `infra-audit.md`, `SKILL.md`.

## Review (iteration 12)
- Example impact (open issues; P0+P1 effort):

  | Example | Before | After | P0 before → after | P0+P1 effort |
  |---|---|---|---|---|
  | Payments | 43 | 34 | 6 → 4 | 26.0 → 19.5 pw |
  | Health | 48 | 35 | 10 → 5 | 32.9 → 20.9 pw |
  | Logistics | 33 | 27 | 10 → 9 | 19.1 → 15.6 pw |

  - Receiving issues keep their id, score, tier and effort. Health's P0 drop is mostly probe CA issues whose P0 came
    from counting the IP and the host name as two locations; the receiving inventory issues are P1.
  - Health PQC-1F9547 keeps only the probe's IP-address finding (203.0.113.21); its host-name findings joined
    PQC-0B8C50 and PQC-7FE662.
- Open-source examples are repository-only: ids, scores and tiers unchanged; `scored.json` gains `merged_ids: []`.
  Their PDFs differ only in the creation timestamp, so they were left as committed.
- Follow-ups, not done:
  - Terraform blocks that name no host name (`aws_lb_listener`, `google_compute_ssl_policy`, App Gateway) need
    resource-name keys resolved to live names before they can merge with the inventory.
  - Infra `unknown` findings that the probe answers (GCP-LB-KEX, AZURE-AFD-KEX) differ in status, so they stay apart.
  - `issues.csv` could carry `merged_ids` for trackers that imported the old ids.

## Iteration 13: pqc101.com learnings, the structured-lattice result and storage sizes (2026-12-03)
Plan approved after the user asked to include storage sized for classical keys. Every claim was checked against the
NIST, CSA, CIRG and Cloudflare sources before use.
- [x] `rules/algorithms.py`: `math_family()` (module-lattice, ntru-lattice, unstructured-lattice, hash-based,
  code-based, integer-factorization, discrete-log, elliptic-curve, pairing; hybrids and grouped labels list each
  part). ML-KEM-512 notes name IR 8547's recommended default ML-KEM-768.
- [x] `reports/exports.py`: CBOM property `pqc-audit:math-family` on every public-key component.
- [x] Rule `ANY-PQ-STORAGE` (`scanners/storage.py`, wired in `scanners/__init__.py`):
  - columns and wire fields holding a public key or signature that cannot hold an ML-DSA-65 one in their encoding;
  - forms: SQL DDL, Liquibase, Rails, Django, SQLAlchemy/Alembic, Laravel, knex, Sequelize, Ecto, Prisma, GORM,
    JPA/TypeORM/EF Core, nanopb;
  - migration history resolved across files (current state wins, else the last migration in natural order; drops,
    down migrations and rollbacks handled; test paths resolve separately);
  - status `info` (out of the CBOM and readiness) but scored as a prerequisite in `risk.py`: Q 0.7, H 0.3, not HNDL,
    deadline 2030-12-31, no floor;
  - playbook `pq-storage` with per-framework snippets (`extra.platform`); the HTML inventory-only appendix and
    `findings_info` leave out active info findings.
- [x] Playbooks: vendor questions and clause (`asset-vendor`); what classical + ML-KEM hybrids do and do not hedge
  (`tls-config`, `kex-code`); a size step in `kex-code`; hash-based roots and artifacts (`pki-ca`,
  `release-signing`). Reference regenerated (31 playbooks).
- [x] Docs: baseline §1 (eight-company statement), §9 (structured lattices and algorithm diversity), §10 (sizes,
  the boring-stuff checks, vendor claims, QKD, the storage rule and its limits); SKILL.md (proportion, three bullets,
  sections 7 to 10, triage note, 31 types); risk-model.md.
- [x] Tests: `tests/test_storage.py` (37), `tests/test_math_family.py` (6), a SKILL.md section-pointer test.
- [x] acme-payments: fictional `services/terminals/schema.sql` (`attestation_public_key varchar(128)`), triaged as
  PQC-AD4815, narrative and README updated; all seven examples regenerated.

## Review (iteration 13)
- 409 tests pass on Python 3.14.7 and 3.9.6. Also clean:
  - pyright 1.1.389 (0 errors);
  - pylint (the project's check set), with only the four warnings that predate this change;
  - `claude plugin validate --strict` on both manifests, quick_validate, `make_assets.py --check`, shellcheck,
    actionlint;
  - the leak scan.
- Real-world check of `ANY-PQ-STORAGE` on the six pinned clones, with zero findings and every declaration read:
  - Keycloak's `PUBLIC_KEY` VARCHAR(2048) was widened to 4000 in 1.9.1 and dropped in 2.3.0, so it resolves to nothing.
  - Mastodon's keys are `t.text` or unsized `t.string`, which are unbounded on PostgreSQL.
  - Bitcoin Core, Caddy, libsignal and OpenSSH have no schemas.
  - The run found one weakness, now fixed and tested. A spec sentence ("a private signature JSON version") parsed as
    DDL. SQL in non-SQL files now needs a DDL keyword or a size, and test schemas no longer decide for the
    application's columns.
- Examples:
  - The open-source four and acme-health and acme-logistics have unchanged summaries, issue ids, tiers and scores.
    Their diffs are the CBOM `math-family` property and the playbook text.
  - acme-payments gains PQC-AD4815 (P2, 41.5: partner-facing, mission-critical terminal PKI). Readiness stays 5.7.
  - PDFs whose only change was the creation timestamp were left as committed.
- The regen script's orphan check lists six `false_positive` issue annotations in openssh and libsignal. Those issues
  are triaged out and so absent from `issues`; nothing changed there.
- Known limits, documented in baseline §10:
  - the column name is the resolution key;
  - unsized strings count as unbounded;
  - YAML and JSON Liquibase changelogs are not read.

## Iteration 14: Tailscale example (2026-12-04)
- [x] Shallow clone of github.com/tailscale/tailscale pinned at `5e622e4a4c85` (2026-12-03, 1.107.0), read-only.
- [x] First scan (79 issues, 3 P0 all in `tempfork/sshtest`), then the code read for every P0-P2 location: the data
  and control planes, signatures and trust anchors, and which paths are tests, demos or test-only forks.
- [x] `examples/tailscale/inputs/context.json`: 14 components with file:line evidence. `tempfork/sshtest/*` is
  excluded (a test-only fork of x/crypto/ssh); `tempfork/acme` is kept (production fork used by tailscaled).
- [x] `inputs/annotations.json`: triage, owners, notes and steps for all 53 issues, plus both narratives.
- [x] Reports regenerated with the README command and copied in; root README table updated (five projects).
- [x] Tests, static checks and the leak scan; commit only this work's paths, then push.

## Review (iteration 14)
- Result: readiness 24/100; 39 open issues (P0 3, P1 7, P2 1, P3 28); 12 accepted risks, 2 false positives; 20.0
  person-weeks. The three P0s are two problems: the classical ts2021 Noise handshake (reported as the X25519 call and
  the protocol name) and classical WireGuard to peers below capability version 152.
- Verified by reading code (three read-only subagents, key citations re-checked by hand): hybrid WireGuard is on by
  default per peer (`node_backend.go:308-310`); the control client races pq-https, plain HTTP and default HTTPS;
  Tailnet Lock and distsign have no usable algorithm agility; the DERP meta certificate's signature is never checked.
- The scanner does not see hybrid WireGuard: the handshake is in wireguard-go and the repository only names it in
  comments. The README and narrative say so.
- 409 tests pass on Python 3.14.7 and 3.9.6; leak scan and `make_assets.py --check` are clean; no local paths in the
  reports or PDFs. No engine code changed.
- `test_docs` caught a note citing Tailscale's `scripts/installer.sh` as a dangling path in this repository; audited
  paths that start like this repository's top-level folders are written `./scripts/...`.
- Found, not fixed here: the executive "Top risks" lists (`reports/html.py:353`, `reports/exports.py:360`) include
  accepted-risk issues, while the tier counts and `summary.top_issues` (`risk.py:600`) leave them out. Tailscale's
  accepted disco P0 and libsignal's accepted roots show there.

## Iteration 15: accepted risks out of the work views; chart type sizes (2026-12-04)
- [x] One definition, `risk.NO_WORK_TRIAGE` (triaged out or accepted risk), now used by:
  - the executive "Top risks" in HTML and markdown, which now match `summary.top_issues`;
  - the Mosca issue, the migration map and the remediation timeline;
  - workstream tiers in `planner.build_plan`. A workstream holding only accepted risks keeps their tier for the
    POA&M.
- [x] The issue register and the POA&M still list accepted risks.
- [x] Chart CSS sets 12px on the `<svg>` instead of on `text`, so `font-size` attributes win. The cover ring's score
  had been rendered at 12px instead of about 53px; the Mosca and NSA-pipeline headline numbers too. The ring's "of 100"
  scales with the ring.
- [x] Tests: `AcceptedRisk` in `tests/test_report_design.py`, against the Tailscale example (accepted P0 and P1). Two
  of them fail on the old code.
- [x] All eight examples regenerated; Tailscale's engineering narrative lists its accepted risks in one bullet.

## Review (iteration 15)
- Example diffs:
  - Top risks lose the accepted items in Bitcoin Core, libsignal, Mastodon and Tailscale.
  - Tailscale's `pki-ca` workstream goes from P1 to P3.
  - Timelines drop accepted-only workstreams.
  - Every chart and cover renders at its intended type sizes.
  - Readiness, issue IDs, tiers, scores and counts are unchanged in all eight.
- I read the rendered executive and engineering PDFs for Tailscale; the larger headline numbers fit their boxes.
- 414 tests pass on Python 3.14.7 and 3.9.6. Also clean: pyright 1.1.389 (0 errors), pylint (only the known
  warnings), `make_assets.py --check` and the leak scan.

## Iteration 16: BIP-32 HD wallet coverage (user asked "what about bip-32 wallet security", then "plan and add", 2026-12-04)
- [x] Extended-key literals (`scanners/material.py`): Base58Check decode with structure and on-curve checks, one
  finding per file, kind and network. `KEY-XPRV-IN-REPO` (hygiene floor, 90 days), `KEY-XPRV-TESTNET` and testnet
  `KEY-XPUB` (low confidence until confirmed), `KEY-XPUB`.
- [x] Redaction in `make_finding`: any extended key in a snippet or evidence is cut to its first 8 characters, for
  every scanner.
- [x] Published test keys (BIP-32 vectors 1-4, the BIP-39 "abandon ... about" seed's root and account keys): 52
  digests, recognised wherever they sit and treated as test material.
- [x] Code rules: `C-SECP256K1-TWEAK`, `ANY-BIP32-PATH`, `ANY-BIP32-LIB`, `ANY-BIP32-MASTER`.
- [x] Dependency rows for seven BIP-32 packages (npm, PyPI, Go, Cargo).
- [x] Playbook `hd-wallet` (32 playbooks), owner role, CBOM public-key kind; reference regenerated.
- [x] Docs: `SKILL.md`, `nsa-cnsa2-baseline.md` §7, `risk-model.md`. Facts checked 2026-12-04 against BIP-32,
  SLIP-132, BIP-360 and FIPS 204/205.
- [x] Tests: `tests/test_hd_wallet.py` (32), plus cases in `test_hostile.py` and `test_manifests.py`. No key literal
  is committed; tests build keys at run time.
- [x] Twelve real projects scanned read-only, every hit read: the seven pinned clones plus BTCPay Server, lnd, BDK,
  Electrum and ethers.js.
- [x] Bitcoin Core example regenerated, annotated and reviewed page by page; example README updated.

## Review (iteration 16)
- New findings per project (default excludes): Bitcoin Core 115, BTCPay Server 83, lnd 24, BDK 11, Electrum 166,
  ethers.js 33. OpenSSH, libsignal, Mastodon, Tailscale, Caddy and Keycloak: 0. No false positive of the path rule.
- Bitcoin Core example (its own excludes): 28 -> 116 findings, 88 of them in test and documentation paths.
  - The nine earlier issues keep their ids, tiers and scores.
  - New P1 `PQC-9671DB`, score 68.6: `CKey::Derive` (`src/key.cpp:308`) and `CPubKey::Derive`
    (`src/pubkey.cpp:355`).
  - Eleven new test-only P3 issues; five RPC help-text examples triaged `false_positive`.
  - Open issues 8 -> 20 (P0 1, P1 6, P3 13); effort 6.7 -> 11.2 person-weeks, 3.8 of them test fixtures.
  - The engineering PDF grows from 19 to 50 pages, most of it test-only cards and the appendix.
- Changes to the approved plan, each from reading real code:
  - `ANY-BIP32-MASTER` added (seven rule ids, not six): Electrum implements BIP-32 itself and was otherwise unseen.
  - Published-key recognition added: BDK's rustdoc examples use the BIP-86 account key and scored P1.
  - NBitcoin and NBXplorer entry points added from BTCPay Server's call sites (live library hits 4 -> 15).
  - The C prototype recogniser accepts leading API macros: 13 false positives gone in libsecp256k1's headers, no
    other change in seven projects.
  - Coin types for purpose 44 cut to 0, 1 and 60. No SLIP-132 version table: prefix, checksum, structure and curve
    membership decide.
  - "Wallet key storage" stays in the example's not-covered list, reworded: the scan covers the repository, not a
    running wallet.
- Evidence text is built to fit the reports' 200-character column, line numbers last; a test holds it.
- 447 tests pass on Python 3.14.7 and 3.9.6. Also clean: `compileall`, pyright 1.1.389 (0 errors), both
  `claude plugin validate --strict` runs (CLI 2.1.223; no manifest changed), pylint (only the known warnings),
  `make_assets.py --check`, the playbook reference diff and the leak scan (0 key bodies, 0 local paths in 31 files).
- Found, not fixed here:
  - `Name.Tests/` (.NET) and `_tests/` directories are not test paths; BTCPay Server and ethers.js show test hits as
    live.
  - Committed build output (`lib.esm/`, `lib.commonjs/`) is scanned, tripling ethers.js.
  - Function definitions in `.c` files count as uses (27 tweak hits inside vendored libsecp256k1).
  - Two literals on one line give two findings.
  - The cover's "findings needing action" counts test-path findings; the charts under the same label do not.

## Iteration 17: RFC 9958, "Post-Quantum Cryptography for Engineers" (user asked to "understand this ... and see what can be improved", 2026-12-04)
- [x] Engine: a component's `upgradeability` sets the minimum migration time (RFC 9958 section 7).
  - `context.UPGRADE_FIX` is shared with asset rows.
  - `risk.lead_fix` takes the slower of the rule's fix type and the component's; Mosca y and difficulty U use it.
  - The rationale names the component ("migration 2y (vendor-dependent component)").
  - Deadlines, effort and the displayed fix type are unchanged; `software` and `unknown` change nothing.
  - The Mosca chart (`html.mosca_values`) uses the same helper.
- [x] Symmetric wording (section 3.1): Grover's search runs serially, so AES-128 holds; AES-256 is a CNSA 2.0
  compliance rule. Infographic, executive text and the AES-128 note now say so.
- [x] CBOM `nistQuantumSecurityLevel`:
  - 0 for quantum-broken families and colliding hashes;
  - levels for FN-DSA, HQC, FrodoKEM, Classic McEliece and X-Wing;
  - a hybrid's hash suffix no longer sets its level (sntrup761x25519-sha512 had been 5).
- [x] Detection:
  - BBS: `ANY-BBS-SIGNATURE`, plus three npm packages and one crate, each checked on its registry; pairing family.
  - ElGamal APIs: `PY-ELGAMAL`, `JAVA-ELGAMAL`, `GO-ELGAMAL`.
- [x] Playbooks `kex-code`, `sig-code`, `pki-ca`, `firmware-signing`, `ipsec-ike`, `ssh-kex` and `asset-vendor` gain
  the RFC's pitfalls:
  - KEM is not DH; KDF binding; implicit rejection;
  - standard combiners; fresh hybrid component keys; pure-mode signing;
  - FN-DSA side channels; one signer per stateful key; LMS sizes;
  - IKE_INTERMEDIATE with fragmentation; full vendor lead time.
  Reference regenerated.
- [x] Docs:
  - baseline §11 "Engineering notes from RFC 9958", with every claim re-read against the RFC text;
  - §4 cites RFC 9941 and RFC 9881;
  - `SKILL.md`, `risk-model.md` and `context-questionnaire.md` updated.
- [x] Tests: `tests/test_rfc9958.py` (15), and the `nist` quantum panel added to the SVG fit test.
- [x] All eight examples regenerated. The acme READMEs and narratives are updated for the tier moves, and one
  logistics note for the harvest-now count.

## Review (iteration 17)
- Tier moves (scores rise only for issues in components marked `vendor-dependent`, `firmware-updatable` or
  `hardware-fixed`):
  - Acme Payments, P0 4 -> 9:
    - settlement (vendor-dependent): `PQC-9B8345` (RSA-wrapped files), `PQC-69E9C1` (no post-quantum key exchange),
      `PQC-E964B4` (no TLS 1.3) and `PQC-02DD97` (RSA CA chain);
    - terminal-pki (firmware-updatable): `PQC-EBE3B5` (Terminal Root CA).
  - Acme Health, P0 5 -> 6: `PQC-680654` (the laboratory proxy's classical key exchange; vendor-dependent).
  - Acme Logistics, P0 9 -> 11: `PQC-B50CBD` and `PQC-F8782D` (carrier EDI: no post-quantum key exchange, no
    TLS 1.3). Two years of secrecy plus two years of vendor lead time passes 2030, so harvest-now issues go 2 -> 7.
  - Accepted risks move P1 -> P0, with open counts unchanged: Bitcoin Core `PQC-26533C` (DigiCert chain), Tailscale
    `PQC-187E96` and `PQC-B63A52` (baked-in ISRG roots).
  - Unchanged in all eight examples: readiness, findings, issue ids and the P0+P1 effort. Issue order changes with
    the scores.
- Example docs:
  - the acme READMEs, the executive and engineering narratives, and one logistics note now match the new tiers;
  - the Bitcoin Core and Tailscale READMEs already list those issues as accepted.
  - No new orphan annotations; the 8 in OpenSSH, libsignal and Tailscale predate this change.
- Found during verification: the `classical (EC)DHE groups` label had no math family and no CBOM level. It is now
  `algorithms.CLASSICAL_GROUPS` (elliptic-curve + discrete-log, level 0), used by both scanners. Every CBOM
  algorithm now has a level, except:
  - names without a parameter set (`ML-KEM/ML-DSA`, `KYBER`, `runtime`);
  - sntrup761, which is not a NIST category.
- Rendered executive page 4 checked: OpenSSH (`nist`) and a `cnsa2` run of the test fixture. Both keep lines fit;
  "halved" is gone. The Mosca source line names the component's lead time in Payments, Logistics and Bitcoin Core.
- 462 tests pass on Python 3.14.7 and 3.9.6. Also clean:
  - `compileall` on 3.9;
  - pyright 1.1.389 (0 errors);
  - pylint (only the three known `risk.py` warnings, also at HEAD);
  - quick_validate;
  - both `claude plugin validate --strict` runs (CLI 2.1.223);
  - `make_assets.py --check`;
  - the playbook reference (current; hunks only in the seven edited playbooks);
  - the leak scan (444 files).
- Not done: version bump, commit and push (not asked).

## Iteration 18: xpub wording (user: "skill to analyze needs fix right?", then "Yes, fix them", 2026-12-04)

- [x] Playbook `hd-wallet` "why": an xpub holds the public key itself, so breaking that one key is enough (the
  "or any child seen on-chain" route is gone); BIP-32's classical warning (xpub + one leaked child private key);
  an xpub is not on-chain and is not a receive address. `remediation-playbooks.md` regenerated.
- [x] Same wording in `SKILL.md` (two places), `nsa-cnsa2-baseline.md` §7 and the `tests/test_hd_wallet.py`
  docstring.
- [x] Bitcoin Core example: PQC-9671DB steps 1 and 4 and both narratives in `inputs/annotations.json`, and the
  README row. Step 4 no longer says "consensus-bound": BIP-32 is a wallet standard, and the new scheme depends on
  the signature a soft fork adopts.
- [x] Example regenerated with the README command on a depth-1 checkout of `2f3f6397bb92`.

## Review (iteration 18)

- Detection, scoring and playbook steps are unchanged. Text only.
- Regenerated example vs the committed one: `inventory.json`, `plan.json`, both CSVs, the CBOM and all 14 charts
  are byte-identical. Nine files changed, each only in the edited sentences: the two summaries, `checklist.md`,
  both HTML reports, both PDFs, `findings.sarif`, `scored.json`. Same counts: 20 issues (P0 1, P1 6, P3 13), 116
  findings, 11.2 person-weeks. Page counts unchanged (executive 8, engineering 52); executive page 2 and
  engineering page 15 checked as rendered.
- 462 tests pass on Python 3.14.7 and 3.9.6. No old wording left outside `scanners/material.py`.
- Left alone: the comment at `scanners/material.py:152-154` ("breaks one key of that subtree"), which is the other
  session's file. It is accurate but has the same redundancy.
- Not done: version bump, commit and push (not asked).

## Iteration 19: controlled English in all report text (user: "the copy is very much AI slop. use 80% of the way to ASD-STE100", then "yes bump version, also update repo doc/readme etc with same copy standard", 2026-12-04)

Answers: scope = everything a reader sees; American spelling; written rules only (no check in the repo).

- [x] Baseline of ids, scores, tiers, dates and counts of all 8 examples (scratchpad).
- [x] "Writing rules" in `references/report-guide.md` (rules, term list, text that stays as data, examples).
      Narrative shape: lead paragraph, then one list of decisions, recorded with `annotate --file`.
- [x] Lede renders `- ` lists (`_md_block`), `.lede ul/li` styles. "(s)" plurals replaced (`_plural`, `_count`).
- [x] Version 1.2.0 in the six places.
- [x] Engine text: `reports/html.py`, `exports.py`, `charts.py`, `infographics.py`, `planner.py`, `risk.py`
      (deadline labels, Mosca sentences, score reasons). Tests that quote it updated.
- [x] Playbooks (`playbooks.py`, 32 playbooks), then regenerate `remediation-playbooks.md`.
      Verify items that are sentences render as a list. Commands stay in a code block (`playbooks.is_command`).
- [x] Scan-stage text (`rules/`, `scanners/`, `infra/`), except strings that are data.
- [x] Docs: README, AGENTS, SKILL.md, references, evals README, commands, integrations.
- [x] Hand-written text of the 8 examples (annotations and READMEs).
- [x] Regenerate the 8 examples; ids, scores and counts must match the baseline.
- [x] Verify: tests on 3.14 and 3.9, pyright, `make_assets.py --check`, rendered pages, infographic checks.

### Review (iteration 19)

- **Ids and scores.** All 8 examples match the baseline: issue ids, finding ids, scores, tiers, dates and counts
  ("0 differences" each). Real projects were rebuilt on their pinned commits with `--as-of 2026-12-03`.
- **Tests.** 464 tests pass on Python 3.14 and on 3.9.6. pyright reports 0 errors. `make_assets.py --check` says
  the assets are up to date. The tower and calendar infographic checks pass with the new audit wording.
- **Pages.** The executive PDFs have the same page counts as before (8 to 10). The engineering PDFs grew by 0 to 2
  pages (openssh 103 to 105, acme-logistics 41 to 43). No page is empty. The "Decisions needed" list now breaks
  across pages 2 and 3 in four examples (bitcoin-core, libsignal, mastodon, openssh). Before, it broke in two. The
  narratives are longer because they now end in a list.
- **Page fit.** Three times a text change pushed a section to a new page: the "Why now" Mosca text (bitcoin-core,
  9 pages), and the "Where we stand" dek, caption and three decisions (acme-health, acme-payments, tailscale). I
  shortened the engine sentences until the counts matched again.
- **Facts kept.** A scratch script compared the fact tokens (numbers, dates, versions, names, ids, paths, commands)
  of the old and new text of each playbook field and annotation. I read each difference. Pre-existing errors in
  the example text were fixed (libsignal, OpenSSH, Mastodon, and the libsignal and Tailscale READMEs).
- **Exceptions to the rules** (left as they are):
  - False alarms of the style script: "Front Door" (a product name), semicolons inside quoted nginx and C# config,
    Noise and `TS_` constant names.
  - The acme narrative leads have 7 sentences if the bold "Fictional example." label counts as a sentence.
  - Two finding notes stay long: acme-health PQC-D7EA80 (7 sentences) and mastodon PQC-7C0049 (12 sentences).
  - Step 0 of the `kex-code` playbook is over the length limit.
- **Flagged, not changed:**
  - The Java minimum is 27 in `infra/local.py` (TLS groups) and 24 in `rules/deps_rules.py` (the ML-KEM and
    ML-DSA APIs). Both are correct for what they check.
  - The engine gives sntrup761 the status `PQ_PRESTANDARD` (`rules/algorithms.py:128`), but section 4 of
    `references/nsa-cnsa2-baseline.md` cites RFC 9941 for it. The status means "not a NIST or CNSA algorithm", so
    the result is correct. The name can mislead a reader.
- Nothing is committed. The diff is 228 files and includes the xpub wording fix from earlier on 2026-12-04.

## Iteration 20: scanner accuracy (2026-12-05)

This patch addresses three gaps from iteration 16. The baseline is `23e9dc997da19bfa1e86fdd9626fcb318713e96b`.

- [x] Classify `_tests/` and `.Tests/` project directories as test paths, at the root or below it.
      Keep directory boundaries. Production names such as `attest`, `latest`, `Company.TestsSupport` and `_tests_helpers` stay unchanged.
- [x] Remove duplicate code findings from `lib.esm/` and `lib.commonjs/` only against one matching, scanned source file.
      The source must occupy the same module path under the package's `src/` or `src.ts/` directory.
      Compare evidence, risk fields, test status and occurrence counts for each output file.
      Keep unmatched calls, extra occurrences, key material and output without a usable source match.
      Assign finding ids before this step, so retained extra occurrences keep their ids.
      Record the removed count in `stats.compiled_js_duplicates`. All files still pass through the scanners.
- [x] Distinguish C declaration and definition names from calls with a small lexical pass.
      Handle split signatures, pointer returns, export macros, attributes and calls on the same line as a definition.
      Keep calls inside bodies, initializers, expressions and macros. Ambiguous syntax stays visible.
      EC operation inference also ignores declaration names.
- [x] Add paired regressions in `tests/test_scan_paths.py`, `tests/test_c_definitions.py` and `tests/test_accuracy_pipeline.py`.
      Cover production findings, stable ids, risk scores, test-only readiness, source exclusions and output-only calls.
      Update the old source-prototype test, which expected a declaration to count as usage.
- [x] Document the behavior and its limits in the README.

### Executable source replay

The baseline and patched engines scanned the same pinned source trees with default scan options.
The target projects were not built or executed. The Bitcoin revision is the documented example snapshot.
The notes did not record the other two historical revisions, so these runs use current source pinned below.

| Project | Source revision | Findings before | Findings after | Production before | Production after | Tests before | Tests after |
|---|---|---:|---:|---:|---:|---:|---:|
| ethers.js | `3ea4c226dd0b3a074abf90748de9d11192027f4f` | 40 | 16 | 40 | 11 | 0 | 5 |
| BTCPay Server | `4dae600b8c577e5396ff8d49f49442d1f5b3a8f4` | 91 | 91 | 26 | 22 | 65 | 69 |
| Bitcoin Core | `2f3f6397bb92beccaccce16742f0574d1617fb3e` | 410 | 406 | 297 | 293 | 113 | 113 |

- ethers.js loses 24 compiled duplicates. Its code occurrences fall from 36 to 12, a 66.7% reduction.
  All 11 retained production and dependency findings match the baseline exactly. Five source findings change only their test flag.
- BTCPay keeps all 91 finding ids. Four test flags change, and the other 87 findings match the baseline exactly.
- Bitcoin loses four definition findings in `src/secp256k1/src/secp256k1.c`: ECDSA at lines 478 and 603, and tweaks at lines 698 and 721.
  All 406 retained findings match the baseline exactly. The wallet calls at `src/key.cpp:308` and `src/pubkey.cpp:355` remain unchanged.
- All three scans report zero errors. File counts stay unchanged: ethers.js 1,008, BTCPay 1,901 and Bitcoin 2,980.
- The existing vulnerable fixture keeps all 78 findings. The post-quantum fixture keeps all five. Every finding matches the baseline exactly.

**Correction to the iteration 16 note:** the 27 vendored tweak hits are not 27 function definitions.
Only two are definitions. The other 25 are real calls, mostly in tests, examples and benchmarks, and must remain visible.
Vendored tweak findings fall from 27 to 25. Whole-tree tweak findings fall from 29 to 27.
The separate C test filename gap (`tests.c`, `tests_impl.h`, `bench_impl.h`) remains outside this patch.

### Verification notes

All three new pipeline regressions fail against the baseline engine. They check test readiness, production preservation and output-only calls.
The baseline suite ran 464 tests on Python 3.12.16: 462 passed, one skipped and one reported an environment error.
The GnuPG integration test cannot start its agent because this environment rejects its socket with `Operation not permitted`.
The same error occurs in a standalone GnuPG check. No test or source change hides this restriction.

- The patched suite runs 513 tests on Python 3.9.25 and Python 3.12.16.
  Each run has 511 passes, one skip and the same GnuPG environment error. There are no assertion failures.
- All 49 added regressions pass on both versions: 29 path and artifact tests, 17 C tests and three pipeline tests.
- Python 3.9 byte compilation and pyright 1.1.389 pass. Pyright reports zero errors and warnings.
- `git diff --check` passes. A second source replay confirms the table after the final C lexer change.
- The C lexer uses compact token storage. A 2 MiB punctuation probe takes about 1.1 seconds and 60 MiB peak RSS here.
  This is a resource check, not a controlled performance benchmark.

## Iteration 21: review and merge of two branches (user: "review fix/scanner-accuracy-dec4 and example/embedded-iot-fleet branches, fix anything that needs to be and merge to main", 2026-12-05)

The branches came as two git bundles. Both start at `23e9dc9`, and each has one commit.

- [x] Review `fix/scanner-accuracy-dec4`: test paths, compiled JavaScript duplicates and the C declaration filter.
- [x] Regenerate the five real-project examples with main and with the branch. Main reproduces all five exactly.
  The branch changes only OpenSSH.
- [x] Regenerate OpenSSH, and correct its narrative to 15/100 and 30.7 person-weeks.
- [x] Wrap the new README section at 120 columns.
- [x] Review `example/embedded-iot-fleet`: build script, fixtures, contexts, assets, annotations, test and documents.
- [x] Make `build_iot.py` render the PDFs by default, as `build.py` does, and commit the four PDFs.
- [x] Remove the sandbox notes (Chromium, GnuPG, fixed base commit) from the IoT documents. Wrap them at 120 columns.
- [x] Merge both branches with merge commits, and run the CI checks on the result.

## Review (iteration 21)

- OpenSSH: the filter removes ten findings on the project's own definitions of `crypto_sign_ed25519_*` and
  `crypto_scalarmult_curve25519`. The calls stay in PQC-89BCE4 and PQC-66392E. The old header filter hid
  `kex.h:187`, which now joins the accepted issue PQC-FDA9C5. Findings go from 359 to 350, and readiness from 13.7
  to 14.9. Issue IDs and tiers do not change.
- Mastodon, libsignal, Bitcoin Core, Tailscale and the three cloud examples do not change. Only renderer bytes in
  the cloud PDFs differ, so those PDFs stay as they are.
- The IoT example reproduces byte for byte with the merged engine (54 non-PDF files).
- Results: 521 tests pass on Python 3.14 and 3.9. Pyright reports 0 errors. Byte-compile, shellcheck, both strict
  plugin checks, the skill check, the asset check and the playbook check pass. The leak scan of the exported tree
  is clean, and the new PDFs contain no local paths.
- Not done in this change: `SCANNER_GAPS.md` lists real embedded scanner gaps. Examples are RSA-OAEP reported as a
  signature, `mbedtls_ecdsa_init` and `_free` counted as uses, missed `mbedtls_pk_*`, PSA and wolfCrypt calls, and
  AES asset rows parsed as an unknown signature.

## Iteration 22: embedded C scanner gaps (task from the session that merged iteration 21, 2026-12-05)

The task: fix the gaps that `examples/acme-iot/SCANNER_GAPS.md` measured, with positive and negative tests, and update
the IoT example.

- [x] `C-MBEDTLS`: RSA OAEP and PKCS #1 v1.5 encryption are RSA key transport. Count operations only, not `init`,
  `free` or other context calls.
- [x] `C-MBEDTLS-PK`: `mbedtls_pk_sign` and `mbedtls_pk_verify` give RSA/ECDSA, or the one key type that the same
  function names. `C-MBEDTLS-PK-ENCRYPT`: `mbedtls_pk_encrypt` and `_decrypt` are RSA key transport.
- [x] `C-MBEDTLS-ECP`: `mbedtls_ecp_gen_key` and `_gen_keypair`, relabeled to ECDH in a file that derives and never
  signs.
- [x] `C-PSA-SIGN`, `C-PSA-ENCRYPT` and `C-PSA-KEY-AGREEMENT`: PSA calls with a classical algorithm macro.
- [x] `C-WOLFSSL`: `wc_ecc_verify_hash`, `wc_RsaSSL_Verify`, RSA-PSS and the related verify, decrypt and key exchange
  calls.
- [x] Asset parser: AES, ChaCha20-Poly1305, Camellia, SHA-2 and SHA-3 get the same status as a code finding. A
  cipher or hash keeps its own function.
- [x] Optional item: `CFG-MCUBOOT-SIGNATURE` reads the MCUboot signature choice. CMake and west stay out of scope.
- [x] Tests: `tests/test_embedded_c.py` (20 tests) and two new hostile inputs for the function body scan.
- [x] IoT example: inputs, annotations, coverage cases, `SCANNER_GAPS.md`, README, outputs and PDFs.
- [x] Cloud examples: rebuilt. Only renderer bytes in the six PDFs changed, so those PDFs stay as they are.
- [x] Real-project examples: old and new engine scans at each pinned commit.

## Review (iteration 22)

- IoT example: source findings go from 5 to 9, and issues from 10 to 14. The new issues are the MCUboot setting
  (P1), the generic boot verifier with `MBEDTLS_PK_RSA` (P2), the wolfCrypt OTA port (P1) and the PSA identity port
  (P1). Annotations link each new issue to the issue for the same migration.
- The AES-128-GCM row is now AES-128, `below-cnsa-strength`, symmetric and `data-at-rest`. The nist profile accepts
  it, so it creates no issue, and its false-positive annotation is gone. Readiness goes from 0 to 5.8 in both runs.
- The three tier moves (P1 to P0) and their scores stay the same. Tiers: software P0 2, P1 10, P2 2; deployment P0
  5, P1 7, P2 2. Effort is 37 person-weeks in both runs.
- CMake and west stay out of scope. A dependency finding gives only an inventory entry and needs a reviewed
  post-quantum note for each library version. CMake is free-form code. `SCANNER_GAPS.md` lists these open gaps.
- Real-project examples: old (`310d332`) and new engine scans at the pinned commits give the same findings for Bitcoin
  Core, libsignal, Mastodon, OpenSSH and Tailscale. The scans also match the committed inventories.
- Results: 541 tests pass on Python 3.14.7 and 3.9.6. Pyright 1.1.389 reports 0 errors. `build_iot.py --check`
  matches 54 non-PDF files. Byte-compile and the playbook check pass.
