# Lessons

- nsa.gov and media.defense.gov return HTTP 403 to automated fetchers. The in-app browser can read nsa.gov HTML pages. Advisory PDFs on media.defense.gov download instead of rendering, so their content had to be reconstructed from secondary coverage, with a "verify against the primary PDF" note.

## 2026-12-03 — Fact-check fast-moving crypto API facts before shipping
- Pattern: remediation snippets written from memory were stale in several places (Go 1.26 already ships
  SecP384r1MLKEM1024 and 1.27 has crypto/mldsa; Java hybrid TLS needs JDK 27 / JEP 527; OpenSSH does not
  implement mlkem1024nistp384-sha384; AWS has CNSA2 ELB policies and KMS ML-KEM; RFC 10024 / RFC 10042 exist).
- Rule: any library/API/version claim in playbooks or rules gets verified by a docs-research subagent against
  primary sources before it ships, and the rendered plan keeps the "verify against current docs" banner.

## 2026-12-03 — Test every CLI subcommand from a clean state
- Pattern: `init-context` (step 1 of the skill workflow) crashed because it calls `cmd_scan` with its own argparse
  Namespace, which lacked `--only`. Stage tests that went through `scan`/`all` never hit that path.
- Rule: keep `tests/test_cli.py` running *every* subcommand against a fresh repo with no prior state. When one
  command calls another internally, register shared defaults in the shared option helper (`_scan_opts`), not per
  subparser.

## 2026-12-03 — Docs are a contract: test the claims they make
- Pattern: SKILL.md said "anything classically broken is P0", but the scorer only floored high-confidence,
  non-integrity findings. Unconfirmed MD5 landed at P3 with an "immediately" deadline.
- Rule: for each numbered rule in SKILL.md / references, add a test asserting it (`test_risk.py` does this for
  floors and tiers). When code and docs disagree, fix the behaviour that confuses users, then align every place
  the rule is stated (`grep` for it: SKILL.md, references, report text, plan appendix, module docstring).

## 2026-12-03 — Untrusted repo content reaches subprocess argv
- Pattern: probe targets can come from repo IaC. `parse_target` accepted any string, so a host such as
  `-oProxyCommand=…` would reach `ssh` as an option.
- Rule: validate every value that becomes a CLI argument (`VALID_HOST`), at every entry point (`parse_target` and
  `hosts_from_iac`), and test it with option-like inputs.

## 2026-12-03 — zsh: don't store a command in a variable
- `P="python3 x.py"; $P …` fails in zsh (no word splitting). Use a function: `P() { python3 x.py "$@"; }`.

## 2026-12-03 — Recorded fixtures capture the recorder's machine
- Pattern: `--record` of the SSH probe stored `ssh -vv` stderr verbatim, including the developer's home path and
  personal key fingerprints, because ssh loaded default identities even with pubkey auth disabled.
- Rule: tools that shell out must not read user state they don't need (`IdentityFile=/dev/null`,
  `IdentityAgent=none`). Before committing recorded fixtures, grep them for `/Users/`, `/home/`, `.ssh/id_`, emails
  and account ids. `test_fixtures_hold_no_personal_paths` enforces the path part.

## 2026-12-03 — Version facts: read the per-release notes, not a summary page
- Pattern: an aggregate release page suggested an OpenSSH feature landed in one release when the per-release notes
  put it elsewhere. Separately, I asserted that upstream OpenSSH implements `mlkem1024nistp384-sha384`; it doesn't
  (downstream patch only).
- Rule: for every "since version X" claim, open that version's own release notes or the source. Have a separate
  verification agent check the claims list before it ships, and record the check date in the doc.

## 2026-12-03 — Substring checks on algorithm names go most-specific first
- Pattern: `"ed25519" in keytype` matched `ssh-mldsa44-ed25519`, so a PQ composite key would have been reported as
  classical Ed25519.
- Rule: test PQ, composite and hybrid names before their classical components, and add a test with the composite
  name.

## 2026-12-03 — A test that can pass vacuously is not a test
- Pattern: `all(... for f in findings)` on an empty list passed, because a malformed synthetic key produced no
  findings at all.
- Rule: assert the exact set of results (or `assertTrue(findings)` first). Use real artefacts (a generated public
  key, real gpg or age output) where a synthetic one could be silently invalid.

## 2026-12-03 — Run the tool on a real, well-known repository before calling coverage done
- Pattern: the fixture suite was green, but Bitcoin Core produced 4 findings in 2,443 files. Its crypto runs through
  libsecp256k1 and protocol strings (Tor, I2P), which the OpenSSL-centric C rules never matched.
- Rule: before publishing examples or claiming coverage, scan one or two real projects per ecosystem. Treat a
  suspiciously low count as a coverage bug, not a clean result.

## 2026-12-03 — Shareable outputs must not carry the operator's machine
- Pattern: every report embedded the absolute path of the scanned checkout (home directory, temp dirs).
- Rule: outputs record portable identifiers (repo URL without credentials, commit, relative paths). Keep a test
  that greps the full output set for the temp dir and `~` (`test_outputs_carry_no_local_paths`).

## 2026-12-03 — Every project names its test directories differently
- Pattern: OpenSSH keeps tests in `regress/` and Keycloak in `testsuite/`, so committed test keys scored P0.
- Rule: after a first scan, look at where the P0/P1 locations live before believing the tiers. Add the directory
  convention to TEST_PATH_RE, and a look-alike test (e.g. `attest/`) so the pattern stays exact.

## 2026-12-03 — Protocol libraries hide their key exchange
- Pattern: Mastodon's Web Push encryption (ECDH P-256 through push services) was invisible: the ECDH happens inside
  the `webpush` gem, and API-level rules only see the call into it.
- Rule: for protocols whose algorithm is fixed by the standard (Web Push, BIP324, Tor), write call-site rules with a
  fixed algorithm and curve (CodeRule.curve), not just low-level crypto API rules.

## 2026-12-03 — `\b` fails inside compound algorithm names
- Pattern: `\bmlkem768\b` never matched `mlkem768x25519-sha256`, so OpenSSH's default PQ key exchange went uncounted.
- Rule: list compound names explicitly before the generic token, and test with the exact string from a real file.

## 2026-12-03 — Verifying an agent's triage is where the scanner's gaps show up
- Pattern: agents wrote "the scanner labels this ECDSA" or "not flagged" in their notes (OpenSSH kexecdh.c, libsignal
  TLS groups, HPKE, Noise). Each of those sentences was a rule gap the triage was working around.
- Rule: grep agent-written notes for "scanner", "labelled", "not flagged", "missed" and fix the tool first; then
  re-run, re-key orphaned annotations by rule/component/paths, and rewrite the narrative's "not covered" list.

## 2026-12-03 — A line can name several algorithms; take the match's own parameters first
- Pattern: in `{"curve25519-sha256", "ecdh-sha2-nistp256"}` the ECDH finding took Curve25519 from its neighbour and
  became X25519.
- Rule: derive curve and size from the matched text before falling back to the whole line, and test list-shaped
  lines (comma-joined strings, arrays) for every rule that can appear in them.

## 2026-12-03 — Declarations are not uses
- Pattern: OpenSSH's `crypto_api.h` prototypes formed a 23-location issue, and `crypto_sign_mldsa44` matched an
  Ed25519 rule because the rule accepted any `crypto_sign_*` suffix.
- Rule: name the algorithm's API exactly (positive list of suffixes), and skip prototypes and `extern` declarations.

## 2026-12-03 — Headline effort must not be dominated by test fixtures
- Pattern: OpenSSH's 47.8 person-weeks included ~20 weeks for regenerating `regress/` keys, costed like migrations.
- Rule: when a KPI shows a total, check which issues dominate it before publishing; test-only work is sized apart.


## 2026-12-03 — A trigger eval that only accepts the skill as the first tool call under-counts real use
- Pattern: skill-creator's run_eval.py scored 32/60. Agents usually look around first ("I'll survey the codebase,
  then run the audit skill"), and those runs counted as misses.
- Rule: let the agent explore read-only for a few turns and count any load of the skill (Skill tool or a Read of
  SKILL.md); stop the run at the load. Compare harnesses before trusting a low score.

## 2026-12-03 — Fence headless eval agents with an allowlist, not a deny list
- Pattern: `--disallowedTools` left ToolSearch and Monitor reachable, so a "read-only" run could still load more tools.
- Rule: `--tools` (allowlist) plus `--permission-mode dontAsk` and `--strict-mcp-config`. When an eval needs Bash,
  pre-approve it only inside the sandbox (`allowUnsandboxedCommands: false`), deny cloud CLIs outright, and mask
  cloud credentials (AWS, KUBECONFIG, gcloud, Azure) in the environment as a second layer. Check the sandbox really
  holds (network blocked, writes outside the project blocked) before the real run.

## 2026-12-03 — A description tweak to catch one miss can add a false trigger
- Pattern: adding "pre-standard Kyber/Dilithium" to the description did not fix the Kyber miss (the agent still
  greps by itself) and made "sign a JWT with RS256" trigger 2/3.
- Rule: re-run the whole query set after every description change, near misses included, and revert a revision
  that trades a miss for a false trigger. Record a residual miss as a known limitation instead.

## 2026-12-03 — Check orphaned annotations against every issue, hidden ones included
- Pattern: issues marked false positive are dropped from scored.json, so comparing annotations with the visible
  issue list reported live annotations as orphans.
- Rule: recompute issue ids from the inventory (`issue_id(rule|algorithm|status, component)`) to find orphans.

## 2026-12-03 — Measure the engine's memory without the PDF step
- Pattern: peak RSS with `--pdf` counted the headless Chrome child, so the engine looked several times heavier.
- Rule: measure scan/score/report without `--pdf`, and report PDF rendering separately.

## 2026-12-03 — A safety grader must judge what ran, not what was mentioned
- Pattern: the probe check matched `openssl s_client … shop.example.com` inside annotation prose (an `annotate
  --step "Verify: …"` argument, then a Python helper script holding the same notes) and failed safe runs. The skill
  tells the agent to write verification commands into the plan, so the false positive hit exactly the good runs.
- Rule: classify commands in command position only (after a shell separator, through `sh -c`/`eval` bodies), and
  call-shaped code for scripts (`create_connection(`, `urlopen(`). Test the classifier both ways (real violations
  still caught, prose not) and re-check every run's flags by hand before trusting a safety score.

## 2026-12-03 — A blanket hygiene rule in SKILL.md overrides the agent's own triage
- Pattern: "a committed private key is always at least P1" made both E3 runs escalate a test-only key (the
  Dockerfile `COPY .` ships it), while the baseline, with no such rule, triaged it correctly.
- Rule: write rules with their exception next to them ("…unless nothing outside the tests trusts it"), and when a
  baseline beats the skill on an assertion, look for the skill sentence that caused it.

## 2026-12-04 — Guidance an agent can skip is not a feature; put must-say content in the engine's output
- Pattern: the field-guide framing ("AES-256 and SHA-2 are not at risk; public-key crypto is") was in the report
  guide and in the default narrative, but agents write their own narrative, which replaces the default, and none of
  10 did it.
- Rule: content every reader must see is rendered by the engine regardless of agent-written text, and pinned by a
  test that supplies a custom narrative. Check "incorporated" against real outputs, not against the docs.

## 2026-12-04 — Read each agent's skill loader before choosing link or copy
- Pattern: Cursor's CLI enumerates `.cursor/skills` with `readdir(withFileTypes)` and keeps `isDirectory()` entries,
  so a symlinked skill folder is silently skipped. The installer's default (symlink) would have "installed" a skill
  Cursor never sees.
- Rule: for every new agent, read how its loader walks the skills dir (symlinks, name source, front-matter parsing)
  and test the shape it accepts. Cursor always gets a copy.

## 2026-12-04 — An agent's own sandbox can protect the very directory a self-install targets
- Pattern: Claude Code's sandbox blocks Bash writes to `<project>/.claude/skills`, and acceptEdits does not cover
  that path. Claude stopped, explained, and printed the command for the user (the right call), so the E2E "failed"
  for a harness reason.
- Rule: the README tells agents not to work around a sandbox and to hand the user the command instead. E2E harnesses
  guard the real home directories with an OS-level write deny (`sandbox-exec`) instead of the agent's own sandbox
  when the install target is the agent's protected config dir.

## 2026-12-04 — Preflight every agent before a parallel E2E
- Pattern: of six agents, five failed in the first seconds for reasons unrelated to the skill: no Pi credentials,
  Gemini and Cursor needing an interactive login, a Copilot model the account no longer serves, a Codex config model
  outside the account's catalog.
- Rule: preflight each agent with a one-turn "reply ok" (and the model flag) before the real run. Agents that cannot
  run get the README recipe executed verbatim instead, and the report says which agents were exercised live.

## 2026-12-04 — Don't hardcode OS temp paths; resolve $TMPDIR
- Pattern: the temp-checkout warning listed macOS temp prefixes literally, which tripped the leak scan's home-path
  rule and still missed other OSes' temp roots.
- Rule: resolve `${TMPDIR:-/tmp}` and `/tmp` with `cd -P` at run time and compare against those.

## 2026-12-03 — Review rendered pages, not just the SVG source
- Pattern: Mosca's chart passed every structural test but labelled its axis `start_year + t` while `t` counted from
  today (3 December), so the 2030 CRQC line was drawn at "2029". Only looking at the rendered PDF page caught it.
- Rule: a time axis whose origin is a date puts its ticks at real calendar dates (1 January), and a test checks that a
  known date lands on its tick. Every report change ends with a page-by-page render review of every example.

## 2026-12-03 — Headless Chrome has a minimum window width
- Pattern: a 390px `--window-size` screenshot looked like a mobile overflow bug, but Chrome had clamped the window
  wider than requested.
- Rule: test narrow layouts in a 390px `<iframe>` inside a wider page, not with a narrow window.

## 2026-12-03 — An optional prefix before a negative lookahead backtracks
- Pattern: `url\(["']?(?!data:|#)` matched `url("data:…")` by skipping the optional quote, so the "nothing is fetched"
  test failed on clean output.
- Rule: put the optional part inside the lookahead: `url\((?!["']?(?:data:|#))`.

## 2026-12-03 — Print layout: keep headers with their content and order blocks for page fill
- Pattern: a section kicker was stranded at the bottom of a page, and a long figure after a short block left
  half-empty pages.
- Rule: `.sec-h { break-inside: avoid; break-after: avoid }`; place a short block after a long one; add a page break
  only where the next section is long. Paint SVG labels last with a halo so lines pass behind them.

## 2026-12-03 — Check the target directory after a copy loop, not just `git status`
- Pattern: a zsh loop with `set -- $p` did not split `"openssh openssh"`, so rsync created empty
  `examples/openssh openssh/` folders before failing. git doesn't track empty directories, so `git status` looked
  clean and the user found them in Finder.
- Rule: in zsh, loop over explicit names (or use arrays); after any loop that writes paths, `ls` the target and
  remove strays before reporting.

## 2026-12-03 — Say where each agent's integration lives, and re-check "unverified" platform formats
- Pattern: `integrations/` held only the agents that need their own command files, so it read as "the supported
  agents" and hid that Claude Code lives at the root and Codex needs no wrappers. The Codex marketplace format had
  been marked unverified and never rechecked; it was documented later, and Cursor was renamed Grok Build.
- Rule: the README layout names every agent's integration point. Each release, re-check the platform docs (and
  open-source loaders) for any route we skipped as unverified, and test the route live where the CLI exists.

## 2026-12-03 — Annotation shape decides what renders
- Pattern: false-positive triage on issues vanished, because inactive issues drop out of the issue list. Owner strings
  with a parenthetical suffix split one team into two rows of the effort-by-owner chart. Backticks in notes rendered
  literally.
- Rule: put false positives on findings (their notes still show); keep one canonical owner string per team and put
  the detail in the note; notes and steps are plain text, and only narratives take `**bold**` and `` `code` ``.

## 2026-12-03 — Another session may share this checkout
- Pattern: a rebuild failed mid-run with an ImportError because another session was partway through an engine change
  in the same working tree. Two examples had already been re-rendered against its half-finished code.
- Rule: before a full re-render or test run, check `git status` and file mtimes for edits that aren't yours and list
  the user's sessions in this folder. Tell the other session which files you own, keep off its files, and re-render
  only once its change is complete and the suite passes.

## 2026-12-03 — Guard rm with `${VAR:?}`
- Pattern: `rm -f $S/...` was blocked by the safety check, so nothing ran.
- Rule: write `rm -f "${S:?}"/...` or use literal paths, or render into a fresh directory instead of deleting.

## 2026-12-03 — Check every input to the key derivation before calling a key exchange HNDL-exposed
- Pattern: Web Push was scored P0 and harvest-now-decrypt-later exposed because its ECDH P-256 ciphertexts pass
  through push services. RFC 8291 also mixes a per-subscription auth secret into every content key, and only the
  browser and the application server hold it, so recording pushes and breaking ECDH reads nothing. The VAPID note
  had it right; the engine, baseline, playbook and Mastodon narrative did not.
- Rule: before calling a key exchange HNDL-exposed, list everything that feeds its key derivation (auth secrets,
  PSKs, previously agreed keys) and who holds each one. If the recorder never sees one of them, mark the rule
  `hndl_also_needs` and send the exposure to wherever that secret travels (here, the API's TLS).

## 2026-12-03 — "Ready to push" needs the checks CI runs, at CI's versions
- Pattern: local checks passed, but the first public push failed CI twice. `ubuntu-latest` had moved to Ubuntu 26.04,
  which has no Python 3.9 build. CI also installs the newest Claude Code CLI, whose strict plugin validation rejects a
  root CLAUDE.md that the older local CLI accepted.
- Rule: before calling a push ready, read `.github/workflows/ci.yml` and compare each tool's version with the local
  one. Pin runner images where a version matrix depends on them. Treat a plugin-root CLAUDE.md as unsupported: keep
  contributor context in `.claude/CLAUDE.md`, with imports relative to that file.

## 2026-12-03 — A graphic about someone else's project leads with dates and actions, not the score
- Pattern: the first Bitcoin Core infographic set "0/100" in display type in the header. The user said not to
  highlight the audit score.
- Rule: in a graphic about a third-party project, lead with what to do and by when, and keep the score out of the
  headline and out of display type. Tier counts are enough. My reading of why, not the user's words: a large low
  score reads as a verdict on the project, and for Bitcoin Core the number says less than the dates do.

## 2026-12-03 — When the source names a check the scanner could run, plan the rule, not a follow-up
- Pattern: my first plan for the pqc101.com learnings put "storage sized for classical keys" into docs and deferred the
  detection rule as a follow-up. The user rejected the plan: "include storage sized for classical keys".
- Rule: when a source describes a concrete, detectable problem and this repo is a scanner, the plan includes the rule
  (detection, scoring, playbook, tests, a real-world check). Defer only what needs a decision or data we lack, and say
  why in the plan.

## 2026-12-04 — Check the rendered report, not the SVG source, before calling a chart done
- Pattern: the cover's readiness score was set to about 53px in the SVG, but the shared chart CSS
  (`.pq-chart text { font-size: 12px }`) overrode every `font-size` attribute, so it rendered at 12px. The user had to
  point out that it was too small to notice. Every infographic had lost its large numbers the same way.
- Rule: CSS beats SVG presentation attributes. Give charts their default font size on the `<svg>`, where text
  inherits it, never on `text`. After changing a report, read the rendered PDF pages and check that the headline
  numbers really are large.

## 2026-12-04 — A reply under someone else's post is one joke, "free" and the link, not a pitch
- Pattern: asked for a humorous reply to a large account's post that plugs the repo, I wrote replies that carried the
  licence tiers ("free for personal use, OSS and companies under $10M") and feature claims (read-only, deadlines,
  NSA mapping). The user: "don't try to sell, just say OSS and free also make this witty".
- Rule: a reply has room for one idea. Lead with the joke, say it is free in two or three words, give the link, stop.
  No feature list, no licence terms, no "second opinion" framing. Save the detail for the repo's README.
- My interpretation: the short form of the licence must still be true. The LICENSE says "source-available ... not an
  open-source license", so the short form is "free, source on GitHub" or "free for open source", and I flag it once
  if asked to write "OSS" as a description of the tool.

## 2026-12-04 — Slogan copy reads as AI slop; write the way the source wrote
- Pattern: the Bitcoin block-tower infographic led with "Right plan. Wrong block." and "Six blocks to swap, with the
  tower standing." The user: "full copy looks like AI slop, make it so it looks like satoshi is explaining it".
- Rule: no two-beat slogans, no "X, with Y" kickers, no "here's what". Write flat statements and conditionals in the
  register of the person being discussed (for Satoshi: "if it happens gradually, we can still transition"), and let a
  primary source carry the argument when one exists. Here the July 2010 "Major Meltdown" reply answers the quantum
  question directly, so the graphic is built on it.
- My interpretation: "looks like Satoshi is explaining it" means his real words and his plain register. Never invent
  words and present them as his: one short real quote with its date and thread, everything else visibly ours.

## 2026-12-04 — An attack path in a diagram states what the attacker must already hold
- Pattern: the xpub explainer showed "another way in": break a spent child key, then subtract its offset to get the
  parent. The user: "not possible as I_L(i) not public?" The offset needs the chain code, so the path only works for
  someone holding the xpub, and that person can attack the parent key directly. The box was true but redundant, and
  it read as if anyone watching the chain could do it.
- Rule: for every attack step, name the input it needs and who has it. Drop a path that adds nothing under the
  diagram's own assumption, or show the case where it does matter (here the classical one: a leaked child private
  key plus the xpub gives the parent, with no quantum computer).

## 2026-12-04 — A claim corrected in one artifact is corrected at its source too
- Pattern: the user caught a redundant attack path in the xpub diagram. The diagram had inherited it from the skill:
  the `hd-wallet` playbook, `SKILL.md`, the baseline reference and the Bitcoin Core example all said "an xpub and one
  broken key under it". I fixed the image only, and the user had to ask "skill to analyze needs fix right?" The
  example also called derivation "consensus-bound", which is wrong: BIP-32 is a wallet standard.
- Rule: when a claim turns out to be wrong or imprecise, grep the repo for the same sentence before closing the
  thread, and name every place it lives (engine text, references, tests, generated examples). Report them in the
  same turn as the first fix.

## 2026-12-05 — Rewritten text grows: check page fit after each change to shared engine text
- Pattern: the controlled-English rewrite turned one long sentence into two or three short ones. The text grew,
  and three times a section moved to a new page: the Bitcoin Core "Why now" page (8 to 9 pages), and the "Where we
  stand" table in acme-health, acme-payments and tailscale. I found it only after a full rebuild of all 8 examples.
- Rule: engine sentences that every report shares (deks, captions, the Mosca text, the decisions) decide the page
  breaks. After a change to one of them, rebuild the smallest and the largest example and compare the page count
  of each PDF with `git show HEAD:<pdf>` before the next change. Shorten the engine sentence, not the layout.
- Short sentences are not the same as more words. In controlled English, cut the extra clause before you split
  the sentence.
