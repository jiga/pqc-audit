<p align="center"><img src="assets/banner.png" alt="pqc-audit: post-quantum readiness audits for code and infrastructure" width="100%"></p>

# pqc-audit

pqc-audit is a skill for coding agents. It audits a repository for **post-quantum cryptography (PQC) readiness**. As
an option, it also audits your infrastructure. The baselines are:
- NSA's December 2026 advisory **PP-26-4956**, *Immediate Actions to Push Toward Post-Quantum*
- **CNSA 2.0**
- **EO 14412**
- NIST FIPS 203/204/205

The skill does four things:
1. **It makes an inventory** of the cryptography in these places:
   - code in 12 languages
   - dependencies and runtimes
   - TLS, SSH, IPsec and JVM configuration files
   - Terraform, CloudFormation, Kubernetes and Helm
   - certificates, keys and JWKS
   - rows of an asset-inventory CSV file
   - on request: live hosts, Kubernetes, AWS, GCP, Azure, and real TLS and SSH handshakes
2. **It ranks the risk.** It uses the deployment context and your asset inventory: exposure, criticality, data-secrecy
   lifetime (Mosca's inequality, harvest-now-decrypt-later), upgradeability and deadlines. Harvest-now-decrypt-later
   means that an attacker records data today and decrypts it later. The tiers go from P0 (act now) to P3.
3. **It plans the fix.** The plan has one workstream for each remediation type, in the order of the NSA actions. Each
   workstream has exact steps, `- [ ]` checklists, acceptance criteria, verification commands, rollback and effort
   estimates. After the agent reads your code, it adds repo-specific steps.
4. **It writes the reports:**
   - executive and engineering reports in HTML and PDF, with inline SVG charts
   - `PQC_REMEDIATION_PLAN.md` and `checklist.md`
   - a CycloneDX 1.6 **CBOM**, SARIF, and CSV files for import into a tracker

The engine is **stdlib-only Python 3.9+**, so you do not need `pip install`. These extras are optional:
- OpenSSL 3.5 or later for live post-quantum probes
- Chrome, Edge or Chromium for PDFs
- `kubectl`, `aws`, `gcloud` and `az` for the infrastructure collectors

> The files in `skills/pqc-audit/references/` contain the versioned facts about algorithms, libraries and deadlines
> (as of 2026-12-03). The remediation playbooks have a banner that tells you to verify them against the current
> vendor documentation. Check the playbooks before you change production.

## Install

### Install with an agent
Paste this text into your coding agent:

> Install the agent skill at https://github.com/jiga/pqc-audit for yourself. Follow its README.

**Agent, do this:**

1. Select your `--agent` value:

   | You are | `--agent` | Skill goes to (user scope) | Invoke |
   |---|---|---|---|
   | Claude Code | `claude` | `~/.claude/skills/pqc-audit` | `/pqc-audit` |
   | Codex CLI | `codex` | `~/.agents/skills/pqc-audit` | `$pqc-audit` or `/skills` |
   | Grok Build (formerly Cursor): the `grok` terminal or the desktop app | `grok` | `~/.agents/skills/pqc-audit` (always a copy) | `/pqc-audit` |
   | Cursor's legacy `cursor-agent` CLI | `cursor` | `~/.cursor/skills/pqc-audit` (always a copy) | `/pqc-audit` |
   | OpenCode | `opencode` | `~/.agents/skills/pqc-audit`, plus commands | `/pqc-audit`, `/pqc-infra`, `/pqc-report` |
   | Pi | `pi` | `~/.agents/skills/pqc-audit`, plus prompts | `/pqc-audit`, `/pqc-infra`, `/pqc-report` |
   | Gemini CLI | `gemini` | `~/.agents/skills/pqc-audit`, plus commands | `/pqc-audit`, `/pqc-infra`, `/pqc-report` |
   | not sure | `auto` | every agent above whose CLI is on PATH | |

   If the user wants the skill for one project only, add `--scope project --project-dir <project>`. The paths are
   then in the project, for example `.claude/skills`, `.agents/skills` and `.cursor/skills`.
2. Install a copy, so that nothing depends on the clone. To update the install, run the same command again.
   ```bash
   tmp="$(mktemp -d)" && git clone --depth 1 https://github.com/jiga/pqc-audit "$tmp/pqc-audit" && "$tmp/pqc-audit/install.sh" --copy --agent <you>; rm -rf "$tmp"
   ```
   If your agent has plugins, you can install the plugin instead. The plugin contains the same skill. Use the line
   for your agent:
   ```bash
   claude plugin marketplace add jiga/pqc-audit && claude plugin install pqc-audit@pqc-audit-marketplace
   codex plugin marketplace add jiga/pqc-audit && codex plugin add pqc-audit@pqc-audit-marketplace
   grok plugin marketplace add jiga/pqc-audit && grok plugin install pqc-audit --trust
   ```
   - Claude Code adds `/pqc-audit:audit`, `:infra` and `:report`. For one project only, add `--scope project` to
     the two commands.
   - In the Grok Build desktop app, open **Customize**. Select **From GitHub Repository**. Enter `jiga/pqc-audit`.
   - When you install a plugin, no installer prints a `doctor` line. The skill folder in the plugin has the same
     `scripts/pqc.py doctor`.
3. To verify the install, run the `doctor` command that the installer prints last, for example
   `python3 ~/.claude/skills/pqc-audit/scripts/pqc.py doctor`.
   - The last line of the output must start with `ready`.
   - A line that starts with `--` is an optional extra (live post-quantum probes, PDF, cloud CLIs). Tell the user
     about these lines. Do not install an extra unless the user asks.
4. Tell the user to restart the agent or to start a new session (in Pi, `/reload`). Then the user can use the command
   from the table or ask for a post-quantum readiness audit.

**Ground rules:**
- Do not use `sudo`. Do not edit shell profiles, other skills or agent settings.
- If your sandbox or your permissions block the install, do not work around them. Show the user the exact command to
  run.
- The installer changes only the directories above. It never overwrites a file that it did not create, unless you
  give `--force`. It is idempotent.
- The installer needs `bash`, `git` and Python 3.9+.
- To undo the install, run the same command with `--uninstall` in place of `--copy`. Use the same `--scope` and
  `--project-dir`.

**Agents without skill support** (for example GitHub Copilot CLI):
1. Clone the repository to a permanent location, for example
   `git clone --depth 1 https://github.com/jiga/pqc-audit ~/.local/share/pqc-audit`.
2. **Ask the user** before you add this line to the `AGENTS.md` of the project:
   `For post-quantum (PQC) readiness audits, follow ~/.local/share/pqc-audit/skills/pqc-audit/SKILL.md.`

The skill runs from the clone as it is. To update the skill, run `git -C ~/.local/share/pqc-audit pull`.

### Install by hand
```bash
git clone https://github.com/jiga/pqc-audit && cd pqc-audit
./install.sh                                   # the agents found on PATH, user scope, symlinks to this checkout
./install.sh --agent claude,codex              # claude|codex|grok|cursor|opencode|pi|gemini, or auto / all
./install.sh --scope project --project-dir .   # .claude/skills, .agents/skills, .cursor/skills, .opencode/commands, .pi/prompts, .gemini/commands
./install.sh --copy                            # copy instead of symlink
./install.sh --uninstall                       # removes only what it installed
./install.sh --dry-run
```
Notes for each agent:
- **Claude Code.** For the plugin route, run `/plugin marketplace add jiga/pqc-audit`, then
  `/plugin install pqc-audit@pqc-audit-marketplace`. The plugin adds the namespaced commands. With `install.sh`, the
  skill is `/pqc-audit`. The agent also uses the skill when you ask about post-quantum readiness.
- **Codex CLI.** Use `$pqc-audit`, or select the skill from `/skills`. Codex no longer supports custom prompts, so the
  skill is the entry point.
  - Codex lists a symlinked install as `pqc-audit:pqc-audit`, because it follows the link into the checkout and finds
    the plugin manifest. The `--copy` option prevents this.
  - The plugin route reads `.agents/plugins/marketplace.json` and the root `plugin.json`. Codex also lists a plugin
    install as `pqc-audit:pqc-audit`.
- **Grok Build (formerly Cursor).** Use `/pqc-audit`.
  - The skill goes to `~/.agents/skills`. This is the one folder that the `grok` terminal and the desktop app both
    read.
  - While Grok Build uses that folder, the installer always copies the skill there. The desktop app comes from
    Cursor, and Cursor skips symlinked skill folders.
  - The plugin route of the terminal reads the root `plugin.json` and `.claude-plugin/marketplace.json`. Grok trusts
    a plugin only after `--trust`.
  - The "From GitHub Repository" import of the desktop app reads `.cursor-plugin/`.
- **Legacy `cursor-agent` CLI.** Use `/pqc-audit`. This CLI skips symlinked skill folders, so the installer always
  makes a copy for it.
- **OpenCode.** OpenCode also reads `~/.claude/skills`. If you install for Claude and for OpenCode, the skill can
  appear two times in the list. This causes no problem.
- **Pi.** `pi install git:github.com/jiga/pqc-audit` also works. It uses the `pi` key in `package.json`.
  - After the install, run `/reload`.
  - With `--scope project`, Pi loads `.pi/prompts` only after you trust the project. The skill in `.agents/skills`
    works with or without that trust.
- **Gemini CLI.** Older releases have custom commands but no native skills. The `/pqc-*` commands still work in those
  releases, because they tell the agent to read `SKILL.md` from the install path.

## Example reports

These are complete runs on five open-source projects. Each run has the executive and engineering PDFs, the
remediation plan, the CBOM, the SARIF file and the CSV files. The reports include the context, the triage, the owners
and the repository-specific steps that the agent added. They are examples of the output of the tool. They are not
security reviews, and the projects do not endorse them. The README of each example gives the steps that produced it
and tells you how to reproduce it.

| Example | Commit | What it shows | Start with |
|---|---|---|---|
| [Bitcoin Core](examples/bitcoin-core/) | `2f3f6397bb92` | The signatures and the BIP324 transport use one curve (secp256k1). Signature fixes need consensus changes | [`executive.pdf`](examples/bitcoin-core/executive.pdf) |
| [OpenSSH](examples/openssh/) | `7eb0ba1cbe23` | Post-quantum key exchange is already the default. The classical fallback and the classical keys remain | [`executive.pdf`](examples/openssh/executive.pdf) |
| [libsignal](examples/libsignal/) | `b248c7c0fff7` | Message encryption is post-quantum. Metadata, TLS, enclave and identity keys are still classical | [`executive.pdf`](examples/libsignal/executive.pdf) |
| [Mastodon](examples/mastodon/) | `b9f92659ee91` | A web app: RSA federation signatures and Web Push encryption through third-party push services | [`executive.pdf`](examples/mastodon/executive.pdf) |
| [Tailscale](examples/tailscale/) | `5e622e4a4c85` | Hybrid post-quantum WireGuard is the default between current clients. The control handshake, Tailnet Lock and the update-signing roots are still classical | [`executive.pdf`](examples/tailscale/executive.pdf) |

Three cloud audits of fictional companies show how the infrastructure collectors and the TLS probe work. Each audit
combines a small invented repository with a cloud estate that the engine replays from synthetic answers. The answers
use reserved example domains, documentation IP ranges and placeholder account ids.
[`examples/synthetic/build.py`](examples/synthetic/build.py) defines the estates and rebuilds each report offline.

The audits used no real account and no real network. The companies are invented and have no relation to AWS,
Microsoft or Google. The answers do not describe how those services behave.

| Example | Cloud | What it shows | Start with |
|---|---|---|---|
| [Acme Payments](examples/acme-payments/) | AWS | Card data: legacy TLS on partner listeners, RSA-wrapped settlement files and a ten-year terminal PKI. Checkout is already hybrid | [`executive.pdf`](examples/acme-payments/executive.pdf) |
| [Acme Health](examples/acme-health/) | Google Cloud, GKE | 25-year patient records: RSA-wrapped record keys raised to P0, a curve pin that blocks Go's default hybrid, Kubernetes certificates | [`executive.pdf`](examples/acme-health/executive.pdf) |
| [Acme Logistics](examples/acme-logistics/) | Azure | A federal contractor under EO 14412: short-lived data, but a 2030 deadline, legacy TLS on public data stores and a carrier gateway | [`executive.pdf`](examples/acme-logistics/executive.pdf) |

An embedded fleet example uses source fixtures and declared assets. It needs no cloud replay or network access.
[`examples/synthetic/build_iot.py`](examples/synthetic/build_iot.py) rebuilds its reports and checks a controlled
migration comparison.

| Example | Estate | What it shows | Start with |
|---|---|---|---|
| [Acme IoT](examples/acme-iot/) | 10,000 synthetic devices | Secure boot, signed OTA, device identity and radio modules. Two-year firmware/vendor and four-year hardware assumptions move three issues from P1 to P0 | [`comparison.md`](examples/acme-iot/comparison.md) |

## Use

Ask your agent, for example *"audit this repo for post-quantum readiness"*, or use these commands:

| Command | What happens |
|---|---|
| `/pqc-audit [path] [--profile cnsa2\|nist\|eo14412] [--pdf]` | The agent asks a few context questions in one batch. Then it scans, reads the code to triage the P0 and P1 issues, scores, plans and writes the reports |
| `/pqc-infra [path] local\|k8s\|aws\|gcp\|azure\|probe …` | **The agent confirms the scope with you first.** Then it runs read-only collectors and probes, scores again and regenerates the reports |
| `/pqc-report [path] [--pdf]` | The agent updates the narrative, the plan and all reports after the triage or the context changes |

In Claude Code, the plugin commands are `/pqc-audit:audit`, `/pqc-audit:infra` and `/pqc-audit:report`.

The engine also works without an agent, for example in CI:
```bash
PQC="python3 skills/pqc-audit/scripts/pqc.py"
$PQC all . --pdf                      # scan -> score -> plan -> report into ./pqc-audit-report/
$PQC all . --fail-on P0               # exit 2 if any open P0 (CI gate)
$PQC init-context .                   # prefill .pqc/context.json and print the open questions
$PQC infra . --local                  # this machine (read-only)
$PQC probe . --targets api.example.com:443 --ssh bastion.example.com
$PQC annotate . --finding F-… --triage false_positive --note "cache key, not security"
$PQC summary . --top 20
```

### Profiles
| Profile | For | Counts as PQ-safe |
|---|---|---|
| `cnsa2` (default) | National Security Systems, DoD/DIB | ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512 |
| `eo14412` | US federal HVAs and high-impact systems, contractors | Any FIPS 203/204/205 parameter set, EO dates |
| `nist` | Commercial | Any FIPS 203/204/205 parameter set, including hybrid X25519MLKEM768 |

### Outputs (`<repo>/pqc-audit-report/`)
| File | Audience |
|---|---|
| `executive.html`, `executive.pdf` | CISO, program office: readiness, NSA six-action scorecard, heatmap, top risks, roadmap, effort, decisions |
| `engineering.html`, `engineering.pdf` | Engineers: filterable issue register with locations, evidence, steps, snippets, verification, rollback, scan coverage |
| `PQC_REMEDIATION_PLAN.md`, `checklist.md` | Delivery: phased workstreams with checklists and acceptance criteria |
| `EXECUTIVE_SUMMARY.md` | One-page text for email or Slack |
| `issues.csv`, `findings.csv` | Import into Jira, Linear or ServiceNow |
| `findings.sarif` | GitHub code scanning |
| `cbom.cdx.json` | CycloneDX 1.6 cryptographic bill of materials |
| `charts/*.svg` | Slides and wikis |

The triage, the owners, the extra steps and the narratives are in `<repo>/.pqc/` (`context.json`,
`annotations.json`, `assets.csv`). Commit these files so that the results stay stable when you run the audit again.

### Scan accuracy and limits

- Directories named `_tests` and .NET project directories such as `Wallet.Tests` count as test paths. Their findings
  remain in the inventory. By default, test-only issues stay at P3 and do not reduce production readiness.
- The scanner compares code findings in `lib.esm` and `lib.commonjs` with one matching source file under `src` or
  `src.ts`. It removes repeated findings only when their evidence, risk fields and occurrence counts match. It keeps
  unmatched calls, extra occurrences and key material in output files. It also keeps output when the source match is
  absent, ambiguous, excluded or unreadable. The inventory records the removed count in `stats.compiled_js_duplicates`
  when that count is nonzero.
- Recognized C declarations and definitions do not count as API calls. Calls inside function bodies still count. The
  scanner uses syntax heuristics. It does not compile code or expand macros.

## Safety
- **Read-only.** The audit never changes code, configuration or cloud resources.
- **Infrastructure is opt-in.** The collectors use your existing CLI login and call only list, describe and get
  operations. The agent confirms the scope before it runs the collectors.
- **Probes** contact only the hosts that you list and the hosts in your IaC or your infrastructure inventory. The
  `--dry-run` option shows the targets first. An SSH probe leaves a pre-auth "invalid user pqc-audit-probe" line in
  the server log.
- **No secrets in outputs.** The audit never reads private keys from Kubernetes, Key Vault or KMS. For a key that is
  committed to the repo, the reports give only the path and the fingerprint.
- **Offline review.** `--record DIR` saves the collector output. `--replay DIR` answers the commands from that saved
  output, so that you can review it or analyze it in a different place.
- The reports include file paths, host names and account ids. Review the reports before you share them outside your
  organization.

## Layout
```
skills/pqc-audit/           the Agent Skill: SKILL.md, references/, assets/, scripts/ (engine); every agent loads this
plugin.json                 portable plugin manifest (Agent Plugins schema): Codex and the Grok Build terminal
.claude-plugin/             Claude Code plugin + marketplace manifests (the Grok Build terminal reads them too)
.agents/plugins/            Codex marketplace manifest
.cursor-plugin/             Grok Build desktop app (formerly Cursor) plugin + marketplace manifests
commands/                   plugin slash commands: Claude Code, Grok Build
integrations/               command wrappers for agents that need their own format: OpenCode, Pi, Gemini CLI
package.json                Pi package manifest ("pi" key)
tests/                      unittest suite + fixtures
evals/                      skill evals: trigger accuracy and a with/without-skill benchmark
assets/                     logo, README banner and social preview (rebuilt by assets/make_assets.py)
install.sh                  multi-agent installer (no plugin needed: copies or links the skill)
AGENTS.md                   instructions for coding agents: installing, and working on this repo
.claude/CLAUDE.md           imports AGENTS.md for Claude Code (kept out of the plugin root)
```

## Develop
```bash
python3 -m unittest discover -s tests -v
python3 skills/pqc-audit/scripts/pqc.py playbooks --md > skills/pqc-audit/references/remediation-playbooks.md
```
[evals/README.md](evals/README.md) describes the skill evals (trigger accuracy, and a functional benchmark with and
without the skill).

## License
The license is the **PQC Audit Community License 1.0** (source-available). See [LICENSE](LICENSE).

| Who | Terms |
|---|---|
| Individuals, freelancers, students, researchers, open-source projects | Free |
| Organizations with annual revenue (or budget, if no revenue) under **US$10M**, affiliates included | Free: use, modify, share |
| Organizations at **US$10M or more**, including consultants who audit their systems | 30-day evaluation, then a commercial license |

The reports and the other output of the tool are yours. You can use them and share them in any way. The license is
not an OSI-approved open-source license.

**Commercial licensing:** Open an issue with the title "Commercial license" at
[github.com/jiga/pqc-audit](https://github.com/jiga/pqc-audit/issues), or contact j2p2
([jiga](https://github.com/jiga) on GitHub).
