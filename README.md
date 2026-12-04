<p align="center"><img src="assets/banner.png" alt="pqc-audit: post-quantum readiness audits for code and infrastructure" width="100%"></p>

# pqc-audit

A coding-agent skill that audits a repository, and optionally its infrastructure, for **post-quantum cryptography
(PQC) readiness**. The baselines are:
- NSA's December 2026 advisory **PP-26-4956**, *Immediate Actions to Push Toward Post-Quantum*
- **CNSA 2.0**
- **EO 14412**
- NIST FIPS 203/204/205

The skill does four things:
1. **Inventories** cryptography:
   - code in 12 languages
   - dependencies and runtimes
   - TLS/SSH/IPsec/JVM configs
   - Terraform, CloudFormation, Kubernetes and Helm
   - certificates, keys and JWKS
   - asset-inventory CSV rows
   - on request, live hosts, Kubernetes, AWS, GCP, Azure, and real TLS/SSH handshakes
2. **Ranks risk** from deployment context and your asset inventory: exposure, criticality, data-secrecy lifetime
   (Mosca / harvest-now-decrypt-later), upgradeability and deadlines. Tiers run from P0 (act now) to P3.
3. **Plans the fix**: one workstream per remediation type in NSA-action order, with exact steps, `- [ ]` checklists,
   acceptance criteria, verification commands, rollback and effort estimates. The agent adds repo-specific steps
   after reading your code.
4. **Reports**:
   - executive and engineering HTML + PDF, with inline SVG charts
   - `PQC_REMEDIATION_PLAN.md`, `checklist.md`
   - CycloneDX 1.6 **CBOM**, SARIF, and CSVs for tracker import

The engine is **stdlib-only Python 3.9+**, so there is nothing to `pip install`. Optional extras:
- OpenSSL ≥ 3.5 for live PQ probes
- Chrome, Edge or Chromium for PDFs
- `kubectl` / `aws` / `gcloud` / `az` for the infrastructure collectors

> Algorithm, library and deadline facts are versioned in `skills/pqc-audit/references/` (as of 2026-12-03). The
> remediation playbooks carry a "verify against current vendor docs" banner. Check them before you change production.

## Install

### Install with an agent
Paste this to your coding agent:

> Install the agent skill at https://github.com/jiga/pqc-audit for yourself, following its README.

**Agent, do this:**

1. Pick your `--agent` value:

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

   If the user wants it for one project only, add `--scope project --project-dir <project>`. The paths then sit
   under the project: `.claude/skills`, `.agents/skills`, `.cursor/skills` and so on.
2. Install a copy, so nothing depends on the clone. Re-running the same command updates the install.
   ```bash
   tmp="$(mktemp -d)" && git clone --depth 1 https://github.com/jiga/pqc-audit "$tmp/pqc-audit" && "$tmp/pqc-audit/install.sh" --copy --agent <you>; rm -rf "$tmp"
   ```
   Or, if your agent has plugins, install the plugin. It bundles the same skill. Pick your agent's line:
   ```bash
   claude plugin marketplace add jiga/pqc-audit && claude plugin install pqc-audit@pqc-audit-marketplace
   codex plugin marketplace add jiga/pqc-audit && codex plugin add pqc-audit@pqc-audit-marketplace
   grok plugin marketplace add jiga/pqc-audit && grok plugin install pqc-audit --trust
   ```
   - Claude Code adds `/pqc-audit:audit`, `:infra` and `:report`. Add `--scope project` to both commands for one
     project.
   - In the Grok Build desktop app, open **Customize**, choose **From GitHub Repository** and enter
     `jiga/pqc-audit`.
   - A plugin has no `doctor` line from the installer. The skill folder inside the plugin has the same
     `scripts/pqc.py doctor`.
3. Verify with the `doctor` command the installer prints last, for example
   `python3 ~/.claude/skills/pqc-audit/scripts/pqc.py doctor`.
   - It must end with `ready`.
   - Lines starting with `--` are optional extras (live PQ probes, PDF, cloud CLIs). Mention them; don't install
     anything unasked.
4. Tell the user to restart the agent or start a new session (in Pi, `/reload`). Then they can use the command from
   the table, or just ask for a post-quantum readiness audit.

**Ground rules:**
- No `sudo`. Don't edit shell profiles, other skills or agent settings.
- If your sandbox or permissions block the install, don't work around them. Show the user the exact command to run.
- The installer touches only the directories above, never overwrites files it did not create, and is idempotent.
- It needs `bash`, `git` and Python 3.9+.
- To undo, run the same command with `--uninstall` in place of `--copy`, with the same `--scope` and
  `--project-dir`.

**Agents without skill support** (for example GitHub Copilot CLI):
1. Clone to a lasting place, for example `git clone --depth 1 https://github.com/jiga/pqc-audit ~/.local/share/pqc-audit`.
2. **Ask the user** before adding this line to the project's `AGENTS.md`:
   `For post-quantum (PQC) readiness audits, follow ~/.local/share/pqc-audit/skills/pqc-audit/SKILL.md.`

The skill runs from the clone as it is. Update it with `git -C ~/.local/share/pqc-audit pull`.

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
Per agent:
- **Claude Code.** The plugin route is `/plugin marketplace add jiga/pqc-audit`, then
  `/plugin install pqc-audit@pqc-audit-marketplace`. It adds the namespaced commands. With `install.sh` the skill is
  `/pqc-audit`, and the agent also uses it when you ask about PQC readiness.
- **Codex CLI.** Use `$pqc-audit`, or pick it from `/skills`. Codex no longer supports custom prompts, so the skill
  is the entry point.
  - A symlinked install is listed as `pqc-audit:pqc-audit`: Codex follows the link into the checkout and finds the
    plugin manifest. `--copy` avoids that.
  - The plugin route reads `.agents/plugins/marketplace.json` and the root `plugin.json`. A plugin install is also
    listed as `pqc-audit:pqc-audit`.
- **Grok Build (formerly Cursor).** Use `/pqc-audit`.
  - The skill goes to `~/.agents/skills`, the one folder both the `grok` terminal and the desktop app read.
  - The installer always copies it there while Grok Build uses it, because the desktop app comes from Cursor, which
    skips symlinked skill folders.
  - The terminal's plugin route reads the root `plugin.json` and `.claude-plugin/marketplace.json`, and Grok trusts
    a plugin only after `--trust`.
  - The desktop app's "From GitHub Repository" import reads `.cursor-plugin/`.
- **Legacy `cursor-agent` CLI.** Use `/pqc-audit`. It skips symlinked skill folders, so the installer always copies
  for it.
- **OpenCode.** It also reads `~/.claude/skills`. If you install for both Claude and OpenCode, the skill may be listed
  twice. That's harmless.
- **Pi.** `pi install git:github.com/jiga/pqc-audit` also works; it uses the `pi` key in `package.json`.
  - Run `/reload` after installing.
  - With `--scope project`, Pi loads `.pi/prompts` only after you trust the project. The skill in `.agents/skills`
    works either way.
- **Gemini CLI.** Older releases have no native skills, only custom commands. The `/pqc-*` commands still work
  there, because they tell the agent to read `SKILL.md` from the install path.

## Example reports

Complete runs on five open-source projects: the executive and engineering PDFs, the remediation plan, CBOM, SARIF
and CSVs, with the agent's context, triage, owners and repository-specific steps applied. They are examples of the
tool's output, not security reviews, and are not endorsed by the projects. Each example's README explains how it
was produced and how to reproduce it.

| Example | Commit | What it shows | Start with |
|---|---|---|---|
| [Bitcoin Core](examples/bitcoin-core/) | `2f3f6397bb92` | One curve (secp256k1) under signatures and the BIP324 transport; signature fixes need consensus changes | [`executive.pdf`](examples/bitcoin-core/executive.pdf) |
| [OpenSSH](examples/openssh/) | `7eb0ba1cbe23` | Post-quantum key exchange already the default; the classical fallback and classical keys remain | [`executive.pdf`](examples/openssh/executive.pdf) |
| [libsignal](examples/libsignal/) | `b248c7c0fff7` | Post-quantum message encryption; metadata, TLS, enclave and identity keys still classical | [`executive.pdf`](examples/libsignal/executive.pdf) |
| [Mastodon](examples/mastodon/) | `b9f92659ee91` | A web app: RSA federation signatures and Web Push encryption through third-party push services | [`executive.pdf`](examples/mastodon/executive.pdf) |
| [Tailscale](examples/tailscale/) | `5e622e4a4c85` | Hybrid post-quantum WireGuard by default between current clients; the control handshake, Tailnet Lock and update-signing roots still classical | [`executive.pdf`](examples/tailscale/executive.pdf) |

Three cloud audits of fictional companies show the infrastructure collectors and the TLS probe at work. Each
combines a small made-up repository with a cloud estate replayed from synthetic answers: reserved example domains,
documentation IP ranges and placeholder account ids. No real account or network was used. The companies are
invented, unrelated to AWS, Microsoft or Google, and the answers do not describe how those services behave.
[`examples/synthetic/build.py`](examples/synthetic/build.py) defines the estates and rebuilds every report offline.

| Example | Cloud | What it shows | Start with |
|---|---|---|---|
| [Acme Payments](examples/acme-payments/) | AWS | Card data: legacy TLS on partner listeners, RSA-wrapped settlement files, a ten-year terminal PKI; checkout already hybrid | [`executive.pdf`](examples/acme-payments/executive.pdf) |
| [Acme Health](examples/acme-health/) | Google Cloud, GKE | 25-year patient records: RSA-wrapped record keys raised to P0, a curve pin that blocks Go's default hybrid, Kubernetes certificates | [`executive.pdf`](examples/acme-health/executive.pdf) |
| [Acme Logistics](examples/acme-logistics/) | Azure | A federal contractor under EO 14412: short-lived data, but a 2030 deadline, legacy TLS on public data stores and a carrier gateway | [`executive.pdf`](examples/acme-logistics/executive.pdf) |

## Use

Ask your agent, for example *"audit this repo for post-quantum readiness"*, or use the commands:

| Command | What happens |
|---|---|
| `/pqc-audit [path] [--profile cnsa2\|nist\|eo14412] [--pdf]` | Context questions (few, batched), scan, triage of P0/P1 by reading code, score, plan, reports |
| `/pqc-infra [path] local\|k8s\|aws\|gcp\|azure\|probe …` | **Confirms scope with you first**, then runs read-only collectors and probes, re-scores and regenerates the reports |
| `/pqc-report [path] [--pdf]` | Refreshes the narrative, plan and all reports after triage or context changes |

In Claude Code the plugin commands are `/pqc-audit:audit`, `/pqc-audit:infra` and `/pqc-audit:report`.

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
| `executive.html` / `.pdf` | CISO, program office: readiness, NSA six-action scorecard, heatmap, top risks, roadmap, effort, decisions |
| `engineering.html` / `.pdf` | Engineers: filterable issue register with locations, evidence, steps, snippets, verification, rollback, scan coverage |
| `PQC_REMEDIATION_PLAN.md`, `checklist.md` | Delivery: phased workstreams with checklists and acceptance criteria |
| `EXECUTIVE_SUMMARY.md` | One-page text for email or Slack |
| `issues.csv`, `findings.csv` | Jira / Linear / ServiceNow import |
| `findings.sarif` | GitHub code scanning |
| `cbom.cdx.json` | CycloneDX 1.6 cryptographic bill of materials |
| `charts/*.svg` | Slides and wikis |

Triage, owners, extra steps and narratives live in `<repo>/.pqc/` (`context.json`, `annotations.json`, `assets.csv`).
Commit them so that re-runs stay stable.

## Safety
- **Read-only.** The audit never changes code, configs or cloud resources.
- **Infra is opt-in.** Collectors use your existing CLI login and only call list/describe/get. The agent confirms
  scope before running them.
- **Probes** only contact hosts you list or that appear in your IaC or infra inventory. `--dry-run` shows the
  targets first. An SSH probe leaves a pre-auth "invalid user pqc-audit-probe" line in the server log.
- **No secrets in outputs.** Private keys are never read from Kubernetes, Key Vault or KMS. Keys committed to the repo
  are reported by path and fingerprint only.
- **Offline review.** `--record DIR` / `--replay DIR` capture collector output so it can be reviewed or analysed
  elsewhere.
- Reports include file paths, host names and account ids. Review them before sharing outside your organisation.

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
Skill evals (trigger accuracy, and a functional benchmark with and without the skill) are described in
[evals/README.md](evals/README.md).

## License
**PQC Audit Community License 1.0** (source-available; see [LICENSE](LICENSE)).

| Who | Terms |
|---|---|
| Individuals, freelancers, students, researchers, open-source projects | Free |
| Organizations with annual revenue (or budget, if no revenue) under **US$10M**, counting affiliates | Free: use, modify, share |
| Organizations at **US$10M or more**, including consultants auditing their systems | 30-day evaluation, then a commercial license |

Reports and other output the tool produces are yours to use and share however you like. The license is not an
OSI-approved open-source license.

**Commercial licensing:** open an issue titled "Commercial license" at [github.com/jiga/pqc-audit](https://github.com/jiga/pqc-audit/issues) or contact j2p2 ([jiga](https://github.com/jiga) on GitHub).
