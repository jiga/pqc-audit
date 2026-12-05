# Notes for coding agents

## Asked to install this skill?
Follow [README: Install with an agent](README.md#install-with-an-agent). Select `--agent` from the table in that
section (`claude`, `codex`, `grok`, `cursor`, `opencode`, `pi`, `gemini` or `auto`). Then run this command:
```bash
tmp="$(mktemp -d)" && git clone --depth 1 https://github.com/jiga/pqc-audit "$tmp/pqc-audit" && "$tmp/pqc-audit/install.sh" --copy --agent <you>; rm -rf "$tmp"
```
- **Already in a checkout of this repo?** Run `./install.sh --copy --agent <you>` from the checkout instead.
- **One project only?** Add `--scope project --project-dir <project>`.
- **Then:**
  - To verify the install, run the `pqc.py doctor` command that the installer prints last.
  - Tell the user to restart the agent.
- **No skill support** (for example Copilot CLI)? See "Agents without skill support" in the README. Ask the user
  before you edit their `AGENTS.md`.

## Working on this repo
- To run the tests, use `python3 -m unittest discover -s tests`. The engine is stdlib-only Python. It must continue
  to work on version 3.9.
- After you change `skills/pqc-audit/scripts/pqcaudit/playbooks.py`, regenerate the reference:
  `python3 skills/pqc-audit/scripts/pqc.py playbooks --md > skills/pqc-audit/references/remediation-playbooks.md`.
- For the skill evals, see [evals/README.md](evals/README.md).
- `LICENSE` and `skills/pqc-audit/LICENSE` must stay identical. The version is in `plugin.json`,
  `.claude-plugin/plugin.json`, `.cursor-plugin/plugin.json`, `package.json`, the `SKILL.md` front matter and the engine. The tests check that
  these versions agree.
- The audit is read-only. Collectors must only list, describe or get. Probes contact only the hosts that the user
  approved.
- Text that a person reads (reports, the plan, playbooks and documentation) must follow the "Writing rules" in
  `skills/pqc-audit/references/report-guide.md`. Do not change the strings that the engine also uses as data. The
  same section lists them.
