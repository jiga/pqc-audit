# Notes for coding agents

## Asked to install this skill?
Follow [README: Install with an agent](README.md#install-with-an-agent). Pick `--agent` from its table (`claude`,
`codex`, `grok`, `cursor`, `opencode`, `pi`, `gemini` or `auto`), then run:
```bash
tmp="$(mktemp -d)" && git clone --depth 1 https://github.com/jiga/pqc-audit "$tmp/pqc-audit" && "$tmp/pqc-audit/install.sh" --copy --agent <you>; rm -rf "$tmp"
```
- **Already in a checkout of this repo?** Run `./install.sh --copy --agent <you>` from it instead.
- **One project only?** Add `--scope project --project-dir <project>`.
- **Then:**
  - verify with the `pqc.py doctor` command the installer prints last;
  - tell the user to restart the agent.
- **No skill support** (for example Copilot CLI)? See "Agents without skill support" in the README. Ask the user
  before you edit their `AGENTS.md`.

## Working on this repo
- Tests: `python3 -m unittest discover -s tests`. The engine is stdlib-only Python and must keep working on 3.9.
- After you change `skills/pqc-audit/scripts/pqcaudit/playbooks.py`, regenerate the reference:
  `python3 skills/pqc-audit/scripts/pqc.py playbooks --md > skills/pqc-audit/references/remediation-playbooks.md`.
- Skill evals: [evals/README.md](evals/README.md).
- `LICENSE` and `skills/pqc-audit/LICENSE` must stay identical. The version lives in `plugin.json`,
  `.claude-plugin/plugin.json`, `package.json`, the `SKILL.md` front matter and the engine; the tests check that they
  agree.
- The audit is read-only. Collectors may only list, describe or get, and probes contact only the hosts the user
  approved.
