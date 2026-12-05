---
description: Regenerate PQC audit reports (exec/engineering HTML+PDF, plan, CBOM, SARIF, CSV) after triage or context changes
argument-hint: "[repo-path] [--pdf] [--profile cnsa2|nist|eo14412]"
allowed-tools: Read, Grep, Glob, Bash(python3:*)
---

Refresh the outputs of an earlier run of the **pqc-audit** skill. See
`${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/references/report-guide.md`.

The arguments are `$ARGUMENTS`. The first argument that is not a flag is the repository path (default `.`). Pass the
other flags to the commands.

The engine is `python3 ${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/scripts/pqc.py`. It is possible that an agent other
than Claude Code does not expand the plugin-root variable. If a path in this command still starts with that variable,
use the directory of this plugin instead. That directory holds `skills/pqc-audit/SKILL.md`.

1. If `<repo>/pqc-audit-report/inventory.json` does not exist, tell the user. Suggest `/pqc-audit:audit` instead.
2. Run `score <repo>`. Then run `summary <repo> --top 10`. If there is no executive narrative, or its numbers do not
   agree with the new summary, write a new narrative. Follow the sections "Writing rules" and
   "Writing the executive narrative" of `${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/references/report-guide.md`. Save the
   narrative in a file. Record it with `annotate <repo> --narrative executive --file <file>`.
3. Run `plan <repo>`. Then run `report <repo>` with the flags from the arguments.
4. List the generated files. Remind the user that the reports contain paths, host names and account ids. Tell the
   user to review the reports before the user shares them outside the team. In your answer, follow the same writing
   rules.
