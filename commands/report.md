---
description: Regenerate PQC audit reports (exec/engineering HTML+PDF, plan, CBOM, SARIF, CSV) after triage or context changes
argument-hint: "[repo-path] [--pdf] [--profile cnsa2|nist|eo14412]"
allowed-tools: Read, Grep, Glob, Bash(python3:*)
---

Refresh the outputs of an existing **pqc-audit** run. See
`${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/references/report-guide.md`.

Arguments: `$ARGUMENTS`. The first argument that isn't a flag is the repository path (default `.`). Pass the other
flags through.

Engine: `python3 ${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/scripts/pqc.py`
If a path here still starts with an unexpanded plugin-root variable (agents other than Claude Code may not
expand it), use this plugin's folder instead: the one that holds `skills/pqc-audit/SKILL.md`.

1. If `<repo>/pqc-audit-report/inventory.json` is missing, say so and suggest `/pqc-audit:audit` instead.
2. Run `score <repo>` and `summary <repo> --top 10`. If the executive narrative is missing or out of date (the numbers
   changed), rewrite it with `annotate <repo> --narrative executive --text "…"`. Keep it to 3-6 plain sentences.
3. Run `plan <repo>`, then `report <repo>` with the flags given.
4. List the generated files. Remind the user that the reports contain paths, host names and account ids, so they
   should review before sharing outside the team.
