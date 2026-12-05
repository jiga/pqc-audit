---
description: "Regenerate PQC audit reports (exec/engineering HTML+PDF, plan, CBOM, SARIF, CSV) after triage or context changes"
argument-hint: "[repo-path] [--pdf] [--profile cnsa2|nist|eo14412]"
---

Refresh the outputs of an earlier run of the **pqc-audit** skill. If the skill is not loaded, load it. Its `SKILL.md`
is in `~/.agents/skills/pqc-audit/`. For a project install, it is in `.agents/skills/pqc-audit/`. Follow its workflow.
See `references/report-guide.md` in the skill directory.

The arguments are `$ARGUMENTS`. The first argument that is not a flag is the repository path (default `.`). Pass the
other flags to the commands.

The engine is `python3 <skill-dir>/scripts/pqc.py`. The text below calls it `PQC`.

1. If `<repo>/pqc-audit-report/inventory.json` does not exist, tell the user. Suggest `/pqc-audit` instead.
2. Run `PQC score <repo>`. Then run `PQC summary <repo> --top 10`. If there is no executive narrative, or its numbers
   do not agree with the new summary, write a new narrative. Follow the sections "Writing rules" and
   "Writing the executive narrative" of `references/report-guide.md` in the skill directory. Save the narrative in a
   file. Record it with `PQC annotate <repo> --narrative executive --file <file>`.
3. Run `PQC plan <repo>`. Then run `PQC report <repo>` with the flags from the arguments.
4. List the generated files. Remind the user that the reports contain paths, host names and account ids. Tell the
   user to review the reports before the user shares them outside the team. In your answer, follow the same writing
   rules.
