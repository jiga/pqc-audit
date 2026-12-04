---
description: "Regenerate PQC audit reports (exec/engineering HTML+PDF, plan, CBOM, SARIF, CSV) after triage or context changes"
argument-hint: "[repo-path] [--pdf] [--profile cnsa2|nist|eo14412]"
---

Refresh the outputs of an existing PQC audit. Load the **pqc-audit** skill if it isn't loaded yet. Its `SKILL.md` is in `~/.agents/skills/pqc-audit/`, or in `.agents/skills/pqc-audit/` for a project install. Follow its workflow. The engine is `python3 <skill-dir>/scripts/pqc.py`, called `PQC` below. See `references/report-guide.md` in the skill directory.

Arguments: `$ARGUMENTS`. The first argument that isn't a flag is the repository path (default `.`). Pass the other flags
through.

1. If `<repo>/pqc-audit-report/inventory.json` is missing, say so and suggest `/pqc-audit` instead.
2. Run `PQC score <repo>` and `PQC summary <repo> --top 10`. If the executive narrative is missing or out of date (the
   numbers changed), rewrite it with `PQC annotate <repo> --narrative executive --text "…"`. Keep it to 3-6 plain
   sentences.
3. Run `PQC plan <repo>`, then `PQC report <repo>` with the flags given.
4. List the generated files. Remind the user that the reports contain paths, host names and account ids, so they
   should review before sharing outside the team.
