---
description: Full post-quantum (PQC) readiness audit of a repository - inventory, triage, risk ranking, remediation plan, exec + engineering reports
argument-hint: "[repo-path] [--profile cnsa2|nist|eo14412] [--pdf]"
allowed-tools: Read, Grep, Glob, Bash(python3:*)
---

Run a PQC readiness audit using the **pqc-audit** skill. Read
`${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/SKILL.md` first if it is not already loaded, and follow its workflow.

Arguments: `$ARGUMENTS`
- The first argument that isn't a flag is the repository path. Default: the current directory.
- Pass `--profile` through to `score`/`all`. If no profile is given, use the one in `.pqc/context.json`, else `cnsa2`.
- If `--pdf` is given, render PDFs as well.

Engine: `python3 ${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/scripts/pqc.py`
If a path here still starts with an unexpanded plugin-root variable (agents other than Claude Code may not
expand it), use this plugin's folder instead: the one that holds `skills/pqc-audit/SKILL.md`.

Do this:
1. `init-context <repo>`. Ask the user the few open context questions in one batch, then carry on with defaults while
   you wait.
2. `scan <repo>`, `score <repo>`, then `summary <repo> --top 30`.
3. Triage every P0/P1 finding and any low/medium-confidence finding by reading the code. Record each decision with
   `annotate`.
4. **Don't run infrastructure collectors or probes here.** If the repo shows deployed endpoints or cloud resources,
   say that `/pqc-audit:infra` would add the deployed view.
5. `plan <repo>`. Deepen the top P0/P1 workstreams with repo-specific `annotate --issue … --step` items.
6. Write the executive narrative, then `report <repo>` (with `--pdf` if requested).
7. Answer briefly:
   - readiness and profile
   - tier counts and how many issues are HNDL-exposed
   - the top 5 risks
   - what wasn't assessed
   - report paths and the next 3 dated actions
