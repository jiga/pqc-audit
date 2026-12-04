---
description: "Full post-quantum (PQC) readiness audit of a repository: inventory, triage, risk ranking, remediation plan, exec and engineering reports"
argument-hint: "[repo-path] [--profile cnsa2|nist|eo14412] [--pdf]"
---

Run a post-quantum cryptography readiness audit. Load the **pqc-audit** skill if it isn't loaded yet. Its `SKILL.md` is in `~/.agents/skills/pqc-audit/`, or in `.agents/skills/pqc-audit/` for a project install. Follow its workflow. The engine is `python3 <skill-dir>/scripts/pqc.py`, called `PQC` below.

Arguments: `$ARGUMENTS`
- The first argument that isn't a flag is the repository path. Default: the current directory.
- Pass `--profile` through. If none is given, use `.pqc/context.json`, else `cnsa2`.
- If `--pdf` is given, render PDFs as well.

Steps:
1. `PQC init-context <repo>`. Ask the user the few open context questions in one batch, then carry on with defaults
   while you wait.
2. `PQC scan <repo>`, `PQC score <repo>`, then `PQC summary <repo> --top 30`.
3. Triage every P0/P1 finding and any low/medium-confidence finding by reading the code. Record each decision with
   `PQC annotate`.
4. **Don't run infrastructure collectors or probes here.** If the repo shows deployed endpoints or cloud resources,
   suggest `/pqc-infra`.
5. `PQC plan <repo>`. Deepen the top P0/P1 workstreams with repo-specific `annotate --issue … --step` items.
6. Write the executive narrative, then `PQC report <repo>` (with `--pdf` if requested).
7. Answer briefly:
   - readiness and profile
   - tier counts and how many issues are HNDL-exposed
   - the top 5 risks
   - what wasn't assessed
   - report paths and the next 3 dated actions
