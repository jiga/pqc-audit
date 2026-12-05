---
description: "Full post-quantum (PQC) readiness audit of a repository: inventory, triage, risk ranking, remediation plan, exec and engineering reports"
argument-hint: "[repo-path] [--profile cnsa2|nist|eo14412] [--pdf]"
---

Run a post-quantum cryptography readiness audit with the **pqc-audit** skill. If the skill is not loaded, load it.
Its `SKILL.md` is in `~/.agents/skills/pqc-audit/`. For a project install, it is in `.agents/skills/pqc-audit/`.
Follow its workflow.

The arguments are `$ARGUMENTS`.
- The first argument that is not a flag is the repository path. The default is the current directory.
- Pass `--profile` to `score` or `all`. If the arguments do not include a profile, use the profile in
  `.pqc/context.json`. If that file has no profile, use `cnsa2`.
- If the arguments include `--pdf`, also render the PDF files.

The engine is `python3 <skill-dir>/scripts/pqc.py`. The text below calls it `PQC`.

Do these steps:
1. Run `PQC init-context <repo>`. Ask the user the few open context questions in one batch. Continue with the
   defaults while you wait for the answers.
2. Run `PQC scan <repo>`. Then run `PQC score <repo>`. Then run `PQC summary <repo> --top 30`.
3. Read the code to triage each P0 or P1 finding and each finding with low or medium confidence. Record each
   decision with `PQC annotate`.
4. **Do not run infrastructure collectors or probes in this command.** If the repository shows deployed endpoints or
   cloud resources, tell the user that `/pqc-infra` can add the deployed view.
5. Run `PQC plan <repo>`. For the top P0 and P1 workstreams, add steps that are specific to the repository. Use
   `annotate --issue … --step`.
6. Write the executive narrative. Then run `PQC report <repo>`. If the arguments include `--pdf`, add `--pdf`.
7. Give the user a short answer. In your answer, follow the "Writing rules" section of `references/report-guide.md`
   in the skill directory. Include these items:
   - the readiness score and the profile
   - the number of issues in each tier
   - the number of issues with harvest-now-decrypt-later exposure (an attacker records data today and decrypts it
     later)
   - the top 5 risks
   - what the audit did not assess
   - the report paths and the next 3 actions, each with a date
