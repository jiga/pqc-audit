---
description: PQC audit of deployed infrastructure (local host, Kubernetes, AWS, GCP, Azure, live TLS/SSH probes) - read-only, scope confirmed first
argument-hint: "[repo-path] [local|k8s|aws|gcp|azure|probe ...] [hosts/accounts]"
allowed-tools: Read, Grep, Glob
---

Run the infrastructure part of the **pqc-audit** skill. Read
`${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/SKILL.md` and
`${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/references/infra-audit.md` first.

Arguments: `$ARGUMENTS`
- The first path-like argument is the repository root (default `.`). Results go to `<repo>/pqc-audit-report/`.
- The words `local`, `k8s`, `aws`, `gcp`, `azure` and `probe` choose the collectors. Any host names, accounts,
  projects, subscriptions or kube contexts narrow the scope.

Engine: `python3 ${CLAUDE_PLUGIN_ROOT}/skills/pqc-audit/scripts/pqc.py`
If a path here still starts with an unexpanded plugin-root variable (agents other than Claude Code may not
expand it), use this plugin's folder instead: the one that holds `skills/pqc-audit/SKILL.md`.

**Before running anything, confirm the scope with the user.** Show:
- the exact commands you will run
- which account, subscription, project or kube context, and which regions or namespaces
- for probes, the target list, from `probe <repo> --from-infra --from-iac --dry-run` or the hosts given

Remind the user of two things:
- All collectors are read-only and use their existing CLI login.
- An SSH probe leaves a pre-auth "invalid user pqc-audit-probe" line in the server log.

Wait for an explicit yes, then:
1. Run `infra <repo> --local|--k8s|--aws|--gcp|--azure …` for the confirmed scopes.
2. Run `probe <repo> …` for the confirmed targets. This needs OpenSSL 3.5 or later; set `PQC_OPENSSL` if the system
   one is older.
3. Run `all <repo>` (add `--pdf` if wanted) to re-score with the code scan and regenerate the plan and reports.
4. Report:
   - what was assessed
   - collector errors: those resources were **not** assessed
   - drift between IaC intent and what endpoints actually negotiate
   - new P0/P1 issues and report paths
