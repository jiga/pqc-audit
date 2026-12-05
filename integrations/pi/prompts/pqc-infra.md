---
description: "PQC audit of deployed infrastructure (local host, Kubernetes, AWS, GCP, Azure, live TLS/SSH probes): read-only, scope confirmed first"
argument-hint: "[repo-path] [local|k8s|aws|gcp|azure|probe ...] [hosts/accounts]"
---

Run the infrastructure part of the **pqc-audit** skill. If the skill is not loaded, load it. Its `SKILL.md` is in
`~/.agents/skills/pqc-audit/`. For a project install, it is in `.agents/skills/pqc-audit/`. Follow its workflow. Also
read `references/infra-audit.md` in the skill directory.

The arguments are `$ARGUMENTS`.
- The first argument that looks like a path is the repository root (default `.`). The results go to
  `<repo>/pqc-audit-report/`.
- The words `local`, `k8s`, `aws`, `gcp`, `azure` and `probe` select the collectors. Host names, accounts, projects,
  subscriptions or kube contexts limit the scope.

The engine is `python3 <skill-dir>/scripts/pqc.py`. The text below calls it `PQC`.

**Before you run anything, confirm the scope with the user.** Show the user these items:
- the exact commands that you will run
- the account, subscription, project or kube context, and the regions or namespaces
- for probes, the target list from `PQC probe <repo> --from-infra --from-iac --dry-run` or from the hosts that the
  user gave

Remind the user of two things:
- All collectors are read-only. They use the CLI login that the user already has.
- An SSH probe leaves a pre-auth "invalid user pqc-audit-probe" line in the server log.

Wait for an explicit yes from the user. Then do these steps:
1. Run `PQC infra <repo> --local|--k8s|--aws|--gcp|--azure …` for the confirmed scopes.
2. Run `PQC probe <repo> …` for the confirmed targets. The probe needs OpenSSL 3.5 or later. If the system OpenSSL is
   older, set `PQC_OPENSSL`.
3. Run `PQC all <repo>`. If the user wants `--pdf`, add it. The command scores the new results together with the code
   scan. It also writes the plan and the reports again.
4. Report to the user. In your answer, follow the "Writing rules" section of `references/report-guide.md` in
   the skill directory. Include these items:
   - what the audit assessed
   - the collector errors. The audit did **not** assess those resources.
   - the differences between the IaC intent and what the endpoints negotiate
   - the new P0 and P1 issues, and the report paths
