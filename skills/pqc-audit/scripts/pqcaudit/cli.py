"""Command-line interface: python3 scripts/pqc.py <command> ...

Pipeline (each stage reads/writes JSON in the output dir, default <target>/pqc-audit-report):
  scan -> [infra] -> [probe] -> score -> plan -> report      (or: all)
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from datetime import date
from typing import Any, Dict, List, Optional

from . import playbooks
from .context import (infer_context, load_annotations, pqc_dir, save_annotations, write_context_template)
from .model import TOOL_VERSION, read_json, write_json
from .planner import plan_all, render_checklist_md, render_plan_md
from .risk import TIERS, score_all
from .rules.algorithms import PROFILES
from .scanners import scan_repo

ONLY = {"code": {"code"}, "deps": {"dependency"}, "config": {"config"}, "material": {"certificate", "key"}}
TRIAGE = ("open", "confirmed", "false_positive", "accepted_risk", "test_only", "fixed")


def _out(args: argparse.Namespace) -> str:
    return os.path.abspath(args.out or os.path.join(args.target, "pqc-audit-report"))


def _p(msg: str = "") -> None:
    print(msg, file=sys.stderr)


def _iso_date(v: str) -> str:
    try:
        return date.fromisoformat(v).isoformat()
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a YYYY-MM-DD date: {v!r}") from None


def _target_dir(args: argparse.Namespace) -> str:
    """The repository must exist: a mistyped path would otherwise get a fresh .pqc/ or report directory."""
    target = os.path.abspath(args.target)
    if not os.path.isdir(target):
        raise SystemExit(f"not a directory: {target}")
    return target


# ------------------------------------------------------------------ stages

def cmd_scan(args: argparse.Namespace) -> Dict[str, Any]:
    target = _target_dir(args)
    only = [o.strip() for o in (args.only or "").split(",") if o.strip()]
    unknown = [o for o in only if o not in ONLY]
    if unknown:
        raise SystemExit(f"--only: unknown categor{'ies' if len(unknown) > 1 else 'y'} {', '.join(unknown)} "
                         f"(choose from {', '.join(ONLY)})")
    inv = scan_repo(target, excludes=args.exclude or (), include_vendored=args.include_vendored,
                    max_file_mb=args.max_file_mb)
    if getattr(args, "as_of", None):   # `all --as-of`: the whole report set carries the assessment date
        inv["generated"] = args.as_of
    out = _out(args)
    write_json(os.path.join(out, "inventory.json"), inv)   # always the full inventory: --only filters the printout
    st = inv["stats"]
    risky = sum(1 for f in inv["findings"] if f["status"] not in ("pq-safe", "info"))
    _p(f"scan: {st.get('files_scanned', 0)} files, {len(inv['findings'])} findings ({risky} not PQ-safe) "
       f"-> {os.path.join(out, 'inventory.json')}")
    if st.get("scan_errors"):
        _p(f"scan: {st['scan_errors']} file(s) could not be scanned; they are listed under errors in inventory.json "
           "and in the engineering report's scan coverage")
    if only:
        cats = set().union(*(ONLY[o] for o in only))
        for f in inv["findings"]:
            if f["category"] in cats:
                print(f"{f['status']:<20} {f['algorithm']:<22} {f['path']}:{f['line']}  {f['title']}")
    return inv


def _inventories(out: str) -> List[Dict[str, Any]]:
    invs = []
    for p in [os.path.join(out, "inventory.json")] + sorted(glob.glob(os.path.join(out, "infra-*.json"))) + \
            [os.path.join(out, "probe.json")]:
        d = read_json(p)
        if d:
            invs.append(d)
    return invs


SCORE_PARAMS = ("profile", "as_of", "context", "assets")


def cmd_score(args: argparse.Namespace) -> Dict[str, Any]:
    _target_dir(args)
    out = _out(args)
    invs = _inventories(out)
    if not invs:
        _p("no inventory found - running scan first")
        cmd_scan(args)
        invs = _inventories(out)
    # plan/report/summary re-score with the same parameters unless given new ones (see _rescored)
    prev = (read_json(os.path.join(out, "scored.json")) or {}).get("parameters") or {}
    params = {k: getattr(args, k, None) or prev.get(k) for k in SCORE_PARAMS}
    for k in ("context", "assets"):
        if getattr(args, k, None):
            params[k] = os.path.abspath(getattr(args, k))
    scored = score_all(args.target, invs, profile=params["profile"], as_of=params["as_of"],
                       context_path=params["context"], assets_csv=params["assets"])
    scored["parameters"] = params
    write_json(os.path.join(out, "scored.json"), scored)
    s = scored["summary"]
    _p(f"score: readiness {s['readiness']:.0f}/100, {s['issues_total']} issues "
       + " ".join(f"{t}={s['issues_by_tier'][t]}" for t in TIERS) + f" -> {os.path.join(out, 'scored.json')}")
    return scored


def _rescored(args: argparse.Namespace) -> Dict[str, Any]:
    """Re-score before every plan/report/summary: annotations and context edited since the last score must reach the
    reports (the documented flow is annotate, then plan/report). Unset flags keep the last score's values."""
    return cmd_score(args)


def cmd_plan(args: argparse.Namespace, scored: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    scored = scored or _rescored(args)
    out = _out(args)
    plan = plan_all(scored)
    write_json(os.path.join(out, "plan.json"), plan)
    with open(os.path.join(out, "PQC_REMEDIATION_PLAN.md"), "w", encoding="utf-8") as fh:
        fh.write(render_plan_md(scored, plan))
    with open(os.path.join(out, "checklist.md"), "w", encoding="utf-8") as fh:
        fh.write(render_checklist_md(scored))
    _p(f"plan: {len(plan['workstreams'])} workstreams -> {os.path.join(out, 'PQC_REMEDIATION_PLAN.md')}")
    return plan


def cmd_report(args: argparse.Namespace, scored: Optional[Dict[str, Any]] = None,
               plan: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from .reports import write_reports
    scored = scored or _rescored(args)
    out = _out(args)
    plan = plan or cmd_plan(args, scored)
    res = write_reports(scored, plan, out, pdf=args.pdf)
    _p(f"report: {len(res['written'])} files in {res['outdir']}")
    for n in res["notes"]:
        _p(f"  note: {n}")
    return res


def cmd_all(args: argparse.Namespace) -> int:
    cmd_scan(args)
    scored = cmd_score(args)
    cmd_report(args, scored, cmd_plan(args, scored))
    print_summary(scored)
    return _fail_code(scored, args.fail_on)


def _fail_code(scored: Dict[str, Any], fail_on: Optional[str]) -> int:
    if not fail_on:
        return 0
    limit = TIERS.index(fail_on)
    n = sum(scored["summary"]["issues_by_tier"][t] for t in TIERS[: limit + 1])   # accepted risk is not counted
    if n:
        _p(f"fail-on {fail_on}: {n} open issue(s) at or above {fail_on}")
        return 2
    return 0


def print_summary(scored: Dict[str, Any], top: int = 15) -> None:
    s = scored["summary"]
    t = s["issues_by_tier"]
    print(f"\nPQC readiness {s['readiness']:.0f}/100  ({scored['profile_name']}, as of {scored['as_of']})")
    print(f"Open issues {s['issues_total']}: " + "  ".join(f"{k} {t[k]}" for k in TIERS)
          + f"   HNDL-exposed {s['hndl_issues']}   effort ~{s['effort_weeks_total']} person-weeks")
    print(f"Findings {s['findings_total']} (action {s['findings_risk']}, PQ-safe {s['findings_pq_safe']}, "
          f"info {s['findings_info']}, test {s['findings_test']})\n")
    rows = [i for i in scored["issues"] if i.get("triage") not in ("false_positive", "fixed", "accepted_risk")][:top]
    for i in rows:
        loc = i["findings"][0]
        where = f"{loc['path']}:{loc['line']}" if loc.get("line") else loc["path"]
        more = f" (+{len(i['findings']) - 1})" if len(i["findings"]) > 1 else ""
        print(f"  {i['tier']} {i['score']:5.1f}  {i['id']}  {i['title'][:58]:<58}  {where}{more}")
    if len(scored["issues"]) > top:
        print(f"  ... {len(scored['issues']) - top} more in engineering.html / findings.csv")
    print()


def cmd_summary(args: argparse.Namespace) -> int:
    scored = _rescored(args)
    if args.json:
        print(json.dumps({k: scored[k] for k in ("profile", "as_of", "summary")}, indent=2, default=str))
    else:
        print_summary(scored, top=args.top)
    return _fail_code(scored, args.fail_on)


def cmd_init_context(args: argparse.Namespace) -> int:
    _target_dir(args)
    out = _out(args)
    inv = read_json(os.path.join(out, "inventory.json")) or cmd_scan(args)
    ctx = infer_context(args.target, inv)
    if args.profile:
        ctx["profile"] = args.profile
    path = os.path.join(pqc_dir(args.target), "context.json")
    existed = os.path.exists(path)
    write_context_template(args.target, ctx, force=args.force)
    if existed and not args.force:
        _p(f"context exists (use --force to overwrite): {path}")
    else:
        _p(f"wrote {path} with {len(ctx['components'])} component(s); fill in the unknowns, then re-run score")
    print(json.dumps({"context_file": path, "components": [
        {k: c.get(k) for k in ("name", "paths", "exposure", "_evidence")} for c in ctx["components"]],
        "questions": ctx["_questions"]}, indent=2))
    return 0


def cmd_annotate(args: argparse.Namespace) -> int:
    _target_dir(args)
    if args.narrative and args.text is None and not args.file:
        raise SystemExit("--narrative needs --text or --file (--text '' clears it)")
    if args.finding and not (args.triage or args.note):
        raise SystemExit("--finding needs --triage and/or --note")
    issue_keys = ("triage", "note", "owner", "target_date", "tier", "step")
    if args.issue and not any(getattr(args, k, None) for k in issue_keys):
        raise SystemExit("--issue needs at least one of --triage, --note, --owner, --target-date, --tier, --step")
    if not (args.narrative or args.finding or args.issue):
        raise SystemExit("nothing to record: use --finding, --issue and/or --narrative")
    scored = read_json(os.path.join(_out(args), "scored.json")) or {}
    members: Dict[str, List[str]] = {}
    if args.finding or args.issue:
        if not scored:
            raise SystemExit(f"no scored.json in {_out(args)}: run `score` first so ids can be checked (or pass --out)")
        known_f = {f["id"] for f in scored.get("findings", [])}
        members = {i["id"]: [f["id"] for f in i.get("findings", [])] for i in scored.get("issues", [])}
        bad = [x for x in args.finding or [] if x not in known_f] + [x for x in args.issue or [] if x not in members]
        if bad:
            moved: Dict[str, List[str]] = {}
            for i in scored.get("issues", []):
                for m in i.get("merged_ids") or []:
                    moved.setdefault(m, []).append(i["id"])
            raise SystemExit(f"unknown id(s) in {_out(args)}/scored.json: "
                             + ", ".join(f"{x} (merged into {' and '.join(moved[x])})" if x in moved else x
                                         for x in bad))
    ann = load_annotations(args.target)
    if args.narrative:
        if args.file:
            with open(args.file, encoding="utf-8") as fh:
                text = fh.read()
        else:
            text = args.text or ""
        ann["narrative"][args.narrative] = text.strip()
    for fid in args.finding or []:
        entry = ann["findings"].setdefault(fid, {})
        if args.triage:
            entry["triage"] = args.triage
        if args.note:
            entry["note"] = args.note
    for iid in args.issue or []:
        entry = ann["issues"].setdefault(iid, {})
        for key in ("triage", "note", "owner", "target_date", "tier"):
            v = getattr(args, key, None)
            if v:
                entry[key] = v
        if args.step:
            entry.setdefault("extra_steps", []).extend(args.step)
        # finding ids survive a component rename in context.json; the issue id (which hashes the component) does not
        entry["findings"] = sorted(set(entry.get("findings", [])) | set(members[iid]))
    p = save_annotations(args.target, ann)
    _p(f"annotations saved: {p} (re-run plan/report to apply)")
    return 0


def cmd_infra(args: argparse.Namespace) -> int:
    from .infra import run_collectors
    _target_dir(args)
    if not any(getattr(args, k, False) for k in ("local", "k8s", "aws", "gcp", "azure")):
        _p("no collector selected: use --local, --k8s, --aws, --gcp and/or --azure")
        return 2
    out = _out(args)
    results = run_collectors(args)
    for name, inv in results.items():
        p = os.path.join(out, f"infra-{name}.json")
        write_json(p, inv)
        _p(f"infra {name}: {len(inv.get('findings', []))} findings, {len(inv.get('hosts', []))} TLS/SSH endpoints "
           f"-> {p}" + (f" ({len(inv.get('errors', []))} errors)" if inv.get("errors") else ""))
        for e in inv.get("errors", [])[:5]:
            _p(f"  error: {e['command'][:80]}: {e['error'][:160]}")
    if any(inv.get("hosts") for inv in results.values()):
        _p("next: `probe --from-infra --dry-run` lists the discovered endpoints; drop --dry-run to probe them")
    if args.record:
        _p(f"recorded raw command output in {os.path.abspath(args.record)}")
    # a collector that only produced errors (CLI missing, not signed in, access denied) collected nothing
    failed = [n for n, inv in results.items()
              if inv.get("errors") and not inv.get("findings") and not inv.get("hosts")]
    if failed:
        _p(f"infra: nothing collected by {', '.join(failed)}: see the errors above")
        return 1
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    from .infra import make_runner
    from .infra.probe import probe_all, targets_from_args
    out = _out(args)
    tls_targets, ssh_targets = targets_from_args(args)
    if not tls_targets and not ssh_targets:
        raise SystemExit("no targets: use --targets host:port,... / --targets-file / --ssh host:port / --from-iac"
                         " / --from-infra")
    if args.dry_run:
        for t in tls_targets + ssh_targets:
            print(f"{'ssh' if t['ssh'] else 'tls'}  {t['host']}:{t['port']}"
                  + (f"  starttls={t['starttls']}" if t.get("starttls") else "") + f"  ({t.get('source', '')})")
        _p(f"{len(tls_targets)} TLS + {len(ssh_targets)} SSH targets (dry run: nothing was contacted)")
        return 0
    inv = probe_all(tls_targets, ssh_targets, timeout=args.timeout, runner=make_runner(args))
    p = os.path.join(out, "probe.json")
    write_json(p, inv)
    _p(f"probe: {len(tls_targets)} TLS + {len(ssh_targets)} SSH targets, {len(inv['findings'])} findings -> {p}")
    return 0


def cmd_playbooks(args: argparse.Namespace) -> int:
    unknown = [k for k in args.ids if k not in playbooks.PLAYBOOKS]
    if unknown:
        _p(f"playbooks: unknown id(s) {', '.join(unknown)}; choose from: {', '.join(playbooks.PLAYBOOKS)}")
        return 2
    if args.md or args.ids:
        print(playbooks.to_markdown(args.ids or None))
    else:
        for k, pb in playbooks.PLAYBOOKS.items():
            print(f"{k:<22} action {pb['action']}  {pb['title']}")
    return 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    from .doctor import doctor
    return doctor()


# ------------------------------------------------------------------ parser

def _common(p: argparse.ArgumentParser, target: bool = True) -> None:
    if target:
        p.add_argument("target", nargs="?", default=".", help="repository / project directory (default: .)")
    p.add_argument("--out", help="output directory (default: <target>/pqc-audit-report)")


def _scan_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--exclude", action="append", help="glob to exclude (repeatable)")
    p.add_argument("--include-vendored", action="store_true", help="also scan vendor/, node_modules/ ...")
    p.add_argument("--max-file-mb", type=float, default=2.0)
    p.set_defaults(only=None)   # every command that may run a scan needs it; only `scan` exposes --only


def _score_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--profile", choices=list(PROFILES), help="compliance profile (default: context or cnsa2)")
    p.add_argument("--as-of", type=_iso_date, help="assessment date YYYY-MM-DD (default: today)")
    p.add_argument("--context", help="context file (default: <target>/.pqc/context.json)")
    p.add_argument("--assets", help="asset inventory CSV (default: context assets_csv)")


def _record_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--record", metavar="DIR", help="save raw command output as JSON (offline review / fixtures)")
    p.add_argument("--replay", metavar="DIR", help="answer commands from recorded JSON instead of running them")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="pqc.py", description="Post-quantum cryptography readiness audit "
                                 "(NSA PP-26-4956 / CNSA 2.0 / EO 14412 / NIST)")
    ap.add_argument("--version", action="version", version=f"pqc-audit {TOOL_VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", help="inventory cryptography in a repository")
    _common(p); _scan_opts(p)
    p.add_argument("--only", help="comma list: code,deps,config,material (prints findings)")
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("infra", help="read-only infrastructure collectors (opt-in)")
    _common(p)
    p.add_argument("--local", action="store_true", help="this host: OpenSSL/SSH capabilities, host keys, configs")
    p.add_argument("--k8s", action="store_true", help="current kubectl context: TLS secrets, ingresses, meshes")
    p.add_argument("--kube-context", help="kubectl context to use")
    p.add_argument("--namespace", action="append", help="limit to namespace(s)")
    p.add_argument("--aws", action="store_true", help="AWS via aws CLI (read-only describe/list calls)")
    p.add_argument("--aws-profile")
    p.add_argument("--regions", help="comma list of AWS regions (default: CLI default region)")
    p.add_argument("--gcp", action="store_true", help="GCP via gcloud (read-only list calls)")
    p.add_argument("--gcp-project")
    p.add_argument("--azure", action="store_true", help="Azure via az CLI (read-only list calls)")
    p.add_argument("--subscription")
    p.add_argument("--timeout", type=int, default=60, help="per-command timeout seconds")
    _record_opts(p)
    p.set_defaults(fn=cmd_infra)

    p = sub.add_parser("probe", help="live TLS/SSH handshake probes (PQ group negotiation)")
    _common(p)
    p.add_argument("--targets", help="comma list host[:port] for TLS (default port 443)")
    p.add_argument("--targets-file", help="file with one host[:port] per line")
    p.add_argument("--ssh", help="comma list host[:port] for SSH KEX probing (default port 22)")
    p.add_argument("--from-iac", action="store_true", help="also probe hostnames found in the repo's IaC/configs")
    p.add_argument("--from-infra", action="store_true", help="also probe endpoints found by `infra` (infra-*.json)")
    p.add_argument("--dry-run", action="store_true", help="list the targets without contacting them")
    p.add_argument("--timeout", type=int, default=8)
    _record_opts(p)
    p.set_defaults(fn=cmd_probe)

    p = sub.add_parser("init-context", help="prefill .pqc/context.json from the repo layout and IaC")
    _common(p); _scan_opts(p)
    p.add_argument("--profile", choices=list(PROFILES))
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_init_context)

    p = sub.add_parser("score", help="risk-score findings with deployment context")
    _common(p); _scan_opts(p); _score_opts(p)
    p.set_defaults(fn=cmd_score)

    p = sub.add_parser("plan", help="write the remediation plan and checklist")
    _common(p); _scan_opts(p); _score_opts(p)
    p.set_defaults(fn=cmd_plan)

    p = sub.add_parser("report", help="write HTML/PDF/CSV/SARIF/CBOM reports")
    _common(p); _scan_opts(p); _score_opts(p)
    p.add_argument("--pdf", action="store_true", help="also render executive.pdf and engineering.pdf")
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("all", help="scan + score + plan + report (uses infra/probe results already in --out)")
    _common(p); _scan_opts(p); _score_opts(p)
    p.add_argument("--pdf", action="store_true")
    p.add_argument("--only", help=argparse.SUPPRESS)
    p.add_argument("--fail-on", choices=TIERS, help="exit 2 if open issues at or above this tier (CI gate)")
    p.set_defaults(fn=cmd_all)

    p = sub.add_parser("summary", help="print the scored summary")
    _common(p); _scan_opts(p); _score_opts(p)
    p.add_argument("--top", type=int, default=15)
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", choices=TIERS)
    p.set_defaults(fn=cmd_summary)

    p = sub.add_parser("annotate", help="record triage decisions, owners, extra steps or narrative")
    _common(p)
    p.add_argument("--finding", action="append", help="finding id (F-...), repeatable")
    p.add_argument("--issue", action="append", help="issue id (PQC-...), repeatable")
    p.add_argument("--triage", choices=TRIAGE)
    p.add_argument("--note")
    p.add_argument("--owner")
    p.add_argument("--target-date", dest="target_date", type=_iso_date)
    p.add_argument("--tier", choices=TIERS, help="override tier for an issue")
    p.add_argument("--step", action="append", help="extra repository-specific step for an issue")
    p.add_argument("--narrative", choices=("executive", "engineering"), help="set report narrative")
    p.add_argument("--text")
    p.add_argument("--file")
    p.set_defaults(fn=cmd_annotate)

    p = sub.add_parser("playbooks", help="list remediation playbooks; name ids to print them, --md renders all")
    p.add_argument("ids", nargs="*", metavar="ID", help="playbook ids to print in full, e.g. tls-config ssh-kex")
    p.add_argument("--md", action="store_true", help="render every playbook (or the named ones) as Markdown")
    p.set_defaults(fn=cmd_playbooks)

    p = sub.add_parser("doctor", help="check this install: self-test the pipeline, list optional extras")
    p.set_defaults(fn=cmd_doctor)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(args, "only") and args.cmd != "scan":
        args.only = None
    rv = args.fn(args)
    return rv if isinstance(rv, int) else 0


if __name__ == "__main__":
    sys.exit(main())
