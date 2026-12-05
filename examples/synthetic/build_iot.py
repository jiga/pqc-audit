#!/usr/bin/env python3
"""Rebuild the fictional embedded IoT audit and its migration-time comparison offline.

    python3 examples/synthetic/build_iot.py
    python3 examples/synthetic/build_iot.py --no-pdf
    python3 examples/synthetic/build_iot.py --check

The committed fixtures are the source of truth. Each scenario runs the real CLI in a fresh copy of that
repository. The software scenario changes only component upgradeability. The asset inventory stays identical.
The build renders PDFs by default, like build.py. The byte-for-byte check skips them, because renderers add
variable metadata.
"""
from __future__ import annotations

import argparse
import copy
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / "skills" / "pqc-audit" / "scripts"
PQC = ENGINE / "pqc.py"
EXAMPLE = ROOT / "examples" / "acme-iot"
INPUTS = EXAMPLE / "inputs"
AS_OF = "2026-12-03"
PROFILE = "nist"
NAME = "acme-iot"

# These paths belong to the generator. Keep the fixture inputs and hand-written documentation intact.
REPORT_FILES = (
    "inventory.json", "scored.json", "plan.json", "executive.html", "engineering.html",
    "executive.pdf", "engineering.pdf", "PQC_REMEDIATION_PLAN.md", "checklist.md",
    "EXECUTIVE_SUMMARY.md", "findings.csv", "issues.csv", "findings.sarif", "cbom.cdx.json",
)
PRESERVED = {"inputs", "README.md", "SCANNER_GAPS.md"}
SUMMARY_KEYS = (
    "findings_total", "findings_risk", "findings_pq_safe", "findings_info", "findings_test",
    "issues_total", "issues_accepted", "issues_by_tier", "hndl_issues", "readiness", "effort_weeks_total",
)


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _without_upgradeability(context: Dict[str, Any]) -> Dict[str, Any]:
    context = copy.deepcopy(context)
    context.get("defaults", {}).pop("upgradeability", None)
    for component in context.get("components", []):
        component.pop("upgradeability", None)
    return context


def _validate_contexts() -> None:
    deployment = _read(INPUTS / "context.json")
    software = _read(INPUTS / "context-software.json")
    if _without_upgradeability(deployment) != _without_upgradeability(software):
        raise ValueError("The contexts differ outside defaults/components upgradeability.")
    fallback = software.get("defaults", {}).get("upgradeability", "software")
    if fallback != "software" or any(c.get("upgradeability", fallback) != "software"
                                      for c in software.get("components", [])):
        raise ValueError("The software context must use software upgradeability for every component.")
    if deployment == software:
        raise ValueError("The deployment context must change at least one migration assumption.")


def _run_scenario(work: Path, scenario: str, context_name: str, pdf: bool) -> Path:
    target = work / scenario / NAME
    shutil.copytree(INPUTS / "repo", target)
    config = target / ".pqc"
    config.mkdir()
    for source, name in ((context_name, "context.json"), ("annotations.json", "annotations.json"),
                         ("assets.csv", "assets.csv")):
        shutil.copy2(INPUTS / source, config / name)
    command = [sys.executable, str(PQC), "all", str(target), "--profile", PROFILE, "--as-of", AS_OF]
    if pdf:
        command.append("--pdf")
    print(f"{scenario}: scan, score, plan and report ({PROFILE}, {AS_OF})", flush=True)
    result = subprocess.run(command, text=True, capture_output=True, check=False)
    if result.stdout.strip():
        print(result.stdout.strip(), flush=True)
    if result.stderr.strip():
        # CLI progress contains disposable paths. It does not enter a committed artifact.
        print(result.stderr.strip(), flush=True)
    if result.returncode:
        raise RuntimeError(f"{scenario}: pqc.py all exited with {result.returncode}.")
    report = target / "pqc-audit-report"
    inventory = _read(report / "inventory.json")
    if inventory.get("errors") or inventory.get("stats", {}).get("scan_errors"):
        raise RuntimeError(f"{scenario}: the scanner reported errors: {inventory.get('errors', [])}")
    if pdf:
        missing = [name for name in ("executive.pdf", "engineering.pdf") if not (report / name).is_file()]
        if missing:
            print(f"{scenario}: optional PDFs unavailable: {', '.join(missing)}. HTML reports are complete.",
                  flush=True)
    return report


def _index(items: List[Dict[str, Any]], label: str) -> Dict[str, Dict[str, Any]]:
    indexed = {item["id"]: item for item in items}
    if len(indexed) != len(items):
        raise ValueError(f"Duplicate {label} IDs prevent a one-to-one comparison.")
    return indexed


def _finding_evidence(finding: Dict[str, Any]) -> Dict[str, Any]:
    finding = copy.deepcopy(finding)
    finding.get("extra", {}).pop("risk", None)
    return finding


def _context_evidence(context: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in context.items() if k not in ("upgradeability", "hndl")}


def _validate_results(software: Dict[str, Any], deployment: Dict[str, Any]) -> None:
    for key in ("profile", "as_of", "target", "version", "assets"):
        if software[key] != deployment[key]:
            raise ValueError(f"The scenarios differ in {key}.")
    for key in ("findings_total", "findings_risk", "findings_pq_safe", "findings_info", "findings_test",
                "issues_total", "issues_accepted", "readiness", "effort_weeks_total"):
        if software["summary"].get(key) != deployment["summary"].get(key):
            raise ValueError(f"The comparison changed {key}, not only migration pressure.")
    before = _index(software["findings"], "finding")
    after = _index(deployment["findings"], "finding")
    if before.keys() != after.keys():
        raise ValueError("The scenarios must have exactly the same finding IDs.")
    for fid in sorted(before):
        if _finding_evidence(before[fid]) != _finding_evidence(after[fid]):
            raise ValueError(f"The evidence for {fid} differs between scenarios.")
    before_issues = _index(software["issues"], "issue")
    after_issues = _index(deployment["issues"], "issue")
    if before_issues.keys() != after_issues.keys():
        raise ValueError("The scenarios must have exactly the same issue IDs.")
    for iid, old in before_issues.items():
        new = after_issues[iid]
        for key in ("rule_id", "component", "category", "algorithm", "primitive", "function", "status",
                    "fix_type", "remediation", "nsa_action", "deadline", "effort_weeks", "effort_size",
                    "triage", "owner", "note", "extra_steps", "in_test"):
            if old.get(key) != new.get(key):
                raise ValueError(f"{iid}: {key} changed between scenarios.")
        if _context_evidence(old["context"]) != _context_evidence(new["context"]):
            raise ValueError(f"{iid}: context changed beyond upgradeability and harvest-now exposure.")
        if {f["id"] for f in old["findings"]} != {f["id"] for f in new["findings"]}:
            raise ValueError(f"{iid}: issue membership changed between scenarios.")


def _state(issue: Dict[str, Any]) -> Dict[str, Any]:
    if str(ENGINE) not in sys.path:
        sys.path.insert(0, str(ENGINE))
    from pqcaudit.risk import MIGRATION_YEARS, lead_fix

    context = issue["context"]
    effective = lead_fix(issue["fix_type"], context.get("upgradeability"))
    return {
        "upgradeability": context.get("upgradeability"),
        "effective_lead_fix": effective,
        "migration_years": MIGRATION_YEARS.get(effective, 1.0),
        "score": issue["score"], "tier": issue["tier"],
        "H": issue["factors"]["H"], "U": issue["factors"]["U"],
        "hndl": context["hndl"],
        "deadline": issue["deadline"], "target_date": issue["target_date"],
        "effort_weeks": issue["effort_weeks"],
    }


def comparison(software: Dict[str, Any], deployment: Dict[str, Any]) -> Dict[str, Any]:
    """Join the two actual CLI results by stable issue ID and validate the controlled comparison."""
    _validate_results(software, deployment)
    before = _index(software["issues"], "issue")
    after = _index(deployment["issues"], "issue")
    issues = []
    for iid in sorted(before):
        old, new = before[iid], after[iid]
        categories = sorted({f["category"] for f in new["findings"]})
        source = "manual asset inventory" if categories == ["asset"] else "repository scan"
        issues.append({
            "id": iid, "rule_id": new["rule_id"], "component": new["component"],
            "algorithm": new["algorithm"], "function": new["function"], "category": new["category"],
            "source": source, "finding_categories": categories, "fix_type": new["fix_type"],
            "finding_ids": sorted(f["id"] for f in new["findings"]),
            "locations": sorted({f"{f['path']}:{f['line']}" for f in new["findings"]}),
            "software": _state(old), "deployment": _state(new),
            "score_delta": round(new["score"] - old["score"], 4),
            "tier_changed": old["tier"] != new["tier"],
        })
    crqc = deployment["summary"]["crqc_planning_year"]
    return {
        "as_of": AS_OF, "profile": PROFILE, "engine_version": deployment["version"],
        "crqc_planning_year": crqc,
        "years_to_crqc": round(max(0.5, (date(crqc, 1, 1) - date.fromisoformat(AS_OF)).days / 365.25), 6),
        "method": "The contexts differ only in component/default upgradeability. The asset rows stay identical.",
        "scenarios": {
            "software": {"context": "inputs/context-software.json", "reports": "scenarios/software/",
                         "summary": {k: software["summary"].get(k) for k in SUMMARY_KEYS}},
            "deployment": {"context": "inputs/context.json", "reports": "./",
                           "summary": {k: deployment["summary"].get(k) for k in SUMMARY_KEYS}},
        },
        "invariants": {"finding_ids_and_evidence": True, "issue_ids_and_membership": True,
                       "readiness": True, "asset_inventory": True, "displayed_fix_type": True,
                       "deadlines": True, "effort_weeks": True},
        "tier_changes": sum(item["tier_changed"] for item in issues),
        "issues": issues,
    }


def _cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _transition(before: Any, after: Any) -> str:
    def display(value: Any) -> str:
        if isinstance(value, bool):
            return "yes" if value else "no"
        return f"{value:g}" if isinstance(value, (int, float)) else _cell(value)

    return display(before) if before == after else f"{display(before)} → {display(after)}"


def comparison_markdown(data: Dict[str, Any]) -> str:
    old = data["scenarios"]["software"]["summary"]
    new = data["scenarios"]["deployment"]["summary"]
    lines = [
        "# Migration assumptions: software versus deployed fleet", "",
        "**Fictional example.** This comparison uses the same fixtures, asset rows, annotations, profile and assessment date.",
        "Only component upgradeability changes. The generator joins the actual engine results by issue ID.", "",
        f"The assessment date is {AS_OF}. The CRQC planning year is {data['crqc_planning_year']}.",
        f"The interval to January 1 of that year is {data['years_to_crqc']:.3f} years.",
        "CRQC means a cryptographically relevant quantum computer. The year is a scenario assumption, not a forecast.", "",
        "| Result | Software assumption | Deployment assumption |", "|---|---:|---:|",
    ]
    for key, label in (("findings_total", "Findings"), ("issues_total", "Open issues"),
                       ("hndl_issues", "Harvest-now-exposed issues"), ("readiness", "Readiness / 100"),
                       ("effort_weeks_total", "Effort, person-weeks")):
        lines.append(f"| {label} | {old[key]} | {new[key]} |")
    for tier in ("P0", "P1", "P2", "P3"):
        lines.append(f"| {tier} | {old['issues_by_tier'][tier]} | {new['issues_by_tier'][tier]} |")
    lines += ["", f"{data['tier_changes']} issues change tier. The findings, issue IDs, readiness, deadlines and effort stay unchanged.",
              "The displayed fix type stays unchanged. The target completion date can change with the tier.", "",
              "## Every issue", "",
              "Each arrow reads from the software assumption to the deployment assumption. A single value stays unchanged.",
              "H is the engine's exposure pressure. U is its migration difficulty. HNDL means harvest-now-decrypt-later exposure.",
              "An attacker can record exposed traffic today and decrypt it later. Signature pressure concerns future forgery, not recorded traffic.", "",
              "| Issue | Component | Source | Fix type | Migration years | H | U | Score | Tier | HNDL |",
              "|---|---|---|---|---:|---:|---:|---:|---|---|"]
    for item in data["issues"]:
        left, right = item["software"], item["deployment"]
        values = [item["id"], item["component"], item["source"], item["fix_type"]]
        values += [_transition(left[k], right[k]) for k in ("migration_years", "H", "U", "score", "tier", "hndl")]
        lines.append("| " + " | ".join(_cell(v) for v in values) + " |")
    lines += ["", "## How to interpret the comparison", "",
              "The engine uses the slower lead time from the finding's fix type and its component upgradeability.",
              "Firmware and vendor changes impose at least two years. Hardware replacement imposes at least four years.",
              "Those periods change H and U. They do not replace the finding's fix type or its effort estimate.", "",
              "Manual asset rows already supply their own upgradeability. Their results stay unchanged across these component scenarios.",
              "The software scenario is a sensitivity check. It does not claim that fixed hardware supports a software migration.", "",
              "See [comparison.json](comparison.json) for rule IDs, evidence locations, effective lead types, dates and per-issue effort.",
              "See [scenarios/software/scored.json](scenarios/software/scored.json) and [scored.json](scored.json) for the complete engine results.", ""]
    return "\n".join(lines)


def _remove_managed(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def _copy_report(source: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for name in REPORT_FILES + ("charts",):
        _remove_managed(dest / name)
    for path in sorted(source.iterdir()):
        if path.name not in REPORT_FILES and path.name != "charts":
            raise RuntimeError(f"The engine emitted an unmanaged artifact: {path.name}")
        if path.is_dir():
            shutil.copytree(path, dest / path.name)
        else:
            shutil.copy2(path, dest / path.name)


def render(dest: Path, pdf: bool = False) -> Dict[str, Any]:
    """Run both scenarios, validate them, and copy the complete reports to dest."""
    dest = Path(dest).resolve()
    if dest == ROOT or dest in ROOT.parents or dest == INPUTS or INPUTS in dest.parents:
        raise ValueError("Choose an output directory outside the source fixture inputs and repository root.")
    _validate_contexts()
    with tempfile.TemporaryDirectory(prefix="pqc-iot-") as tmp:
        work = Path(tmp)
        software_path = _run_scenario(work, "software", "context-software.json", pdf)
        deployment_path = _run_scenario(work, "deployment", "context.json", pdf)
        if (software_path / "inventory.json").read_bytes() != (deployment_path / "inventory.json").read_bytes():
            raise ValueError("The repository scan differs between scenarios.")
        data = comparison(_read(software_path / "scored.json"), _read(deployment_path / "scored.json"))
        data["invariants"]["repository_inventory_bytes"] = True
        _copy_report(deployment_path, dest)
        _copy_report(software_path, dest / "scenarios" / "software")
        _write_json(dest / "comparison.json", data)
        (dest / "comparison.md").write_text(comparison_markdown(data), encoding="utf-8")
    print(f"Verified {len(data['issues'])} matched issues and {data['tier_changes']} tier changes.", flush=True)
    print(f"Wrote the deployment audit, software scenario and comparison to {dest}", flush=True)
    return data


def generated_files(dest: Path) -> Set[str]:
    """List every generated non-PDF artifact, including unexpected files for a strict check."""
    return {str(path.relative_to(dest)).replace("\\", "/") for path in dest.rglob("*")
            if path.is_file() and path.suffix.lower() != ".pdf"
            and path.relative_to(dest).parts[0] not in PRESERVED}


def check(dest: Path) -> bool:
    """Compare all committed non-PDF artifacts with a fresh run, without changing dest."""
    dest = Path(dest).resolve()
    with tempfile.TemporaryDirectory(prefix="pqc-iot-check-") as tmp:
        fresh = Path(tmp) / NAME
        render(fresh, pdf=False)
        expected, actual = generated_files(fresh), generated_files(dest)
        missing, extra = sorted(expected - actual), sorted(actual - expected)
        changed = sorted(name for name in expected & actual
                         if (fresh / name).read_bytes() != (dest / name).read_bytes())
        for label, paths in (("Missing", missing), ("Unexpected", extra), ("Changed", changed)):
            for name in paths:
                print(f"{label}: {name}", flush=True)
        if missing or extra or changed:
            print("Reproduction check failed. Rebuild the example and review the changes.", flush=True)
            return False
        print(f"Reproduction check passed: {len(expected)} non-PDF artifacts match byte for byte.", flush=True)
        return True


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--out", type=Path, default=EXAMPLE, help="output directory (default: examples/acme-iot)")
    parser.add_argument("--check", action="store_true", help="compare fresh non-PDF artifacts without changing outputs")
    formats = parser.add_mutually_exclusive_group()
    formats.add_argument("--pdf", action="store_true", help="render the PDFs (the default)")
    formats.add_argument("--no-pdf", action="store_true", help="skip the PDFs and remove earlier ones (faster)")
    args = parser.parse_args(argv)
    if args.check and args.pdf:
        parser.error("--check compares non-PDF artifacts. Omit --pdf.")
    try:
        if args.check:
            return 0 if check(args.out) else 1
        render(args.out, pdf=not args.no_pdf)
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(f"acme-iot: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
