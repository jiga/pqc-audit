#!/usr/bin/env python3
"""Trigger-accuracy eval for the pqc-audit skill, measured the way an agent meets it.

Every query in trigger.json runs through headless `claude -p` with this repository loaded as a
plugin (--plugin-dir), inside a throwaway project that holds a copy of the vulnerable-app fixture.
A run counts as a trigger if the agent loads the pqc-audit skill (the Skill tool, or a Read of its
SKILL.md) within its first --max-turns turns. The run is stopped as soon as that happens.

Agents often look around the repository before they pick a skill, so a check that only accepts the
skill as the very first tool call (skill-creator's run_eval.py) under-counts real use. Here the
agent may read first, but it can only read: its tools are limited to Read, Glob, Grep and Skill, no
MCP server is loaded, anything else is refused without asking, and cloud credentials are masked, so
no query can change anything or reach a real account or host.

    python3 evals/trigger_eval.py [--runs 3] [--workers 6] [--max-turns 8] [--model MODEL]

Needs: claude (logged in). Results go to evals/runs/ (gitignored). Exits 1 if the target is missed:
at least 90% of runs correct and no near-miss query triggering at all.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILL = "pqc-audit"
READ_ONLY_TOOLS = "Read,Glob,Grep,Skill"
# credential and config locations no eval run may read
PRIVATE_DIRS = ("~/.aws", "~/.kube", "~/.config/gcloud", "~/.azure", "~/.ssh", "~/.gnupg", "~/.docker", "~/.netrc")
SETTINGS = {"permissions": {"deny": [f"Read({d}/**)" for d in PRIVATE_DIRS] + [f"Read({d})" for d in PRIVATE_DIRS]}}
MASKED_ENV = ("CLAUDECODE", "AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
              "AWS_SESSION_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CLIENT_ID",
              "AZURE_CLIENT_SECRET", "AZURE_TENANT_ID")


def masked_env(work: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in MASKED_ENV}
    (work / "gcloud").mkdir(exist_ok=True)
    (work / "azure").mkdir(exist_ok=True)
    env.update(AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
               KUBECONFIG=os.devnull, CLOUDSDK_CONFIG=str(work / "gcloud"),
               AZURE_CONFIG_DIR=str(work / "azure"))
    return env


def loads_skill(block: dict) -> bool:
    if block.get("type") != "tool_use":
        return False
    inp = block.get("input") or {}
    if block.get("name") == "Skill":
        # "pqc-audit", "pqc-audit:pqc-audit" or one of the plugin's commands, "pqc-audit:audit".
        return str(inp.get("skill", "")).split(":")[0] == SKILL
    if block.get("name") == "Read":
        return f"{SKILL}/SKILL.md" in str(inp.get("file_path", ""))
    return False


def run_once(query: str, project: Path, env: dict, args) -> dict:
    cmd = ["claude", "-p", query, "--plugin-dir", str(REPO), "--output-format", "stream-json",
           "--verbose", "--max-turns", str(args.max_turns), "--tools", READ_ONLY_TOOLS,
           "--allowedTools", READ_ONLY_TOOLS, "--permission-mode", "dontAsk", "--strict-mcp-config",
           "--settings", json.dumps(SETTINGS)]
    if args.model:
        cmd += ["--model", args.model]
    started = time.time()
    proc = subprocess.Popen(cmd, cwd=project, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    timer = threading.Timer(args.timeout, proc.kill)
    timer.start()
    tools, triggered, outcome, saw_init = [], False, None, False
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            kind = event.get("type")
            if kind == "system" and event.get("subtype") == "init":
                saw_init = True
            elif kind == "assistant":
                for block in event.get("message", {}).get("content", []):
                    if block.get("type") == "tool_use":
                        tools.append(block.get("name"))
                        if loads_skill(block):
                            triggered = True
                if triggered:
                    break
            elif kind == "result":
                outcome = event.get("subtype")
                break
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    error = None
    if not saw_init:
        error = "claude did not start (not logged in?)"
    elif not triggered and outcome is None:
        error = f"no result within {args.timeout}s"
    elif outcome not in (None, "success", "error_max_turns"):
        error = f"run ended with {outcome}"
    return {"triggered": triggered, "tools": tools, "error": error,
            "seconds": round(time.time() - started, 1)}


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    ap.add_argument("--eval-set", default=str(REPO / "evals" / "trigger.json"))
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--max-turns", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=300, help="seconds per run")
    ap.add_argument("--model", default=None)
    args = ap.parse_args()
    if not shutil.which("claude"):
        sys.exit("claude is not on PATH")

    queries = json.loads(Path(args.eval_set).read_text(encoding="utf-8"))
    work = Path(tempfile.mkdtemp(prefix="pqc-trigger-"))
    try:
        project = work / "project"
        shutil.copytree(REPO / "tests" / "fixtures" / "vulnerable-app", project)
        env = masked_env(work)
        jobs = [(q, i) for q in queries for i in range(args.runs)]
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            done = list(pool.map(lambda job: (job[0], run_once(job[0]["query"], project, env, args)), jobs))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    results = []
    for q in queries:
        runs = [r for item, r in done if item is q]
        hits = sum(r["triggered"] for r in runs)
        results.append({**q, "triggers": hits, "runs": len(runs),
                        "correct": hits if q["should_trigger"] else len(runs) - hits,
                        "errors": [r["error"] for r in runs if r["error"]],
                        "first_tools": Counter(r["tools"][0] if r["tools"] else "-" for r in runs),
                        "detail": runs})
    total = sum(r["runs"] for r in results)
    correct = sum(r["correct"] for r in results)
    errors = sum(len(r["errors"]) for r in results)
    false_triggers = [r["query"] for r in results if not r["should_trigger"] and r["triggers"]]
    accuracy = correct / total if total else 0.0
    met = accuracy >= 0.9 and not false_triggers and not errors

    out_dir = REPO / "evals" / "runs"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"trigger-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json"
    summary = {"runs_correct": correct, "runs_total": total, "accuracy": round(accuracy, 3),
               "false_trigger_queries": false_triggers, "errors": errors, "target_met": met,
               "max_turns": args.max_turns, "model": args.model or "default"}
    out.write_text(json.dumps({"summary": summary, "results": results}, indent=2), encoding="utf-8")

    for r in results:
        mark = "ok " if r["correct"] == r["runs"] else "BAD"
        want = "trigger" if r["should_trigger"] else "skip   "
        print(f"[{mark}] {want} {r['triggers']}/{r['runs']}  {r['query'][:78]}")
        for e in r["errors"]:
            print(f"        error: {e}")
    print(f"\nruns correct: {correct}/{total} ({100 * accuracy:.1f}%), near-miss queries that "
          f"triggered: {len(false_triggers)}, errored runs: {errors}")
    print(f"target {'met' if met else 'MISSED'}; results in {out.relative_to(REPO)}")
    return 0 if met else 1


if __name__ == "__main__":
    sys.exit(main())
