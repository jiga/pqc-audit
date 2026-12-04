"""`pqc.py doctor`: is this install usable, and which optional extras are present?

Core (decides the exit code): Python 3.9+, the skill files beside the engine, and a self-test that runs
scan -> score -> plan -> report on a two-line sample repo in a temporary directory.
Optional (reported, never fatal): OpenSSL >= 3.5 for live PQ probes, a PDF engine, the cloud CLIs.
Nothing is contacted and no cloud CLI is run: they are only looked up on PATH.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
from typing import List, Tuple

from .model import TOOL_VERSION

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SAMPLE = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
          "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
REPORTS = ("executive.html", "engineering.html", "PQC_REMEDIATION_PLAN.md", "cbom.cdx.json", "findings.sarif")
CLOUD_CLIS = ("kubectl", "aws", "gcloud", "az")


def _skill_files() -> Tuple[bool, str]:
    missing = [n for n in ("SKILL.md", "references", "scripts/pqc.py") if not os.path.exists(os.path.join(SKILL_DIR, n))]
    if missing:
        return False, f"skill files missing beside the engine: {', '.join(missing)} (re-install with --copy)"
    return True, f"skill files in {SKILL_DIR}"


def _self_test() -> Tuple[bool, str]:
    from .cli import main     # the real CLI, so the test covers argument handling too
    with tempfile.TemporaryDirectory(prefix="pqc-doctor-") as tmp:
        repo, out = os.path.join(tmp, "repo"), os.path.join(tmp, "out")
        os.makedirs(repo)
        with open(os.path.join(repo, "app.py"), "w", encoding="utf-8") as fh:
            fh.write(SAMPLE)
        log = io.StringIO()
        try:
            with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
                rc = main(["all", repo, "--out", out])
        except (Exception, SystemExit) as e:  # noqa: BLE001 - any failure here is the answer
            return False, f"self-test crashed: {type(e).__name__}: {e} | {log.getvalue()[-300:]}"
        missing = [n for n in REPORTS if not os.path.isfile(os.path.join(out, n))]
        if rc != 0 or missing:
            return False, f"self-test: exit {rc}, missing {', '.join(missing) or 'nothing'} | {log.getvalue()[-300:]}"
        with open(os.path.join(out, "findings.sarif"), encoding="utf-8") as fh:
            results = [r for run in json.load(fh).get("runs", []) for r in run.get("results", [])]
        if not any("RSA" in json.dumps(r) for r in results):
            return False, f"self-test: the sample's RSA key generation was not reported ({len(results)} results)"
        n = len(results)
        return True, f"self-test: scan -> score -> plan -> report found the sample's RSA key ({n} finding{'s' * (n != 1)})"


def _openssl() -> Tuple[bool, str]:
    from .infra.base import Runner
    from .infra.probe import ProbeCollector
    probe = ProbeCollector(Runner(timeout=15), timeout=15)
    problem = probe.check_client()      # the probe's own gate: OpenSSL >= 3.5, PQC_OPENSSL honoured
    if problem:
        return False, f"live PQ probes unavailable: {problem}"
    version = probe.r.run([probe.openssl, "version"], collector="doctor").stdout.split(" (")[0].strip()
    return True, f"live PQ probes: {version} ({probe.openssl})"


def _pdf() -> Tuple[bool, str]:
    from .reports.pdf import find_browser
    engine = (find_browser() or shutil.which("weasyprint")
              or ("weasyprint (python)" if importlib.util.find_spec("weasyprint") else None)
              or shutil.which("wkhtmltopdf"))
    if engine:
        return True, f"PDF engine: {engine}"
    return False, ("no PDF engine (Chrome/Chromium/Edge, WeasyPrint or wkhtmltopdf; PQC_CHROME=/path): "
                   "HTML reports still work, print them to PDF")


def _clouds() -> Tuple[bool, str]:
    found = [c for c in CLOUD_CLIS if shutil.which(c)]
    if found:
        return True, f"infra collectors can use: {', '.join(found)} (not run; login not checked)"
    return False, f"no cloud CLI on PATH ({', '.join(CLOUD_CLIS)}): infra collectors other than --local are unavailable"


def doctor() -> int:
    py = sys.version_info >= (3, 9)
    core: List[Tuple[bool, str]] = [
        (py, f"Python {sys.version.split()[0]} ({sys.executable})" + ("" if py else ": 3.9+ is required")),
        _skill_files(),
    ]
    if all(ok for ok, _ in core):
        core.append(_self_test())
    print(f"pqc-audit {TOOL_VERSION} doctor")
    for ok, msg in core:
        print(f"  {'ok' if ok else 'FAIL':<5} {msg}")
    for ok, msg in (_openssl(), _pdf(), _clouds()):
        print(f"  {'ok' if ok else '--':<5} {msg}")
    ready = all(ok for ok, _ in core)
    print("ready: the skill works here ('--' lines are optional extras)" if ready
          else "NOT ready: fix the FAIL lines above")
    return 0 if ready else 1
